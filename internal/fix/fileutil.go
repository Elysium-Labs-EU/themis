package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
)

// cmdRunner runs a command, reporting failure as an error. Real fixes wire
// runCmd; tests inject a fake to drive Apply/Revert without touching the host.
type cmdRunner func(name string, args ...string) error

// outputRunner runs a command and returns its combined output. Real fixes
// wire runCmdOutput; tests inject a fake.
type outputRunner func(name string, args ...string) (string, error)

// pkgChecker reports whether a package is installed. Real fixes wire
// packageInstalled; tests inject a fake.
type pkgChecker func(name string) bool

// ReadFileOrEmpty reads path, reporting whether it existed. A missing
// file is not an error — callers treat "didn't exist" as meaningful
// revert state (Revert should remove the file, not restore empty
// content). Exported for internal/native, which reads the same config
// files for its findings.
func ReadFileOrEmpty(path string) (content []byte, existed bool, err error) {
	b, err := os.ReadFile(path) //nolint:gosec // path is always one of our fixed config-file constants, not user input
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("reading %s: %w", path, err)
	}
	return b, true, nil
}

// writeFile replaces path's content in one step, so that a killed or failed
// write leaves the old content and never part of the new. An existing file
// keeps its mode and owner, and a symlink keeps pointing at it. A new file
// gets perm.
func writeFile(path string, content []byte, perm os.FileMode) error {
	if err := replaceFile(path, content, perm); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

func replaceFile(path string, content []byte, perm os.FileMode) error {
	target, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		target = path
	} else if err != nil {
		return err
	}
	uid, gid := -1, -1 // leaves the owner of a new file as it is
	info, err := os.Stat(target)
	switch {
	case err == nil:
		perm = info.Mode().Perm()
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(stat.Uid), int(stat.Gid)
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	// The leading dot keeps a leftover out of the config globs.
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".themis-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op once the rename succeeds
	_, err = tmp.Write(content)
	err = errors.Join(err, tmp.Chown(uid, gid), tmp.Chmod(perm), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", path, err)
	}
	return nil
}

// runCmd runs name with args, returning combined output wrapped into the
// error on failure so callers get actionable context. name is resolved
// against binpath's trusted dirs rather than $PATH, so a fixed literal
// like "systemctl" can't be shadowed by something planted earlier in an
// inherited (and, since themis runs as root, potentially attacker-
// influenced) $PATH. The child's own $PATH is pinned the same way, so a
// tool that shells out internally (e.g. apt-get invoking dpkg) can't be
// tricked into a planted binary either.
func runCmd(name string, args ...string) error {
	bin, err := binpath.Resolve(name)
	if err != nil {
		return fmt.Errorf("resolving %s: %w", name, err)
	}
	cmd := exec.CommandContext(context.Background(), bin, args...) //nolint:gosec // bin resolved from a fixed trusted-dir allowlist, not $PATH or user input
	cmd.Env = binpath.Environ(os.Environ())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("running %s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runCmdOutput is like runCmd but returns stdout+stderr on success too.
func runCmdOutput(name string, args ...string) (string, error) {
	bin, err := binpath.Resolve(name)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", name, err)
	}
	cmd := exec.CommandContext(context.Background(), bin, args...) //nolint:gosec // bin resolved from a fixed trusted-dir allowlist, not $PATH or user input
	cmd.Env = binpath.Environ(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("running %s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

// packageInstalled reports whether name is actually installed — not just
// known to dpkg. `dpkg -s` (and a plain `dpkg-query -l`) exit 0 even for a
// package left in the "deinstall ok config-files" state, i.e. removed with
// `apt-get remove` (not `purge`): the binaries are gone but conffiles
// survive. Checking dpkg's Status field directly and requiring the
// "install ok installed" value excludes that half-removed state.
func packageInstalled(name string) bool {
	out, err := runCmdOutput("dpkg-query", "-W", "-f=${Status}", name)
	if err != nil {
		return false
	}
	return dpkgStatusInstalled(out)
}

// dpkgStatusInstalled reports whether a dpkg-query ${Status} value
// indicates a package with its files actually present. Pure — no I/O.
func dpkgStatusInstalled(status string) bool {
	return strings.TrimSpace(status) == "install ok installed"
}

// driftWarning reports whether path's current on-disk content differs from
// wantPostApply — the content Apply wrote there — so a Fix's RevertWarn can
// tell an operator their post-apply edits are about to be discarded instead
// of Revert silently overwriting them. A missing file is not drift: there is
// nothing on disk to discard, so Revert proceeds without a warning. The same
// holds for content matching unwritten: what the file holds when Apply's write
// never happened.
func driftWarning(path, wantPostApply string, unwritten ...string) (message string, detected bool, err error) {
	current, existed, err := ReadFileOrEmpty(path)
	if err != nil {
		return "", false, err
	}
	if !existed || string(current) == wantPostApply || slices.Contains(unwritten, string(current)) {
		return "", false, nil
	}
	return fmt.Sprintf(
		"%s has changed since apply — reverting now would discard those changes; review them, then rerun rollback with --force to revert anyway",
		path,
	), true, nil
}
