package fix

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Regression tests for issues #205 and #206: what Apply records around a
// package install.

// packagedAutoUpgrades is the 20auto-upgrades that installing
// unattended-upgrades creates on Debian. Its line order differs from what
// themis renders on an empty file.
const packagedAutoUpgrades = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"

// fakeApt is a package that is absent until installed. onInstall models what
// the package's maintainer scripts do to the host.
type fakeApt struct {
	onInstall func()
	installed bool
}

func (a *fakeApt) run(name string, args ...string) error {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case strings.HasPrefix(cmd, "apt-get install "):
		a.installed = true
		if a.onInstall != nil {
			a.onInstall()
		}
	case strings.HasPrefix(cmd, "apt-get remove "):
		a.installed = false
	}
	return nil
}

func (a *fakeApt) has(string) bool { return a.installed }

func assertAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s still exists: %v", path, err)
	}
}

func revertClean(t *testing.T, f Fix, data []byte) { //nolint:gocritic // test helper
	t.Helper()
	if f.RevertWarn != nil {
		assertRevertWarn(t, f, data, false)
	}
	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
}

// failedApply asserts Apply fails and still returns revert data.
func failedApply(t *testing.T, f Fix) []byte { //nolint:gocritic // test helper
	t.Helper()
	data, err := f.Apply(noRecord)
	if err == nil {
		t.Fatal("expected Apply to fail")
	}
	if data == nil {
		t.Fatal("no revert data after the package was installed")
	}
	return data
}

func TestAutoUpdatesRemovesConfigTheInstallCreated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "20auto-upgrades")
	apt := &fakeApt{onInstall: func() { seedFile(t, path, packagedAutoUpgrades) }}
	f := autoUpdatesFixWith(path, apt.run, apt.has)

	data := mustApply(t, f, nil)
	revertClean(t, f, data)

	assertAbsent(t, path)
	if apt.installed {
		t.Error("unattended-upgrades is still installed")
	}
}

func TestAutoUpdatesUnreadableConfigInstallsNothing(t *testing.T) {
	apt := &fakeApt{}
	f := autoUpdatesFixWith(t.TempDir(), apt.run, apt.has)

	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to fail on an unreadable config")
	}
	if apt.installed {
		t.Error("package was installed although its config could not be read")
	}
}

func TestAutoUpdatesReadFailureAfterInstallIsRevertible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "20auto-upgrades")
	apt := &fakeApt{onInstall: func() {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}}
	f := autoUpdatesFixWith(path, apt.run, apt.has)

	data := failedApply(t, f)
	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if apt.installed {
		t.Error("unattended-upgrades is still installed")
	}
}

func TestAutoUpdatesWriteFailureIsRevertibleAfterRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "apt.conf.d")
	path := filepath.Join(dir, "20auto-upgrades")
	apt := &fakeApt{}
	f := autoUpdatesFixWith(path, apt.run, apt.has)

	data := failedApply(t, f)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	data = mustApply(t, f, data)
	revertClean(t, f, data)

	assertAbsent(t, path)
	if apt.installed {
		t.Error("unattended-upgrades is still installed")
	}
}

// A write that fails leaves the package's own file on disk. That is not an
// edit rollback should stop for.
func TestAutoUpdatesUnwrittenPackageConfigIsNotDrift(t *testing.T) {
	path := filepath.Join(t.TempDir(), "20auto-upgrades")
	apt := &fakeApt{onInstall: func() {
		seedFile(t, path, packagedAutoUpgrades)
		lockDir(t, filepath.Dir(path))
	}}
	f := autoUpdatesFixWith(path, apt.run, apt.has)

	if os.Geteuid() == 0 {
		t.Skip("root can write in a read-only directory")
	}
	data := failedApply(t, f)
	unlockDir(t, filepath.Dir(path))
	revertClean(t, f, data)

	assertAbsent(t, path)
}

func TestFail2banUnreadableConfigInstallsNothing(t *testing.T) {
	apt := &fakeApt{}
	f := fail2banFixWith(t.TempDir(), apt.run, apt.has)

	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to fail on an unreadable config")
	}
	if apt.installed {
		t.Error("package was installed although its config could not be read")
	}
}

// The retry exempts another network than the failed apply did, which never
// reached jail.local.
func TestFail2banWriteFailureIsRevertibleAfterRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fail2ban")
	path := filepath.Join(dir, "jail.local")
	apt := &fakeApt{}
	var calls []string
	f := fail2banFixWith(path, func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return apt.run(name, args...)
	}, apt.has)

	f.SetTrust("203.0.113.5/32")
	data := failedApply(t, f)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f.SetTrust("198.51.100.7/32")
	data = mustApply(t, f, data)
	revertClean(t, f, data)

	assertAbsent(t, path)
	if !slices.Contains(calls, "apt-get remove -y fail2ban") {
		t.Errorf("fail2ban was not removed: %v", calls)
	}
}

// A write that fails leaves the original jail.local in place.
func TestFail2banUnwrittenConfigIsNotDrift(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write in a read-only directory")
	}
	path := filepath.Join(t.TempDir(), "jail.local")
	original := "[sshd]\nenabled = false\n"
	seedFile(t, path, original)
	lockDir(t, filepath.Dir(path))
	apt := &fakeApt{}
	f := fail2banFixWith(path, apt.run, apt.has)

	data := failedApply(t, f)
	assertRevertWarn(t, f, data, false)
}

// lockDir makes every write in dir fail, until unlockDir or the test's end.
func lockDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { unlockDir(t, dir) })
}

func unlockDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
}
