package fix

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Tests for issue #201: apply killed at any point leaves a record that rolls
// the host back.

// killed is what a simulated kill panics with.
type killed struct{}

// killer kills at its at-th point. A point is a saved record, or either side of
// a command.
type killer struct{ at, seen int }

func (k *killer) point() {
	k.seen++
	if k.seen == k.at {
		panic(killed{})
	}
}

func (k *killer) run(run cmdRunner) cmdRunner {
	return func(name string, args ...string) error {
		k.point()
		err := run(name, args...)
		k.point()
		return err
	}
}

// killApply applies f and returns what it had recorded, and whether it was
// killed before returning.
func killApply(t *testing.T, f Fix, k *killer) (recorded []byte, dead bool) { //nolint:gocritic // test helper
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(killed); !ok {
				panic(r)
			}
			dead = true
		}
	}()
	_, err := f.Apply(func(data []byte) error {
		recorded = data
		k.point()
		return nil
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return recorded, false
}

// killHost is one fix on a fake host.
type killHost struct {
	fix func(k *killer) Fix
	// state describes everything the fix can change.
	state func() string
}

func fileState(path string) string {
	content, err := os.ReadFile(path)
	if err != nil {
		return "absent"
	}
	return "content:" + string(content)
}

func sshKillHost(build func(path string, effective sshdReader, forUser userSSHDReader, reload func() error, accounts accountsReader) Fix) func(*testing.T) killHost {
	return func(t *testing.T) killHost {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		seedFile(t, filepath.Join(home, ".ssh", "authorized_keys"), "ssh-ed25519 AAAA a@b\n")
		path := filepath.Join(t.TempDir(), "sshd_config")
		seedFile(t, path, "PermitRootLogin yes\nPasswordAuthentication yes\n")
		return killHost{
			fix: func(k *killer) Fix {
				reload := k.run(func(string, ...string) error { return nil })
				return build(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return reload("reload") }, func() ([]account, error) { return []account{user(home)}, nil })
			},
			state: func() string { return fileState(path) },
		}
	}
}

func nginxKillHost(site string, build func(*fakeNginx, cmdRunner) Fix) func(*testing.T) killHost {
	return func(t *testing.T) killHost {
		f := newFakeNginx(t)
		if site != "" {
			seedFile(t, f.site, site)
		}
		return killHost{
			fix:   func(k *killer) Fix { return build(f, k.run(f.run)) },
			state: func() string { return fileState(f.main) + fileState(f.site) },
		}
	}
}

var killHosts = map[string]func(*testing.T) killHost{
	"SSH-7408-ROOTLOGIN":  sshKillHost(sshPermitRootLoginFixWith),
	"SSH-7408-PASSWDAUTH": sshKillHost(sshPasswordAuthFixWith),
	"FIRE-4590": func(t *testing.T) killHost {
		sshd := filepath.Join(t.TempDir(), "sshd_config")
		seedFile(t, sshd, "Port 22\n")
		u := &fakeUfw{}
		return killHost{
			fix: func(k *killer) Fix {
				return firewallDefaultDenyFixWith(fakePorts(sshd), k.run(u.run), u.status, func(string) bool { return u.installed })
			},
			state: func() string {
				if !u.installed {
					return "not installed"
				}
				return strings.Join(u.ports, ",") + u.incoming
			},
		}
	},
	"PKGS-7392": func(t *testing.T) killHost {
		path := filepath.Join(t.TempDir(), "20auto-upgrades")
		installed := false
		run := func(_ string, args ...string) error { //nolint:unparam // a cmdRunner returns an error
			installed = args[0] == "install"
			if installed {
				seedFile(t, path, "// from the package\n")
			}
			return nil // remove leaves the config behind, as apt-get does
		}
		return killHost{
			fix: func(k *killer) Fix {
				return autoUpdatesFixWith(path, k.run(run), func(string) bool { return installed })
			},
			state: func() string {
				if !installed {
					return "not installed" + fileState(path)
				}
				return fileState(path)
			},
		}
	},
	"KRNL-6000": func(t *testing.T) killHost {
		path := filepath.Join(t.TempDir(), "sysctl.conf")
		none := func(string, ...string) error { return nil }
		return killHost{
			fix: func(k *killer) Fix {
				reload := k.run(none)
				return sysctlFixAt(path, func(string, ...string) (string, error) { return "1", nil }, k.run(none), func() error { return reload("sysctl") })
			},
			state: func() string { return fileState(path) },
		}
	},
	Fail2banTestID: func(t *testing.T) killHost {
		path := filepath.Join(t.TempDir(), "jail.local")
		installed := false
		r := &fakeRunner{}
		run := func(name string, args ...string) error {
			if name == "apt-get" {
				installed = args[0] == "install"
			}
			return r.isActive(name, args...)
		}
		return killHost{
			fix: func(k *killer) Fix {
				f := fail2banFixWith(path, k.run(run), func(string) bool { return installed })
				f.SetTrust("203.0.113.5/32")
				return f
			},
			state: func() string {
				if !installed {
					return "not installed" + fileState(path)
				}
				return fileState(path)
			},
		}
	},
	NginxTLSTestID: nginxKillHost("", func(f *fakeNginx, run cmdRunner) Fix {
		return nginxTLSFixWith(f.output, run)
	}),
	NginxHeadersTestID: nginxKillHost("", func(f *fakeNginx, run cmdRunner) Fix {
		return nginxHeadersFixWith(f.output, run)
	}),
	NginxRedirectTestID: nginxKillHost(redirectSite, func(f *fakeNginx, run cmdRunner) Fix {
		return nginxRedirectFixWith(f.output, run, func([]string, string) error { return nil })
	}),
	NginxHSTSTestID: nginxKillHost(hstsSite, func(f *fakeNginx, run cmdRunner) Fix {
		return nginxHSTSFixWith(f.output, run, func([]string, string) error { return nil })
	}),
}

func TestEveryFixHasAKillTest(t *testing.T) {
	got, want := slices.Sorted(maps.Keys(killHosts)), slices.Sorted(maps.Keys(Registry))
	if !slices.Equal(got, want) {
		t.Errorf("kill tests cover %v, registry has %v", got, want)
	}
}

func TestKilledApplyCanBeRolledBack(t *testing.T) {
	for id, newHost := range killHosts {
		for _, retry := range []bool{false, true} {
			name := id
			if retry {
				name += " applied again"
			}
			t.Run(name, func(t *testing.T) {
				for at := 1; ; at++ {
					if !checkKill(t, newHost(t), at, retry) {
						break
					}
				}
			})
		}
	}
}

// checkKill kills one apply at the at-th point, optionally applies again, and
// rolls back. It reports whether the apply reached that point.
func checkKill(t *testing.T, host killHost, at int, retry bool) bool {
	t.Helper()
	original := host.state()
	k := &killer{at: at}
	recorded, dead := killApply(t, host.fix(k), k)
	if !dead {
		return false
	}
	f := host.fix(&killer{})
	if recorded == nil {
		if got := host.state(); got != original {
			t.Errorf("point %d: nothing recorded but host is %q", at, got)
		}
		return true
	}
	if retry {
		recorded = mustApply(t, f, recorded)
	}
	if f.RevertWarn != nil {
		msg, detected, err := f.RevertWarn(recorded)
		if err != nil || detected {
			t.Errorf("point %d: RevertWarn = %q, %v, %v; want no warning", at, msg, detected, err)
			return true
		}
	}
	if err := f.Revert(recorded); err != nil {
		t.Errorf("point %d: Revert: %v", at, err)
		return true
	}
	if got := host.state(); got != original {
		t.Errorf("point %d: after rollback host = %q, want %q", at, got, original)
	}
	return true
}

// killSecondApply applies f, lets drift change the host, then kills a second
// apply at the at-th point and returns the merged record.
func killSecondApply(t *testing.T, first, second Fix, k *killer, drift func()) (recorded []byte, dead bool) { //nolint:gocritic // test helper
	t.Helper()
	data := mustApply(t, first, nil)
	drift()
	latest, dead := killApply(t, second, k)
	if latest == nil {
		return data, dead
	}
	merged, err := second.Merge(data, latest)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	return merged, dead
}

func TestKilledSecondSSHApplyCanBeRolledBack(t *testing.T) {
	for at := 1; ; at++ {
		path := filepath.Join(t.TempDir(), "sshd_config")
		seedFile(t, path, "PermitRootLogin yes\n")
		k := &killer{at: at}
		reload := k.run(func(string, ...string) error { return nil })
		first := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")
		second := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return reload("reload") }, "PermitRootLogin")
		const added = "PermitRootLogin without-password\n"

		recorded, dead := killSecondApply(t, first, second, k, func() { seedFile(t, path, added+readString(t, path)) })
		if !dead {
			return
		}
		assertRevertWarn(t, first, recorded, false)
		if err := first.Revert(recorded); err != nil {
			t.Fatalf("point %d: Revert: %v", at, err)
		}
		assertContent(t, path, added+"PermitRootLogin yes\n")
	}
}

func TestKilledSecondFail2banApplyCanBeRolledBack(t *testing.T) {
	const original = "[sshd]\nenabled = false\n"
	for at := 1; ; at++ {
		path := filepath.Join(t.TempDir(), "jail.local")
		seedFile(t, path, original)
		r := &fakeRunner{}
		k := &killer{at: at}
		build := func(run cmdRunner, cidr string) Fix {
			f := fail2banFixWith(path, run, func(string) bool { return true })
			f.SetTrust(cidr)
			return f
		}
		first := build(r.isActive, "203.0.113.5/32")

		recorded, dead := killSecondApply(t, first, build(k.run(r.isActive), "198.51.100.7/32"), k, func() {})
		if !dead {
			return
		}
		assertRevertWarn(t, first, recorded, false)
		if err := first.Revert(recorded); err != nil {
			t.Fatalf("point %d: Revert: %v", at, err)
		}
		assertContent(t, path, original)
	}
}

func TestKilledSecondFail2banApplyStillWarnsAboutAnEdit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jail.local")
	seedFile(t, path, "[sshd]\nenabled = false\n")
	r := &fakeRunner{}
	f := fail2banFixWith(path, r.isActive, func(string) bool { return true })
	k := &killer{at: 1} // recorded, not yet written

	recorded, _ := killSecondApply(t, f, f, k, func() { seedFile(t, path, "[sshd]\nenabled = false\nmaxretry = 3\n") })
	assertRevertWarn(t, f, recorded, true)
}

func TestEditAfterAKillBeforeTheWriteStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, "PermitRootLogin yes\n")
	f := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")
	const edited = "PermitRootLogin yes\nX11Forwarding no\n"

	pending, _ := killApply(t, f, &killer{at: 1}) // recorded, not yet written
	seedFile(t, path, edited)
	assertRevertWarn(t, f, pending, false)

	data := mustApply(t, f, pending)
	assertRevertWarn(t, f, data, false)
	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, path, edited)
}

func TestEveryFixRecordsBeforeItsFirstChange(t *testing.T) {
	hosts := make(map[string]func(*testing.T) killHost, len(killHosts)+len(installedHosts))
	maps.Copy(hosts, killHosts)
	for id, newHost := range installedHosts {
		hosts[id+" installed"] = newHost
	}
	for id, newHost := range hosts {
		t.Run(id, func(t *testing.T) {
			host := newHost(t)
			original := host.state()
			stop := errors.New("stop")
			_, err := host.fix(&killer{}).Apply(func([]byte) error { return stop })
			if !errors.Is(err, stop) {
				t.Fatalf("Apply error = %v, want the recorder's", err)
			}
			if got := host.state(); got != original {
				t.Errorf("host = %q at the first record, want %q", got, original)
			}
		})
	}
}

// installedHosts are the fixes that install a package, on a host that has it.
var installedHosts = map[string]func(*testing.T) killHost{
	"FIRE-4590": func(t *testing.T) killHost {
		sshd := filepath.Join(t.TempDir(), "sshd_config")
		seedFile(t, sshd, "Port 22\n")
		u := &fakeUfw{installed: true, active: true, incoming: "allow"}
		return killHost{
			fix: func(k *killer) Fix {
				return firewallDefaultDenyFixWith(fakePorts(sshd), k.run(u.run), u.status, func(string) bool { return u.installed })
			},
			state: func() string { return fmt.Sprintf("%v %v %s %v", u.installed, u.active, u.incoming, u.ports) },
		}
	},
	"PKGS-7392": func(t *testing.T) killHost {
		path := filepath.Join(t.TempDir(), "20auto-upgrades")
		seedFile(t, path, "// the operator's\n")
		return killHost{
			fix: func(k *killer) Fix {
				return autoUpdatesFixWith(path, k.run(func(string, ...string) error { return nil }), func(string) bool { return true })
			},
			state: func() string { return fileState(path) },
		}
	},
	Fail2banTestID: func(t *testing.T) killHost {
		path := filepath.Join(t.TempDir(), "jail.local")
		seedFile(t, path, "[sshd]\nenabled = false\n")
		r := &fakeRunner{}
		return killHost{
			fix: func(k *killer) Fix {
				f := fail2banFixWith(path, k.run(r.isActive), func(string) bool { return true })
				f.SetTrust("203.0.113.5/32")
				return f
			},
			state: func() string { return fileState(path) },
		}
	},
}

func TestKilledApplyOnAnInstalledPackageCanBeRolledBack(t *testing.T) {
	for id, newHost := range installedHosts {
		for _, retry := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s retry=%v", id, retry), func(t *testing.T) {
				for at := 1; ; at++ {
					if !checkKill(t, newHost(t), at, retry) {
						break
					}
				}
			})
		}
	}
}

// TestKillBetweenNginxWritesCanBeRolledBack leaves each file in turn unwritten.
func TestKillBetweenNginxWritesCanBeRolledBack(t *testing.T) {
	for _, unwritten := range []string{"main", "site"} {
		f := newFakeNginx(t)
		fx := f.fix()
		pending, _ := killApply(t, fx, &killer{at: 1})
		mustApply(t, fx, nil)
		if unwritten == "main" {
			seedFile(t, f.main, fakeMain)
		} else {
			seedFile(t, f.site, fakeSite)
		}

		assertRevertWarn(t, fx, pending, false)
		if err := fx.Revert(pending); err != nil {
			t.Fatalf("%s unwritten: Revert: %v", unwritten, err)
		}
		f.assertOriginal(t)
	}
}

func TestPendingChangeNeverWrittenDoesNotBlockRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, "PermitRootLogin yes\n")
	f := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")
	pending, _ := killApply(t, f, &killer{at: 1})

	// The operator removes the weak line, and apply runs again.
	seedFile(t, path, "X11Forwarding no\n")
	data := mustApply(t, f, pending)

	assertRevertWarn(t, f, data, false)
	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, path, "X11Forwarding no\n")
}

func TestPartlyWrittenNginxApplyRollsBack(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.fix()
	pending, _ := killApply(t, fx, &killer{at: 1})
	data := mustApply(t, fx, nil)
	if data == nil {
		t.Fatal("no record")
	}
	// Only the first file was written, then the operator edited the other.
	const edited = "server {\n\tlisten 443 ssl;\n}\n"
	seedFile(t, f.site, edited)

	assertRevertWarn(t, fx, pending, false)
	if err := fx.Revert(pending); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.main, fakeMain)
	assertContent(t, f.site, edited)
}

func TestFail2banKilledAfterWriteThenAppliedWithoutTrust(t *testing.T) {
	const original = "[sshd]\nenabled = false\n"
	for _, retry := range []string{"", "198.51.100.7/32"} {
		path := filepath.Join(t.TempDir(), "jail.local")
		seedFile(t, path, original)
		r := &fakeRunner{}
		k := &killer{at: 6} // jail.local written, service not yet enabled
		f := fail2banFixWith(path, k.run(r.isActive), func(string) bool { return true })
		f.SetTrust("203.0.113.5/32")
		pending, dead := killApply(t, f, k)
		if !dead || readString(t, path) == original {
			t.Fatal("want a kill after the write")
		}

		again := fail2banFixWith(path, r.isActive, func(string) bool { return true })
		again.SetTrust(retry)
		data := mustApply(t, again, pending)

		assertRevertWarn(t, again, data, false)
		if err := again.Revert(data); err != nil {
			t.Fatalf("Revert: %v", err)
		}
		assertContent(t, path, original)
	}
}

func TestSysctlStaysStrictAfterAFinishedApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sysctl.conf")
	seedFile(t, path, "old = 1\n")
	f := sysctlFixAt(path, func(string, ...string) (string, error) { return "1", nil },
		func(string, ...string) error { return nil }, func() error { return nil })
	data := mustApply(t, f, nil)

	seedFile(t, path, "old = 1\n")
	assertRevertWarn(t, f, data, true)
}

func TestNginxKeepsItsRecordWhenRestoringFails(t *testing.T) {
	f := newFakeNginx(t)
	run := func(name string, _ ...string) error {
		if name == "nginx" {
			// The site cannot be written back.
			if err := os.Remove(f.site); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(f.site, 0o700); err != nil {
				t.Fatal(err)
			}
			return errors.New("rejected")
		}
		return nil
	}
	data, err := nginxTLSFixWith(f.output, run).Apply(noRecord)
	if err == nil || data == nil {
		t.Errorf("Apply = %q, %v; want the record with the error", data, err)
	}
}

func TestSysctlRetryEndsTheLeniency(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sysctl.conf")
	seedFile(t, path, "old = 1\n")
	f := sysctlFixAt(path, func(string, ...string) (string, error) { return "1", nil },
		func(string, ...string) error { return nil }, func() error { return nil })
	pending, _ := killApply(t, f, &killer{at: 1})
	data := mustApply(t, f, pending)

	seedFile(t, path, "old = 1\n")
	assertRevertWarn(t, f, data, true)
}

func TestAutoUpdatesRetryAfterKilledInstallKeepsBase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "20auto-upgrades")
	seedFile(t, path, "// the operator's\n")
	installed := false
	f := autoUpdatesFixWith(path, func(string, ...string) error { return nil }, func(string) bool { return installed })
	pending, _ := killApply(t, f, &killer{at: 1}) // during the install
	installed = true
	seedFile(t, path, "// from the package\n")
	data := mustApply(t, f, pending)

	assertRevertWarn(t, f, data, false)
}

func TestFail2banFailedWriteKeepsWhatWasWritten(t *testing.T) {
	recorded := fail2banState{PrevConfig: []byte("a"), Written: []byte("b")}
	got := mergeFail2banState(recorded, fail2banState{PrevConfig: []byte("b")})
	if string(got.Written) != "b" {
		t.Errorf("Written = %q, want b", got.Written)
	}
}

// A kill during a write must not leave half a file.
func TestWriteFileReplacesTheFileInOneStep(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "config"), filepath.Join(dir, "link")
	seedFile(t, path, "before")
	if chmodErr := os.Chmod(path, 0o640); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if linkErr := os.Symlink(path, link); linkErr != nil {
		t.Fatal(linkErr)
	}
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()

	if writeErr := writeFile(link, []byte("after"), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
	// The old file was replaced, not truncated and rewritten.
	if got, readErr := io.ReadAll(old); readErr != nil || string(got) != "before" {
		t.Errorf("old file = %q, %v; want it untouched", got, readErr)
	}
	assertContent(t, path, "after")
	if linked, lstatErr := os.Lstat(link); lstatErr != nil || linked.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink not preserved: %v", lstatErr)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640 kept", info.Mode().Perm())
	}
	if entries, dirErr := os.ReadDir(dir); dirErr != nil || len(entries) != 2 {
		t.Errorf("entries = %v, %v; want no temp file left", entries, dirErr)
	}
}
