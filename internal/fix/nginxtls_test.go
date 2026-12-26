package fix

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
)

// fakeNginx serves `nginx -T` from real files in a temp dir: a main config
// and one site, included through a symlink as sites-enabled does.
type fakeNginx struct {
	testErr error
	loadErr error
	main    string
	site    string
	link    string
	reloads int
}

const (
	fakeMain = "http {\n\tssl_protocols TLSv1 TLSv1.2;\n\tinclude enabled/*;\n}\n"
	fakeSite = "server {\n\tlisten 443 ssl;\n\tssl_protocols TLSv1.1;\n}\n"
)

func newFakeNginx(t *testing.T) *fakeNginx {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNginx{main: filepath.Join(dir, "nginx.conf"), site: filepath.Join(dir, "site"), link: filepath.Join(dir, "enabled", "site")}
	for path, content := range map[string]string{f.main: fakeMain, f.site: fakeSite} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Dir(f.link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.site, f.link); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fakeNginx) output(string, ...string) (string, error) {
	var b strings.Builder
	for _, path := range []string{f.main, f.link} {
		content, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		b.WriteString("# configuration file " + path + ":\n" + string(content) + "\n")
	}
	return b.String(), nil
}

func (f *fakeNginx) run(name string, _ ...string) error {
	if name == "nginx" {
		return f.testErr
	}
	f.reloads++
	return f.loadErr
}

func (f *fakeNginx) fix() Fix { return nginxTLSFixWith(f.output, f.run) }

func (f *fakeNginx) assertOriginal(t *testing.T) {
	t.Helper()
	for path, want := range map[string]string{f.main: fakeMain, f.site: fakeSite} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want the original", path, got, err)
		}
	}
	if info, err := os.Lstat(f.link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink not preserved: %v", err)
	}
}

func checkSatisfied(t *testing.T, fix *Fix, want bool) {
	t.Helper()
	if got, err := fix.Check(); err != nil || got != want {
		t.Fatalf("Check = %v, %v; want %v", got, err, want)
	}
}

func TestNginxTLSApplyAndRevert(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.fix()
	checkSatisfied(t, &fx, false)

	data, err := fx.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	checkSatisfied(t, &fx, true)
	if again, err := fx.Apply(noRecord); err != nil || again != nil {
		t.Errorf("second Apply = %q, %v; want no change", again, err)
	}
	if _, detected, err := fx.RevertWarn(data); err != nil || detected {
		t.Errorf("RevertWarn = %v, %v", detected, err)
	}

	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	f.assertOriginal(t)
	if f.reloads != 2 {
		t.Errorf("reloads = %d, want 2", f.reloads)
	}
}

func TestNginxTLSApplyRejected(t *testing.T) {
	f := newFakeNginx(t)
	f.testErr = errors.New("emerg")
	data, err := f.fix().Apply(noRecord)
	if err == nil || data != nil {
		t.Fatalf("Apply = %q, %v; want an error and no revert data", data, err)
	}
	f.assertOriginal(t)
	if f.reloads != 0 {
		t.Errorf("reloaded a rejected config")
	}
}

func TestNginxTLSReloadFailureIsRevertible(t *testing.T) {
	f := newFakeNginx(t)
	f.loadErr = errors.New("reload")
	data, err := f.fix().Apply(noRecord)
	if err == nil || data == nil {
		t.Fatalf("Apply = %q, %v; want an error with revert data", data, err)
	}
	f.loadErr = nil
	if err := f.fix().Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	f.assertOriginal(t)
}

func TestNginxTLSRevertDrift(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.fix()
	data, err := fx.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := os.WriteFile(f.site, []byte("# edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, detected, err := fx.RevertWarn(data); err != nil || !detected {
		t.Errorf("RevertWarn = %v, %v; want drift", detected, err)
	}
	f.testErr = errors.New("emerg")
	if err := fx.Revert(data); err == nil {
		t.Fatal("Revert succeeded with a rejected config")
	}
	if got, _ := os.ReadFile(f.site); string(got) != "# edited\n" {
		t.Errorf("rejected revert changed the site: %q", got)
	}
}

func TestNginxTLSHostStates(t *testing.T) {
	absent := nginxTLSFixWith(func(string, ...string) (string, error) { return "", binpath.ErrNotFound }, nil)
	checkSatisfied(t, &absent, true)

	broken := nginxTLSFixWith(func(string, ...string) (string, error) { return "emerg", errors.New("exit 1") }, nil)
	checkSatisfied(t, &broken, false)
	if _, detected, err := broken.Warn(); err != nil || !detected {
		t.Errorf("Warn = %v, %v; want detected", detected, err)
	}
	if _, err := broken.Apply(noRecord); err == nil {
		t.Error("Apply succeeded on an unreadable config")
	}
}

// A file included under both its own name and a symlink must be rewritten once.
func TestNginxTLSSameFileTwice(t *testing.T) {
	f := newFakeNginx(t)
	out := func(string, ...string) (string, error) {
		dump, err := f.output("")
		return dump + "# configuration file " + f.site + ":\n" + fakeSite + "\n", err
	}
	main := strings.Replace(fakeMain, "include enabled/*;", "include enabled/*;\n\tinclude site;", 1)
	if err := os.WriteFile(f.main, []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := nginxTLSFixWith(out, f.run).Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if files, decodeErr := decodeNginxFiles(data); decodeErr != nil || len(files) != 2 {
		t.Errorf("recorded %d files, %v; want the main config and the site once", len(files), decodeErr)
	}
	got, err := os.ReadFile(f.site)
	if err != nil || strings.Count(string(got), "themis disabled") != 1 {
		t.Errorf("site = %q, %v", got, err)
	}
}

func TestNginxTLSSharedSnippetSkipped(t *testing.T) {
	out := func(string, ...string) (string, error) {
		return "# configuration file /etc/nginx/nginx.conf:\n" +
			"http { server { listen 443 ssl; include t.conf; } }\nstream { server { include t.conf; } }\n" +
			"# configuration file /etc/nginx/t.conf:\nssl_protocols TLSv1;\n", nil
	}
	fx := nginxTLSFixWith(out, nil)
	if _, detected, err := fx.Warn(); err != nil || !detected {
		t.Errorf("Warn = %v, %v; want detected", detected, err)
	}
	if _, err := fx.Apply(noRecord); err == nil || !strings.Contains(err.Error(), "outside the http block") {
		t.Errorf("Apply = %v; want it to refuse a shared file", err)
	}
}

// A second apply must not lose what the first one recorded.
func TestNginxTLSMergeKeepsOriginals(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.fix()
	first, err := fx.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got, err := os.ReadFile(f.site)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.site, append(got, "server { listen 444 ssl; ssl_protocols TLSv1; }\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := fx.Apply(noRecord)
	if err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	merged, err := fx.Merge(first, second)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	assertRevertWarn(t, fx, merged, false)
	if err := fx.Revert(merged); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, fakeSite+"server { listen 444 ssl; ssl_protocols TLSv1; }\n")
	assertContent(t, f.main, fakeMain)
}

// One file included in http and stream under two symlink names is still shared.
func TestNginxTLSSharedThroughSymlinks(t *testing.T) {
	dir := t.TempDir()
	snippet := filepath.Join(dir, "tls.conf")
	a, b := filepath.Join(dir, "a.conf"), filepath.Join(dir, "b.conf")
	if err := os.WriteFile(snippet, []byte("ssl_protocols TLSv1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{a, b} {
		if err := os.Symlink(snippet, link); err != nil {
			t.Fatal(err)
		}
	}
	out := func(string, ...string) (string, error) {
		return "# configuration file " + filepath.Join(dir, "nginx.conf") + ":\n" +
			"http { server { listen 443 ssl; include a.conf; } }\nstream { server { include b.conf; } }\n" +
			"# configuration file " + a + ":\nssl_protocols TLSv1;\n\n" +
			"# configuration file " + b + ":\nssl_protocols TLSv1;\n\n", nil
	}
	if _, err := nginxTLSFixWith(out, nil).Apply(noRecord); err == nil || !strings.Contains(err.Error(), "outside the http block") {
		t.Errorf("Apply = %v; want it to refuse a shared file", err)
	}
}
