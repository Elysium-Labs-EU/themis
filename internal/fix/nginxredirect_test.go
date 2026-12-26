package fix

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

const redirectSite = "server {\n\tlisten 443 ssl;\n\tssl_certificate c.pem;\n\tserver_name a.com;\n}\nserver {\n\tlisten 80;\n\tserver_name a.com;\n}\n"

func newRedirectFake(t *testing.T, site string) *fakeNginx {
	t.Helper()
	f := newFakeNginx(t)
	seedFile(t, f.site, site)
	return f
}

func (f *fakeNginx) redirectFix() Fix {
	return nginxRedirectFixWith(f.output, f.run, func([]string, string) error { return nil })
}

func TestNginxRedirectApplyAndRevert(t *testing.T) {
	f := newRedirectFake(t, redirectSite)
	fx := f.redirectFix()
	checkSatisfied(t, &fx, false)
	if _, detected, err := fx.Warn(); err != nil || detected {
		t.Fatalf("Warn = %v, %v", detected, err)
	}

	data := mustApply(t, fx, nil)
	checkSatisfied(t, &fx, true)
	if again, err := fx.Apply(noRecord); err != nil || again != nil {
		t.Errorf("second Apply = %q, %v; want no change", again, err)
	}
	assertRevertWarn(t, fx, data, false)

	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, redirectSite)
	if f.reloads != 2 {
		t.Errorf("reloads = %d, want 2", f.reloads)
	}
}

func TestNginxRedirectHTTPOnlyUntouched(t *testing.T) {
	const site = "server {\n\tlisten 80;\n\tserver_name a.com;\n}\n"
	f := newRedirectFake(t, site)
	fx := f.redirectFix()
	checkSatisfied(t, &fx, true)
	if data, err := fx.Apply(noRecord); err != nil || data != nil {
		t.Errorf("Apply = %q, %v; want no change", data, err)
	}
	assertContent(t, f.site, site)
}

func TestNginxRedirectWarnsBehindProxy(t *testing.T) {
	f := newRedirectFake(t, "set_real_ip_from 10.0.0.1;\n"+redirectSite)
	msg, detected, err := f.redirectFix().Warn()
	if err != nil || !detected || !strings.Contains(msg, "set_real_ip_from") {
		t.Errorf("Warn = %q, %v, %v", msg, detected, err)
	}
}

func TestNginxRedirectRejected(t *testing.T) {
	f := newRedirectFake(t, redirectSite)
	f.testErr = errors.New("emerg")
	if data, err := f.redirectFix().Apply(noRecord); err == nil || data != nil {
		t.Errorf("Apply = %q, %v; want error and no rollback data", data, err)
	}
	assertContent(t, f.site, redirectSite)
	if f.reloads != 0 {
		t.Errorf("reloads = %d, want 0", f.reloads)
	}
}

// The TLS fix edits the same files. Each rolls back its own edits, in any
// order, and hand edits stay.
func TestNginxRedirectAndTLSRollback(t *testing.T) {
	site := strings.Replace(redirectSite, "listen 443 ssl;", "listen 443 ssl;\n\tssl_protocols TLSv1.1;", 1)
	for name, redirectFirst := range map[string]bool{"redirect first": true, "TLS first": false} {
		t.Run(name, func(t *testing.T) {
			f := newRedirectFake(t, site)
			redirect, tls := f.redirectFix(), f.fix()
			redirectData := mustApply(t, redirect, nil)
			tlsData := mustApply(t, tls, nil)
			applied, err := os.ReadFile(f.site)
			if err != nil {
				t.Fatal(err)
			}
			seedFile(t, f.site, string(applied)+"# by hand\n")

			steps := []struct {
				fx   Fix
				data []byte
			}{{redirect, redirectData}, {tls, tlsData}}
			if !redirectFirst {
				slices.Reverse(steps)
			}
			for _, step := range steps {
				assertRevertWarn(t, step.fx, step.data, false)
				if err := step.fx.Revert(step.data); err != nil {
					t.Fatalf("Revert: %v", err)
				}
			}
			assertContent(t, f.site, site+"# by hand\n")
			assertContent(t, f.main, fakeMain)
		})
	}
}

// A later apply adds to the record, so rollback undoes both.
func TestNginxRedirectSecondApply(t *testing.T) {
	f := newRedirectFake(t, redirectSite)
	redirect := f.redirectFix()
	data := mustApply(t, redirect, nil)
	applied, err := os.ReadFile(f.site)
	if err != nil {
		t.Fatal(err)
	}
	added := strings.ReplaceAll(redirectSite, "a.com", "b.com")
	seedFile(t, f.site, string(applied)+added)
	data = mustApply(t, redirect, data)
	assertRevertWarn(t, redirect, data, false)
	if err := redirect.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, redirectSite+added)
}

func TestNginxRevertChangedLines(t *testing.T) {
	f := newRedirectFake(t, redirectSite)
	redirect := f.redirectFix()
	data := mustApply(t, redirect, nil)
	applied, err := os.ReadFile(f.site)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(applied), "return 301", "return 302", 1)
	seedFile(t, f.site, changed)
	assertRevertWarn(t, redirect, data, true)
	if err := redirect.Revert(data); !errors.Is(err, nginx.ErrChangeNotFound) {
		t.Errorf("Revert = %v", err)
	}
	assertContent(t, f.site, changed)
}

// State written before edits were recorded holds whole files.
func TestNginxRevertWholeFileState(t *testing.T) {
	f := newRedirectFake(t, "new\n")
	data, err := json.Marshal([]nginxFile{{Path: f.site, Original: []byte("old\n"), Applied: []byte("new\n")}})
	if err != nil {
		t.Fatal(err)
	}
	fx := f.fix()
	assertRevertWarn(t, fx, data, false)
	seedFile(t, f.site, "new\nmore\n")
	assertRevertWarn(t, fx, data, true)
	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, "old\n")
}

// A block that redirects only some requests is left alone, and named.
func TestNginxRedirectPartialSkipped(t *testing.T) {
	site := strings.Replace(redirectSite, "listen 80;\n", "listen 80;\n\tlocation /x {\n\t\treturn 301 https://a.com;\n\t}\n", 1)
	f := newRedirectFake(t, site)
	fx := f.redirectFix()
	if got := fx.Skipped(); len(got) != 1 || !strings.Contains(got[0], "a.com") {
		t.Errorf("Skipped = %q, want a.com", got)
	}
	if data, err := fx.Apply(noRecord); err != nil || data != nil {
		t.Errorf("Apply = %q, %v; want no change", data, err)
	}
	assertContent(t, f.site, site)
}
