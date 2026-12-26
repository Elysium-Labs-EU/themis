package fix

import (
	"errors"
	"os"
	"strings"
	"testing"
)

const redirectSite = "server {\n\tlisten 443 ssl;\n\tserver_name a.com;\n}\nserver {\n\tlisten 80;\n\tserver_name a.com;\n}\n"

func newRedirectFake(t *testing.T, site string) *fakeNginx {
	t.Helper()
	f := newFakeNginx(t)
	seedFile(t, f.site, site)
	return f
}

func (f *fakeNginx) redirectFix() Fix { return nginxRedirectFixWith(f.output, f.run) }

func TestNginxRedirectApplyAndRevert(t *testing.T) {
	f := newRedirectFake(t, redirectSite)
	fx := f.redirectFix()
	checkSatisfied(t, &fx, false)
	if _, detected, err := fx.Warn(); err != nil || detected {
		t.Fatalf("Warn = %v, %v", detected, err)
	}

	data := mustApply(t, fx, nil)
	checkSatisfied(t, &fx, true)
	if again, err := fx.Apply(); err != nil || again != nil {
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
	if data, err := fx.Apply(); err != nil || data != nil {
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
	if data, err := f.redirectFix().Apply(); err == nil || data != nil {
		t.Errorf("Apply = %q, %v; want error and no rollback data", data, err)
	}
	assertContent(t, f.site, redirectSite)
	if f.reloads != 0 {
		t.Errorf("reloads = %d, want 0", f.reloads)
	}
}

// The TLS fix edits the same files. A full rollback runs in reverse order and
// must end at the original.
func TestNginxRedirectAndTLSRollback(t *testing.T) {
	site := strings.Replace(redirectSite, "listen 443 ssl;", "listen 443 ssl;\n\tssl_protocols TLSv1.1;", 1)
	f := newRedirectFake(t, site)
	redirect, tls := f.redirectFix(), f.fix()
	redirectData := mustApply(t, redirect, nil)
	tlsData := mustApply(t, tls, nil)

	for _, step := range []struct {
		fx   Fix
		data []byte
	}{{tls, tlsData}, {redirect, redirectData}} {
		assertRevertWarn(t, step.fx, step.data, false)
		if err := step.fx.Revert(step.data); err != nil {
			t.Fatalf("Revert: %v", err)
		}
	}
	assertContent(t, f.site, site)
	if got, err := os.ReadFile(f.main); err != nil || string(got) != fakeMain {
		t.Errorf("main = %q, %v", got, err)
	}
}
