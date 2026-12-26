package nginx

import (
	"strings"
	"testing"
)

const mainFile = "/etc/nginx/nginx.conf"

// dumpOf builds nginx -T output from name, content pairs.
func dumpOf(files ...string) string {
	var b strings.Builder
	for i := 0; i < len(files); i += 2 {
		b.WriteString("# configuration file " + files[i] + ":\n" + files[i+1] + "\n")
	}
	return b.String()
}

func assess(t *testing.T, files ...string) TLSReport {
	t.Helper()
	config, err := Parse(dumpOf(files...))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return AssessTLS(config)
}

// apply rewrites every file in place.
func apply(t *testing.T, r *TLSReport, files []string) []string {
	t.Helper()
	out := append([]string(nil), files...)
	for i := 0; i < len(out); i += 2 {
		updated, _, err := r.Rewrite(out[i], out[i+1])
		if err != nil {
			t.Fatalf("Rewrite %s: %v", out[i], err)
		}
		out[i+1] = updated
	}
	return out
}

func TestAssessTLSCompliant(t *testing.T) {
	const tls = "server { listen 443 ssl; %s }"
	cases := map[string]string{
		"no http":            "events {}",
		"plain http only":    "http { ssl_protocols TLSv1; server { listen 80; } }",
		"set at http":        "http { ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers " + ModernCiphers + "; " + strings.ReplaceAll(tls, "%s", "") + " }",
		"stricter values":    "http { ssl_protocols TLSv1.3; ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:!aNULL'; " + strings.ReplaceAll(tls, "%s", "") + " }",
		"set in each server": "http { " + strings.ReplaceAll(tls, "%s", "ssl_protocols TLSv1.3; ssl_ciphers ECDHE-RSA-CHACHA20-POLY1305;") + " }",
	}
	for name, conf := range cases {
		if r := assess(t, mainFile, conf); !r.Compliant() {
			t.Errorf("%s: weak=%v missing=%v", name, r.Weak, r.Missing)
		}
	}
}

func TestAssessTLSRewrite(t *testing.T) {
	files := []string{
		mainFile, "http {\n\tssl_protocols TLSv1 TLSv1.1\n\t\tTLSv1.2; # old\n\tinclude sites/*;\n}\n",
		"/etc/nginx/sites/a", "server { listen 443 ssl; ssl_protocols TLSv1.1; ssl_ciphers HIGH:!aNULL; }\nserver { listen 443 ssl; ssl_protocols TLSv1.3; }\n",
	}
	r := assess(t, files...)
	if len(r.Weak) != 3 || len(r.Missing) != 2 || len(r.Shared) != 0 {
		t.Fatalf("weak=%v missing=%v shared=%v", r.Weak, r.Missing, r.Shared)
	}
	out := apply(t, &r, files)
	wantMain := "http {\n\tssl_protocols " + ModernProtocols + "; # (themis#2)\n\tssl_ciphers " + ModernCiphers + "; # (themis#2)\n\t" +
		"# themis disabled: ssl_protocols TLSv1 TLSv1.1 TLSv1.2; (themis#1)\n # old\n\tinclude sites/*;\n}\n"
	if out[1] != wantMain {
		t.Errorf("main = %q, want %q", out[1], wantMain)
	}
	wantSite := "server { listen 443 ssl; # themis disabled: ssl_protocols TLSv1.1; (themis#1)\n " +
		"# themis disabled: ssl_ciphers HIGH:!aNULL; (themis#2)\n }\nserver { listen 443 ssl; ssl_protocols TLSv1.3; }\n\n"
	if out[3] != strings.TrimSuffix(wantSite, "\n") {
		t.Errorf("site = %q, want %q", out[3], wantSite)
	}
	if again := assess(t, out...); !again.Compliant() {
		t.Errorf("not idempotent: weak=%v missing=%v", again.Weak, again.Missing)
	}
}

func TestAssessTLSSharedSnippet(t *testing.T) {
	r := assess(t,
		mainFile, "http { server { listen 443 ssl; include tls.conf; } }\nstream { server { listen 5 ssl; include tls.conf; } }",
		"/etc/nginx/tls.conf", "ssl_protocols TLSv1;")
	if len(r.Shared) != 1 {
		t.Errorf("shared = %v", r.Shared)
	}
}

func TestRewriteStaleContent(t *testing.T) {
	r := assess(t, mainFile, "http { ssl_protocols TLSv1; server { listen 443 ssl; } }")
	for _, stale := range []string{"", "http { gzip on; server { listen 443 ssl; } } # ............"} {
		if _, _, err := r.Rewrite(mainFile, stale); err == nil {
			t.Errorf("Rewrite(%q) succeeded", stale)
		}
	}
}
