package native

import (
	"context"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/checkreport"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

func TestNginxCSPFinding(t *testing.T) {
	const (
		csp        = `add_header Content-Security-Policy "default-src 'self'";`
		reportOnly = `add_header content-security-policy-report-only "default-src 'self'";`
		other      = `add_header X-Frame-Options DENY;`
	)
	cases := []struct {
		name        string
		http        string
		server      string
		wantFinding bool
	}{
		{name: "present", server: csp},
		{name: "report-only", server: reportOnly},
		{name: "missing", server: other, wantFinding: true},
		{name: "inherited from http", http: csp},
		{name: "server add_header drops inherited", http: csp, server: other, wantFinding: true},
		{name: "set in location /", server: "location / { " + csp + " }"},
		{name: "set in another location only", server: "location /a { " + csp + " }", wantFinding: true},
		{name: "empty value", server: `add_header Content-Security-Policy "";`, wantFinding: true},
		{name: "redirect only", server: "return 301 https://$host$request_uri;"},
		{name: "non-redirect return", server: "return 200 ok;", wantFinding: true},
		{name: "location / drops the server policy", server: csp + " location / { " + other + " }", wantFinding: true},
		{name: "location / keeps the server policy", server: csp + " location / { root /srv; }"},
		{name: "set in location ^~ /", server: "location ^~ / { " + csp + " }"},
		{name: "URL-only return", server: "return https://b.example$request_uri;"},
		{name: "certbot redirect server", server: "if ($host = a.example) { return 301 https://$host$request_uri; } return 404;"},
		{name: "redirect in location /", server: "location /.well-known/ { root /srv; } location / { return 301 https://$host$request_uri; }"},
		{name: "redirect in location / beside content", server: "location /app/ { root /srv; } location / { return 302 /app/; }", wantFinding: true},
		{name: "refuses every request", server: "return 444;"},
		{name: "conditional redirect only", server: "if ($host = b.example) { return 301 https://$host; }", wantFinding: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config, err := nginx.Parse("# configuration file /etc/nginx/nginx.conf:\n" +
				"http { " + tc.http + " server { server_name a.example; " + tc.server + " } }")
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			f := nginxCSPFinding(nginx.Servers(config))
			if (f != nil) != tc.wantFinding {
				t.Fatalf("finding = %+v, want finding=%v", f, tc.wantFinding)
			}
			if f == nil {
				return
			}
			// The finding must reach the operator as actionable and intact.
			got := checkreport.Build([]audit.Finding{*f}, nil).Findings[0]
			if !got.Actionable || got.Malformed {
				t.Errorf("actionable=%v malformed=%v", got.Actionable, got.Malformed)
			}
			for _, want := range []string{"a.example", "application may set it itself"} {
				if !strings.Contains(got.Description, want) {
					t.Errorf("Description = %q, want it to contain %q", got.Description, want)
				}
			}
			if !strings.Contains(got.Solution, "Content-Security-Policy-Report-Only") {
				t.Errorf("Solution = %q, want a report-only hint", got.Solution)
			}
		})
	}
}

func TestNginxFindingsIncludeCSP(t *testing.T) {
	out := "# configuration file /etc/nginx/nginx.conf:\nhttp { server { listen 80; } }"
	findings := nginxFindings(context.Background(), stubRunner(t, map[string]stubResult{"nginx": {out: out}}), noAnswer)
	if len(findings) != 3 || findings[1].TestID != nginxCSPTestID {
		t.Fatalf("findings = %+v, want the server list and %s", findings, nginxCSPTestID)
	}
}
