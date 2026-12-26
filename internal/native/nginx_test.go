package native

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/fix"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

func TestNginxFinding(t *testing.T) {
	const marker = "# configuration file /etc/nginx/nginx.conf:\n"
	manyServers := marker + "http {" + strings.Repeat("server { listen 80; }", maxListedServers+2) + "}"

	cases := []struct {
		err    error
		name   string
		out    string
		wantID string // empty means no finding
		want   string
	}{
		{name: "nginx absent", err: fmt.Errorf("resolving nginx: %w", binpath.ErrNotFound)},
		{name: "no server blocks", out: marker + "events {}"},
		{name: "command fails", err: errors.New("exit status 1"), wantID: nginxUnknownTestID, want: "exit status 1"},
		{name: "unparsable", out: "nothing", wantID: nginxUnknownTestID, want: "configuration file"},
		{name: "too large", out: strings.Repeat("x", maxNginxDump+1), wantID: nginxUnknownTestID, want: "too large"},
		{
			name:   "servers",
			out:    marker + "http { server { listen 443 ssl; server_name a.example \"\x1b[31m\"; } server {} }",
			wantID: nginxTestID,
			want:   "2 server block(s): a.example ?[31m (listen 443 ssl); (unnamed) (default port)",
		},
		{name: "long list", out: manyServers, wantID: nginxTestID, want: "+2 more"},
		{
			name:   "long name",
			out:    marker + "http { server { server_name " + strings.Repeat("a", 500) + "; } }",
			wantID: nginxTestID,
			want:   "a...",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := stubRunner(t, map[string]stubResult{"nginx": {out: tc.out, err: tc.err}})
			findings := nginxFindings(context.Background(), runner, noAnswer)
			if tc.wantID == "" {
				if len(findings) != 0 {
					t.Fatalf("findings = %+v, want none", findings)
				}
				return
			}
			// The server list comes first; other nginx findings follow it.
			if len(findings) == 0 || findings[0].TestID != tc.wantID || !strings.Contains(findings[0].Description, tc.want) {
				t.Fatalf("findings = %+v, want %s containing %q first", findings, tc.wantID, tc.want)
			}
		})
	}
}

// A TLS server block is listed and also asked for its security.txt.
func TestNginxFindingsChecksSecurityTxt(t *testing.T) {
	const dump = "# configuration file /etc/nginx/nginx.conf:\nhttp { server { listen 443 ssl; server_name a.example; } }"
	runner := stubRunner(t, map[string]stubResult{"nginx": {out: dump}})
	fetch := func(context.Context, dialTarget, string) (httpResponse, error) {
		return httpResponse{status: 404}, nil
	}

	var got []string
	for _, f := range nginxFindings(context.Background(), runner, fetch) {
		got = append(got, f.TestID)
	}
	if want := []string{nginxTestID, nginxCSPTestID, fix.NginxTLSTestID, fix.NginxHeadersTestID, nginxHSTSSkippedTestID, securityTxtTestID}; !slices.Equal(got, want) {
		t.Fatalf("test IDs = %v, want %v", got, want)
	}
}

// noAnswer is the fetcher for tests that are not about security.txt.
func noAnswer(context.Context, dialTarget, string) (httpResponse, error) {
	return httpResponse{}, errors.New("no server")
}

func TestNginxFindingsIncludeTLS(t *testing.T) {
	const marker = "# configuration file /etc/nginx/nginx.conf:\n"
	cases := []struct {
		name, conf string
		want       bool
	}{
		{"weak", "http { ssl_protocols TLSv1; server { listen 443 ssl; } }", true},
		{"no TLS", "http { server { listen 80; } }", false},
	}
	for _, c := range cases {
		calls := 0
		findings := nginxFindings(context.Background(), func(context.Context, string, ...string) (string, error) {
			calls++
			return marker + c.conf, nil
		}, noAnswer)
		got := slices.ContainsFunc(findings, func(f audit.Finding) bool { return f.TestID == fix.NginxTLSTestID })
		if got != c.want || calls != 1 {
			t.Errorf("%s: TLS finding = %v after %d nginx runs, want %v after 1", c.name, got, calls, c.want)
		}
	}
}

func TestNginxRedirectFinding(t *testing.T) {
	cases := []struct {
		name, conf string
		want       []string // parts of the description; nil means no finding
	}{
		{"HTTP only", "server { listen 80; server_name a.com; }", nil},
		{"unredirected", "server { listen 443 ssl; ssl_certificate c; server_name a.com; } server { listen 80; server_name a.com; }", []string{"a.com"}},
		{"behind proxy", "set_real_ip_from 10.0.0.1; ssl_certificate c; server { listen 80; listen 443 ssl; server_name a.com; }", []string{"a.com", "proxy may be in front"}},
	}
	for _, c := range cases {
		config, err := nginx.Parse("# configuration file /etc/nginx/nginx.conf:\nhttp { " + c.conf + " }")
		if err != nil {
			t.Fatal(err)
		}
		got := nginxRedirectFinding(nginx.AssessRedirect(config, func([]string, string) error { return nil }))
		if got == nil {
			if c.want != nil {
				t.Errorf("%s: no finding", c.name)
			}
			continue
		}
		if c.want == nil {
			t.Errorf("%s: finding = %+v", c.name, got)
		}
		for _, part := range c.want {
			if !strings.Contains(got.Description, part) {
				t.Errorf("%s: description %q lacks %q", c.name, got.Description, part)
			}
		}
	}
}

func TestNginxCertFinding(t *testing.T) {
	if got := nginxCertFinding(nil); got != nil {
		t.Errorf("finding = %+v, want none", got)
	}
	got := nginxCertFinding([]string{"a.com: expired"})
	if got == nil || !strings.Contains(got.Description, "a.com: expired") {
		t.Errorf("finding = %+v", got)
	}
}

func TestNginxHSTSFinding(t *testing.T) {
	if f := nginxHSTSFinding(true); f != nil {
		t.Errorf("compliant = %+v, want no finding", f)
	}
	if f := nginxHSTSFinding(false); f == nil || f.TestID != fix.NginxHSTSTestID || !strings.Contains(f.Description, "apply --hsts") {
		t.Errorf("finding = %+v", f)
	}
}

func TestNginxHSTSSkippedFinding(t *testing.T) {
	if f := nginxHSTSSkippedFinding(nil); f != nil {
		t.Errorf("nothing skipped = %+v, want no finding", f)
	}
	f := nginxHSTSSkippedFinding([]string{"a.com: plain HTTP on [::]:80\x1b is not redirected"})
	if f == nil || f.TestID != nginxHSTSSkippedTestID || !strings.Contains(f.Description, "[::]:80? is") {
		t.Errorf("finding = %+v", f)
	}
}

func TestNginxRedirectReportFindings(t *testing.T) {
	var got []string
	for _, f := range nginxRedirectFindings(nginx.RedirectReport{Partial: []string{"a.com: partial"}}) {
		if f != nil {
			got = append(got, f.TestID+" "+f.Description)
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], nginxPartialTestID) || !strings.Contains(got[0], "a.com") {
		t.Errorf("findings = %q, want the partial redirect", got)
	}
}
