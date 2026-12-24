package native

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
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
			findings := nginxFindings(context.Background(), runner)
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
