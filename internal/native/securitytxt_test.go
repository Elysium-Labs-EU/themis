package native

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

func TestHTTPSSites(t *testing.T) {
	config, err := nginx.Parse(`# configuration file /etc/nginx/nginx.conf:
http {
	server { listen 80; server_name plain.example *.plain.example; }
	server { listen 443 ssl; listen [::]:443 ssl; server_name A.example .b.example _ localhost *.c.example ~^d\.e$ $host; }
	server { listen 443 ssl; server_name a.example; }
	server { listen [::]:8443 ssl; server_name v6.example; }
	server { listen 127.0.0.1:8443 ssl; server_name v6.example; }
	server { listen 192.0.2.1:443 ssl; server_name ip.example; }
	server { listen unix:/run/n.sock ssl; server_name sock.example; }
	server { listen 8444; ssl on; server_name old.example; }
	server { listen 9443 ssl; listen 443 ssl; server_name two.example; }
	server { listen 443; server_name shared.example; }
	server { listen 8450-8451 ssl; server_name range.example; }
	server { listen 127.0.0.1:8460-8461 ssl; server_name iprange.example; }
	server { listen 8470 ssl proxy_protocol; server_name pp.example; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	sites, skipped := httpsSites(nginx.Servers(config))
	if want := []string{"*.b.example", "*.c.example", `~^d\.e$`, "$host"}; !slices.Equal(skipped, want) {
		t.Errorf("skipped = %q, want %q", skipped, want)
	}
	for _, s := range sites {
		if s.target.proxyProtocol != (s.name == "pp.example") {
			t.Errorf("%s: proxyProtocol = %t", s.name, s.target.proxyProtocol)
		}
		got = append(got, s.target.address+" "+siteURL(s))
	}
	want := []string{
		"127.0.0.1:443 https://a.example/.well-known/security.txt",
		"127.0.0.1:443 https://b.example/.well-known/security.txt",
		"[::1]:8443 https://v6.example:8443/.well-known/security.txt",
		"192.0.2.1:443 https://ip.example/.well-known/security.txt",
		"/run/n.sock https://sock.example/.well-known/security.txt",
		"127.0.0.1:8444 https://old.example:8444/.well-known/security.txt",
		"127.0.0.1:9443 https://two.example:9443/.well-known/security.txt",
		"127.0.0.1:443 https://two.example/.well-known/security.txt",
		"127.0.0.1:443 https://shared.example/.well-known/security.txt",
		"127.0.0.1:8450 https://range.example:8450/.well-known/security.txt",
		"127.0.0.1:8460 https://iprange.example:8460/.well-known/security.txt",
		"127.0.0.1:8470 https://pp.example:8470/.well-known/security.txt",
	}
	if !slices.Equal(got, want) {
		t.Errorf("sites =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestSecurityTxtFindings asks a local TLS server, as the check asks nginx.
func TestSecurityTxtFindings(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	const valid = "Contact: mailto:a@b.example\nExpires: 2031-01-01T00:00:00Z\n"
	send := func(contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			_, _ = io.WriteString(w, body)
		}
	}
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, to, http.StatusMovedPermanently)
		}
	}
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	handlers := map[string]http.HandlerFunc{
		"valid.example": send("text/plain; charset=utf-8", valid),
		"moved.example": func(w http.ResponseWriter, r *http.Request) {
			_, port, _ := strings.Cut(r.Host, ":")
			redirect("https://valid.example:"+port+securityTxtPath)(w, r)
		},
		"missing.example": status(http.StatusNotFound),
		"expired.example": send("text/plain", "Contact: x\nExpires: 2029-01-01T00:00:00Z"),
		"partial.example": send("text/plain", "Expires: 2031-01-01T00:00:00Z"),
		"spa.example":     send("text/html", "<!doctype html>"),
		"http.example":    redirect("http://valid.example/"),
		"loop.example":    redirect("/.well-known/security.txt"),
		"nowhere.example": status(http.StatusFound),
		"down.example":    status(http.StatusBadGateway),
		"mtls.example":    status(http.StatusBadRequest),
		"busy.example":    status(http.StatusTooManyRequests),
		"huge.example":    send("text/plain", strings.Repeat("a", maxSecurityTxt+1)),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != securityTxtPath {
			t.Errorf("path = %q", r.URL.Path)
		}
		host, _, _ := strings.Cut(r.Host, ":")
		// nginx picks the server block by SNI, so it must name the site.
		if r.TLS.ServerName != host {
			t.Errorf("SNI = %q, want %q", r.TLS.ServerName, host)
		}
		handlers[host](w, r)
	}))
	defer server.Close()
	target := dialTarget{network: "tcp", address: server.Listener.Addr().String()}

	sites := func(names ...string) []httpsSite {
		var out []httpsSite
		for _, n := range names {
			out = append(out, httpsSite{name: n, target: target})
		}
		return out
	}
	check := func(s []httpsSite) map[string]string {
		got := map[string]string{}
		for _, f := range securityTxtFindings(context.Background(), s, nil, fetchHTTPS, now) {
			got[f.TestID] = f.Description
		}
		return got
	}

	if got := check(sites("valid.example", "moved.example")); len(got) != 0 {
		t.Errorf("valid sites: findings = %v", got)
	}

	bad := map[string]string{
		"missing.example": "missing (HTTP 404)",
		"expired.example": "expired on 2029-01-01",
		"partial.example": "no Contact field",
		"spa.example":     "text/html",
		"http.example":    "away from HTTPS",
		"loop.example":    "too many times",
		"nowhere.example": "usable Location",
	}
	for name, want := range bad {
		got := check(sites(name))
		if d := got[securityTxtTestID]; len(got) != 1 || !strings.Contains(d, name+": ") || !strings.Contains(d, want) || !strings.Contains(d, "application") {
			t.Errorf("%s: findings = %v, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{"down.example": "HTTP 502", "mtls.example": "HTTP 400", "busy.example": "HTTP 429", "huge.example": "larger than"} {
		got := check(sites(name))
		if len(got) != 1 || !strings.Contains(got[securityTxtUnknownTestID], want) {
			t.Errorf("%s: findings = %v, want unknown %q", name, got, want)
		}
	}
}

func TestSecurityTxtFindingsUnreachableAndLimits(t *testing.T) {
	fail := func(context.Context, dialTarget, string) (httpResponse, error) {
		return httpResponse{}, errors.New("refused\x1b[31m")
	}
	sites := make([]httpsSite, maxCheckedSites+1)
	for i := range sites {
		sites[i].name = strings.Repeat("a", 250) + ".example"
	}
	findings := securityTxtFindings(context.Background(), sites, []string{"*.a.example"}, fail, time.Now())
	if len(findings) != 1 || findings[0].TestID != securityTxtUnknownTestID {
		t.Fatalf("findings = %+v", findings)
	}
	d := findings[0].Description
	if len(d) > 2000 || strings.Contains(d, "\x1b") || !strings.Contains(d, "+42 more") || !strings.Contains(d, "skipped wildcard") {
		t.Errorf("description (%d bytes) = %q", len(d), d)
	}
}

// A redirect to one of this host's sites stays on the local socket of that
// name and port. Any other target is not requested at all.
func TestCheckSiteRedirectTargets(t *testing.T) {
	a := dialTarget{network: "tcp", address: "127.0.0.1:443"}
	b := dialTarget{network: "tcp", address: "127.0.0.1:8443"}
	local := map[string]dialTarget{"a.example": a, "b.example:8443": b}

	for location, want := range map[string][]dialTarget{
		"https://B.example:8443/s": {a, b},
		"https://a.example:443/s":  {a, a},
		"/s":                       {a, a}, // a relative redirect keeps the host
		"https://b.example/s":      {a},
		"https://other.example/s":  {a},
		"https://127.0.0.1/s":      {a},
	} {
		var got []dialTarget
		fetch := func(_ context.Context, target dialTarget, _ string) (httpResponse, error) {
			got = append(got, target)
			if len(got) == 1 {
				return httpResponse{status: http.StatusFound, location: location}, nil
			}
			return httpResponse{status: http.StatusNotFound}, nil
		}
		_, err := checkSite(context.Background(), httpsSite{name: "a.example", target: a}, local, fetch, time.Now())
		if notFollowed := len(want) == 1; notFollowed != (err != nil && strings.Contains(err.Error(), "not followed")) {
			t.Errorf("%s: err = %v", location, err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: targets = %v, want %v", location, got, want)
		}
	}
}

func TestCheckSiteRedirectLimit(t *testing.T) {
	calls := 0
	fetch := func(context.Context, dialTarget, string) (httpResponse, error) {
		calls++
		return httpResponse{status: http.StatusFound, location: "/again"}, nil
	}
	problem, err := checkSite(context.Background(), httpsSite{name: "a.example"}, map[string]dialTarget{"a.example": {}}, fetch, time.Now())
	if err != nil || problem != "redirects too many times" || calls != maxRedirects+1 {
		t.Errorf("problem = %q, err = %v, calls = %d", problem, err, calls)
	}
}
