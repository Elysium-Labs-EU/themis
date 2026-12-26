package nginx

import (
	"errors"
	"strings"
	"testing"
)

const (
	hstsTLS      = "server { listen 443 ssl; server_name a.com; ssl_certificate c.pem; }\n"
	hstsRedirect = "server { listen 80; server_name a.com; return 301 https://$host$request_uri; }\n"
)

func assessHSTS(t *testing.T, servers string, certErr error) HSTSReport {
	t.Helper()
	config, err := Parse("# configuration file /etc/nginx/nginx.conf:\nhttp {\n" + servers + "}\n")
	if err != nil {
		t.Fatal(err)
	}
	return AssessHSTS(config, func([]string, string) error { return certErr })
}

func TestAssessHSTSEligibility(t *testing.T) {
	cases := map[string]struct {
		servers string
		want    bool // compliant
	}{
		"redirect":          {hstsTLS + hstsRedirect, false},
		"certbot":           {hstsTLS + "server { if ($host = a.com) { return 301 https://$host$request_uri; } listen 80; server_name a.com; return 404; }\n", false},
		"certbot other":     {hstsTLS + "server { if ($host = b.com) { return 301 https://$host$request_uri; } listen 80; server_name a.com; }\n", true},
		"location root":     {hstsTLS + "server { listen 80; server_name a.com; location / { return 301 https://a.com; } }\n", false},
		"default redirects": {hstsTLS + "server { listen 80; return 301 https://$host$request_uri; }\n", false},
		"one path only":     {hstsTLS + "server { listen 80; server_name a.com; location /x { return 301 https://a.com; } }\n", true},
		"no redirect":       {hstsTLS + "server { listen 80; server_name a.com; }\n", true},
		"no HTTP listener":  {hstsTLS, true},
		"operator value":    {"add_header Strict-Transport-Security max-age=5;\n" + hstsTLS + hstsRedirect, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := assessHSTS(t, c.servers, nil).Compliant(); got != c.want {
				t.Errorf("Compliant = %v, want %v", got, c.want)
			}
		})
	}
	if !assessHSTS(t, hstsTLS+hstsRedirect, errors.New("expired")).Compliant() {
		t.Error("a site with a bad certificate must not get HSTS")
	}
}

func TestHSTSPolicy(t *testing.T) {
	report := assessHSTS(t, hstsTLS+hstsRedirect, nil)
	original := "http {\n" + hstsTLS + hstsRedirect + "}\n"
	got, _, err := report.Rewrite("/etc/nginx/nginx.conf", original)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `"on:a.com:" "max-age=300";`) || strings.Contains(got, "includeSubDomains") || strings.Contains(got, "preload") {
		t.Errorf("got %q", got)
	}
}
