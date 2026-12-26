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
	if !strings.Contains(got, `"~^on:a\.com:$" "max-age=300";`) || strings.Contains(got, "includeSubDomains") || strings.Contains(got, "preload") {
		t.Errorf("got %q", got)
	}
}

func TestAssessHSTSEveryPlainSocket(t *testing.T) {
	const redirect = "return 301 https://$host$request_uri;"
	cases := map[string]string{
		"other port":           "server { listen 8080; server_name a.com; }\n",
		"IPv6 default":         "server { listen 80 default_server; listen [::]:80 default_server; server_name _; }\n",
		"specific address":     "server { listen 10.0.0.1:80; server_name intranet.lan; }\n",
		"location beside root": "server { listen 80; server_name a.com; location / { " + redirect + " } location /app { return 200 x; } }\n",
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			if !assessHSTS(t, hstsTLS+hstsRedirect+extra, nil).Compliant() {
				t.Error("HSTS planned although plain HTTP is served")
			}
		})
	}
	acme := "server { listen 80; server_name a.com; location /.well-known/acme-challenge/ { root /a; } location / { " + redirect + " } }\n"
	if assessHSTS(t, hstsTLS+acme, nil).Compliant() {
		t.Error("an ACME location must not block HSTS")
	}
}

func TestAssessHSTSEveryCertificate(t *testing.T) {
	for _, listen := range []string{"[::]:443 ssl", "8443 ssl"} {
		servers := hstsTLS + hstsRedirect + "server { listen " + listen + "; server_name a.com; ssl_certificate bad.pem; }\n"
		config, err := Parse("# configuration file /etc/nginx/nginx.conf:\nhttp {\n" + servers + "}\n")
		if err != nil {
			t.Fatal(err)
		}
		report := AssessHSTS(config, func(files []string, _ string) error {
			if files[0] == "/etc/nginx/bad.pem" {
				return errors.New("expired")
			}
			return nil
		})
		if !report.Compliant() {
			t.Errorf("%s: HSTS planned despite a bad certificate", listen)
		}
	}
}

func TestAssessHSTSNeverCopiesOperatorValue(t *testing.T) {
	operator := "server { listen 443 ssl; server_name b.com; ssl_certificate c.pem;\n" +
		"add_header Strict-Transport-Security max-age=31536000;\nlocation /x { add_header X-A 1; } }\n"
	config := "http {\n" + operator + hstsTLS + hstsRedirect + "}\n"
	report := assessHSTS(t, operator+hstsTLS+hstsRedirect, nil)
	got, _, err := report.Rewrite("/etc/nginx/nginx.conf", config)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(got, "31536000"); n != 1 {
		t.Errorf("operator value appears %d times: %q", n, got)
	}
}

func TestAssessHSTSRedirectForms(t *testing.T) {
	for statement, want := range map[string]bool{
		"rewrite ^ https://a.com$request_uri permanent;":                          true,
		"rewrite ^/x https://a.com permanent;":                                    false,
		"if ($scheme != https) { return 301 https://a.com; }":                     true,
		"if ($http_host = a.com) { return 301 https://a.com; }":                   true,
		"if ($arg_x = 1) { return 301 https://a.com; }":                           false,
		`if ($themis_https ~ "^http:(?:a\.com)/") { return 301 https://a.com; }`:  true,
		`if ($themis_https ~ "^http:(?:aa\.com)/") { return 301 https://a.com; }`: false,
	} {
		servers := hstsTLS + "server { listen 80; server_name a.com; " + statement + " }\n"
		if got := !assessHSTS(t, servers, nil).Compliant(); got != want {
			t.Errorf("%s: planned = %v, want %v", statement, got, want)
		}
	}
}

func TestAssessHSTSAnswerBeforeRedirect(t *testing.T) {
	const redirect = "return 301 https://$host$request_uri;"
	for statements, want := range map[string]bool{
		"return 200 ok; location / { " + redirect + " }":           false,
		"if ($uri = /health) { return 200; } " + redirect:          false,
		"if ($request_method = TRACE) { return 405; } " + redirect: true,
		redirect + " if ($uri = /health) { return 200; }":          true,
	} {
		servers := hstsTLS + "server { listen 80; server_name a.com; " + statements + " }\n"
		if got := !assessHSTS(t, servers, nil).Compliant(); got != want {
			t.Errorf("%s: planned = %v, want %v", statements, got, want)
		}
	}
}

func TestAssessHSTSWildcardCertificate(t *testing.T) {
	for _, c := range []struct {
		listen, name string
		want         bool // compliant
	}{
		{"8443 ssl", ".a.com", true},
		{"8443 ssl", "*.com", true},
		{"8443 ssl", "a.*", true},
		{"443 ssl", ".a.com", false}, // the exact name wins on this socket
		{"8443 ssl", "*.org", false},
	} {
		servers := hstsTLS + hstsRedirect + "server { listen " + c.listen + "; server_name " + c.name + "; ssl_certificate bad.pem; }\n"
		config, err := Parse("# configuration file /etc/nginx/nginx.conf:\nhttp {\n" + servers + "}\n")
		if err != nil {
			t.Fatal(err)
		}
		report := AssessHSTS(config, func(files []string, _ string) error {
			if files[0] == "/etc/nginx/bad.pem" {
				return errors.New("expired")
			}
			return nil
		})
		if report.Compliant() != c.want {
			t.Errorf("%s %s: Compliant = %v, want %v", c.listen, c.name, report.Compliant(), c.want)
		}
	}
}

func TestAssessHSTSSkipped(t *testing.T) {
	const ipv6Default = "server { listen 80 default_server; listen [::]:80 default_server; server_name _; }\n"
	cases := map[string]struct {
		servers string
		want    []string // a part of each reason
	}{
		"eligible":        {hstsTLS + hstsRedirect, nil},
		"IPv6 default":    {hstsTLS + hstsRedirect + ipv6Default, []string{"a.com: plain HTTP on [::]:80 is not redirected (listen at /etc/nginx/nginx.conf:4)"}},
		"no redirect yet": {hstsTLS + "server { listen 80; server_name a.com; }\n", []string{"a.com: plain HTTP on 0.0.0.0:80"}},
		"no port 80":      {hstsTLS, []string{"a.com: nothing redirects it from port 80"}},
		"operator value in location": {
			"server { listen 443 ssl; server_name a.com; ssl_certificate c.pem; location / { add_header Strict-Transport-Security max-age=5; } }\n", nil,
		},
		"operator value": {"add_header Strict-Transport-Security max-age=5;\n" + hstsTLS, nil},
		"already listed": {
			"map x $themis_hsts { \"~^on:a\\.com:$\" max-age=300; }\nadd_header Strict-Transport-Security $themis_hsts;\n" + hstsTLS,
			nil,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := assessHSTS(t, c.servers, nil).Skipped
			if len(got) != len(c.want) {
				t.Fatalf("Skipped = %q, want %q", got, c.want)
			}
			for i, part := range c.want {
				if !strings.Contains(got[i], part) {
					t.Errorf("Skipped[%d] = %q, want %q", i, got[i], part)
				}
			}
		})
	}
	if got := assessHSTS(t, hstsTLS+hstsRedirect, errors.New("expired")).Skipped; len(got) != 1 || !strings.Contains(got[0], "expired") {
		t.Errorf("Skipped = %q, want the certificate problem", got)
	}
}

// Statements that answer a request, or end rewriting, before the redirect.
func TestAssessHSTSNotEveryRequestRedirected(t *testing.T) {
	const redirect = "return 301 https://$host$request_uri;"
	for _, statements := range []string{
		"rewrite ^ /i last; " + redirect,
		"rewrite ^ /i break; " + redirect,
		"break; " + redirect,
		"if ($uri = /x) { rewrite ^ /i last; } " + redirect,
		"location / { rewrite ^ /i last; " + redirect + " }",
		"rewrite ^/x http://a.com/y permanent; " + redirect,
		"return 200 https://a.com;",
		"location /x { " + redirect + " }",
		"return 404; " + redirect,
		"return 444; location / { " + redirect + " }",
		"if ($scheme = http) { return 403; } " + redirect,
		"if ($host = a.com) { return 404; } " + redirect,
		"if ($host = A.com) { " + redirect + " }",
	} {
		servers := hstsTLS + "server { listen 80; server_name a.com; " + statements + " }\n"
		report := assessHSTS(t, servers, nil)
		if !report.Compliant() || len(report.Skipped) != 1 {
			t.Errorf("%s: compliant = %v, skipped = %q, want the site skipped", statements, report.Compliant(), report.Skipped)
		}
	}
}
