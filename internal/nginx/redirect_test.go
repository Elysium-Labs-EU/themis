package nginx

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func assessRedirect(t *testing.T, body string) RedirectReport {
	t.Helper()
	config, err := Parse("# configuration file /etc/nginx/nginx.conf:\nhttp {\n" + body + "}\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return AssessRedirect(config)
}

const tlsSite = "server { listen 443 ssl; server_name a.com; }\n"

func TestAssessRedirectNames(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"both", tlsSite + "server { listen 80; server_name a.com; }", []string{"a.com"}},
		{"no listen is port 80", tlsSite + "server { server_name a.com; }", []string{"a.com"}},
		{"one block for both", "server { listen 80; listen 443 ssl; server_name a.com; }", []string{"a.com"}},
		{"only the https names", tlsSite + "server { listen [::]:80; server_name B.com A.com _; }", []string{"a.com"}},
		{"ssl set by another block of the socket", "server { listen 443 ssl; server_name x.com; }\n" +
			"server { listen 443; server_name a.com; }\nserver { listen 80; server_name a.com; }", []string{"a.com"}},
		{"http only", "server { listen 80; server_name a.com; }", nil},
		{"other name has https", tlsSite + "server { listen 80; server_name b.com; }", nil},
		{"catch-all", tlsSite + "server { listen 80 default_server; server_name _; }", nil},
		{"wildcard", "server { listen 443 ssl; server_name *.a.com; }\nserver { listen 80; server_name *.a.com; }", nil},
		{"https on another port", "server { listen 8443 ssl; server_name a.com; }\nserver { listen 80; server_name a.com; }", nil},
		{"https on loopback", "server { listen 127.0.0.1:443 ssl; server_name a.com; }\nserver { listen 80; server_name a.com; }", nil},
		{"https refuses", "server { listen 443 ssl; server_name a.com; return 444; }\nserver { listen 80; server_name a.com; }", nil},
		{"https rejects handshake", "server { listen 443 ssl; server_name a.com; ssl_reject_handshake on; }\nserver { listen 80; server_name a.com; }", nil},
		{"https redirects to http", "server { listen 443 ssl; server_name a.com; return 301 http://a.com; }\nserver { listen 80; server_name a.com; }", nil},
		{"http on loopback", tlsSite + "server { listen 127.0.0.1:80; server_name a.com; }", nil},
		{"http refuses", tlsSite + "server { listen 80; server_name a.com; return 404; }", nil},
		{"already redirects", tlsSite + "server { listen 80; server_name a.com; return 301 https://$host$request_uri; }", nil},
		{"certbot redirect", tlsSite + "server { if ($host = a.com) { return 301 https://$host$request_uri; } listen 80; server_name a.com; return 404; }", nil},
		{"location redirect", tlsSite + "server { listen 80; server_name a.com; location / { return 301 https://a.com$request_uri; } }", nil},
		{"rewrite redirect", tlsSite + "server { listen 80; server_name a.com; rewrite ^ https://a.com$uri permanent; }", nil},
		{"stream context", "}\nstream { server { listen 443 ssl; } server { listen 80; }", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := assessRedirect(t, tt.body+"\n")
			var got []string
			for i := range report.Redirects {
				got = append(got, report.Redirects[i].Names...)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("names = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAssessRedirectProxySigns(t *testing.T) {
	pair := tlsSite + "server { listen 80; server_name a.com; }\n"
	for name, extra := range map[string]string{
		"real ip":         "set_real_ip_from 10.0.0.0/8;",
		"real ip header":  "real_ip_header CF-Connecting-IP;",
		"proxy protocol":  "server { listen 81 proxy_protocol; }",
		"forwarded proto": "map $http_x_forwarded_proto $s { default 0; }",
		"self proxy":      "server { listen 443 ssl; location / { proxy_pass http://127.0.0.1; } }",
		"upstream":        "upstream me { server 127.0.0.1:80; }",
	} {
		if got := assessRedirect(t, pair+extra+"\n").Proxy; len(got) == 0 {
			t.Errorf("%s: no proxy sign", name)
		}
	}
	for name, extra := range map[string]string{
		"app on another port": "server { listen 443 ssl; location / { proxy_pass http://127.0.0.1:3000; } }",
		"upstream app":        "upstream app { server 127.0.0.1:8080; }",
		"forwarding header":   "proxy_set_header X-Forwarded-Proto $scheme;",
	} {
		if got := assessRedirect(t, pair+extra+"\n").Proxy; len(got) != 0 {
			t.Errorf("%s: signs = %v", name, got)
		}
	}
}

func TestRedirectRewrite(t *testing.T) {
	const file = "/etc/nginx/nginx.conf"
	content := "http {\n" + tlsSite + "server { listen 80; server_name a.com; }\n}\n"
	config, err := Parse("# configuration file " + file + ":\n" + content)
	if err != nil {
		t.Fatal(err)
	}
	report := AssessRedirect(config)
	got, err := report.Rewrite(file, content)
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}
	after, err := Parse("# configuration file " + file + ":\n" + got)
	if err != nil {
		t.Fatalf("rewritten config does not parse: %v\n%s", err, got)
	}
	if !AssessRedirect(after).Compliant() {
		t.Errorf("not compliant after rewrite:\n%s", got)
	}
	if _, err := report.Rewrite(file, "changed"); err == nil {
		t.Error("Rewrite of changed content succeeded")
	}
}

// The pattern is checked with Go's regexp, which lacks the lookahead, so the
// ACME exclusion is checked as text and by the integration test.
func TestRedirectBlockPattern(t *testing.T) {
	block := redirectBlock([]string{"a.com", "www.a.com"})
	const exclusion = `(?!\.well-known/acme-challenge/)`
	if !strings.Contains(block, exclusion) {
		t.Fatalf("no ACME exclusion:\n%s", block)
	}
	_, pattern, _ := strings.Cut(block, `~ "`)
	pattern, _, _ = strings.Cut(pattern, `"`)
	re := regexp.MustCompile(strings.ReplaceAll(pattern, exclusion, ""))
	for in, want := range map[string]bool{
		"http:a.com/": true, "http:www.a.com/x": true,
		"https:a.com/": false, "http:b.com/": false, "http:aXcom/": false, "http:a.com.evil/": false,
	} {
		if got := re.MatchString(in); got != want {
			t.Errorf("match %q = %v, want %v", in, got, want)
		}
	}
}

func TestRedirectBlockSplitsManyNames(t *testing.T) {
	names := make([]string, 200)
	for i := range names {
		names[i] = strings.Repeat("a", 20) + ".com"
	}
	block := redirectBlock(names)
	if n := strings.Count(block, "if ($themis_https"); n < 2 {
		t.Errorf("if blocks = %d, want several", n)
	}
}
