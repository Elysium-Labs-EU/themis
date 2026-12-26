package nginx

import (
	"slices"
	"strings"
	"testing"
)

func rewriteHeaders(t *testing.T, content string) (string, HeadersReport) {
	t.Helper()
	config, err := Parse("# configuration file /etc/nginx/nginx.conf:\n" + content)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	report := AssessHeaders(config)
	out, changes, err := report.Rewrite("/etc/nginx/nginx.conf", content)
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}
	if undone, err := Undo(out, changes); err != nil || undone != content {
		t.Errorf("Undo = %q, %v; want the original", undone, err)
	}
	return out, report
}

// effective returns the value of each header per block, "" when not sent.
func effective(t *testing.T, content, header string) []string {
	t.Helper()
	config, err := Parse("# configuration file /etc/nginx/nginx.conf:\n" + content)
	if err != nil {
		t.Fatalf("Parse: %v\n%s", err, content)
	}
	var values []string
	var visit func(d Directive, inherited []Directive)
	visit = func(d Directive, inherited []Directive) {
		headers := AddHeaders(d.Block, inherited)
		var got []string
		for _, h := range headers {
			if strings.EqualFold(h.Args[0], header) {
				got = append(got, h.Args[1])
			}
		}
		values = append(values, d.Name+" "+strings.Join(d.Args, " ")+"="+strings.Join(got, ","))
		for _, child := range d.Block {
			if child.Block != nil && child.Name != "map" {
				visit(child, headers)
			}
		}
	}
	for _, d := range config {
		visit(d, nil)
	}
	return values
}

func TestAssessHeadersInheritance(t *testing.T) {
	const conf = `http {
	server {
		add_header X-Frame-Options DENY;
		location /a { add_header Cache-Control no-store; }
		location /b {
			if ($arg_x) { add_header X-Test 1; }
		}
	}
	server {
		location /c { add_header referrer-policy "no-referrer" always; location /c/d { add_header X-Test 1; } }
	}
}
`
	out, _ := rewriteHeaders(t, conf)
	want := map[string][]string{
		"X-Frame-Options": {
			"http =$themis_x_frame_options", "server =DENY", "location /a=DENY", "location /b=DENY", "if ($arg_x)=DENY",
			"server =$themis_x_frame_options", "location /c=$themis_x_frame_options", "location /c/d=$themis_x_frame_options",
		},
		"Referrer-Policy": {
			"http =$themis_referrer_policy", "server =$themis_referrer_policy", "location /a=$themis_referrer_policy",
			"location /b=$themis_referrer_policy", "if ($arg_x)=$themis_referrer_policy",
			"server =$themis_referrer_policy", "location /c=no-referrer", "location /c/d=no-referrer",
		},
	}
	for header, values := range want {
		if got := effective(t, out, header); !slices.Equal(got, values) {
			t.Errorf("%s = %q, want %q\n%s", header, got, values, out)
		}
	}
	again, report := rewriteHeaders(t, out)
	if !report.Compliant() || again != out {
		t.Errorf("second rewrite changed the config:\n%s", again)
	}
}

func TestAssessHeadersMaps(t *testing.T) {
	out, _ := rewriteHeaders(t, "http {\n\tserver { listen 80; }\n}\n")
	if !strings.Contains(out, "map $upstream_http_referrer_policy $themis_referrer_policy { '' strict-origin-when-cross-origin; }") {
		t.Errorf("no map for the upstream header:\n%s", out)
	}
	// A block added later must not define the maps a second time.
	later := strings.Replace(out, "server {", "server { add_header X-Test 1;", 1)
	again, report := rewriteHeaders(t, later)
	if report.Compliant() || strings.Count(again, "map ") != len(securityHeaders) {
		t.Errorf("rewrite of an edited config:\n%s", again)
	}
}

func TestAssessHeadersNothingToDo(t *testing.T) {
	for name, conf := range map[string]string{
		"no http":   "events {}\n",
		"no server": "http {}\n",
		"all set": "http {\n\tadd_header X-Content-Type-Options nosniff;\n\tadd_header X-Frame-Options \"\";\n" +
			"\tadd_header Referrer-Policy same-origin;\n\tserver {}\n}\n",
	} {
		if out, report := rewriteHeaders(t, conf); !report.Compliant() || out != conf {
			t.Errorf("%s: changed to %q", name, out)
		}
	}
}

// http needs nothing when every server replaces its headers.
func TestAssessHeadersUnusedRoot(t *testing.T) {
	out, _ := rewriteHeaders(t, "http {\n\tserver { add_header X-Test 1; }\n}\n")
	if got := effective(t, out, "X-Frame-Options"); !slices.Contains(got, "http =") {
		t.Errorf("http got a header: %q", got)
	}
}

// A snippet included in two servers is one place in one file.
func TestAssessHeadersSharedSnippet(t *testing.T) {
	const snippet = "location /s { add_header X-Test 1; }\n"
	config, err := Parse("# configuration file /etc/nginx/nginx.conf:\n" +
		"http { server { add_header X-Frame-Options DENY; include s.conf; } server { include s.conf; } }\n" +
		"# configuration file /etc/nginx/s.conf:\n" + snippet)
	if err != nil {
		t.Fatal(err)
	}
	report := AssessHeaders(config)
	out, _, err := report.Rewrite("/etc/nginx/s.conf", snippet)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "X-Frame-Options") != 1 || !strings.Contains(out, "$themis_x_frame_options") {
		t.Errorf("snippet = %q", out)
	}
	if want := []string{"/etc/nginx/nginx.conf", "/etc/nginx/s.conf"}; !slices.Equal(report.Files(), want) {
		t.Errorf("Files = %q, want %q", report.Files(), want)
	}
	if _, _, err := report.Rewrite("/etc/nginx/s.conf", "changed"); err == nil {
		t.Error("Rewrite accepted stale content")
	}
}

func TestQuoteArg(t *testing.T) {
	for in, want := range map[string]string{"DENY": "DENY", "": `""`, "a b": `"a b"`, `a"b`: `"a\"b"`} {
		if got := quoteArg(in); got != want {
			t.Errorf("quoteArg(%q) = %s, want %s", in, got, want)
		}
	}
}
