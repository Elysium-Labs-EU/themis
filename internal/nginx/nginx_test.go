package nginx

import (
	"reflect"
	"strings"
	"testing"
)

const dump = `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
# configuration file /etc/nginx/nginx.conf:
user www-data;
events { worker_connections 768; }
http {
	# server { listen 1; } is commented out
	log_format main "a } b; {" '$host';
	upstream app { server 127.0.0.1:3000; }
	include /etc/nginx/sites-enabled/*;
	include conf.d/none-*.conf;
}
stream { server { listen 5432; } }

# configuration file /etc/nginx/sites-enabled/b.example:
server {
	listen 443 ssl http2;
	server_name b.example www.b.example;
	include snippets/tls.conf;
	location ~ \.php$ { set $x ${host}y; }
}
server { listen [::]:80; }

# configuration file /etc/nginx/snippets/tls.conf:
ssl_protocols TLSv1.2 TLSv1.3;

# configuration file /etc/nginx/sites-enabled/a.example:
server { listen 80; server_name a.example; }
`

func TestServers(t *testing.T) {
	config, err := Parse(dump)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	servers := Servers(config)
	if len(servers) != 3 {
		t.Fatalf("got %d servers, want 3: %+v", len(servers), servers)
	}

	// Glob matches expand in sorted order: a.example before b.example.
	want := []struct {
		file   string
		names  []string
		listen []string
	}{
		{"/etc/nginx/sites-enabled/a.example", []string{"a.example"}, []string{"80"}},
		{"/etc/nginx/sites-enabled/b.example", []string{"b.example", "www.b.example"}, []string{"443 ssl http2"}},
		{"/etc/nginx/sites-enabled/b.example", nil, []string{"[::]:80"}},
	}
	for i, w := range want {
		s := servers[i]
		if s.File != w.file || !reflect.DeepEqual(s.Names, w.names) || !reflect.DeepEqual(s.Listen, w.listen) {
			t.Errorf("servers[%d] = %q %q %q, want %q %q %q", i, s.File, s.Names, s.Listen, w.file, w.names, w.listen)
		}
	}

	// An include inside a server block lands in that block.
	tls := servers[1].Directives[2]
	if tls.Name != "ssl_protocols" || tls.File != "/etc/nginx/snippets/tls.conf" {
		t.Errorf("included directive = %+v", tls)
	}
	location := servers[1].Directives[3]
	if got := location.Block[0].Args; !reflect.DeepEqual(got, []string{"$x", "${host}y"}) {
		t.Errorf("set args = %q", got)
	}
}

func TestParseErrors(t *testing.T) {
	const marker = "# configuration file /etc/nginx/nginx.conf:\n"
	cases := []struct {
		name, dump, want string
	}{
		{"no files", "nginx: [emerg] boom", "no \"# configuration file\""},
		{"unclosed block", marker + "http {", `missing "}"`},
		{"stray close", marker + "}", `unexpected "}"`},
		{"unterminated quote", marker + `a "b;`, "unterminated"},
		{"missing semicolon", marker + "a b", `missing ";"`},
		{"missing semicolon before close", marker + "http { a }", `missing ";"`},
		{"empty statement", marker + ";", "unexpected ;"},
		{"include cycle", marker + "include nginx.conf;", "include cycle"},
		{"bad include pattern", marker + "include [;", "include"},
		{"nesting", marker + strings.Repeat("a {", maxDepth+2), "nested too deeply"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.dump)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
