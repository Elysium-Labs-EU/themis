package native

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

const (
	// nginxTestID lists the server blocks of the effective nginx config.
	nginxTestID = "THEMIS-NGINX"
	// nginxUnknownTestID reports that nginx is present but its config could
	// not be read, so no nginx check ran.
	nginxUnknownTestID = "THEMIS-NGINX-UNKNOWN"

	nginxDumpTimeout = 30 * time.Second
	maxNginxDump     = 4 << 20 // far above any real config
	maxListedServers = 10
)

// nginxFindings reads the effective nginx config with `nginx -T`, so that
// included files count, and reports on it. It returns nil on a host without
// nginx.
func nginxFindings(ctx context.Context, runner commandRunner) []audit.Finding {
	ctx, cancel := context.WithTimeout(ctx, nginxDumpTimeout)
	defer cancel()
	out, err := runner(ctx, "nginx", "-T")
	if errors.Is(err, binpath.ErrNotFound) {
		return nil
	}
	if err != nil {
		return []audit.Finding{*nginxUnknown(fmt.Sprintf("nginx -T failed: %v", err))}
	}
	if len(out) > maxNginxDump {
		return []audit.Finding{*nginxUnknown("nginx -T output is too large")}
	}
	config, err := nginx.Parse(out)
	if err != nil {
		return []audit.Finding{*nginxUnknown(err.Error())}
	}
	servers := nginx.Servers(config)
	var findings []audit.Finding
	for _, f := range []*audit.Finding{nginxServersFinding(servers), nginxCSPFinding(servers)} {
		if f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

// nginxServersFinding lists servers, or returns nil when there are none. It
// carries no solution, so `themis check` shows it only as context. Pure — no I/O.
func nginxServersFinding(servers []nginx.Server) *audit.Finding {
	if len(servers) == 0 {
		return nil
	}
	list := describeServers(servers)
	return &audit.Finding{
		TestID:      nginxTestID,
		Description: fmt.Sprintf("nginx serves %d server block(s): %s", len(servers), list),
		Details:     list,
		Solution:    "-",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// describeServers lists at most maxListedServers servers. Pure — no I/O.
func describeServers(servers []nginx.Server) string {
	parts := make([]string, 0, min(len(servers), maxListedServers))
	for i := range servers[:min(len(servers), maxListedServers)] {
		parts = append(parts, describeServer(&servers[i]))
	}
	if extra := len(servers) - maxListedServers; extra > 0 {
		parts = append(parts, fmt.Sprintf("+%d more", extra))
	}
	return strings.Join(parts, "; ")
}

// describeServer renders one server block as "names (listen)". Pure — no I/O.
func describeServer(s *nginx.Server) string {
	const maxLen = 120 // keeps the whole list under checkreport's field limit
	names := "(unnamed)"
	if len(s.Names) > 0 {
		names = strings.Join(s.Names, " ")
	}
	listen := "default port"
	if len(s.Listen) > 0 {
		listen = "listen " + strings.Join(s.Listen, ", ")
	}
	// Config text is printed to the operator's terminal, so control and
	// escape characters are replaced.
	text := []rune(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, names+" ("+listen+")"))
	if len(text) > maxLen {
		return string(text[:maxLen]) + "..."
	}
	return string(text)
}

// nginxUnknown is the "could not assess" outcome.
func nginxUnknown(reason string) *audit.Finding {
	return &audit.Finding{
		TestID: nginxUnknownTestID,
		// checkreport drops Details, so the reason lives in Description.
		Description: "nginx is installed but its config could not be checked: " + reason,
		Details:     reason,
		Solution:    "run themis as root, then check the config by hand with: nginx -t",
		Kind:        "suggestion",
		Source:      "themis",
	}
}
