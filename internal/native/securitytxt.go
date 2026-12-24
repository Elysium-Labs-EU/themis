package native

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
	"github.com/Elysium-Labs-EU/themis/internal/securitytxt"
)

const (
	// securityTxtTestID reports HTTPS sites whose security.txt is missing,
	// expired or incomplete.
	securityTxtTestID = "THEMIS-SECURITY-TXT"
	// securityTxtUnknownTestID reports HTTPS sites that could not be asked.
	securityTxtUnknownTestID = "THEMIS-SECURITY-TXT-UNKNOWN"

	securityTxtPath    = "/.well-known/security.txt"
	securityTxtTimeout = time.Minute // for all sites together
	securityTxtPerHop  = 5 * time.Second
	maxSecurityTxt     = 64 << 10 // RFC 9116 suggests parsers accept 32 KiB
	maxRedirects       = 5
	maxCheckedSites    = 50
	maxListedSites     = 10
	maxSiteEntry       = 150 // keeps a full list under checkreport's field limit
)

// siteNamePattern accepts a server_name that can be requested: a dotted
// host name. It rejects "_", "localhost", wildcards, regexes and variables.
var siteNamePattern = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

// dialTarget is the local socket nginx listens on.
type dialTarget struct {
	network string
	address string
	// proxyProtocol is set when nginx expects a PROXY header first.
	proxyProtocol bool
}

// socket holds the listen parameters that nginx applies to a whole socket,
// whichever server block names them.
type socket struct {
	tls           bool
	proxyProtocol bool
}

// httpsSite is one host name that nginx serves over TLS.
type httpsSite struct {
	name   string
	target dialTarget
}

// httpResponse is the part of a response the check reads.
type httpResponse struct {
	contentType string
	location    string
	body        string
	status      int
}

// httpFetcher does one GET without following redirects.
type httpFetcher func(ctx context.Context, target dialTarget, url string) (httpResponse, error)

// httpsSites lists the addresses at which the TLS server blocks serve their
// names, each URL once. It also returns the names of those blocks that cannot
// be requested: wildcards, regexes and variables. Pure — no I/O.
func httpsSites(servers []nginx.Server) (sites []httpsSite, skipped []string) {
	sockets := listenSockets(servers)
	seen := map[string]bool{}
	for i := range servers {
		targets := tlsTargets(&servers[i], sockets)
		if len(targets) == 0 {
			continue
		}
		for _, raw := range servers[i].Names {
			name := strings.ToLower(raw)
			// ".example.com" covers example.com and its subdomains.
			if rest, ok := strings.CutPrefix(name, "."); ok {
				skipped = appendNew(skipped, "*"+name)
				name = rest
			}
			if strings.ContainsAny(name, "*~$") {
				skipped = appendNew(skipped, raw)
				continue
			}
			if !siteNamePattern.MatchString(name) {
				continue // "_", "localhost" and the like name no public site
			}
			for _, target := range targets {
				site := httpsSite{name: name, target: target}
				if !seen[siteHost(site)] {
					seen[siteHost(site)] = true
					sites = append(sites, site)
				}
			}
		}
	}
	return sites, skipped
}

// appendNew appends s unless list already has it. Pure.
func appendNew(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}

// listenSockets collects the parameters of every listening address. Pure — no
// I/O.
func listenSockets(servers []nginx.Server) map[dialTarget]socket {
	sockets := map[dialTarget]socket{}
	for i := range servers {
		// "ssl on;" turns TLS on for every listen, up to nginx 1.25.0.
		allTLS := slices.ContainsFunc(servers[i].Directives, func(d nginx.Directive) bool {
			return d.Name == "ssl" && slices.Equal(d.Args, []string{"on"})
		})
		for _, listen := range servers[i].Listen {
			fields := strings.Fields(listen)
			if len(fields) == 0 {
				continue
			}
			key := listenTarget(fields[0])
			s := sockets[key]
			s.tls = s.tls || allTLS || slices.Contains(fields[1:], "ssl")
			s.proxyProtocol = s.proxyProtocol || slices.Contains(fields[1:], "proxy_protocol")
			sockets[key] = s
		}
	}
	return sockets
}

// tlsTargets returns where to dial s, one per listen directive on a TLS
// socket. Pure — no I/O.
func tlsTargets(s *nginx.Server, sockets map[dialTarget]socket) []dialTarget {
	var targets []dialTarget
	for _, listen := range s.Listen {
		fields := strings.Fields(listen)
		if len(fields) == 0 {
			continue
		}
		target := listenTarget(fields[0])
		if sockets[target].tls {
			target.proxyProtocol = sockets[target].proxyProtocol
			targets = append(targets, target)
		}
	}
	return targets
}

// listenTarget turns a listen address into one to dial: a wildcard address
// is reached over loopback. Pure — no I/O.
func listenTarget(addr string) dialTarget {
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		return dialTarget{network: "unix", address: path}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Only a port, or only an address, for which nginx assumes port 80.
		if strings.Trim(addr, "0123456789-") == "" {
			host, port = "*", addr
		} else {
			host, port = strings.Trim(addr, "[]"), "80"
		}
	}
	port, _, _ = strings.Cut(port, "-") // the first port of a range
	switch host {
	case "*", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return dialTarget{network: "tcp", address: net.JoinHostPort(host, port)}
}

// siteHost is the host part of a site's URL: the name, with the port unless
// it is 443. Pure — no I/O.
func siteHost(site httpsSite) string {
	if site.target.network == "tcp" {
		if _, port, err := net.SplitHostPort(site.target.address); err == nil {
			return hostWithPort(site.name, port)
		}
	}
	return site.name
}

// hostWithPort joins name and port, leaving out the HTTPS default. Pure.
func hostWithPort(name, port string) string {
	if port == "" || port == "443" {
		return name
	}
	return net.JoinHostPort(name, port)
}

// siteURL is the public address of a site's security.txt. Pure — no I/O.
func siteURL(site httpsSite) string {
	return "https://" + siteHost(site) + securityTxtPath
}

// securityTxtFindings asks every site for its security.txt and reports the
// ones with problems and the ones that could not be asked.
func securityTxtFindings(ctx context.Context, sites []httpsSite, skipped []string, fetch httpFetcher, now time.Time) []audit.Finding {
	ctx, cancel := context.WithTimeout(ctx, securityTxtTimeout)
	defer cancel()

	local := make(map[string]dialTarget, len(sites))
	for _, s := range sites {
		local[siteHost(s)] = s.target
	}

	var bad, unknown []string
	if len(skipped) > 0 {
		unknown = append(unknown, printable("skipped wildcard, regex or variable server_name: "+
			strings.Join(skipped, " "), maxSiteEntry))
	}
	for _, site := range sites[:min(len(sites), maxCheckedSites)] {
		problem, err := checkSite(ctx, site, local, fetch, now)
		switch {
		case err != nil:
			unknown = append(unknown, printable(site.name+": "+err.Error(), maxSiteEntry))
		case problem != "":
			bad = append(bad, printable(site.name+": "+problem, maxSiteEntry))
		}
	}
	if extra := len(sites) - maxCheckedSites; extra > 0 {
		unknown = append(unknown, fmt.Sprintf("%d site(s) over the limit of %d", extra, maxCheckedSites))
	}

	var findings []audit.Finding
	if len(bad) > 0 {
		list := joinCapped(bad, maxListedSites)
		findings = append(findings, audit.Finding{
			TestID: securityTxtTestID,
			Description: "security.txt is missing or not valid: " + list +
				" (themis asked nginx, so a file served by an application is included; a proxy in front of this host may add its own)",
			Details:  list,
			Solution: "serve " + securityTxtPath + " with Contact and Expires fields (RFC 9116), from nginx or from the application behind it",
			Kind:     "suggestion",
			Source:   "themis",
		})
	}
	if len(unknown) > 0 {
		list := joinCapped(unknown, maxListedSites)
		findings = append(findings, audit.Finding{
			TestID:      securityTxtUnknownTestID,
			Description: "security.txt could not be checked: " + list,
			Details:     list,
			Solution:    "check by hand that " + securityTxtPath + " is served over HTTPS",
			Kind:        "suggestion",
			Source:      "themis",
		})
	}
	return findings
}

// checkSite fetches site's security.txt, following HTTPS redirects between
// this host's sites. It returns the problem with the file, "" when there is
// none, or an error when the site gave no answer to judge. A redirect
// elsewhere is not followed: whatever answers it could otherwise make themis
// request any URL.
func checkSite(ctx context.Context, site httpsSite, local map[string]dialTarget, fetch httpFetcher, now time.Time) (string, error) {
	current, err := url.Parse(siteURL(site))
	if err != nil {
		return "", err
	}
	target := site.target
	for range maxRedirects + 1 {
		resp, err := fetch(ctx, target, current.String())
		if err != nil {
			return "", err
		}
		if !isRedirect(resp.status) {
			return responseProblem(resp, now)
		}
		next := redirectURL(current, resp.location)
		if next == nil {
			return "redirects without a usable Location", nil
		}
		if next.Scheme != "https" {
			return "redirects away from HTTPS", nil
		}
		var ok bool
		target, ok = local[hostWithPort(strings.ToLower(next.Hostname()), next.Port())]
		if !ok {
			return "", fmt.Errorf("redirects to %s, which is not a site of this host; not followed", next.Host)
		}
		current = next
	}
	return "redirects too many times", nil
}

// redirectURL resolves a Location header against current, or returns nil
// when it cannot be followed. Pure.
func redirectURL(current *url.URL, location string) *url.URL {
	next, err := current.Parse(location)
	if err != nil || location == "" {
		return nil
	}
	return next
}

// isRedirect reports whether status sends the client elsewhere. Pure.
func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// responseProblem judges a final response. Pure — no I/O.
func responseProblem(resp httpResponse, now time.Time) (string, error) {
	switch {
	// These say nothing about the file: nginx answers 400 when it requires a
	// client certificate.
	case resp.status >= http.StatusInternalServerError,
		resp.status == http.StatusBadRequest, resp.status == http.StatusTooManyRequests:
		return "", fmt.Errorf("HTTP %d", resp.status)
	case resp.status != http.StatusOK:
		return fmt.Sprintf("missing (HTTP %d)", resp.status), nil
	}
	// An application that answers every path with its front page is not
	// serving a security.txt.
	if media, _, err := mime.ParseMediaType(resp.contentType); err == nil && media == "text/html" {
		return "missing (the URL returns text/html, not text/plain)", nil
	}
	if len(resp.body) > maxSecurityTxt {
		return "", fmt.Errorf("file is larger than %d bytes", maxSecurityTxt)
	}
	return strings.Join(securitytxt.Problems(resp.body, now), ", "), nil
}

// fetchHTTPS is httpFetcher's production implementation.
func fetchHTTPS(ctx context.Context, target dialTarget, rawURL string) (httpResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, securityTxtPerHop)
	defer cancel()

	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialNginx(ctx, target)
		},
		// The connection stays on this host, and whether the certificate is
		// valid is not what this check is about.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local nginx only, see above
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return httpResponse{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return httpResponse{}, err
	}
	if resp == nil {
		return httpResponse{}, errors.New("nil response")
	}
	defer func() { _ = resp.Body.Close() }()

	// One byte over the limit tells the caller the file is too large.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSecurityTxt+1))
	if err != nil {
		return httpResponse{}, fmt.Errorf("reading body: %w", err)
	}
	return httpResponse{
		status:      resp.StatusCode,
		contentType: resp.Header.Get("Content-Type"),
		location:    resp.Header.Get("Location"),
		body:        string(body),
	}, nil
}

// dialNginx connects to target and sends the PROXY header where nginx
// expects one. "UNKNOWN" makes nginx keep the connection's own address.
func dialNginx(ctx context.Context, target dialTarget) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, target.network, target.address)
	if err != nil || !target.proxyProtocol {
		return conn, err
	}
	if _, err := io.WriteString(conn, "PROXY UNKNOWN\r\n"); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sending PROXY header: %w", err)
	}
	return conn, nil
}
