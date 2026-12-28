//go:build integration

package fix

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/tlscert"
)

// Integration tests here drive each host-mutating Fix's real Apply then
// Revert against the live system and verify the effect with INDEPENDENT
// tools (systemctl, dpkg, grep, ufw) — never the fix's own Check(). They
// require:
//   - Linux
//   - root
//   - apt/dpkg (Debian/Ubuntu); fail2ban + firewall additionally need
//     systemd as PID 1 to enable/start services
//   - working apt network to install the package under test
//
// Run via: task test:integration
//   or on OrbStack: orb run -m debian -u root bash -lc \
//     "export PATH=/usr/local/go/bin:\$PATH; cd <repo> && go test ./internal/fix/... -tags integration -v"
//
// Missing prerequisites t.Skip rather than fail, so the suite is safe on a
// laptop or a container without systemd. Every case reverts through
// t.Cleanup even if an assertion fails partway, so a failed run still
// restores the host.

func requireLinuxRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
}

func requireApt(t *testing.T) {
	t.Helper()
	requireLinuxRoot(t)
	for _, bin := range []string{"apt-get", "dpkg"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("requires %s (Debian/Ubuntu host)", bin)
		}
	}
}

func requireSystemd(t *testing.T) {
	t.Helper()
	// /run/systemd/system exists iff systemd is the init system and running.
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("requires systemd as PID 1 (service enable/start)")
	}
}

// requireMutationOptIn gates the host-mutating apply/revert tests behind an
// explicit opt-in. They apt-get install packages, enable services, and touch
// ufw — fine on a throwaway OrbStack VM (task orb:test-integration sets the
// env), but they must NOT run on the shared/networkless CI runner, where they
// would fail rather than skip. Unset env => skip.
func requireMutationOptIn(t *testing.T) {
	t.Helper()
	if os.Getenv("THEMIS_INTEGRATION_MUTATE") != "1" {
		t.Skip("host-mutating; set THEMIS_INTEGRATION_MUTATE=1 (task orb:test-integration) to run")
	}
}

// mustRun runs a command and returns its combined output, failing the test
// on a non-nil error. For verification steps that MUST succeed.
func mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // fixed literals in a test
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// tryRun runs a command and returns (output, ok). ok is false on a non-zero
// exit — used where a non-zero exit is a legitimate observation (e.g.
// `systemctl is-active` on a stopped service).
func tryRun(name string, args ...string) (string, bool) {
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // fixed literals in a test
	return string(out), err == nil
}

// applyWithGuaranteedRevert runs the fix's Apply and registers a Cleanup
// that reverts exactly once. It returns a revert func the test body can call
// early (to assert restoration) without the Cleanup double-reverting.
func applyWithGuaranteedRevert(t *testing.T, f Fix) (revert func()) {
	t.Helper()
	revertData, err := f.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	reverted := false
	revert = func() {
		if reverted {
			return
		}
		reverted = true
		if rerr := f.Revert(revertData); rerr != nil {
			t.Errorf("Revert: %v", rerr)
		}
	}
	t.Cleanup(revert)
	return revert
}

// snapshotFile reads path, reporting existence and raw bytes, so a revert
// can be asserted byte-identical to the pre-apply state.
func snapshotFile(t *testing.T, path string) (content []byte, existed bool) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // fixed config path
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false
		}
		t.Fatalf("reading %s: %v", path, err)
	}
	return b, true
}

func assertRestored(t *testing.T, path string, before []byte, existedBefore bool) {
	t.Helper()
	after, existedAfter := snapshotFile(t, path)
	if existedAfter != existedBefore {
		t.Errorf("%s existence after revert = %v, want %v", path, existedAfter, existedBefore)
		return
	}
	if !bytes.Equal(after, before) {
		t.Errorf("%s not byte-identical after revert\n--- before (%d bytes) ---\n%s\n--- after (%d bytes) ---\n%s",
			path, len(before), before, len(after), after)
	}
}

func TestFail2banApplyRevertIntegration(t *testing.T) {
	requireMutationOptIn(t)
	requireApt(t)
	requireSystemd(t)

	before, existedBefore := snapshotFile(t, fail2banJailLocalPath)

	revert := applyWithGuaranteedRevert(t, fail2banFix())

	// Independent verification the fix took effect.
	if out, ok := tryRun("systemctl", "is-active", "fail2ban"); !ok {
		t.Errorf("systemctl is-active fail2ban did not report active:\n%s", out)
	}
	jail := mustRun(t, "cat", fail2banJailLocalPath)
	if !strings.Contains(jail, "[sshd]") {
		t.Errorf("jail.local missing [sshd] section:\n%s", jail)
	}
	if !strings.Contains(jail, "enabled = true") {
		t.Errorf("jail.local [sshd] not enabled:\n%s", jail)
	}
	if !strings.Contains(jail, "banaction = "+banactionMultiport) {
		t.Errorf("jail.local banaction not pinned to %s:\n%s", banactionMultiport, jail)
	}

	revert()

	assertRestored(t, fail2banJailLocalPath, before, existedBefore)
}

func TestAutoUpdatesApplyRevertIntegration(t *testing.T) {
	requireMutationOptIn(t)
	requireApt(t)

	before, existedBefore := snapshotFile(t, autoUpgradesConfigPath)

	revert := applyWithGuaranteedRevert(t, autoUpdatesFix())

	// Independent verification: package installed and the directive set.
	if _, ok := tryRun("dpkg", "-s", "unattended-upgrades"); !ok {
		t.Error("dpkg -s unattended-upgrades reports it is not installed after apply")
	}
	conf := mustRun(t, "cat", autoUpgradesConfigPath)
	if !strings.Contains(conf, `APT::Periodic::Unattended-Upgrade "1";`) {
		t.Errorf("%s missing the Unattended-Upgrade directive:\n%s", autoUpgradesConfigPath, conf)
	}

	revert()

	assertRestored(t, autoUpgradesConfigPath, before, existedBefore)
}

func TestFirewallDefaultDenyApplyRevertIntegration(t *testing.T) {
	requireMutationOptIn(t)
	requireApt(t)
	requireSystemd(t)

	// Capture prior ufw state so we can assert it is restored. `ufw status`
	// fails entirely when ufw isn't installed — a legitimate prior state.
	prevStatus, prevInstalled := tryRun("ufw", "status", "verbose")
	prevActive := strings.Contains(prevStatus, "Status: active")
	prevDefault := parseDefaultIncoming(prevStatus)

	// Determine which port(s) this box's sshd is actually configured to
	// listen on, the same way firewallApply does, so the assertion below
	// checks the port that matters on this host rather than assuming 22.
	sshdConfig, _, err := ReadFileOrEmpty(sshdConfigPath)
	if err != nil {
		t.Fatalf("reading %s: %v", sshdConfigPath, err)
	}
	wantPorts := sshAllowPorts(string(sshdConfig))

	revert := applyWithGuaranteedRevert(t, firewallDefaultDenyFix())

	status := mustRun(t, "ufw", "status", "verbose")
	assertFirewallAppliedCorrectly(t, status, wantPorts)

	revert()

	assertFirewallAllowRulesRemoved(t, prevInstalled, prevStatus, wantPorts)
	assertFirewallPriorStateRestored(t, prevInstalled, prevActive, prevDefault)
}

// assertFirewallAppliedCorrectly checks ufw is active with default-deny
// incoming and an allow rule for sshd's configured port(s) — issue #18 was
// that FIRE-4590 enabled default-deny-incoming with zero SSH allow rule,
// severing remote access to the box being hardened.
func assertFirewallAppliedCorrectly(t *testing.T, status string, wantPorts []string) {
	t.Helper()
	if !strings.Contains(status, "Status: active") {
		t.Errorf("ufw not active after apply:\n%s", status)
	}
	if got := parseDefaultIncoming(status); got != "deny" {
		t.Errorf("default incoming = %q after apply, want deny:\n%s", got, status)
	}
	for _, port := range wantPorts {
		if !ufwAllowsPort(status, port) {
			t.Errorf("no ufw ALLOW rule for SSH port %s after apply — this would lock out a remote admin:\n%s", port, status)
		}
	}
}

// assertFirewallAllowRulesRemoved verifies the SSH allow rule the fix added
// is gone after revert too — not just the default policy — so revert
// doesn't leave stale rules behind. Only checked when ufw was already
// installed; otherwise the package removal already wipes every rule.
func assertFirewallAllowRulesRemoved(t *testing.T, prevInstalled bool, prevStatus string, wantPorts []string) {
	t.Helper()
	if !prevInstalled {
		return
	}
	afterRevertStatus := mustRun(t, "ufw", "status", "verbose")
	for _, port := range wantPorts {
		if ufwAllowsPort(afterRevertStatus, port) && !ufwAllowsPort(prevStatus, port) {
			t.Errorf("ufw ALLOW rule for port %s added by apply still present after revert:\n%s", port, afterRevertStatus)
		}
	}
}

// assertFirewallPriorStateRestored verifies ufw's pre-apply state (absent,
// or active/default-incoming) is restored after revert.
func assertFirewallPriorStateRestored(t *testing.T, prevInstalled, prevActive bool, prevDefault string) {
	t.Helper()
	if !prevInstalled {
		// ufw was absent before; revert removes it, so the command should be
		// gone (or at least not report an active firewall we introduced).
		if out, ok := tryRun("ufw", "status", "verbose"); ok && strings.Contains(out, "Status: active") {
			t.Errorf("ufw still active after revert though it was absent before:\n%s", out)
		}
		return
	}
	after := mustRun(t, "ufw", "status", "verbose")
	if gotActive := strings.Contains(after, "Status: active"); gotActive != prevActive {
		t.Errorf("ufw active after revert = %v, want prior %v:\n%s", gotActive, prevActive, after)
	}
	if got := parseDefaultIncoming(after); prevDefault != "" && got != prevDefault {
		t.Errorf("default incoming after revert = %q, want prior %q:\n%s", got, prevDefault, after)
	}
}

// TestIntegrationNginxTLS drives the fix against a real nginx serving a
// TLS site, and verifies with real handshakes.
func TestIntegrationNginxTLS(t *testing.T) {
	requireApt(t)
	requireSystemd(t)
	requireMutationOptIn(t)

	mustRun(t, "apt-get", "install", "-y", "nginx", "openssl")
	mustRun(t, "systemctl", "start", "nginx")

	const (
		cert = "/etc/nginx/themis-it.crt"
		key  = "/etc/nginx/themis-it.key"
		site = "/etc/nginx/sites-available/themis-it"
		link = "/etc/nginx/sites-enabled/themis-it"
	)
	mustRun(t, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
		"-subj", "/CN=themis-it", "-keyout", key, "-out", cert)
	conf := "server {\n\tlisten 127.0.0.1:8443 ssl;\n\tssl_certificate " + cert +
		";\n\tssl_certificate_key " + key + ";\n\tssl_protocols TLSv1.2;\n\tssl_ciphers HIGH:!aNULL;\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if err := os.Symlink(site, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, p := range []string{link, site, cert, key} {
			_ = os.Remove(p)
		}
		_ = exec.Command("systemctl", "reload", "nginx").Run()
	})
	mustRun(t, "systemctl", "reload", "nginx")

	handshake := func(cipher string) bool {
		cmd := exec.Command("openssl", "s_client", "-connect", "127.0.0.1:8443", "-tls1_2", "-cipher", cipher) //nolint:gosec // fixed literals in a test
		return cmd.Run() == nil
	}
	const cbc = "ECDHE-RSA-AES128-SHA"
	if !handshake(cbc) {
		t.Fatal("precondition: CBC handshake should succeed before apply")
	}

	before, err := os.ReadFile("/etc/nginx/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}

	fx := nginxTLSFix()
	data, err := fx.Apply(noRecord)
	t.Cleanup(func() {
		if data != nil {
			_ = fx.Revert(data)
		}
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	mustRun(t, "nginx", "-t")
	// A reload is asynchronous: old workers keep answering for a moment.
	time.Sleep(time.Second)
	if handshake(cbc) {
		t.Error("CBC handshake still succeeds after apply")
	}
	if !handshake("ECDHE-RSA-AES128-GCM-SHA256") {
		t.Error("GCM handshake fails after apply")
	}
	if ok, err := fx.Check(); err != nil || !ok {
		t.Errorf("Check after apply = %v, %v", ok, err)
	}

	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	data = nil
	for path, want := range map[string]string{site: conf, "/etc/nginx/nginx.conf": string(before)} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want { //nolint:gosec // fixed paths
			t.Errorf("%s not restored: %v\n%s", path, err, got)
		}
	}
}

// TestIntegrationNginxRedirect drives the fix against a real nginx, and
// verifies with real requests.
func TestIntegrationNginxRedirect(t *testing.T) {
	requireApt(t)
	requireSystemd(t)
	requireMutationOptIn(t)

	mustRun(t, "apt-get", "install", "-y", "nginx", "openssl", "curl", "ca-certificates")
	mustRun(t, "systemctl", "start", "nginx")

	const (
		cert = "/etc/nginx/themis-rd.crt"
		key  = "/etc/nginx/themis-rd.key"
		site = "/etc/nginx/sites-available/themis-rd"
		link = "/etc/nginx/sites-enabled/themis-rd"
	)
	mustRun(t, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
		"-subj", "/CN=themis-rd.test", "-addext", "subjectAltName=DNS:themis-rd.test", "-keyout", key, "-out", cert)
	// The fix redirects only for a certificate that chains to a trusted root.
	const trusted = "/usr/local/share/ca-certificates/themis-rd.crt"
	mustRun(t, "cp", cert, trusted)
	mustRun(t, "update-ca-certificates")
	t.Cleanup(func() {
		_ = os.Remove(trusted)
		_ = exec.Command("update-ca-certificates", "--fresh").Run()
	})
	conf := "server {\n\tlisten 443 ssl;\n\tserver_name themis-rd.test;\n\tssl_certificate " + cert +
		";\n\tssl_certificate_key " + key + ";\n}\n" +
		"server {\n\tlisten 80;\n\tserver_name themis-rd.test themis-plain.test;\n\troot /var/www/html;\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if err := os.Symlink(site, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, p := range []string{link, site, cert, key} {
			_ = os.Remove(p)
		}
		_ = exec.Command("systemctl", "reload", "nginx").Run()
	})
	mustRun(t, "systemctl", "reload", "nginx")

	status := func(host, path string) string {
		return mustRun(t, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}",
			"-H", "Host: "+host, "http://127.0.0.1"+path)
	}

	fx := nginxRedirectFix()
	data, err := fx.Apply(noRecord)
	t.Cleanup(func() {
		if data != nil {
			_ = fx.Revert(data)
		}
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// A reload is asynchronous: old workers keep answering for a moment.
	time.Sleep(time.Second)
	if got, want := status("themis-rd.test", "/a?b=1"), "301 https://themis-rd.test/a?b=1"; got != want {
		t.Errorf("HTTPS site = %q, want %q", got, want)
	}
	if got := status("themis-rd.test", "/.well-known/acme-challenge/x"); !strings.HasPrefix(got, "404") {
		t.Errorf("ACME path = %q, want it served over HTTP", got)
	}
	forwarded := mustRun(t, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
		"-H", "Host: themis-rd.test", "-H", "X-Forwarded-Proto: https", "http://127.0.0.1/a")
	if forwarded != "404" {
		t.Errorf("request a proxy received over HTTPS = %q, want no redirect", forwarded)
	}
	if got := status("themis-plain.test", "/a"); !strings.HasPrefix(got, "404") {
		t.Errorf("HTTP-only site = %q, want no redirect", got)
	}
	if ok, err := fx.Check(); err != nil || !ok {
		t.Errorf("Check after apply = %v, %v", ok, err)
	}

	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	data = nil
	if got, err := os.ReadFile(site); err != nil || string(got) != conf {
		t.Errorf("%s not restored: %v\n%s", site, err, got)
	}
}

// TestIntegrationNginxHeaders drives the fix against a real nginx and reads
// the headers of real responses, including one proxied from an application
// that sets its own.
func TestIntegrationNginxHeaders(t *testing.T) {
	requireApt(t)
	requireSystemd(t)
	requireMutationOptIn(t)

	mustRun(t, "apt-get", "install", "-y", "nginx")
	mustRun(t, "systemctl", "start", "nginx")

	const (
		site = "/etc/nginx/sites-available/themis-it-headers"
		link = "/etc/nginx/sites-enabled/themis-it-headers"
	)
	conf := "server {\n\tlisten 127.0.0.1:8480;\n\tadd_header X-Frame-Options DENY;\n" +
		"\tlocation /static { add_header Cache-Control no-store; return 200 ok; }\n" +
		"\tlocation /app { proxy_pass http://127.0.0.1:8481; }\n}\n" +
		"server {\n\tlisten 127.0.0.1:8481;\n\tlocation / { add_header X-Test 1; return 200 ok; }\n}\n" +
		"server {\n\tlisten 127.0.0.1:8482;\n\tlocation / { return 200 ok; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if err := os.Symlink(site, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(link)
		_ = os.Remove(site)
		_ = exec.Command("systemctl", "reload", "nginx").Run()
	})
	mustRun(t, "systemctl", "reload", "nginx")

	before, err := os.ReadFile("/etc/nginx/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}

	fx := nginxHeadersFix()
	data, err := fx.Apply(noRecord)
	t.Cleanup(func() {
		if data != nil {
			_ = fx.Revert(data)
		}
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// A reload is asynchronous: old workers keep answering for a moment.
	time.Sleep(time.Second)

	get := func(url string) http.Header {
		resp, getErr := http.Get(url) //nolint:gosec,noctx // fixed loopback URLs in a test
		if getErr != nil {
			t.Fatal(getErr)
		}
		_ = resp.Body.Close()
		return resp.Header
	}
	const referrer = "strict-origin-when-cross-origin"
	for url, frame := range map[string]string{
		"http://127.0.0.1:8480/static": "DENY",       // inherits the operator's value again
		"http://127.0.0.1:8482/":       "SAMEORIGIN", // inherits from http
		"http://127.0.0.1:8481/":       "SAMEORIGIN", // location with its own add_header
	} {
		h := get(url)
		for name, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": frame, "Referrer-Policy": referrer} {
			if got := h.Values(name); !slices.Equal(got, []string{want}) {
				t.Errorf("%s %s = %q, want %q", url, name, got, want)
			}
		}
	}
	// The application's values arrive once. nginx adds no second copy; the
	// operator's own DENY is theirs to keep.
	proxied := get("http://127.0.0.1:8480/app")
	if got := proxied.Values("Referrer-Policy"); !slices.Equal(got, []string{referrer}) {
		t.Errorf("proxied Referrer-Policy = %q, want the application's value once", got)
	}
	if got := proxied.Values("X-Content-Type-Options"); !slices.Equal(got, []string{"nosniff"}) {
		t.Errorf("proxied X-Content-Type-Options = %q, want one", got)
	}

	if ok, checkErr := fx.Check(); checkErr != nil || !ok {
		t.Errorf("Check after apply = %v, %v", ok, checkErr)
	}
	if again, applyErr := fx.Apply(noRecord); applyErr != nil || again != nil {
		t.Errorf("second Apply = %q, %v; want no change", again, applyErr)
	}

	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	data = nil
	for path, want := range map[string]string{site: conf, "/etc/nginx/nginx.conf": string(before)} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want { //nolint:gosec // fixed paths
			t.Errorf("%s not restored: %v\n%s", path, err, got)
		}
	}
}

// TestFirewallPendingRecordRevertsIntegration rolls back what a killed apply
// leaves behind when no rule was added yet: the real ufw must accept the
// removal of a rule that does not exist (issue #201).
func TestFirewallPendingRecordRevertsIntegration(t *testing.T) {
	requireMutationOptIn(t)
	requireApt(t)
	requireSystemd(t)

	if !packageInstalled("ufw") {
		mustRun(t, "apt-get", "install", "-y", "ufw")
		t.Cleanup(func() { mustRun(t, "apt-get", "remove", "-y", "ufw") })
	}
	before := mustRun(t, "ufw", "status", "verbose")
	added := mustRun(t, "ufw", "show", "added")
	if strings.Contains(before, "Status: active") || strings.Contains(added, "ufw allow") {
		t.Skip("requires ufw inactive with no rules, so that rollback removes nothing of the operator's")
	}

	// A recorder that fails stops the fix after it recorded and before it
	// changes anything.
	f := firewallDefaultDenyFix()
	var pending []byte
	if _, err := f.Apply(func(data []byte) error {
		pending = data
		return errors.New("stop here")
	}); err == nil || pending == nil {
		t.Fatalf("Apply = %v with record %q; want it stopped at the record", err, pending)
	}

	if err := f.Revert(pending); err != nil {
		t.Fatalf("Revert of a pending record: %v", err)
	}
	if after := mustRun(t, "ufw", "status", "verbose"); after != before {
		t.Errorf("ufw status after revert = %q, want %q", after, before)
	}
}

// TestIntegrationNginxHSTS drives the fix against a real nginx and reads the
// header of real responses: over HTTPS only, and not twice when a proxied
// application sends its own.
func TestIntegrationNginxHSTS(t *testing.T) {
	requireApt(t)
	requireSystemd(t)
	requireMutationOptIn(t)

	mustRun(t, "apt-get", "install", "-y", "nginx", "openssl", "curl")
	mustRun(t, "systemctl", "start", "nginx")

	const (
		cert = "/etc/nginx/themis-hs.crt"
		key  = "/etc/nginx/themis-hs.key"
		site = "/etc/nginx/sites-available/themis-hs"
		link = "/etc/nginx/sites-enabled/themis-hs"
		// Too long for a literal map key in the default map_hash_bucket_size.
		long = "themis-hs-with-a-rather-long-host-name.test"
	)
	mustRun(t, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
		"-subj", "/CN=themis-hs.test", "-addext", "subjectAltName=DNS:themis-hs.test,DNS:"+long, "-keyout", key, "-out", cert)
	conf := "server {\n\tlisten 443 ssl;\n\tserver_name themis-hs.test " + long + ";\n\tssl_certificate " + cert +
		";\n\tssl_certificate_key " + key + ";\n" +
		"\tlocation /static { add_header Cache-Control no-store; return 200 ok; }\n" +
		"\tlocation /app { proxy_pass http://127.0.0.1:8483; }\n}\n" +
		"server {\n\tlisten 80;\n\tlisten [::]:80;\n\tserver_name themis-hs.test " + long + ";\n\treturn 301 https://$host$request_uri;\n}\n" +
		"server {\n\tlisten 127.0.0.1:8483;\n\tlocation / { add_header Strict-Transport-Security max-age=7; return 200 ok; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(link)
	if err := os.Symlink(site, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, p := range []string{link, site, cert, key} {
			_ = os.Remove(p)
		}
		_ = exec.Command("systemctl", "reload", "nginx").Run()
	})
	mustRun(t, "systemctl", "reload", "nginx")
	before, err := os.ReadFile("/etc/nginx/nginx.conf")
	if err != nil {
		t.Fatal(err)
	}

	// Go loads the system roots once per process, and an earlier test has done
	// that already. So the certificate is passed as its own root.
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("cannot parse the certificate")
	}
	fx := nginxHSTSFixWith(runCmdOutput, runCmd, func(files []string, name string) error {
		return tlscert.Check(files, name, time.Now(), roots)
	})
	data, err := fx.Apply(noRecord)
	t.Cleanup(func() {
		if data != nil {
			_ = fx.Revert(data)
		}
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if data == nil {
		t.Fatal("Apply changed nothing")
	}
	if again, againErr := fx.Apply(noRecord); againErr != nil || again != nil {
		t.Errorf("second Apply = %q, %v; want no change", again, againErr)
	}
	// A reload is asynchronous: old workers keep answering for a moment.
	time.Sleep(time.Second)

	sts := func(url string) []string {
		out := mustRun(t, "curl", "-s", "-D", "-", "-o", "/dev/null", "--cacert", cert,
			"--resolve", "themis-hs.test:443:127.0.0.1", "--resolve", long+":443:127.0.0.1", "--resolve", "themis-hs.test:80:127.0.0.1", url)
		var values []string
		for line := range strings.SplitSeq(out, "\n") {
			name, value, ok := strings.Cut(line, ":")
			if ok && strings.EqualFold(name, "Strict-Transport-Security") {
				values = append(values, strings.TrimSpace(value))
			}
		}
		return values
	}
	for url, want := range map[string][]string{
		"https://themis-hs.test/static": {"max-age=300"},
		"https://" + long + "/static":   {"max-age=300"},
		"https://themis-hs.test/app":    {"max-age=7"},
		"http://themis-hs.test/":        nil,
	} {
		if got := sts(url); !slices.Equal(got, want) {
			t.Errorf("%s Strict-Transport-Security = %q, want %q", url, got, want)
		}
	}

	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	data = nil
	assertContent(t, site, conf)
	assertContent(t, "/etc/nginx/nginx.conf", string(before))
}
