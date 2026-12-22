package native

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/checkreport"
)

// realDryRun is a trimmed, verbatim capture of `unattended-upgrade
// --dry-run -d` run as root on a Debian 12 host where only the Debian
// origins were allowed (the incident this check exists for).
const realDryRun = `Starting unattended upgrades script
Allowed origins are: origin=Debian,codename=bookworm,label=Debian, origin=Debian,codename=bookworm,label=Debian-Security, origin=Debian,codename=bookworm-security,label=Debian-Security
Initial blacklist:
Initial whitelist (not strict):
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/packages.sury.org_php_dists_bookworm_main_binary-amd64_Packages'  a=bookworm,c=main,v=,o=deb.sury.org,l= arch='amd64' site='packages.sury.org' IndexType='Debian Package Index' Size=2428891 ID:12> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/dlm.mariadb.com_repo_maxscale_latest_apt_dists_bookworm_main_binary-arm64_Packages'  a=,c=main,v=,o=MariaDB Enterprise,l=MariaDB Enterprise arch='arm64' site='dlm.mariadb.com' IndexType='Debian Package Index' Size=868 ID:11> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/dlm.mariadb.com_repo_maxscale_latest_apt_dists_bookworm_main_binary-amd64_Packages'  a=,c=main,v=,o=MariaDB Enterprise,l=MariaDB Enterprise arch='amd64' site='dlm.mariadb.com' IndexType='Debian Package Index' Size=868 ID:10> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/dlm.mariadb.com_repo_mariadb-server_11.8_repo_debian_dists_bookworm_main_binary-arm64_Packages'  a=bookworm,c=main,v=,o=MariaDB,l=MariaDB arch='arm64' site='dlm.mariadb.com' IndexType='Debian Package Index' Size=94591 ID:9> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/dlm.mariadb.com_repo_mariadb-server_11.8_repo_debian_dists_bookworm_main_binary-amd64_Packages'  a=bookworm,c=main,v=,o=MariaDB,l=MariaDB arch='amd64' site='dlm.mariadb.com' IndexType='Debian Package Index' Size=94593 ID:8> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/_etc_apt_mirrors_debian.list_dists_bookworm-backports_main_i18n_Translation-en'  a=oldstable-backports,c=main,v=,o=Debian Backports,l=Debian Backports arch='' site='' IndexType='Debian Translation Index' Size=1455957 ID:5> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/_etc_apt_mirrors_debian.list_dists_bookworm-backports_main_binary-amd64_Packages'  a=oldstable-backports,c=main,v=,o=Debian Backports,l=Debian Backports arch='amd64' site='' IndexType='Debian Package Index' Size=1906411 ID:4> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/_etc_apt_mirrors_debian.list_dists_bookworm-updates_main_i18n_Translation-en'  a=oldstable-updates,c=main,v=12-updates,o=Debian,l=Debian arch='' site='' IndexType='Debian Translation Index' Size=21795 ID:3> with -32768 pin
Marking not allowed <apt_pkg.PackageFile object: filename:'/var/lib/apt/lists/_etc_apt_mirrors_debian.list_dists_bookworm-updates_main_binary-amd64_Packages'  a=oldstable-updates,c=main,v=12-updates,o=Debian,l=Debian arch='amd64' site='' IndexType='Debian Package Index' Size=32757 ID:2> with -32768 pin
Applying pinning: PkgFilePin(id=12, priority=-32768)
No packages found that can be upgraded unattended and no pending auto-removals
`

func TestParseNotAllowedRealCapture(t *testing.T) {
	got := parseNotAllowed(realDryRun)
	// Sury, MariaDB, MariaDB Enterprise (two arches collapse), backports,
	// -updates. Translation indexes are ignored.
	want := map[aptSource]bool{
		{Origin: "deb.sury.org", Label: "", Archive: "bookworm", Site: "packages.sury.org"}:               true,
		{Origin: "MariaDB", Label: "MariaDB", Archive: "bookworm", Site: "dlm.mariadb.com"}:               true,
		{Origin: "MariaDB Enterprise", Label: "MariaDB Enterprise", Archive: "", Site: "dlm.mariadb.com"}: true,
		{Origin: "Debian Backports", Label: "Debian Backports", Archive: "oldstable-backports", Site: ""}: true,
		{Origin: "Debian", Label: "Debian", Archive: "oldstable-updates", Site: ""}:                       true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d sources, want %d: %+v", len(got), len(want), got)
	}
	for _, s := range got {
		if !want[s] {
			t.Errorf("unexpected source %+v", s)
		}
	}
}

func TestStockExcluded(t *testing.T) {
	cases := []struct {
		name string
		s    aptSource
		want bool
	}{
		{"backports", aptSource{Origin: "Debian Backports", Label: "Debian Backports", Archive: "oldstable-backports"}, true},
		{"updates", aptSource{Origin: "Debian", Label: "Debian", Archive: "oldstable-updates"}, true},
		{"security origin removed is a real gap", aptSource{Origin: "Debian", Label: "Debian-Security", Archive: "oldstable-security"}, false},
		{"third party", aptSource{Origin: "MariaDB", Label: "MariaDB", Archive: "bookworm"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := stockExcluded(tc.s); got != tc.want {
				t.Errorf("stockExcluded = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUnattendedOriginsDecisionIncident(t *testing.T) {
	f := unattendedOriginsDecision(realDryRun)
	if f == nil {
		t.Fatal("want a finding for Sury / MariaDB / MariaDB Enterprise")
	}
	if f.TestID != unattendedOriginsTestID || f.Kind != "suggestion" || f.Source != "themis" {
		t.Errorf("TestID=%q Kind=%q Source=%q", f.TestID, f.Kind, f.Source)
	}
	for _, s := range []string{"deb.sury.org", "MariaDB/MariaDB", "MariaDB Enterprise"} {
		if !strings.Contains(f.Details, s) {
			t.Errorf("Details %q missing %q", f.Details, s)
		}
	}
	for _, s := range []string{"Debian Backports", "oldstable-updates"} {
		if strings.Contains(f.Details, s) {
			t.Errorf("Details %q should not list stock-excluded %q", f.Details, s)
		}
	}
	if strings.Contains(f.Solution, "#clear") {
		t.Errorf("Solution must append, not clear: %q", f.Solution)
	}
	if !strings.Contains(f.Solution, `"origin=MariaDB,label=MariaDB";`) || !strings.Contains(f.Solution, `"origin=deb.sury.org";`) {
		t.Errorf("Solution missing expected entries: %q", f.Solution)
	}
	if len(f.Solution) > 2000 || len(f.Description) > 2000 {
		t.Errorf("fields exceed checkreport's 2000-byte limit")
	}
}

func TestUnattendedOriginsDecisionOutcomes(t *testing.T) {
	onlyStock := `Allowed origins are: x
Marking not allowed <apt_pkg.PackageFile object: filename:'f'  a=oldstable-updates,c=main,v=,o=Debian,l=Debian arch='amd64' site='' IndexType='Debian Package Index' Size=1 ID:2> with -32768 pin
`
	cases := []struct {
		name   string
		out    string
		wantID string // "" means nil
	}{
		{"all allowed", "Allowed origins are: x\nNo packages found that can be upgraded unattended\n", ""},
		{"only stock exclusions", onlyStock, ""},
		{"gap", realDryRun, unattendedOriginsTestID},
		{"empty output is never clean", "", unattendedOriginsUnknownTestID},
		{"non-root style output", "You need to be root to run this application\n", unattendedOriginsUnknownTestID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := unattendedOriginsDecision(tc.out)
			switch {
			case tc.wantID == "" && f != nil:
				t.Errorf("want nil, got %+v", f)
			case tc.wantID != "" && (f == nil || f.TestID != tc.wantID):
				t.Errorf("want %s, got %+v", tc.wantID, f)
			}
			if f != nil && f.Solution == "" {
				t.Error("every finding needs a non-empty Solution or checkreport hides it")
			}
		})
	}
}

// A hostile Release file must not get quotes, braces or newlines into a
// snippet an operator may paste into root-owned config.
func TestOriginsSolutionOmitsUnsafeValues(t *testing.T) {
	sol := originsSolution([]aptSource{
		{Origin: `evil"; }; APT::Foo "x`, Label: "l"},
		{Origin: "Fine", Label: "Fine"},
	})
	if strings.Contains(sol, "evil") || strings.Contains(sol, "APT::Foo") {
		t.Errorf("unsafe value leaked into Solution: %q", sol)
	}
	if !strings.Contains(sol, `"origin=Fine,label=Fine";`) || !strings.Contains(sol, "omitted") {
		t.Errorf("Solution = %q", sol)
	}
}

func TestOriginsSolutionCapsEntries(t *testing.T) {
	var many []aptSource
	for i := range 40 {
		many = append(many, aptSource{Origin: strings.Repeat("o", 30) + string(rune('a'+i%26)), Label: strings.Repeat("l", 30)})
	}
	if sol := originsSolution(many); len(sol) > 2000 {
		t.Errorf("Solution is %d bytes, over checkreport's limit", len(sol))
	}
}

func TestUnattendedOriginsFinding(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name    string
		results map[string]stubResult
		wantID  string
	}{
		{"not installed", map[string]stubResult{"dpkg-query": {err: boom}}, ""},
		{"command fails (e.g. non-root)", map[string]stubResult{
			"dpkg-query": {out: "install ok installed"}, "unattended-upgrade": {err: boom},
		}, unattendedOriginsUnknownTestID},
		{"gap", map[string]stubResult{
			"dpkg-query": {out: "install ok installed"}, "unattended-upgrade": {out: realDryRun},
		}, unattendedOriginsTestID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := unattendedOriginsFinding(context.Background(), stubRunner(t, tc.results))
			switch {
			case tc.wantID == "" && f != nil:
				t.Errorf("want nil, got %+v", f)
			case tc.wantID != "" && (f == nil || f.TestID != tc.wantID):
				t.Errorf("want %s, got %+v", tc.wantID, f)
			}
		})
	}
}

func TestOriginsDescriptionListsSourceNames(t *testing.T) {
	f := unattendedOriginsDecision(realDryRun)
	if f == nil {
		t.Fatal("want a finding")
	}
	for _, name := range []string{"deb.sury.org", "MariaDB", "MariaDB Enterprise"} {
		if !strings.Contains(f.Description, name) {
			t.Errorf("Description %q missing source name %q", f.Description, name)
		}
	}
	if strings.Contains(f.Description, "Debian Backports") {
		t.Errorf("Description %q lists a stock-excluded source", f.Description)
	}
}

func TestUnknownDescriptionCarriesReason(t *testing.T) {
	f := unattendedOriginsUnknown("dry-run failed: exit status 1")
	if !strings.Contains(f.Description, "dry-run failed: exit status 1") {
		t.Errorf("Description %q does not carry the reason", f.Description)
	}
}

// A hostile Release file must not get terminal escape sequences into a
// Description that is printed straight to the operator's terminal.
func TestOriginNamesNeutralizeControlCharacters(t *testing.T) {
	got := originNames([]aptSource{{Origin: "evil\x1b[31m\nname"}, {Origin: "Fine"}})
	if strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("originNames kept control characters: %q", got)
	}
	if !strings.Contains(got, "Fine") {
		t.Errorf("originNames = %q, want Fine kept", got)
	}
}

func TestOriginNamesCapsListAndLength(t *testing.T) {
	var many []aptSource
	for i := range 30 {
		many = append(many, aptSource{Origin: fmt.Sprintf("n%02d-", i) + strings.Repeat("x", 200)})
	}
	got := originNames(many)
	if !strings.Contains(got, "more") {
		t.Errorf("originNames = %q, want a '+N more' marker", got)
	}
	if len(got) > 2000 {
		t.Errorf("originNames is %d bytes, over checkreport's field limit", len(got))
	}
}

// Findings must survive checkreport.Build with the text the operator needs
// still in a field that is printed. Details is not carried for audit
// findings, so both findings keep their key text in Description.
func TestFindingsKeepKeyTextThroughCheckreport(t *testing.T) {
	gap := unattendedOriginsDecision(realDryRun)
	unknown := unattendedOriginsUnknown("dry-run failed: exit status 1")
	needrestart := needrestartDecision(true, false)
	if gap == nil || needrestart == nil {
		t.Fatalf("want findings, got gap=%v needrestart=%v", gap, needrestart)
	}
	report := checkreport.Build([]audit.Finding{*gap, *unknown, *needrestart}, nil)
	if len(report.Findings) != 3 {
		t.Fatalf("got %d findings, want 3 (distinct TestIDs must not merge): %+v", len(report.Findings), report.Findings)
	}
	wants := []string{"deb.sury.org", "dry-run failed: exit status 1", "apt-get install needrestart"}
	for i, want := range wants {
		f := report.Findings[i]
		if f.Malformed || !f.Actionable {
			t.Errorf("%s: Malformed=%v Actionable=%v, want a trusted, actionable finding", f.TestID, f.Malformed, f.Actionable)
		}
		if !strings.Contains(f.Description+" "+f.Solution, want) {
			t.Errorf("%s: printed fields %q lack %q", f.TestID, f.Description+" "+f.Solution, want)
		}
	}
}
