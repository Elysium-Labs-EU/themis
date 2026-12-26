package fix

import (
	"errors"
	"os"
	"strings"
	"testing"
)

const hstsSite = "server {\n\tlisten 443 ssl;\n\tssl_certificate c.pem;\n\tserver_name a.com;\n}\nserver {\n\tlisten 80;\n\tserver_name a.com;\n\treturn 301 https://$host$request_uri;\n}\n"

func (f *fakeNginx) hstsFix() Fix {
	return nginxHSTSFixWith(f.output, f.run, func([]string, string) error { return nil })
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestNginxHSTSApplyAndRevert(t *testing.T) {
	f := newRedirectFake(t, hstsSite)
	fx := f.hstsFix()
	checkSatisfied(t, &fx, false)

	data := mustApply(t, fx, nil)
	checkSatisfied(t, &fx, true)
	if again, err := fx.Apply(noRecord); err != nil || again != nil {
		t.Errorf("second Apply = %q, %v; want no change", again, err)
	}
	assertRevertWarn(t, fx, data, false)
	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, hstsSite)
	assertContent(t, f.main, fakeMain)
}

func TestNginxHSTSNeedsRedirect(t *testing.T) {
	f := newRedirectFake(t, redirectSite)
	fx := f.hstsFix()
	checkSatisfied(t, &fx, true)
	if data, err := fx.Apply(noRecord); err != nil || data != nil {
		t.Errorf("Apply = %q, %v; want no change", data, err)
	}
	mustApply(t, f.redirectFix(), nil)
	checkSatisfied(t, &fx, false)
}

func TestNginxHSTSRejected(t *testing.T) {
	f := newRedirectFake(t, hstsSite)
	f.testErr = errors.New("emerg")
	if data, err := f.hstsFix().Apply(noRecord); err == nil || data != nil {
		t.Errorf("Apply = %q, %v; want error and no rollback data", data, err)
	}
	assertContent(t, f.site, hstsSite)
	assertContent(t, f.main, fakeMain)
}

// The headers fix edits the same blocks. Each rolls back its own edits, alone
// and in either order.
func TestNginxHSTSAndHeadersRollback(t *testing.T) {
	site := strings.Replace(hstsSite, "server_name a.com;\n}", "server_name a.com;\n\tadd_header X-Test 1;\n}", 1)
	for _, hstsFirst := range []bool{true, false} {
		for _, revertHSTSFirst := range []bool{true, false} {
			f := newRedirectFake(t, site)
			fixes := []Fix{f.hstsFix(), f.headersFix()}
			data := make([][]byte, 2)
			first, revertFirst := 0, 0
			if !hstsFirst {
				first = 1
			}
			if !revertHSTSFirst {
				revertFirst = 1
			}
			for _, i := range []int{first, 1 - first} {
				data[i] = mustApply(t, fixes[i], nil)
			}
			for n, i := range []int{revertFirst, 1 - revertFirst} {
				assertRevertWarn(t, fixes[i], data[i], false)
				if err := fixes[i].Revert(data[i]); err != nil {
					t.Fatalf("%s Revert: %v", fixes[i].TestID, err)
				}
				if n == 0 {
					checkSatisfied(t, &fixes[1-i], true)
				}
			}
			assertContent(t, f.site, site)
			assertContent(t, f.main, fakeMain)
		}
	}
}

// A site added later joins the map, and one rollback removes both.
func TestNginxHSTSSecondApply(t *testing.T) {
	f := newRedirectFake(t, hstsSite)
	fx := f.hstsFix()
	first := mustApply(t, fx, nil)
	added := strings.ReplaceAll(hstsSite, "a.com", "b.com")
	seedFile(t, f.site, readFile(t, f.site)+added)

	checkSatisfied(t, &fx, false)
	second := mustApply(t, fx, nil)
	checkSatisfied(t, &fx, true)
	if main := readFile(t, f.main); strings.Count(main, "map ") != 1 || !strings.Contains(main, `"~^on:b\.com:$"`) {
		t.Errorf("main = %q; want one map listing b.com", main)
	}
	merged, err := fx.Merge(first, second)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if err := fx.Revert(merged); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, hstsSite+added)
	assertContent(t, f.main, fakeMain)
}

// Fixes that add at the same "{" must not depend on each other's newlines,
// or rolling one back comments out the rest of a one-line block.
func TestNginxSameBlockRollbackOneLine(t *testing.T) {
	site := "server { listen 443 ssl; ssl_certificate c.pem; server_name a.com; add_header X-T 1;\n}\n" +
		"server { listen 80; server_name a.com; return 301 https://$host$request_uri;\n}\n"
	for _, revertFirstApplied := range []bool{true, false} {
		for _, hstsFirst := range []bool{true, false} {
			f := newRedirectFake(t, site)
			fixes := []Fix{f.headersFix(), f.hstsFix()}
			if hstsFirst {
				fixes[0], fixes[1] = fixes[1], fixes[0]
			}
			data := [][]byte{mustApply(t, fixes[0], nil), mustApply(t, fixes[1], nil)}
			i := 1
			if revertFirstApplied {
				i = 0
			}
			if err := fixes[i].Revert(data[i]); err != nil {
				t.Fatal(err)
			}
			content := readFile(t, f.site)
			for line := range strings.SplitSeq(content, "\n") {
				_, comment, _ := strings.Cut(line, "#")
				if strings.Contains(comment, "listen") {
					t.Errorf("live config commented out: %q", content)
				}
			}
			if err := fixes[1-i].Revert(data[1-i]); err != nil {
				t.Fatal(err)
			}
			assertContent(t, f.site, site)
		}
	}
}

func TestNginxHSTSUnreadableConfig(t *testing.T) {
	fx := nginxHSTSFixWith(func(string, ...string) (string, error) { return "emerg", errors.New("exit 1") }, nil, nil)
	checkSatisfied(t, &fx, false)
	if msg, detected, err := fx.Warn(); err != nil || !detected || !strings.Contains(msg, "emerg") {
		t.Errorf("Warn = %q, %v, %v; want the nginx error", msg, detected, err)
	}
	if _, err := fx.Apply(noRecord); err == nil {
		t.Error("Apply succeeded on an unreadable config")
	}
	readable := newRedirectFake(t, hstsSite).hstsFix()
	if _, detected, err := readable.Warn(); err != nil || detected {
		t.Errorf("Warn = %v, %v; want none", detected, err)
	}
	if !strings.Contains(readable.Notice, "cannot clear") {
		t.Errorf("Notice = %q", readable.Notice)
	}
}

func TestNginxHSTSSkippedAndOptIn(t *testing.T) {
	blocked := newRedirectFake(t, redirectSite).hstsFix()
	checkSatisfied(t, &blocked, true)
	if got := blocked.Skipped(); len(got) != 1 || !strings.HasPrefix(got[0], "a.com: ") {
		t.Errorf("Skipped = %q, want the blocked site", got)
	}
	if blocked.OptIn != HSTSFlag {
		t.Errorf("OptIn = %q; HSTS must never be applied unasked", blocked.OptIn)
	}
}
