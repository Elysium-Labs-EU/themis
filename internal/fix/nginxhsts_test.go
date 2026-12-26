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
	if again, err := fx.Apply(); err != nil || again != nil {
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
	if data, err := fx.Apply(); err != nil || data != nil {
		t.Errorf("Apply = %q, %v; want no change", data, err)
	}
	mustApply(t, f.redirectFix(), nil)
	checkSatisfied(t, &fx, false)
}

func TestNginxHSTSRejected(t *testing.T) {
	f := newRedirectFake(t, hstsSite)
	f.testErr = errors.New("emerg")
	if data, err := f.hstsFix().Apply(); err == nil || data != nil {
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
	if main := readFile(t, f.main); strings.Count(main, "map ") != 1 || !strings.Contains(main, `"on:b.com:"`) {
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
