package fix

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func (f *fakeNginx) headersFix() Fix { return nginxHeadersFixWith(f.output, f.run) }

func TestNginxHeadersApplyAndRevert(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.headersFix()
	checkSatisfied(t, &fx, false)

	data, err := fx.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	checkSatisfied(t, &fx, true)
	if again, err := fx.Apply(noRecord); err != nil || again != nil {
		t.Errorf("second Apply = %q, %v; want no change", again, err)
	}
	if _, detected, err := fx.RevertWarn(data); err != nil || detected {
		t.Errorf("RevertWarn = %v, %v", detected, err)
	}
	if err := fx.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	f.assertOriginal(t)
}

func TestNginxHeadersApplyRejected(t *testing.T) {
	f := newFakeNginx(t)
	f.testErr = errors.New("emerg")
	fx := f.headersFix()
	if data, err := fx.Apply(noRecord); err == nil || data != nil {
		t.Fatalf("Apply = %q, %v; want an error and no revert data", data, err)
	}
	f.assertOriginal(t)
}

// The TLS and redirect fixes edit the same files. Each rolls back its own
// edits, alone and in either order, and hand edits stay.
func TestNginxHeadersSharedRollback(t *testing.T) {
	site := strings.Replace(redirectSite, "listen 443 ssl;", "listen 443 ssl;\n\tssl_protocols TLSv1.1;", 1)
	const byHand = "# added by hand\n"
	for name, other := range map[string]func(*fakeNginx) Fix{"TLS": (*fakeNginx).fix, "redirect": (*fakeNginx).redirectFix} {
		for _, headersFirst := range []bool{true, false} {
			for _, revertHeadersFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s applied first %v reverted first %v", name, headersFirst, revertHeadersFirst), func(t *testing.T) {
					f := newRedirectFake(t, site)
					fixes := []Fix{f.headersFix(), other(f)}
					order := []int{0, 1}
					if !headersFirst {
						order = []int{1, 0}
					}
					data := make([][]byte, len(fixes))
					for _, i := range order {
						data[i] = mustApply(t, fixes[i], nil)
					}
					content, err := os.ReadFile(f.site)
					if err != nil {
						t.Fatal(err)
					}
					seedFile(t, f.site, string(content)+byHand)

					order = []int{0, 1}
					if !revertHeadersFirst {
						order = []int{1, 0}
					}
					for n, i := range order {
						assertRevertWarn(t, fixes[i], data[i], false)
						if err := fixes[i].Revert(data[i]); err != nil {
							t.Fatalf("%s Revert: %v", fixes[i].TestID, err)
						}
						if n == 0 {
							checkSatisfied(t, &fixes[1-i], true)
						}
					}
					assertContent(t, f.site, site+byHand)
					assertContent(t, f.main, fakeMain)
				})
			}
		}
	}
}

// A second apply adds to the record, and one rollback removes both.
func TestNginxHeadersSecondApply(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.headersFix()
	first := mustApply(t, fx, nil)
	content, err := os.ReadFile(f.site)
	if err != nil {
		t.Fatal(err)
	}
	const added = "server {\n\tadd_header X-Test 1;\n}\n"
	seedFile(t, f.site, string(content)+added)
	merged, err := fx.Merge(first, mustApply(t, fx, nil))
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if err := fx.Revert(merged); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, f.site, fakeSite+added)
	assertContent(t, f.main, fakeMain)
}

func TestNginxHeadersUnreadableConfig(t *testing.T) {
	fx := nginxHeadersFixWith(func(string, ...string) (string, error) { return "emerg", errors.New("exit 1") }, nil)
	checkSatisfied(t, &fx, false)
	if msg, detected, err := fx.Warn(); err != nil || !detected || !strings.Contains(msg, "emerg") {
		t.Errorf("Warn = %q, %v, %v; want the nginx error", msg, detected, err)
	}
	if _, err := fx.Apply(noRecord); err == nil {
		t.Error("Apply succeeded on an unreadable config")
	}
}
