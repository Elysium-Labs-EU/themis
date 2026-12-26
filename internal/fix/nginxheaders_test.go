package fix

import (
	"errors"
	"strings"
	"testing"
)

func (f *fakeNginx) headersFix() Fix { return nginxHeadersFixWith(f.output, f.run) }

func TestNginxHeadersApplyAndRevert(t *testing.T) {
	f := newFakeNginx(t)
	fx := f.headersFix()
	checkSatisfied(t, &fx, false)

	data, err := fx.Apply()
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	checkSatisfied(t, &fx, true)
	if again, err := fx.Apply(); err != nil || again != nil {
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
	if data, err := fx.Apply(); err == nil || data != nil {
		t.Fatalf("Apply = %q, %v; want an error and no revert data", data, err)
	}
	f.assertOriginal(t)
}

// Both nginx fixes edit one file. Rollback unwinds them in reverse order.
func TestNginxHeadersThenTLSRevert(t *testing.T) {
	f := newFakeNginx(t)
	headers, tls := f.headersFix(), f.fix()
	first, err := headers.Apply()
	if err != nil {
		t.Fatalf("headers Apply: %v", err)
	}
	second, err := tls.Apply()
	if err != nil {
		t.Fatalf("TLS Apply: %v", err)
	}
	checkSatisfied(t, &headers, true)
	for _, step := range []struct {
		fix  *Fix
		data []byte
	}{{&tls, second}, {&headers, first}} {
		if msg, detected, err := step.fix.RevertWarn(step.data); err != nil || detected {
			t.Fatalf("%s RevertWarn = %q, %v", step.fix.TestID, msg, err)
		}
		if err := step.fix.Revert(step.data); err != nil {
			t.Fatalf("%s Revert: %v", step.fix.TestID, err)
		}
	}
	f.assertOriginal(t)
}

func TestNginxHeadersUnreadableConfig(t *testing.T) {
	fx := nginxHeadersFixWith(func(string, ...string) (string, error) { return "emerg", errors.New("exit 1") }, nil)
	checkSatisfied(t, &fx, false)
	if msg, detected, err := fx.Warn(); err != nil || !detected || !strings.Contains(msg, "emerg") {
		t.Errorf("Warn = %q, %v, %v; want the nginx error", msg, detected, err)
	}
	if _, err := fx.Apply(); err == nil {
		t.Error("Apply succeeded on an unreadable config")
	}
}
