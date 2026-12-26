package fix

import (
	"fmt"
	"strings"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
	"github.com/Elysium-Labs-EU/themis/internal/tlscert"
)

func nginxRedirectFix() Fix {
	return nginxRedirectFixWith(runCmdOutput, runCmd, CertificateCheck())
}

// nginxRedirectFixWith builds the THEMIS-NGINX-REDIRECT fix with its effect
// seams parameterized for tests. It rewrites config files like the TLS fix,
// so it shares that fix's rollback data, merge and revert.
func nginxRedirectFixWith(outRun outputRunner, run cmdRunner, check nginx.CertCheck) Fix {
	return Fix{
		TestID:      NginxRedirectTestID,
		Description: "redirect HTTP to HTTPS in nginx for sites already served over HTTPS (ACME challenges stay on HTTP)",
		Skipped: func() []string {
			report, err := assessNginxRedirect(outRun, check)
			if err != nil {
				return nil // Warn reports it
			}
			return report.Partial
		},
		Check: func() (bool, error) {
			report, err := assessNginxRedirect(outRun, check)
			if err != nil {
				// An error here would abort the whole plan. Warn says why.
				return false, nil //nolint:nilerr // unreadable config means unsatisfied
			}
			return report.Compliant(), nil
		},
		Warn: func() (string, bool, error) {
			report, err := assessNginxRedirect(outRun, check)
			if err != nil {
				return fmt.Sprintf("cannot read the nginx config: %v", err), true, nil
			}
			if len(report.Proxy) > 0 {
				return fmt.Sprintf("a TLS-terminating proxy may be in front of nginx (%s) — a redirect would loop if it connects over HTTP",
					strings.Join(report.Proxy, ", ")), true, nil
			}
			return "", false, nil
		},
		Apply: func(record Recorder) ([]byte, error) {
			return nginxRedirectApply(outRun, run, check, record)
		},
		Merge:      mergeNginxFiles,
		RevertWarn: nginxRevertWarn,
		Revert:     func(data []byte) error { return nginxRevert(data, run) },
	}
}

// CertificateCheck checks certificate files against the system's trusted
// roots, as of now. Exported for internal/native, whose finding must agree
// with the fix.
func CertificateCheck() nginx.CertCheck {
	now := time.Now()
	return func(files []string, name string) error {
		return tlscert.Check(files, name, now, nil)
	}
}

func assessNginxRedirect(outRun outputRunner, check nginx.CertCheck) (nginx.RedirectReport, error) {
	config, err := readNginxTree(outRun)
	if err != nil {
		return nginx.RedirectReport{}, err
	}
	return nginx.AssessRedirect(config, check), nil
}

// nginxRedirectApply does not look at the proxy signs: `apply` stops at Warn,
// and reaches this only with --force.
func nginxRedirectApply(outRun outputRunner, run cmdRunner, check nginx.CertCheck, record Recorder) ([]byte, error) {
	report, err := assessNginxRedirect(outRun, check)
	if err != nil {
		return nil, err
	}
	return rewriteNginxFiles(report.Files(), report.Rewrite, run, record)
}
