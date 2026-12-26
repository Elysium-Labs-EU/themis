package fix

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

func nginxRedirectFix() Fix {
	return nginxRedirectFixWith(runCmdOutput, runCmd)
}

// nginxRedirectFixWith builds the THEMIS-NGINX-REDIRECT fix with its effect
// seams parameterized for tests. It rewrites config files like the TLS fix,
// so it shares that fix's rollback data, merge and revert.
func nginxRedirectFixWith(outRun outputRunner, run cmdRunner) Fix {
	return Fix{
		TestID:      NginxRedirectTestID,
		Description: "redirect HTTP to HTTPS in nginx for sites already served over HTTPS (ACME challenges stay on HTTP)",
		Check: func() (bool, error) {
			report, err := assessNginxRedirect(outRun)
			if err != nil {
				// An error here would abort the whole plan. Warn says why.
				return false, nil //nolint:nilerr // unreadable config means unsatisfied
			}
			return report.Compliant(), nil
		},
		Warn: func() (string, bool, error) {
			report, err := assessNginxRedirect(outRun)
			if err != nil {
				return fmt.Sprintf("cannot read the nginx config: %v", err), true, nil
			}
			if len(report.Proxy) > 0 {
				return fmt.Sprintf("a TLS-terminating proxy may be in front of nginx (%s) — a redirect would loop if it connects over HTTP",
					strings.Join(report.Proxy, ", ")), true, nil
			}
			return "", false, nil
		},
		Apply:      func() ([]byte, error) { return nginxRedirectApply(outRun, run) },
		Merge:      mergeNginxFiles,
		RevertWarn: nginxTLSRevertWarn,
		Revert:     func(data []byte) error { return nginxTLSRevert(data, run) },
	}
}

func assessNginxRedirect(outRun outputRunner) (nginx.RedirectReport, error) {
	config, err := readNginxTree(outRun)
	if err != nil {
		return nginx.RedirectReport{}, err
	}
	return nginx.AssessRedirect(config), nil
}

// nginxRedirectApply does not look at the proxy signs: `apply` stops at Warn,
// and reaches this only with --force.
func nginxRedirectApply(outRun outputRunner, run cmdRunner) ([]byte, error) {
	report, err := assessNginxRedirect(outRun)
	if err != nil {
		return nil, err
	}
	var files []nginxFile
	for _, path := range report.Files() {
		original, existed, readErr := ReadFileOrEmpty(path)
		if readErr != nil {
			return nil, readErr
		}
		if !existed {
			return nil, fmt.Errorf("%s disappeared", path)
		}
		updated, rewriteErr := report.Rewrite(path, string(original))
		if rewriteErr != nil {
			return nil, rewriteErr
		}
		files = append(files, nginxFile{Path: path, Original: original, Applied: []byte(updated)})
	}
	if len(files) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(files)
	if err != nil {
		return nil, fmt.Errorf("encoding rollback data: %w", err)
	}
	if err := swapNginxFiles(files, run); err != nil {
		return nil, err // the originals are back in place, so nothing to revert
	}
	if err := reloadNginx(run); err != nil {
		return data, err
	}
	return data, nil
}
