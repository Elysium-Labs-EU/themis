package fix

import (
	"errors"
	"fmt"
	"slices"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

func nginxTLSFix() Fix {
	return nginxTLSFixWith(runCmdOutput, runCmd)
}

// nginxTLSFixWith builds the THEMIS-NGINX-TLS fix with its effect seams
// parameterized for tests.
func nginxTLSFixWith(outRun outputRunner, run cmdRunner) Fix {
	return Fix{
		TestID:      NginxTLSTestID,
		Description: "allow only TLS 1.2/1.3 with modern ciphers in nginx (very old clients will no longer connect)",
		Check: func() (bool, error) {
			report, err := assessNginxTLS(outRun)
			if err != nil {
				// An error here would abort the whole plan. Warn says why.
				return false, nil //nolint:nilerr // unreadable config means unsatisfied
			}
			return report.Compliant(), nil
		},
		Warn: func() (string, bool, error) {
			report, err := assessNginxTLS(outRun)
			if err != nil {
				return fmt.Sprintf("cannot read the nginx config: %v", err), true, nil
			}
			if len(report.Shared) > 0 {
				return sharedMessage(report.Shared), true, nil
			}
			return "", false, nil
		},
		Apply:      func() ([]byte, error) { return nginxTLSApply(outRun, run) },
		Merge:      mergeNginxFiles,
		RevertWarn: nginxRevertWarn,
		Revert:     func(data []byte) error { return nginxRevert(data, run) },
	}
}

// assessNginxTLS reads the effective config. A host without nginx has
// nothing to change.
func assessNginxTLS(outRun outputRunner) (nginx.TLSReport, error) {
	config, err := readNginxConfig(outRun)
	if err != nil {
		return nginx.TLSReport{}, err
	}
	return nginx.AssessTLS(config), nil
}

func sharedMessage(shared []nginx.Directive) string {
	return fmt.Sprintf("%s in %s is also used outside the http block — edit it by hand", shared[0].Name, shared[0].File)
}

func nginxTLSApply(outRun outputRunner, run cmdRunner) ([]byte, error) {
	report, err := assessNginxTLS(outRun)
	if err != nil {
		return nil, err
	}
	if len(report.Shared) > 0 {
		return nil, errors.New(sharedMessage(report.Shared))
	}
	// The report names each file by its resolved path.
	var paths []string
	for _, d := range report.Weak {
		paths = append(paths, d.File)
	}
	if len(report.Missing) > 0 {
		paths = append(paths, report.HTTP.File)
	}
	slices.Sort(paths)
	return applyNginx(slices.Compact(paths), report.Rewrite, run)
}
