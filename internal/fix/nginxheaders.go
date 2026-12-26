package fix

import "github.com/Elysium-Labs-EU/themis/internal/nginx"

func nginxHeadersFix() Fix {
	return nginxHeadersFixWith(runCmdOutput, runCmd)
}

// nginxHeadersFixWith builds the THEMIS-NGINX-HEADERS fix with its effect
// seams parameterized for tests.
func nginxHeadersFixWith(outRun outputRunner, run cmdRunner) Fix {
	return Fix{
		TestID:      NginxHeadersTestID,
		Description: "send X-Content-Type-Options, X-Frame-Options and Referrer-Policy from nginx (other sites can no longer frame yours)",
		Check: func() (bool, error) {
			report, err := assessNginxHeaders(outRun)
			if err != nil {
				// An error here would abort the whole plan. Warn says why.
				return false, nil //nolint:nilerr // unreadable config means unsatisfied
			}
			return report.Compliant(), nil
		},
		Warn: func() (string, bool, error) {
			if _, err := assessNginxHeaders(outRun); err != nil {
				return "cannot read the nginx config: " + err.Error(), true, nil //nolint:nilerr // the message carries the error
			}
			return "", false, nil
		},
		Apply: func(record Recorder) ([]byte, error) {
			report, err := assessNginxHeaders(outRun)
			if err != nil {
				return nil, err
			}
			return rewriteNginxFiles(report.Files(), report.Rewrite, run, record)
		},
		Merge:      mergeNginxFiles,
		RevertWarn: nginxRevertWarn,
		Revert:     func(data []byte) error { return nginxRevert(data, run) },
	}
}

// assessNginxHeaders reads the effective config. A host without nginx has
// nothing to change.
func assessNginxHeaders(outRun outputRunner) (nginx.HeadersReport, error) {
	config, err := readNginxTree(outRun)
	if err != nil {
		return nginx.HeadersReport{}, err
	}
	return nginx.AssessHeaders(config), nil
}
