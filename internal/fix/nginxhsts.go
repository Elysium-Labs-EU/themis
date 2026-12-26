package fix

import "github.com/Elysium-Labs-EU/themis/internal/nginx"

// HSTSFlag is the `apply` flag that turns the HSTS fix on.
const HSTSFlag = "hsts"

func nginxHSTSFix() Fix {
	return nginxHSTSFixWith(runCmdOutput, runCmd, CertificateCheck())
}

// nginxHSTSFixWith builds the THEMIS-NGINX-HSTS fix with its effect seams
// parameterized for tests.
func nginxHSTSFixWith(outRun outputRunner, run cmdRunner, check nginx.CertCheck) Fix {
	return Fix{
		TestID:      NginxHSTSTestID,
		Description: "send Strict-Transport-Security (max-age " + nginx.HSTSMaxAge + " seconds) from nginx for HTTPS sites that already redirect HTTP (only with apply --hsts)",
		OptIn:       HSTSFlag,
		Skipped: func() []string {
			report, err := assessNginxHSTS(outRun, check)
			if err != nil {
				return nil // Warn reports it
			}
			return report.Skipped
		},
		Notice: "rollback cannot clear a policy browsers have already cached: they keep refusing plain HTTP and certificate errors for these sites until max-age (" + nginx.HSTSMaxAge + " seconds) has passed since their last visit",
		Check: func() (bool, error) {
			report, err := assessNginxHSTS(outRun, check)
			if err != nil {
				// An error here would abort the whole plan. Warn says why.
				return false, nil //nolint:nilerr // unreadable config means unsatisfied
			}
			return report.Compliant(), nil
		},
		Warn: func() (string, bool, error) {
			if _, err := assessNginxHSTS(outRun, check); err != nil {
				return "cannot read the nginx config: " + err.Error(), true, nil //nolint:nilerr // the message carries the error
			}
			return "", false, nil
		},
		Apply: func(record Recorder) ([]byte, error) {
			report, err := assessNginxHSTS(outRun, check)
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

func assessNginxHSTS(outRun outputRunner, check nginx.CertCheck) (nginx.HSTSReport, error) {
	config, err := readNginxTree(outRun)
	if err != nil {
		return nginx.HSTSReport{}, err
	}
	return nginx.AssessHSTS(config, check), nil
}
