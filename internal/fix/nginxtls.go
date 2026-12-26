package fix

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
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
		Apply:      func(record Recorder) ([]byte, error) { return nginxTLSApply(outRun, run, record) },
		Merge:      mergeNginxFiles,
		RevertWarn: nginxRevertWarn,
		Revert:     func(data []byte) error { return nginxRevert(data, run) },
	}
}

// assessNginxTLS reads the effective config. A host without nginx has
// nothing to change.
func assessNginxTLS(outRun outputRunner) (nginx.TLSReport, error) {
	config, err := readNginxTree(outRun)
	if err != nil {
		return nginx.TLSReport{}, err
	}
	return nginx.AssessTLS(config), nil
}

// readNginxTree reads the effective config with `nginx -T`. It returns no
// config on a host without nginx.
func readNginxTree(outRun outputRunner) ([]nginx.Directive, error) {
	out, err := outRun("nginx", "-T")
	if errors.Is(err, binpath.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("nginx -T: %w: %s", err, strings.TrimSpace(out))
	}
	config, err := nginx.Parse(out)
	if err != nil {
		return nil, err
	}
	// sites-enabled entries and snippets are often symlinks. Resolving them
	// shows when two names are one file.
	nginx.RenameFiles(config, resolvedPath)
	return config, nil
}

// resolvedPath follows symlinks. A path that cannot be resolved is returned
// as is, so that reading it later reports the problem.
func resolvedPath(name string) string {
	path, err := filepath.EvalSymlinks(name)
	if err != nil {
		return name
	}
	return path
}

func sharedMessage(shared []nginx.Directive) string {
	return fmt.Sprintf("%s in %s is also used outside the http block — edit it by hand", shared[0].Name, shared[0].File)
}

func nginxTLSApply(outRun outputRunner, run cmdRunner, record Recorder) ([]byte, error) {
	report, err := assessNginxTLS(outRun)
	if err != nil {
		return nil, err
	}
	if len(report.Shared) > 0 {
		return nil, errors.New(sharedMessage(report.Shared))
	}
	return rewriteNginxFiles(tlsFiles(report), report.Rewrite, run, record)
}

// tlsFiles lists the files the report touches, each once. The report names
// each file by its resolved path.
func tlsFiles(report nginx.TLSReport) []string { //nolint:gocritic // report is read-only
	var paths []string
	for _, d := range report.Weak {
		paths = append(paths, d.File)
	}
	if len(report.Missing) > 0 {
		paths = append(paths, report.HTTP.File)
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// reloadNginx reloads a running nginx and leaves a stopped one stopped.
func reloadNginx(run cmdRunner) error {
	return run("systemctl", "try-reload-or-restart", "nginx")
}
