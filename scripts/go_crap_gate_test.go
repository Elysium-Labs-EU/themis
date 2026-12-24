package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// gateEnv is the environment without GIT_* variables. A test run from a git
// hook inherits GIT_DIR and GIT_INDEX_FILE, which would point the fixture's
// git commands at the real repository.
func gateEnv() []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GIT_")
	})
	return append(env,
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GO_CRAP_BASE=HEAD~1",
	)
}

func runIn(t *testing.T, dir, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = gateEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestGoCrapGateScoresSubpackages(t *testing.T) {
	if _, err := exec.LookPath("go-crap"); err != nil {
		t.Skip("go-crap not installed")
	}
	script, err := filepath.Abs("go-crap-gate.sh")
	if err != nil {
		t.Fatalf("resolving script: %v", err)
	}

	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, gitErr := runIn(t, dir, "git", args...); gitErr != nil {
			t.Fatalf("git %v: %v\n%s", args, gitErr, out)
		}
	}
	commit := func(message string) {
		git("add", "-A")
		git("commit", "-q", "-m", message)
	}

	git("init", "-q")
	writeGolangciFixture(t, dir, "go.mod", "module fixture\n\ngo 1.24\n")
	writeGolangciFixture(t, dir, "main.go", "package main\n\nfunc main() {}\n")
	commit("base")

	// An untested function with seven branches scores far above 30.
	writeGolangciFixture(t, dir, "internal/risky/risky.go", `package risky

func Risky(n int) int {
	if n == 1 {
		return 1
	}
	if n == 2 {
		return 2
	}
	if n == 3 {
		return 3
	}
	if n == 4 {
		return 4
	}
	if n == 5 {
		return 5
	}
	if n == 6 {
		return 6
	}
	if n == 7 {
		return 7
	}
	return 0
}
`)
	commit("add risky function")

	out, err := runIn(t, dir, "bash", script)
	if err == nil {
		t.Fatalf("expected the gate to fail on an untested complex function\noutput:\n%s", out)
	}
	if want := "Risky  (internal/risky/risky.go"; !strings.Contains(out, want) {
		t.Errorf("expected output to name the function (%q), got:\n%s", want, out)
	}
}
