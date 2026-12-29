// Package sshd reads the config sshd actually uses. The fixes and the drift
// checks both read it here, so that they answer the same question the same way.
package sshd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
)

// EffectiveConfig returns the output of `sshd -T`: the config sshd uses after
// it has resolved every Include, with one lowercase "keyword value" per line.
// Of the Match blocks only `Match all` is applied. Needs root. The error wraps
// binpath.ErrNotFound when sshd is not installed.
func EffectiveConfig(ctx context.Context) (string, error) {
	out, err := binpath.Output(ctx, "sshd", "-T")
	if err != nil {
		return "", fmt.Errorf("running sshd -T: %w", err)
	}
	return string(out), nil
}

// EffectiveConfigFor returns the config sshd uses for user, in the form
// EffectiveConfig gives. Match User and Match Group blocks are applied. A block
// that depends on the address of the client is applied as for an unknown one.
// An empty configPath means sshd's own default. Needs root.
func EffectiveConfigFor(ctx context.Context, configPath, user string) (string, error) {
	out, err := binpath.Output(ctx, "sshd", userArgs(configPath, user)...)
	if err != nil {
		return "", fmt.Errorf("running sshd -T for %s: %w", user, err)
	}
	return string(out), nil
}

// userArgs returns the arguments that make sshd print its config for user. The
// address is reserved for documentation (RFC 5737): with a loopback address an
// exception for the host itself would count for everyone. Pure — no I/O.
func userArgs(configPath, user string) []string {
	args := []string{"-T", "-C", "user=" + user + ",host=192.0.2.1,addr=192.0.2.1"}
	if configPath != "" {
		args = append(args, "-f", configPath)
	}
	return args
}

// Value returns the value of keyword in effective, the output of `sshd -T`, or
// found=false when it is not listed. Pure — no I/O.
func Value(effective, keyword string) (value string, found bool) {
	for line := range strings.SplitSeq(effective, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && strings.EqualFold(k, keyword) {
			return v, true
		}
	}
	return "", false
}

// ListenPorts returns every port in effective, the output of `sshd -T`, that
// sshd listens on. It reads the listenaddress lines, because a ListenAddress
// with its own port overrides the port lines. Pure — no I/O.
func ListenPorts(effective string) ([]string, error) {
	var ports []string
	for line := range strings.SplitSeq(effective, "\n") {
		fields := strings.Fields(line) // may end in "rdomain <name>"
		if len(fields) < 2 || !strings.EqualFold(fields[0], "listenaddress") {
			continue
		}
		_, port, err := net.SplitHostPort(fields[1])
		if err != nil {
			return nil, fmt.Errorf("reading the sshd listen address: %w", err)
		}
		if !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("`sshd -T` does not list a listenaddress")
	}
	return ports, nil
}

// KeyLogin returns an error, naming the setting to check, unless sshd lets a
// user log in with a key alone. effective is the output of `sshd -T`.
// Pure — no I/O.
func KeyLogin(effective string) error {
	pubkey, found := Value(effective, "PubkeyAuthentication")
	if !found {
		return errors.New("`sshd -T` does not list PubkeyAuthentication")
	}
	if !strings.EqualFold(pubkey, "yes") {
		return fmt.Errorf("sshd accepts no keys, PubkeyAuthentication is %q", pubkey)
	}
	methods, found := Value(effective, "AuthenticationMethods")
	if !found {
		return errors.New("`sshd -T` does not list AuthenticationMethods")
	}
	// Each field is one way in, a comma-separated list of methods that must
	// all succeed.
	for way := range strings.FieldsSeq(methods) {
		if way == "any" || way == "publickey" {
			return nil
		}
	}
	return fmt.Errorf("a key alone is not enough to log in, AuthenticationMethods is %q", methods)
}

// AuthorizedKeysPaths returns the files in which sshd looks for the keys of
// user, whose home directory is home. effective is the output of `sshd -T`.
// It returns an error if it cannot tell one of the files, or if a file is the
// same for every user: its keys do not show who can log in. Pure — no I/O.
func AuthorizedKeysPaths(effective, user, home string) ([]string, error) {
	value, found := Value(effective, "AuthorizedKeysFile")
	if !found { // newer versions of sshd leave out "none"
		return nil, errors.New("`sshd -T` does not list AuthorizedKeysFile, so sshd may read no key files")
	}
	var paths []string
	for pattern := range strings.FieldsSeq(value) {
		if pattern == "none" {
			return nil, errors.New("sshd reads no key files, AuthorizedKeysFile is none")
		}
		path, perUser, err := expandKeysPattern(pattern, user, home)
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(path) {
			path, perUser = filepath.Join(home, path), true
		}
		if !perUser {
			return nil, fmt.Errorf("AuthorizedKeysFile has %s for every user, so its keys do not show who can log in", pattern)
		}
		paths = append(paths, path)
	}
	return paths, nil
}

// expandKeysPattern fills in the tokens of one AuthorizedKeysFile pattern.
// perUser reports whether one of them depends on the user. Pure — no I/O.
func expandKeysPattern(pattern, user, home string) (path string, perUser bool, err error) {
	var b strings.Builder
	for rest := pattern; rest != ""; {
		before, after, isToken := strings.Cut(rest, "%")
		b.WriteString(before)
		if !isToken {
			break
		}
		switch {
		case strings.HasPrefix(after, "%"):
			b.WriteString("%")
		case strings.HasPrefix(after, "u"):
			b.WriteString(user)
			perUser = true
		case strings.HasPrefix(after, "h"):
			b.WriteString(home)
			perUser = true
		default:
			return "", false, fmt.Errorf("cannot tell which file AuthorizedKeysFile %s is, only %%h, %%u and %%%% are supported", pattern)
		}
		rest = after[1:]
	}
	return b.String(), perUser, nil
}
