// Package sshd reads the config sshd actually uses. The fixes and the drift
// checks both read it here, so that they answer the same question the same way.
package sshd

import (
	"context"
	"errors"
	"fmt"
	"net"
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
