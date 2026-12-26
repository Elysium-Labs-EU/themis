// Package tlscert checks that a server's certificate files are good for a
// host name.
package tlscert

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Check reports why any of the PEM files is not good for name at now: it
// cannot be read, does not cover the name, has expired or does not chain to a
// trusted root. A file holds the certificate first and its intermediates
// after it. A nil roots means the system's roots.
func Check(files []string, name string, now time.Time, roots *x509.CertPool) error {
	for _, file := range files {
		if err := checkFile(file, name, now, roots); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

func checkFile(file, name string, now time.Time, roots *x509.CertPool) error {
	if strings.ContainsAny(file, "$") || strings.HasPrefix(file, "data:") || strings.HasPrefix(file, "engine:") {
		return errors.New("not a certificate file themis can check")
	}
	data, err := os.ReadFile(file) //nolint:gosec // the path comes from the nginx config, which root controls
	if err != nil {
		return fmt.Errorf("reading certificate: %w", err)
	}
	leaf, intermediates, err := parse(data)
	if err != nil {
		return err
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: intermediates, CurrentTime: now})
	if err != nil {
		return fmt.Errorf("verifying certificate: %w", err)
	}
	return nil
}

// parse splits PEM data into the first certificate and the others. Pure.
func parse(data []byte) (*x509.Certificate, *x509.CertPool, error) {
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing certificate: %w", err)
		}
		if leaf == nil {
			leaf = cert
			continue
		}
		intermediates.AddCert(cert)
	}
	if leaf == nil {
		return nil, nil, errors.New("no certificate in the file")
	}
	return leaf, intermediates, nil
}
