package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var now = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// writeCert writes a self-signed certificate for a.com that expires at end.
func writeCert(t *testing.T, end time.Time) (string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.com"}, DNSNames: []string{"a.com"},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: end,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	file := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, roots
}

func TestCheck(t *testing.T) {
	good, roots := writeCert(t, now.Add(time.Hour))
	expired, expiredRoots := writeCert(t, now.Add(-time.Hour))
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Check([]string{good}, "a.com", now, roots); err != nil {
		t.Errorf("good certificate: %v", err)
	}
	tests := map[string]struct {
		roots *x509.CertPool
		name  string
		files []string
	}{
		"wrong name":      {roots, "b.com", []string{good}},
		"expired":         {expiredRoots, "a.com", []string{expired}},
		"untrusted":       {x509.NewCertPool(), "a.com", []string{good}},
		"one of two bad":  {roots, "a.com", []string{good, expired}},
		"variable path":   {roots, "a.com", []string{"/c/$ssl_server_name.pem"}},
		"inline data":     {roots, "a.com", []string{"data:abc"}},
		"missing file":    {roots, "a.com", []string{good + ".none"}},
		"no certificates": {roots, "a.com", []string{empty}},
	}
	for label, tt := range tests {
		if err := Check(tt.files, tt.name, now, tt.roots); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}
