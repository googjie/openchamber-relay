package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func testCertificates(t *testing.T) (string, tls.Certificate, tls.Certificate, tls.Certificate, tls.Certificate, tls.Certificate) {
	dir := t.TempDir()
	var ca *x509.Certificate
	var signer *ecdsa.PrivateKey
	makeCert := func(name string, usage x509.ExtKeyUsage, until time.Time) tls.Certificate {
		key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(len(name) + 1)), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: until, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: []string{"relay.test"}}
		if name == "ca" {
			cert.NotAfter = time.Now().AddDate(5, 0, 0)
			cert.IsCA = true
			cert.KeyUsage = x509.KeyUsageCertSign
			cert.ExtKeyUsage = nil
			ca, signer = cert, key
		}
		der := must(x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, signer))
		write := func(ext, kind string, data []byte) {
			if err := os.WriteFile(filepath.Join(dir, name+ext), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
				t.Fatal(err)
			}
		}
		write(".crt", "CERTIFICATE", der)
		write(".key", "EC PRIVATE KEY", must(x509.MarshalECPrivateKey(key)))
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	future := time.Now().Add(time.Hour)
	makeCert("ca", 0, future)
	makeCert("server", x509.ExtKeyUsageServerAuth, future)
	host := makeCert("host", x509.ExtKeyUsageClientAuth, future)
	phone := makeCert("phone", x509.ExtKeyUsageClientAuth, future)
	unlisted := makeCert("other", x509.ExtKeyUsageClientAuth, future)
	expired := makeCert("expired", x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Minute))
	wrongUsage := makeCert("wrong", x509.ExtKeyUsageServerAuth, future)
	return dir, host, phone, unlisted, expired, wrongUsage
}

func TestHandshake(t *testing.T) {
	dir, host, phone, unlisted, expired, wrongUsage := testCertificates(t)
	cfg, _, err := config(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "expired.crt"), filepath.Join(dir, "phone.crt")); err != nil {
		t.Fatal(err)
	}
	expiredCfg, _, err := config(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "wrong.crt"), filepath.Join(dir, "phone.crt")); err != nil {
		t.Fatal(err)
	}
	wrongCfg, _, err := config(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cfg  *tls.Config
		auth tls.Certificate
		ok   bool
	}{
		{"host", cfg, host, true}, {"phone", cfg, phone, true}, {"missing", cfg, tls.Certificate{}, false},
		{"same CA, new device", cfg, unlisted, true}, {"expired", expiredCfg, expired, false}, {"server EKU", wrongCfg, wrongUsage, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			a.SetDeadline(time.Now().Add(2 * time.Second))
			b.SetDeadline(time.Now().Add(2 * time.Second))
			client := tls.Client(b, &tls.Config{RootCAs: cfg.ClientCAs, ServerName: "relay.test",
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tc.auth, nil }})
			go func() { client.Handshake(); client.Read(make([]byte, 1)) }()
			err := tls.Server(a, tc.cfg).Handshake()
			if (err == nil) != tc.ok {
				t.Fatalf("expected success=%v, got %v", tc.ok, err)
			}
		})
	}
}
