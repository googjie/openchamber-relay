package main

import (
	"archive/zip"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	p12 "software.sslmate.com/src/go-pkcs12"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) string {
	dir, _, _, _, _, _ := testCertificates(t)
	if err := os.Mkdir(dir+"/issuer", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+"/ca.key", dir+"/issuer/ca.key"); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}
func TestManagement(t *testing.T) {
	dir := fixture(t)
	path := dir + "/devices.json"
	db := must(readDB(path))
	if len(db.Devices) != 2 {
		t.Fatal("migration")
	}
	before := saved(dir + "/server.crt")
	if err := bootstrap(dir); err != nil || !bytes.Equal(before, saved(dir+"/server.crt")) {
		t.Fatal("reinstall changed certificates")
	}
	pass := "test-only-long-test-password"
	s := settings{Host: "relay.test", Local: 9443, Port: 443, Days: 30, Limit: 48}
	snapshot := must(backup(dir, db, s, pass))
	if _, err := openBackup(dir, snapshot, pass+"!"); err == nil {
		t.Fatal("accepted wrong password")
	}
	ar := must(openBackup(dir, snapshot, pass))
	if ar.Config != s || len(ar.DB.Devices) != 2 {
		t.Fatal("backup")
	}
	var id string
	for _, format := range []string{"pem", "p12"} {
		raw, fpr, err := enroll(dir, db, enrollment{Name: "Test", Days: 2, Format: format, Password: pass, Replace: id}, s.Host, s.Port)
		if err != nil {
			t.Fatal(err)
		}
		if db.Revoked[id] {
			t.Fatal("old credential revoked prematurely")
		}
		id = fpr
		files := map[string][]byte{}
		for _, f := range must(zip.NewReader(bytes.NewReader(raw), int64(len(raw)))).File {
			r := must(f.Open())
			files[f.Name] = must(io.ReadAll(r))
			r.Close()
		}
		if format == "p12" {
			_, cert, err := p12.Decode(files["phone.p12"], pass)
			if err != nil || fingerprint(cert) != id {
				t.Fatal("wrong p12", err)
			}
			var profile struct {
				CA, Phone []byte
				Host      string
				Port      int
			}
			if json.Unmarshal(files["relay.json"], &profile) != nil || profile.Host != s.Host || profile.Port != s.Port || !bytes.Equal(cert.Raw, profile.Phone) || cert.CheckSignatureFrom(must(x509.ParseCertificate(profile.CA))) != nil {
				t.Fatal("wrong profile")
			}
		} else {
			pair := must(tls.X509KeyPair(files["host.crt"], files["host.key"]))
			if fingerprint(must(x509.ParseCertificate(pair.Certificate[0]))) != id || string(files["relay.url"]) != "wss://relay.test:443/ws\n" {
				t.Fatal("invalid WSL files")
			}
		}
		stored := string(saved(path))
		if strings.Contains(stored, "PRIVATE KEY") || strings.Contains(stored, pass) {
			t.Fatal("persisted key or password")
		}
	}
	cfg, b, err := config(dir)
	if err != nil {
		t.Fatal(err)
	}
	b.registry = path
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{must(x509.ParseCertificate(db.Devices[id].DER))}}
	if cfg.VerifyConnection(state) != nil {
		t.Fatal("new device denied")
	}
	db.Revoked[id] = true
	if err := db.save(path); err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyConnection(state) == nil {
		t.Fatal("revoked")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if cfg.VerifyConnection(state) == nil {
		t.Fatal("missing revocation database")
	}
	if err := renewServer(dir, "new.example.org"); err != nil {
		t.Fatal(err)
	}
	c := must(certificate(filepath.Join(dir, "server.crt")))
	if c.VerifyHostname("new.example.org") != nil || time.Until(c.NotAfter) < 360*24*time.Hour {
		t.Fatal("renewal")
	}
	if _, _, err := config(dir); err != nil {
		t.Fatal(err)
	}
}
func TestSafeFirewall(t *testing.T) {
	s := settings{Host: "relay.example.org", Port: 443, Local: 9443, Limit: 48, Days: 30, Lan: true}
	for _, v := range []string{"", "0.0.0.0", "192.168.1.1", "10.0.0.1", "203.0.113.10/0", "203.0.113.10\n"} {
		s.Address = v
		if s.valid() {
			t.Fatalf("accepted %q", v)
		}
	}
	s.Address = "203.0.113.10"
	if !s.valid() {
		t.Fatal("rejected public IPv4")
	}
	for _, v := range []string{"a..com", "x\ny", "relay:123", "*.org", "127.300.0.1", "x'"} {
		s.Host = v
		if s.valid() {
			t.Fatalf("accepted %q", v)
		}
	}
}
