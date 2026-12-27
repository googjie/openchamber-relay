package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	p12 "software.sslmate.com/src/go-pkcs12"
)

type device struct {
	Label string
	DER   []byte
}
type database struct {
	Devices map[string]device
	Revoked map[string]bool
}

func fingerprint(c *x509.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(c.Raw)) }
func readDB(path string) (db database, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return db, err
	}
	if err = json.Unmarshal(data, &db); err == nil && (db.Devices == nil || db.Revoked == nil) {
		err = errors.New("invalid registry")
	}
	return
}

// The parent directory is root-owned. Each rename replaces a complete file,
// preserving the group used by the unprivileged listener.
func replace(path string, data []byte) error {
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if os.Getuid() == 0 {
		if err = f.Chown(0, int(info.Sys().(*syscall.Stat_t).Gid)); err != nil {
			return err
		}
	}
	if err = f.Chmod(0640); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func (db database) save(path string) error {
	data, err := json.Marshal(db)
	if err != nil {
		return err
	}
	return replace(path, data)
}
func loadIssuer(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	ca, err := certificate(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	keyfile := filepath.Join(dir, "issuer/ca.key")
	info, err := os.Stat(keyfile)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, nil, errors.New("issuer key permissions")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "ca.crt"), keyfile)
	if err != nil {
		return nil, nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().Before(ca.NotBefore) || time.Now().After(ca.NotAfter) {
		return nil, nil, errors.New("invalid or expired issuer")
	}
	return ca, key, nil
}

func issue(dir, label string, days int, server bool, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	ca, issuer, err := loadIssuer(dir)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: label}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(0, 0, days), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if days < 1 || days > 3650 || c.NotAfter.After(ca.NotAfter) {
		return nil, errors.New("validity exceeds CA lifetime")
	}
	if server {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if ip := net.ParseIP(label); ip != nil {
			c.IPAddresses = []net.IP{ip}
		} else {
			c.DNSNames = []string{label}
		}
	}
	raw, err := x509.CreateCertificate(rand.Reader, c, ca, &key.PublicKey, issuer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(raw)
}
func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
func renewServer(dir, host string) error {
	keypair, err := tls.LoadX509KeyPair(dir+"/server.crt", dir+"/server.key")
	if err != nil {
		return err
	}
	key, ok := keypair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("unsupported server key")
	}
	c, err := issue(dir, host, 365, true, key)
	if err != nil {
		return err
	}
	if err = c.VerifyHostname(host); err != nil {
		return err
	}
	return replace(dir+"/server.crt", pemCert(c))
}

var validLabel = regexp.MustCompile(`^[\pL\pN ._@()+-]{1,60}$`)
var validID = regexp.MustCompile("^[a-f0-9]{64}$")

type enrollment struct {
	Name, Format, Password, Replace string
	Days                            int
}

func enroll(dir string, db database, a enrollment, host string, port int) ([]byte, string, error) {
	a.Name = strings.TrimSpace(a.Name)
	if !validLabel.MatchString(a.Name) || len(db.Devices) >= 128 {
		return nil, "", errors.New("invalid name or inventory full")
	}
	if a.Replace != "" {
		if _, ok := db.Devices[a.Replace]; !ok || db.Revoked[a.Replace] {
			return nil, "", errors.New("unknown or revoked certificate")
		}
	}
	if a.Format != "pem" && a.Format != "p12" {
		return nil, "", errors.New("unsupported format")
	}
	if a.Format == "p12" && (len(a.Password) < 16 || len(a.Password) > 128 || strings.ContainsRune(a.Password, 0)) {
		return nil, "", errors.New("use a strong password of at least 16 characters")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	c, err := issue(dir, a.Name, a.Days, false, key)
	if err != nil {
		return nil, "", err
	}
	ca, err := certificate(dir + "/ca.crt")
	if err != nil {
		return nil, "", err
	}
	files := map[string][]byte{}
	if a.Format == "pem" {
		raw, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, "", err
		}
		files["host.key"] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})
		files["host.crt"] = pemCert(c)
		files["ca.crt"] = pemCert(ca)
		files["relay.url"] = []byte(fmt.Sprintf("wss://%s:%d/ws\n", host, port))
	} else {
		// Match the Android 11 importer. Use a random high-entropy password.
		files["phone.p12"], err = p12.LegacyDES.Encode(key, c, nil, a.Password)
		if err != nil {
			return nil, "", err
		}
		files["relay.json"], err = json.Marshal(map[string]any{"host": host, "port": port, "ca": ca.Raw, "phone": c.Raw})
		if err != nil {
			return nil, "", err
		}
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range files {
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		h.SetMode(0600)
		f, err := w.CreateHeader(h)
		if err != nil {
			return nil, "", err
		}
		if _, err = f.Write(data); err != nil {
			return nil, "", err
		}
	}
	if err = w.Close(); err != nil {
		return nil, "", err
	}
	id := fingerprint(c)
	db.Devices[id] = device{a.Name, c.Raw}
	// Retire the old identity separately after successful transfer.
	if err = db.save(dir + "/devices.json"); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), id, nil
}

func bootstrap(dir string) error {
	ca, _, err := loadIssuer(dir)
	if err != nil {
		return err
	}
	server, err := certificate(dir + "/server.crt")
	if err != nil {
		return err
	}
	if err = server.CheckSignatureFrom(ca); err != nil {
		return err
	}
	if _, _, err = config(dir); err != nil {
		return err
	}
	path := dir + "/devices.json"
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		_, err = readDB(path)
		return err
	}
	db := database{map[string]device{}, map[string]bool{}}
	for _, name := range []string{"host", "phone"} {
		c, err := certificate(dir + "/" + name + ".crt")
		if err != nil {
			return err
		}
		if err = c.CheckSignatureFrom(ca); err != nil {
			return err
		}
		db.Devices[fingerprint(c)] = device{c.Subject.CommonName, c.Raw}
	}
	if len(db.Devices) != 2 {
		return errors.New("expected two distinct devices")
	}
	return db.save(path)
}
