package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// Management snapshots never export signing keys. Recovery requires the
// original CA. Restore merges revocations to prevent silent reactivation.
type archive struct {
	CA     string
	Config settings
	DB     database
}

func vault(pass string, salt []byte) (cipher.AEAD, error) {
	if len(pass) < 16 || len(pass) > 128 {
		return nil, errors.New("use a password of 16–128 characters")
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, 600000, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

const header = "oc-relay-settings-v1"

func backup(dir string, db database, cfg settings, pass string) (string, error) {
	ca, err := certificate(dir + "/ca.crt")
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(archive{fingerprint(ca), cfg, db})
	if err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err = rand.Read(salt); err != nil {
		return "", err
	}
	a, err := vault(pass, salt)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(a.Seal(salt, nil, data, []byte(header))), nil
}
func openBackup(dir, encoded, pass string) (archive, error) {
	var out archive
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(b) < 44 {
		return out, errors.New("invalid backup")
	}
	a, err := vault(pass, b[:16])
	if err != nil {
		return out, err
	}
	raw, err := a.Open(nil, nil, b[16:], []byte(header))
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	ca, err := certificate(dir + "/ca.crt")
	if err != nil {
		return out, err
	}
	if out.CA != fingerprint(ca) || out.DB.Devices == nil || out.DB.Revoked == nil || !out.Config.valid() {
		return out, errors.New("invalid settings or different CA")
	}
	for id, d := range out.DB.Devices {
		c, err := x509.ParseCertificate(d.DER)
		if err != nil || id != fingerprint(c) || c.CheckSignatureFrom(ca) != nil || !validLabel.MatchString(d.Label) {
			return out, errors.New("invalid device")
		}
	}
	for k, v := range out.DB.Revoked {
		if !validID.MatchString(k) || !v {
			return out, errors.New("invalid revocation")
		}
	}
	return out, nil
}
