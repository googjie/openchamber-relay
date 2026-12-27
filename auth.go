package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"strconv"
	"time"
)

var b64 = base64.RawURLEncoding.Strict()

// OpenChamber v1 uses the canonical public JWK as the server ID preimage
// and sends IEEE P1363 signatures (two 32-byte big-endian integers).
func signed(q url.Values, now time.Time) bool {
	ts := q.Get("ts")
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || ms < now.Add(-90*time.Second).UnixMilli() || ms > now.Add(90*time.Second).UnixMilli() {
		return false
	}
	raw, err := b64.DecodeString(q.Get("pk"))
	if err != nil || len(raw) > 256 {
		return false
	}
	var jwk struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if json.Unmarshal(raw, &jwk) != nil || jwk.Crv != "P-256" || jwk.Kty != "EC" {
		return false
	}
	canonical, _ := json.Marshal(jwk)
	id := sha256.Sum256(canonical)
	if b64.EncodeToString(id[:]) != q.Get("serverId") {
		return false
	}
	x, err := b64.DecodeString(jwk.X)
	if err != nil || len(x) != 32 {
		return false
	}
	y, err := b64.DecodeString(jwk.Y)
	if err != nil || len(y) != 32 {
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return false
	}
	sig, err := b64.DecodeString(q.Get("sig"))
	if err != nil || len(sig) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(ts + "." + q.Get("serverId") + "." + q.Get("role") + "." + q.Get("connectionId")))
	return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}
