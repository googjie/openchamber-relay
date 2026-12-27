package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	ws "github.com/gorilla/websocket"
)

func TestRelay(t *testing.T) {
	dir, host, phone, _, _, _ := testCertificates(t)
	cfg, handler, err := config(dir)
	if err != nil {
		t.Fatal(err)
	}
	handler.registry = dir + "/devices.json"
	registry := database{Devices: map[string]device{}, Revoked: map[string]bool{}}
	if err := registry.save(handler.registry); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()

	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	point := must(key.PublicKey.Bytes())
	jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, b64.EncodeToString(point[1:33]), b64.EncodeToString(point[33:]))
	hash := sha256.Sum256([]byte(jwk))
	id := b64.EncodeToString(hash[:])
	query := func(role, cid string, now time.Time) url.Values {
		q := url.Values{"role": {role}, "v": {"1"}, "serverId": {id}}
		if cid != "" {
			q.Set("connectionId", cid)
		}
		if role != "client" {
			ts := strconv.FormatInt(now.UnixMilli(), 10)
			digest := sha256.Sum256([]byte(ts + "." + id + "." + role + "." + cid))
			r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			q.Set("ts", ts)
			q.Set("pk", b64.EncodeToString([]byte(jwk)))
			q.Set("sig", b64.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)))
		}
		return q
	}
	dial := func(cert tls.Certificate, q url.Values, status int) *ws.Conn {
		t.Helper()
		d := ws.Dialer{HandshakeTimeout: 3 * time.Second, TLSClientConfig: &tls.Config{ServerName: "relay.test", RootCAs: cfg.ClientCAs, Certificates: []tls.Certificate{cert}}}
		c, resp, err := d.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/ws?"+q.Encode(), nil)
		if resp == nil {
			t.Fatalf("no response: %v", err)
		}
		defer resp.Body.Close()
		if c != nil {
			t.Cleanup(func() { c.Close() })
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
		}
		if resp.StatusCode != status || (status == 101) != (err == nil) {
			t.Fatalf("expected %d, got %d (%v)", status, resp.StatusCode, err)
		}
		return c
	}
	now := time.Now()
	control := query("host-control", "", now)
	client := query("client", "", now)

	dial(host, query("host-control", "", now.Add(-2*time.Minute)), 403)
	bad := query("host-control", "", now)
	bad.Set("sig", "invalid")
	dial(host, bad, 403)
	ctrl := dial(phone, control, 101)
	defer ctrl.Close()
	readEvent := func(kind string) string {
		t.Helper()
		var e event
		if err := ctrl.ReadJSON(&e); err != nil {
			t.Fatal(err)
		}
		if e.Type != kind {
			t.Fatalf("expected %s, got %s", kind, e.Type)
		}
		return e.ID
	}
	readEvent("sync")
	// A second, independently signed host must leave the first room alive.
	originalKey, originalID, originalJWK := key, id, jwk
	key = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	point = must(key.PublicKey.Bytes())
	jwk = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, b64.EncodeToString(point[1:33]), b64.EncodeToString(point[33:]))
	hash = sha256.Sum256([]byte(jwk))
	id = b64.EncodeToString(hash[:])
	second := dial(host, query("host-control", "", now), 101)
	var sync event
	if err := second.ReadJSON(&sync); err != nil || sync.Type != "sync" {
		t.Fatal(err)
	}
	key, id, jwk = originalKey, originalID, originalJWK
	mobile := dial(host, client, 101)
	cid := readEvent("connected")
	if cid == "" {
		t.Fatal("missing connection ID")
	}
	data := dial(host, query("host-data", cid, now), 101)
	send := func(src, dst *ws.Conn, kind int, msg string) {
		t.Helper()
		if err := src.WriteMessage(kind, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		got, p, err := dst.ReadMessage()
		if err != nil || got != kind || string(p) != msg {
			t.Fatalf("relay mismatch: %d %q %v", got, p, err)
		}
	}
	send(mobile, data, ws.TextMessage, "hello")
	send(data, mobile, ws.BinaryMessage, "\x00\xff")
	registry.Revoked[fingerprint(must(x509.ParseCertificate(host.Certificate[0])))] = true
	if err := registry.save(handler.registry); err != nil {
		t.Fatal(err)
	}
	handler.enforce()
	if _, _, err := mobile.ReadMessage(); err == nil {
		t.Fatal("revoked client still connected")
	}
	if readEvent("disconnected") != cid {
		t.Fatal("unexpected disconnection")
	}
}
