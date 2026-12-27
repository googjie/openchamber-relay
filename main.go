package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"

	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func certificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PEM certificate in " + path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func config(dir string) (*tls.Config, *broker, error) {
	file := func(name string) string { return filepath.Join(dir, name) }
	pair, err := tls.LoadX509KeyPair(file("server.crt"), file("server.key"))
	if err != nil {
		return nil, nil, err
	}
	ca, err := certificate(file("ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	if !ca.IsCA {
		return nil, nil, errors.New("invalid CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	b := &broker{rooms: make(map[string]*room), monitor: newMonitor()}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(s tls.ConnectionState) error {
			leaf := s.PeerCertificates[0]
			if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.CheckSignatureFrom(ca) != nil {
				return errors.New("invalid client certificate")
			}
			return b.authorize(leaf)
		},
	}
	return cfg, b, nil
}

// Include TLS handshakes and hijacked WebSockets in the same connection budget.
type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type countedConn struct {
	net.Conn
	once  sync.Once
	slots chan struct{}
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}
func (l limitedListener) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &countedConn{Conn: c, slots: l.slots}, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		admin(os.Args[2:])
		return
	}
	limit := flag.Int("limit", 48, "TCP connection budget")
	managed := flag.Bool("managed", false, "require device registry and publish local statistics")
	addr := flag.String("listen", ":9443", "TLS address")
	dir := flag.String("dir", "/etc/oc-relay", "certificate directory")
	flag.Parse()
	cfg, b, err := config(*dir)
	if err != nil {
		log.Fatal(err)
	}
	if *limit < 4 || *limit > 256 {
		log.Fatal("invalid limit")
	}
	if *managed {
		b.registry = filepath.Join(*dir, "devices.json")
		if _, err := readDB(b.registry); err != nil {
			log.Fatal(err)
		}
		b.serveStats()
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{TLSConfig: cfg, Handler: b, ReadHeaderTimeout: 8 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(b.monitor, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	log.Printf("OpenChamber relay listening on %s (mTLS)", ln.Addr())
	log.Fatal(srv.Serve(tls.NewListener(limitedListener{ln, make(chan struct{}, *limit)}, cfg)))
}
