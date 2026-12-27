package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	ws "github.com/gorilla/websocket"
)

const socketPath = "/var/run/oc-relay/status.sock"

type peer struct {
	ID, Name, IP, Role, Server string
	Since                      int64
}
type snapshot struct {
	Since, Memory, ToHost, ToClient, Rejected int64
	Events                                    []string
	Peers                                     []peer
}
type monitor struct {
	mu                         sync.Mutex
	start                      int64
	peers                      map[*ws.Conn]peer
	events                     []string
	toHost, toClient, rejected atomic.Int64
}

func newMonitor() *monitor { return &monitor{start: time.Now().Unix(), peers: map[*ws.Conn]peer{}} }
func (m *monitor) event(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) >= 80 {
		m.events = m.events[1:]
	}
	m.events = append(m.events, time.Now().UTC().Format(time.RFC3339)+" "+s)
}
func (m *monitor) reject(s string) { m.rejected.Add(1); m.event("WARN " + s) }

// Never record URLs or details supplied by an unauthenticated peer.
func (m *monitor) Write(p []byte) (int, error) {
	m.reject("TLS or HTTP connection failed")
	return len(p), nil
}
func (m *monitor) track(c *ws.Conn, r *http.Request, role, server string) func() {
	cert := r.TLS.PeerCertificates[0]
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	p := peer{fingerprint(cert), cert.Subject.CommonName, ip, role, server, time.Now().Unix()}
	m.mu.Lock()
	m.peers[c] = p
	m.mu.Unlock()
	label := role + " " + p.ID[:12] + " " + ip
	m.event("INFO + " + label)
	return func() { m.mu.Lock(); delete(m.peers, c); m.mu.Unlock(); m.event("INFO - " + label) }
}
func (m *monitor) stats() snapshot {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	m.mu.Lock()
	defer m.mu.Unlock()
	s := snapshot{Since: m.start, Memory: int64(mem.Alloc), ToHost: m.toHost.Load(), ToClient: m.toClient.Load(), Rejected: m.rejected.Load(), Events: append([]string{}, m.events...), Peers: []peer{}}
	for _, p := range m.peers {
		s.Peers = append(s.Peers, p)
	}
	return s
}
func (b *broker) authorize(c *x509.Certificate) error {
	if b.registry == "" {
		return nil
	}
	db, err := readDB(b.registry)
	if err != nil || db.Revoked[fingerprint(c)] {
		return errors.New("revoked or missing registry")
	}
	return nil
}
func (b *broker) enforce() {
	db, err := readDB(b.registry)
	m := b.monitor
	m.mu.Lock()
	var drop []*ws.Conn
	for c, p := range m.peers {
		if err != nil || db.Revoked[p.ID] {
			drop = append(drop, c)
		}
	}
	m.mu.Unlock()
	for _, c := range drop {
		c.Close()
	}
}
func (b *broker) serveStats() {
	os.Remove(socketPath)
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatal(err)
	}
	if err = os.Chmod(socketPath, 0600); err != nil {
		log.Fatal(err)
	}
	b.event("INFO Relay started")
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.SetWriteDeadline(time.Now().Add(time.Second))
			json.NewEncoder(c).Encode(b.stats())
			c.Close()
		}
	}()
	go func() {
		for range time.Tick(2 * time.Second) {
			b.enforce()
		}
	}()
}
