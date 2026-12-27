package main

import (
	"crypto/rand"

	"io"
	"log"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	ws "github.com/gorilla/websocket"
)

const (
	maxClients   = 8
	waitForHost  = 20 * time.Second
	writeTimeout = 10 * time.Second
)

type broker struct {
	*monitor
	registry string
	mu       sync.Mutex
	rooms    map[string]*room
}
type room struct {
	serverID string
	control  *ws.Conn
	events   chan event
	clients  map[string]*session
}
type event struct {
	Type string `json:"type"`
	ID   string `json:"connectionId,omitempty"`
}
type session struct {
	client, data *ws.Conn
	ready        chan struct{}
}

// The control writer owns all application writes. Never wait on a peer
// while holding the room lock. On overflow, reconnect to resynchronize.
func (r *room) notify(e event) {
	select {
	case r.events <- e:
	default:
		r.control.Close()
	}
}

var upgrade = ws.Upgrader{HandshakeTimeout: 5 * time.Second, CheckOrigin: func(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	return len(origins) == 0 || (len(origins) == 1 && origins[0] == "https://localhost")
}}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/ws" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.NotFound(w, r)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	for _, values := range q {
		if len(values) != 1 {
			http.Error(w, "duplicate field", 400)
			return
		}
	}
	role, id, cid := q.Get("role"), q.Get("serverId"), q.Get("connectionId")
	sid, decodeErr := b64.DecodeString(id)
	if err != nil || decodeErr != nil || len(sid) != 32 || len(id) != 43 || q.Get("v") != "1" || (role == "host-data") != (cid != "") {
		http.Error(w, "invalid parameters", 400)
		return
	}
	cert := r.TLS.PeerCertificates[0]
	allowed := role == "client"
	if role == "host-control" || role == "host-data" {
		allowed = signed(q, time.Now())
	}
	if !allowed {
		b.reject("Invalid role or host signature")
		http.Error(w, "forbidden", 403)
		return
	}
	c, err := upgrade.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()
	defer b.track(c, r, role, id)()
	if b.authorize(cert) != nil {
		return
	}
	expiry := time.AfterFunc(time.Until(cert.NotAfter), func() { c.Close() })
	defer expiry.Stop()
	c.SetReadLimit(70 * 1024)
	refresh := func(string) error { return c.SetReadDeadline(time.Now().Add(80 * time.Second)) }
	c.SetPongHandler(refresh)
	refresh("")
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if c.WriteControl(ws.PingMessage, nil, time.Now().Add(writeTimeout)) != nil {
					c.Close()
					return
				}
			}
		}
	}()
	if role == "host-control" {
		b.control(id, c)
		return
	}
	b.connect(id, cid, c)
}

func closeWith(c *ws.Conn, code int, reason string) {
	c.WriteControl(ws.CloseMessage, ws.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	c.Close()
}

func (r *room) stop() {
	for _, s := range r.clients {
		s.client.Close()
		if s.data != nil {
			s.data.Close()
		}
	}
	close(r.events)
}

func (b *broker) control(id string, c *ws.Conn) {
	r := &room{id, c, make(chan event, 32), make(map[string]*session)}
	b.mu.Lock()
	old := b.rooms[id]
	b.rooms[id] = r
	if old != nil {
		old.stop()
	}
	b.mu.Unlock()
	if old != nil {
		closeWith(old.control, 4001, "Control replaced")
	}
	log.Print("Host connected")
	go func() {
		defer c.Close()
		c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if c.WriteMessage(ws.TextMessage, []byte(`{"type":"sync","connectionIds":[]}`)) != nil {
			return
		}
		for e := range r.events {
			c.SetWriteDeadline(time.Now().Add(writeTimeout))
			if c.WriteJSON(e) != nil {
				return
			}
		}
	}()
	c.SetReadLimit(4096)
	for {
		if _, _, err := c.ReadMessage(); err != nil {
			break
		}
	}
	b.mu.Lock()
	if b.rooms[id] == r {
		delete(b.rooms, id)
		r.stop()
		log.Print("Host disconnected")
	}
	b.mu.Unlock()
}

func (b *broker) connect(id, cid string, c *ws.Conn) {
	b.mu.Lock()
	r := b.rooms[id]
	if r == nil || r.serverID != id {
		b.mu.Unlock()
		closeWith(c, 4008, "Host unavailable")
		return
	}
	if cid != "" {
		s := r.clients[cid]
		if s == nil || s.data != nil {
			b.mu.Unlock()
			closeWith(c, 1008, "Unknown connection")
			return
		}
		s.data = c
		close(s.ready)
		b.mu.Unlock()
		copyMessages(s.client, c, &b.toClient)
		s.client.Close()
		return
	}
	if len(r.clients) >= maxClients {
		b.mu.Unlock()
		closeWith(c, 4029, "Too many connections")
		return
	}
	cid = rand.Text()
	s := &session{client: c, ready: make(chan struct{})}
	r.clients[cid] = s
	r.notify(event{"connected", cid})
	b.mu.Unlock()

	// Leave the initial hello in the TCP buffer until host-data arrives.
	select {
	case <-s.ready:
		copyMessages(s.data, c, &b.toHost)
	case <-time.After(waitForHost):
		closeWith(c, 4008, "Data connection timeout")
	}
	b.mu.Lock()
	delete(r.clients, cid)
	if b.rooms[id] == r {
		r.notify(event{"disconnected", cid})
	}
	if s.data != nil {
		s.data.Close()
	}
	b.mu.Unlock()
}

func copyMessages(dst, src *ws.Conn, counter *atomic.Int64) {
	for {
		kind, in, err := src.NextReader()
		if err != nil {
			if e, ok := err.(*ws.CloseError); ok && (e.Code == 1008 || e.Code == 1011 || e.Code == 1000) {
				closeWith(dst, e.Code, "Peer closed")
			}
			return
		}
		dst.SetWriteDeadline(time.Now().Add(writeTimeout))
		out, err := dst.NextWriter(kind)
		if err != nil {
			return
		}
		n, err := io.Copy(out, in)
		counter.Add(n)
		if err != nil {
			return
		}
		if out.Close() != nil {
			return
		}
	}
}
