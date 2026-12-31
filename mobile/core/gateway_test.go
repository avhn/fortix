package core

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avhn/fortix/internal/native"
	"github.com/avhn/fortix/internal/ppp"
	"github.com/avhn/fortix/internal/profile"
)

// fakeGateway is an in-process TLS gateway with a PPP peer that echoes IPv4 packets.
type fakeGateway struct {
	server *httptest.Server
	mu     sync.Mutex
	logins int
	logout int
	login  func(w http.ResponseWriter, r *http.Request, attempt int)
	conns  map[net.Conn]bool
	pin    string
	split  string
	// respond produces the peer's answer to one tunneled packet, or nil.
	respond func(packet []byte) []byte
}

// newGateway starts a gateway that accepts every password unless login is replaced.
func newGateway(t *testing.T) *fakeGateway {
	t.Helper()
	return newGatewayOn(t, nil)
}

// newGatewayOn is newGateway on an existing listener, or a random loopback port for nil.
func newGatewayOn(t *testing.T, listener net.Listener) *fakeGateway {
	t.Helper()
	g := &fakeGateway{conns: map[net.Conn]bool{}, split: `<addr ip="10.20.0.0" mask="255.255.0.0"/>`}
	g.login = func(w http.ResponseWriter, _ *http.Request, _ int) { acceptLogin(w) }
	g.server = httptest.NewUnstartedServer(http.HandlerFunc(g.serve))
	if listener != nil {
		_ = g.server.Listener.Close()
		g.server.Listener = listener
	}
	g.respond = func(packet []byte) []byte { return packet }
	g.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	g.server.StartTLS()
	digest := sha256.Sum256(g.server.Certificate().Raw)
	g.pin = hex.EncodeToString(digest[:])
	t.Cleanup(func() { g.drop(); g.server.Close() })
	return g
}

// acceptLogin grants a session cookie.
func acceptLogin(w http.ResponseWriter) {
	w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
	_, _ = io.WriteString(w, "ret=1")
}

// serve implements the endpoints native uses.
func (g *fakeGateway) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/remote/logincheck":
		g.mu.Lock()
		g.logins++
		attempt, login := g.logins, g.login
		g.mu.Unlock()
		login(w, r, attempt)
	case "/remote/fortisslvpn_xml":
		_, _ = io.WriteString(w, `<sslvpn><assigned-addr ipv4="10.8.0.2"/><split-tunnel-info>`+g.split+`</split-tunnel-info></sslvpn>`)
	case "/remote/sslvpn-tunnel":
		conn, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		g.mu.Lock()
		g.conns[conn] = true
		g.mu.Unlock()
		servePPP(conn, buffer, g.respond)
		g.mu.Lock()
		delete(g.conns, conn)
		g.mu.Unlock()
	case "/remote/logout":
		g.mu.Lock()
		g.logout++
		g.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	case "/demo/drop":
		g.drop()
	default:
		_, _ = io.WriteString(w, "ok")
	}
}

// drop closes live tunnels without any PPP goodbye, like a gateway-side EOF.
func (g *fakeGateway) drop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for conn := range g.conns {
		_ = conn.Close()
	}
}

// counts returns the logins and logouts seen so far.
func (g *fakeGateway) counts() (int, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.logins, g.logout
}

// control encodes one PPP control packet.
func control(protocol uint16, code, id byte, data []byte) []byte {
	packet := binary.BigEndian.AppendUint16(nil, protocol)
	packet = append(packet, code, id)
	packet = binary.BigEndian.AppendUint16(packet, uint16(4+len(data)))
	return append(packet, data...)
}

// servePPP negotiates 10.8.0.2 with DNS 10.8.0.53 and 10.8.0.54 and answers IPv4 packets
// through respond.
func servePPP(conn net.Conn, reader io.Reader, respond func([]byte) []byte) {
	defer func() { _ = conn.Close() }()
	offered := map[uint16]bool{}
	for {
		packet, err := native.ReadFrame(reader)
		if err != nil || len(packet) < 2 {
			return
		}
		protocol := binary.BigEndian.Uint16(packet)
		if protocol == ppp.ProtocolIPv4 {
			if reply := respond(packet[2:]); reply != nil {
				if native.WriteFrame(conn, append([]byte{packet[0], packet[1]}, reply...)) != nil {
					return
				}
			}
			continue
		}
		message, err := ppp.DecodeControl(packet[2:])
		if err != nil {
			return
		}
		var replies [][]byte
		switch message.Code {
		case ppp.ConfigureRequest:
			data := append([]byte(nil), message.Data...)
			if protocol == ppp.ProtocolIPCP {
				wanted := map[byte][]byte{3: {10, 8, 0, 2}, 129: {10, 8, 0, 53}, 131: {10, 8, 0, 54}}
				for i := 0; i+6 <= len(data); i += int(data[i+1]) {
					copy(data[i+2:i+6], wanted[data[i]])
				}
			}
			code := ppp.ConfigureAck
			if string(data) != string(message.Data) {
				code = ppp.ConfigureNak
			}
			replies = append(replies, control(protocol, code, message.ID, data))
			if !offered[protocol] {
				offered[protocol] = true
				offer := []byte{1, 4, 5, 74, 5, 6, 0, 0, 0, 42}
				if protocol == ppp.ProtocolIPCP {
					offer = []byte{3, 6, 10, 8, 0, 1}
				}
				replies = append(replies, control(protocol, ppp.ConfigureRequest, 71, offer))
			}
		case ppp.EchoRequest:
			// A peer answers with its own magic number, the one offered above.
			replies = append(replies, control(protocol, ppp.EchoReply, message.ID, []byte{0, 0, 0, 42}))
		case ppp.TerminateRequest:
			_ = native.WriteFrame(conn, control(protocol, ppp.TerminateAck, message.ID, message.Data))
			return
		}
		for _, reply := range replies {
			if native.WriteFrame(conn, reply) != nil {
				return
			}
		}
	}
}

// fakeTUN is a packet device whose Close unblocks reads.
type fakeTUN struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

// newFakeTUN returns an open device.
func newFakeTUN() *fakeTUN {
	return &fakeTUN{in: make(chan []byte, 16), out: make(chan []byte, 16), closed: make(chan struct{})}
}

// Read returns one packet sent by the OS.
func (d *fakeTUN) Read(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case packet := <-d.in:
		return copy(p, packet), nil
	}
}

// Write records one packet delivered to the OS.
func (d *fakeTUN) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case d.out <- append([]byte(nil), p...):
		return len(p), nil
	}
}

// Close releases the device.
func (d *fakeTUN) Close() error { d.once.Do(func() { close(d.closed) }); return nil }

// fakeHost records host callbacks and answers password challenges when password is set.
type fakeHost struct {
	t         *testing.T
	events    chan status
	mu        sync.Mutex
	settings  []settings
	devices   []*fakeTUN
	refuse    bool
	rootReads atomic.Int32
}

// Protect accepts every socket.
func (h *fakeHost) Protect(int32) bool { return true }

// Resolve returns an unusable address first so fallback is exercised.
func (h *fakeHost) Resolve(string) string { return "bad, 127.0.0.1" }

// Query is replaced where a test needs the system resolver.
func (h *fakeHost) Query([]byte) []byte { return nil }

// Roots offers none, since the fake gateway is pinned.
func (h *fakeHost) Roots() []byte { h.rootReads.Add(1); return nil }

// Configure records settings and hands out an index into devices as the descriptor.
func (h *fakeHost) Configure(text string) int32 {
	var s settings
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		h.t.Error(err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.refuse {
		return -1
	}
	h.settings, h.devices = append(h.settings, s), append(h.devices, newFakeTUN())
	return int32(len(h.devices) - 1)
}

// Event queues one status and fails on overflow, which would hide a busy loop.
func (h *fakeHost) Event(text string) {
	var s status
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		h.t.Error(err)
	}
	select {
	case h.events <- s:
	default:
		h.t.Error("too many events")
	}
}

// interfaces returns the number of configured interfaces and the latest device.
func (h *fakeHost) interfaces() (int, *fakeTUN) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.devices) == 0 {
		return 0, nil
	}
	return len(h.devices), h.devices[len(h.devices)-1]
}

// session bundles an engine under test with its fake host and gateway.
type session struct {
	*testing.T
	engine  *Engine
	host    *fakeHost
	gateway *fakeGateway
	answer  string
}

// Test networks: a second Wi-Fi network differs in both id and LAN.
const (
	wifiA = `{"id":"1","dns":["192.0.2.53"],"lan":["192.168.1.0/24"]}`
	wifiB = `{"id":"2","dns":["198.51.100.53"],"lan":["192.168.2.0/24"]}`
)

// newSession wires fast budgets and a pinned loopback gateway.
func newSession(t *testing.T) *session {
	t.Helper()
	g := newGateway(t)
	h := &fakeHost{t: t, events: make(chan status, 256)}
	e := NewEngine(h)
	e.options.client = func(p profile.Profile, _ *x509.CertPool, dial dialFunc) (*native.Client, error) {
		return native.NewClient(native.Options{Host: p.Gateway.Host, Port: p.Gateway.Port, TrustedCert: p.TrustedCert, Timeout: 2 * time.Second, DialContext: dial})
	}
	e.options.adopt = func(fd int32) (io.ReadWriteCloser, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if int(fd) >= len(h.devices) {
			return nil, errors.New("unknown descriptor")
		}
		return h.devices[fd], nil
	}
	e.options.ppp.RetryInterval, e.options.ppp.NegotiationTimeout = 50*time.Millisecond, 2*time.Second
	e.options.stop, e.options.debounce = 200*time.Millisecond, 20*time.Millisecond
	e.options.delays = []time.Duration{0, 20 * time.Millisecond}
	s := &session{T: t, engine: e, host: h, gateway: g, answer: "synthetic"}
	t.Cleanup(func() {
		e.Stop()
		if e.run != nil {
			<-e.run.done
		}
	})
	if err := e.SetNetwork(wifiA); err != nil {
		t.Fatal(err)
	}
	return s
}

// start connects with a profile for the fake gateway, with extra replacing defaults.
func (s *session) start(pin, extra string) {
	s.Helper()
	_, port, _ := net.SplitHostPort(s.gateway.server.Listener.Addr().String())
	text := fmt.Sprintf(`{"schema_version":1,"id":"work","name":"Work","gateway":{"host":"vpn.example.com","port":%s},"username":"jane.doe","trusted_cert":%q%s}`, port, pin, extra)
	if _, err := s.engine.Start(strings.Replace(text, `"trusted_cert":"",`, "", 1)); err != nil {
		s.Fatal(err)
	}
}

// until waits for state, answering password challenges on the way.
func (s *session) until(state string) status {
	s.Helper()
	limit := time.After(10 * time.Second)
	for {
		select {
		case event := <-s.host.events:
			if c := event.Challenge; c != nil && c.Kind == "password" && s.answer != "" {
				if err := s.engine.Answer(c.Seq, []byte(s.answer)); err != nil {
					s.Fatal(err)
				}
			}
			if event.State == state {
				return event
			}
			if event.State == stateFailed || event.State == stateDisconnected {
				s.Fatalf("ended with %+v while waiting for %s", event, state)
			}
		case <-limit:
			s.Fatalf("no %s state", state)
		}
	}
}

// echo sends packets into the VPN until one returns, since the queue may drop some.
func (s *session) echo() {
	s.Helper()
	_, device := s.host.interfaces()
	packet := buildIPv4(mustAddr("10.8.0.2"), mustAddr("10.20.1.1"), 99, []byte("payload"))
	ctx, cancel := context.WithTimeout(s.Context(), 5*time.Second)
	defer cancel()
	for {
		device.in <- packet
		select {
		case got := <-device.out:
			if string(got) != string(packet) {
				s.Fatalf("echo %x", got)
			}
			return
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			s.Fatal("no echo through the tunnel")
		}
	}
}
