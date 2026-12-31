package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// connectionKey identifies the accepted TLS connection in fixture request contexts.
type connectionKey struct{}

// gatewayCertificate creates a short-lived self-signed fixture CA/leaf with a DNS SAN.
func gatewayCertificate(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// fakeGateway starts an in-process TLS server and returns direct-dial trusted options.
// No privileged network operation, external gateway, proxy, or credentials are used.
func fakeGateway(t *testing.T, handler http.HandlerFunc) (*httptest.Server, Options) {
	t.Helper()
	certificate := gatewayCertificate(t, "gateway.test")
	server := httptest.NewUnstartedServer(handler)
	var accepted atomic.Int64
	server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, connectionKey{}, accepted.Add(1))
	}
	server.Config.ReadHeaderTimeout = 3 * time.Second
	server.Config.WriteTimeout = 3 * time.Second
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	options := Options{
		Host: "gateway.test", RootCAs: roots, Timeout: time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	return server, options
}

// loginCredentials returns bounded synthetic account data, including form metacharacters.
func loginCredentials() Credentials {
	return Credentials{Username: "test+user", Password: []byte("not-a-secret&="), Realm: "office"}
}

// TestGatewaySequence verifies endpoint order, TLS identity, form encoding, tunnel Host,
// buffered frame delivery, and fresh-connection logout without proxy environment use.
func TestGatewaySequence(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"unquoted", "fixture-token"}, {"quoted", `"fixture-token"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testGatewaySequence(t, false, "SVPNCOOKIE="+tc.value)
		})
	}
}

// TestGatewayAllocationClose verifies a fully consumed closing allocation response is
// followed by configuration and tunnel setup on a new verified TLS connection.
func TestGatewayAllocationClose(t *testing.T) {
	testGatewaySequence(t, true, "SVPNCOOKIE=fixture-token")
}

// testGatewaySequence exercises authentication through logout against a fake gateway.
// closeAllocation closes the allocation response connection to test mandatory TLS
// reconnection, while connection identities verify configuration and tunnel reuse.
func testGatewaySequence(t *testing.T, closeAllocation bool, cookie string) {
	t.Helper()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	var mu sync.Mutex
	var paths []string
	var connections []int64
	_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		connections = append(connections, r.Context().Value(connectionKey{}).(int64))
		mu.Unlock()
		if r.Proto != "HTTP/1.1" {
			t.Error("wrong HTTP protocol")
		}
		if r.UserAgent() != userAgent {
			t.Error("wrong User-Agent")
		}
		if r.URL.Path == "/remote/logincheck" {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.Method != http.MethodPost || r.Form.Get("username") != "test+user" || r.Form.Get("credential") != "not-a-secret&=" || r.Form.Get("realm") != "office" || r.Form.Get("ajax") != "1" {
				t.Error("incorrect login form")
			}
			w.Header().Set("Set-Cookie", cookie+"; Domain=.GATEWAY.TEST; Path=/; Secure; HttpOnly")
			w.Header().Set("Content-Encoding", "Identity")
			_, _ = io.WriteString(w, "ret=1")
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Cookie") != cookie {
			t.Error("missing session cookie or wrong method")
		}
		switch r.URL.Path {
		case "/remote/fortisslvpn":
			if closeAllocation {
				w.Header().Set("Connection", "close")
			}
			_, _ = io.WriteString(w, "ok")
		case "/remote/fortisslvpn_xml":
			_, _ = io.WriteString(w, fixtureXML)
		case "/remote/sslvpn-tunnel":
			if r.Host != "sslvpn" {
				t.Error("wrong tunnel Host")
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.Close() }()
			var frames bytes.Buffer
			_ = WriteFrame(&frames, []byte{0xc0, 0x21, 1, 2})
			_ = WriteFrame(&frames, []byte{0x80, 0x21, 3, 4})
			wire := frames.Bytes()
			for _, fragment := range [][]byte{wire[:1], wire[1:4], wire[4:]} {
				if _, err := conn.Write(fragment); err != nil {
					t.Error(err)
				}
			}
		default:
			_, _ = io.WriteString(w, "ok")
		}
	})
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tunnel, err := client.Login(ctx, loginCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	if tunnel.Config.AssignedIP.String() != "10.20.30.40" {
		t.Fatal("missing XML configuration")
	}
	if err := tunnel.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{{0xc0, 0x21, 1, 2}, {0x80, 0x21, 3, 4}} {
		got, err := ReadFrame(tunnel)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("tunnel frame: %v %v", got, err)
		}
	}
	if err := tunnel.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := "/remote/logincheck,/remote/index,/remote/fortisslvpn,/remote/fortisslvpn_xml,/remote/sslvpn-tunnel,/remote/logout"
	if strings.Join(paths, ",") != want {
		t.Fatalf("sequence: %v", paths)
	}
	if connections[0] != connections[1] || connections[1] != connections[2] || connections[2] == connections[3] || connections[3] != connections[4] || connections[5] == connections[4] || connections[5] == connections[0] {
		t.Fatalf("incorrect TLS reuse: %v", connections)
	}
}

// TestLoginRejections checks typed MFA and auth failures, bounded cookie extraction,
// body/header limits, and redaction of all gateway-controlled error text.
func TestLoginRejections(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		cookie string
		mfa    bool
		auth   bool
	}{
		{"tokeninfo", 200, "ret=2&tokeninfo=SECRET", "", true, false},
		{"tokeninfo-cookie", 200, "ret=2&tokeninfo=SECRET", "SVPNCOOKIE=fixture", false, false},
		{"challenge", 200, "ret=6", "", true, false},
		{"named-challenge", 200, "challenge=SECRET", "", true, false},
		{"html-otp", 401, `<FORM ACTION="/remote/logincheck">SECRET</FORM>`, "", true, false},
		{"auth", 200, "ret=0&message=SECRET", "", false, true},
		{"ret-zero-cookie", 200, "ret=0", "SVPNCOOKIE=SECRET", false, false},
		{"no-cookie", 200, "ret=1&message=SECRET", "", false, false},
		{"empty-cookie", 200, "ret=1", "SVPNCOOKIE=", false, false},
		{"large-cookie", 200, "ret=1", "SVPNCOOKIE=" + strings.Repeat("S", maxCookie+1), false, false},
		{"invalid-cookie", 200, "ret=1", `SVPNCOOKIE="SECRET space"`, false, false},
		{"large-body", 200, strings.Repeat("S", maxLoginBody+1), "", false, false},
		{"large-header", 200, "ret=1", "SVPNCOOKIE=" + strings.Repeat("S", maxHTTPHeader), false, false},
		{"redirect", 302, "SECRET", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantLogout := tc.name == "tokeninfo-cookie" || tc.name == "ret-zero-cookie"
			var loggedOut atomic.Bool
			_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/remote/logout":
					if !wantLogout || r.Method != http.MethodGet || r.Header.Get("Cookie") != tc.cookie || loggedOut.Swap(true) {
						t.Error("unexpected logout request")
					}
					return
				case "/remote/logincheck":
				default:
					t.Error("followed rejected login or redirect")
					return
				}
				if tc.cookie != "" {
					w.Header().Set("Set-Cookie", tc.cookie)
				}
				w.Header().Set("Location", "/unexpected")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			client, err := NewClient(options)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Login(context.Background(), loginCredentials())
			if err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("expected sanitized error, got %v", err)
			}
			var mfa *UnsupportedMFA
			if errors.As(err, &mfa) != tc.mfa || errors.Is(err, ErrAuthentication) != tc.auth {
				t.Fatalf("wrong error type: %T %v", err, err)
			}
			if loggedOut.Load() != wantLogout {
				t.Fatal("incorrect logout behavior on rejected login")
			}
		})
	}
}

// TestHTTPFailures verifies malformed HTTP, compressed bodies, truncation, and early
// connection closure fail safely without leaking status or body text.
func TestHTTPFailures(t *testing.T) {
	cases := map[string]string{
		"bad-status":     "HTTP/1.1 SECRET\r\n\r\n",
		"old-http":       "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n",
		"gzip":           "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
		"truncated":      "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nSECRET",
		"bad-chunk":      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nSECRET\r\n",
		"close":          "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
		"partial-header": "HTTP/1.1 200 OK\r\n",
	}
	for name, response := range cases {
		t.Run(name, func(t *testing.T) {
			_, options := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, response)
			})
			client, err := NewClient(options)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Login(context.Background(), loginCredentials())
			if err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("expected sanitized HTTP failure: %v", err)
			}
		})
	}
}

// TestBoundedResponseContentEncoding checks all coding tokens on a non-login response.
func TestBoundedResponseContentEncoding(t *testing.T) {
	for _, tc := range []struct {
		name, fields, trailer string
		want                  error
	}{
		{"absent", "", "", nil},
		{"all identity", "Content-Encoding: Identity,\tIDENTITY\r\nContent-Encoding: identity\r\n", "", nil},
		{"non-HTTP whitespace", "Content-Encoding: identity\u00a0\r\n", "", ErrInvalidReply},
		{"second field", "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n", "", ErrInvalidReply},
		{"second token", "Content-Encoding: identity, gzip\r\n", "", ErrInvalidReply},
		{"empty field", "Content-Encoding:\r\n", "", nil},
		{"empty tokens", "Content-Encoding: , identity, \t,\r\n", "", nil},
		{"empty trailer token", "Content-Encoding: identity\r\n", "Content-Encoding: ,\r\n", nil},
		{"trailer", "Content-Encoding: identity\r\n", "Content-Encoding: gzip\r\n", ErrInvalidReply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			framing := "Content-Length: 2\r\n\r\nok"
			if tc.trailer != "" {
				framing = "Transfer-Encoding: ChUnKeD\r\n\r\n2\r\nok\r\n0\r\n" + tc.trailer + "\r\n"
			}
			data := "HTTP/1.1 200 OK\r\n" + tc.fields + framing
			wire := wireHTTP{reader: bufio.NewReader(strings.NewReader(data))}
			_, body, err := wire.reply(t.Context(), "/remote/fortisslvpn_xml", MaxConfigBytes)
			if !errors.Is(err, tc.want) || tc.want == nil && string(body) != "ok" || tc.want != nil && body != nil {
				t.Fatalf("unexpected bounded reply: %v, body length=%d", err, len(body))
			}
		})
	}
}

// TestTunnelDenial verifies HTTP tunnel rejection is detected by the first frame read.
func TestTunnelDenial(t *testing.T) {
	_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/logincheck":
			w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
		case "/remote/fortisslvpn_xml":
			_, _ = io.WriteString(w, "<config/>")
		case "/remote/sslvpn-tunnel":
			http.Error(w, "SECRET", http.StatusForbidden)
		}
	})
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := client.Login(context.Background(), loginCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	if n, err := tunnel.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read: %d %v", n, err)
	}
	for range 2 {
		if _, err := ReadFrame(tunnel); !errors.Is(err, ErrTunnelDenied) {
			t.Fatalf("tunnel rejection: %v", err)
		}
	}
}

// TestAllocationStatusIgnored verifies non-200 allocation responses still reach the
// configuration fetch, matching gateways that answer /remote/index with 403.
func TestAllocationStatusIgnored(t *testing.T) {
	for _, path := range []string{"/remote/index", "/remote/fortisslvpn"} {
		t.Run(path, func(t *testing.T) {
			_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case path:
					w.WriteHeader(http.StatusForbidden)
				case "/remote/logincheck":
					w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
					_, _ = io.WriteString(w, "ret=1")
				case "/remote/fortisslvpn_xml":
					_, _ = io.WriteString(w, fixtureXML)
				}
			})
			client, err := NewClient(options)
			if err != nil {
				t.Fatal(err)
			}
			tunnel, err := client.Login(context.Background(), loginCredentials())
			if err != nil {
				t.Fatalf("allocation status was not ignored: %v", err)
			}
			_ = tunnel.Close()
		})
	}
}

// TestHTTPStatusFailures verifies config/logout statuses are not followed.
func TestHTTPStatusFailures(t *testing.T) {
	for _, path := range []string{"/remote/fortisslvpn_xml", "/remote/logout"} {
		t.Run(path, func(t *testing.T) {
			_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.URL.Path == "/remote/logincheck" {
					w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
				}
				if r.URL.Path == "/remote/fortisslvpn_xml" {
					_, _ = io.WriteString(w, "<config/>")
				}
			})
			client, err := NewClient(options)
			if err != nil {
				t.Fatal(err)
			}
			tunnel, err := client.Login(context.Background(), loginCredentials())
			if tunnel != nil {
				defer func() { _ = tunnel.Close() }()
				err = tunnel.Logout(context.Background())
			}
			var httpErr *HTTPError
			if !errors.As(err, &httpErr) || httpErr.Path != path || httpErr.Status != http.StatusForbidden {
				t.Fatalf("wrong HTTP failure: %v", err)
			}
		})
	}
}

// TestRequiredHTTPConnectionClose verifies closing responses are rejected when the
// index or configuration connection must serve another protocol request.
func TestRequiredHTTPConnectionClose(t *testing.T) {
	for _, path := range []string{"/remote/index", "/remote/fortisslvpn_xml"} {
		t.Run(path, func(t *testing.T) {
			_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					w.Header().Set("Connection", "close")
				}
				switch r.URL.Path {
				case "/remote/logincheck":
					w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
					_, _ = io.WriteString(w, "ret=1")
				case "/remote/fortisslvpn_xml":
					_, _ = io.WriteString(w, fixtureXML)
				case "/remote/sslvpn-tunnel":
					t.Error("switched to tunnel after required HTTP connection closed")
				}
			})
			client, err := NewClient(options)
			if err != nil {
				t.Fatal(err)
			}
			tunnel, err := client.Login(context.Background(), loginCredentials())
			if tunnel != nil {
				_ = tunnel.Close()
			}
			if err == nil || err.Error() != "gateway closed a required HTTP session" {
				t.Fatalf("expected required HTTP connection failure, got %v", err)
			}
		})
	}
}

// TestCookieParsing rejects duplicates and invalid values without returning their data.
func TestCookieParsing(t *testing.T) {
	for _, values := range [][]string{
		{"SVPNCOOKIE=first", "SVPNCOOKIE=second"}, {"SVPNCOOKIE=SECRET space"},
		{"SVPNCOOKIE=SECRET\\escape"}, {"SVPNCOOKIE=SECRET\x7f"},
		{`SVPNCOOKIE="fixture`}, {`SVPNCOOKIE=fixture"`}, {`SVPNCOOKIE=""fixture""`},
		{`SVPNCOOKIE="fixture space"`}, {`SVPNCOOKIE="fixture,other"`},
		{"SVPNCOOKIE=\"fixture\"\u00a0"},
		{`SVPNCOOKIE=fixture`, `SVPNCOOKIE="fixture"`},
	} {
		header := http.Header{"Set-Cookie": values}
		if value, _, err := readCookie(&http.Response{Header: header}, "gateway.test"); value != "" || !errors.Is(err, ErrInvalidReply) {
			t.Fatalf("cookie rejection: %v", err)
		}
	}
	for _, line := range []string{"SVPNCOOKIE=abc+/=; Secure", " \tSVPNCOOKIE \t= \tabc+/= \t; Secure"} {
		header := http.Header{"Set-Cookie": {"other=irrelevant", line}}
		if value, _, err := readCookie(&http.Response{Header: header}, "gateway.test"); err != nil || value != "SVPNCOOKIE=abc+/=" {
			t.Fatal("valid cookie rejected")
		}
	}
}

// TestLoginCancellation bounds a silent server and ensures invalid credentials never dial.
func TestLoginCancellation(t *testing.T) {
	_, options := fakeGateway(t, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := client.Login(ctx, loginCredentials()); err == nil || time.Since(start) > time.Second {
		t.Fatalf("cancellation was not bounded: %v", err)
	}
	options.DialContext = func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed for invalid credentials")
		return nil, fmt.Errorf("unexpected dial")
	}
	client, err = NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	for _, credentials := range []Credentials{{}, {Username: "test", Password: []byte{}}, {Username: strings.Repeat("x", 257), Password: []byte("x")}, {Username: "test", Password: bytes.Repeat([]byte{1}, 4097)}, {Username: "test", Password: []byte("x"), Realm: strings.Repeat("x", 257)}} {
		if _, err := client.Login(context.Background(), credentials); err == nil {
			t.Fatal("invalid credentials accepted")
		}
	}
}

// TestTunnelTruncation preserves incomplete headers and terminal EOF during handoff.
func TestTunnelTruncation(t *testing.T) {
	for size := 0; size < FrameHeaderSize; size++ {
		tunnel := &Connection{reader: bufio.NewReader(bytes.NewReader(make([]byte, size)))}
		_, err := ReadFrame(tunnel)
		want := io.ErrUnexpectedEOF
		if size == 0 {
			want = io.EOF
		}
		if !errors.Is(err, want) {
			t.Fatalf("header length %d: %v", size, err)
		}
	}
}

// TestInvalidConfig closes transport resources and logs out after invalid XML.
func TestInvalidConfig(t *testing.T) {
	var loggedOut atomic.Bool
	_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/logincheck":
			w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
		case "/remote/fortisslvpn_xml":
			_, _ = io.WriteString(w, "<config>SECRET")
		case "/remote/sslvpn-tunnel":
			t.Error("switched to tunnel after invalid XML")
		case "/remote/logout":
			loggedOut.Store(true)
		}
	})
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(context.Background(), loginCredentials()); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("invalid configuration result: %v", err)
	}
	if !loggedOut.Load() {
		t.Fatal("stranded authenticated session after config failure")
	}
}

// TestTunnelWaitsForPPP verifies login does not wait for tunnel bytes before the client
// can write its initial PPP frame, while retaining HTTP-prefix checks on the response.
func TestTunnelWaitsForPPP(t *testing.T) {
	_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/logincheck":
			w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
		case "/remote/fortisslvpn_xml":
			_, _ = io.WriteString(w, "<config/>")
		case "/remote/sslvpn-tunnel":
			conn, buffered, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			payload, err := ReadFrame(buffered)
			if err != nil {
				t.Error(err)
				return
			}
			if err := WriteFrame(conn, payload); err != nil {
				t.Error(err)
			}
		}
	})
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := client.Login(context.Background(), loginCredentials())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	if err := tunnel.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	want := []byte{0xc0, 0x21, 1, 2}
	if err := WriteFrame(tunnel, want); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadFrame(tunnel); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("PPP exchange: %v %v", got, err)
	}
}

// observingConn signals a test barrier immediately after the underlying read.
type observingConn struct {
	net.Conn
	observe func()
}

// Read signals after bytes have been delivered, before the parser sees them.
func (c observingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observe()
	}
	return n, err
}

// TestLoginFormClearedBeforeRead inspects the encoded bytes while the reply is pending.
func TestLoginFormClearedBeforeRead(t *testing.T) {
	left, right := net.Pipe()
	defer func() { _ = left.Close(); _ = right.Close() }()
	form := []byte("credential=fixture")
	entered := make(chan struct{})
	release := make(chan struct{})
	conn := observingConn{left, func() { close(entered); <-release }}
	wire := wireHTTP{conn: conn, reader: bufio.NewReader(conn), client: &Client{address: "gateway.test", timeout: time.Second}}
	done := make(chan error, 1)
	go func() { _, _, err := wire.postLogin(t.Context(), form, time.Second); done <- err }()
	req, err := http.ReadRequest(bufio.NewReader(right))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(io.Discard, req.Body); err != nil {
		t.Fatal(err)
	}
	_ = req.Body.Close()
	_, err = io.WriteString(right, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	empty := bytes.Equal(form, make([]byte, len(form)))
	close(release)
	if err := <-done; err != nil || !empty {
		t.Fatal("login form retained or reply failed", err)
	}
}

// TestCookieOwnedBeforeAllocation cancels as the complete TLS reply enters the parser.
func TestCookieOwnedBeforeAllocation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var armed atomic.Bool
	var loggedOut atomic.Int32
	_, options := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/logincheck":
			armed.Store(true)
			w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
			_, _ = io.WriteString(w, "ret=1")
		case "/remote/logout":
			if r.Header.Get("Cookie") == "SVPNCOOKIE=fixture" {
				loggedOut.Add(1)
			}
		default:
			t.Error("allocated after cancellation")
		}
	})
	dial := options.DialContext
	options.DialContext = func(ctx context.Context, n, a string) (net.Conn, error) {
		conn, err := dial(ctx, n, a)
		return observingConn{conn, func() {
			if armed.Swap(false) {
				cancel()
			}
		}}, err
	}
	client, err := NewClient(options)
	if err != nil {
		t.Fatal(err)
	}
	cred := loginCredentials()
	_, err = client.beginAuth(ctx, cred, nil)
	if !errors.Is(err, context.Canceled) || loggedOut.Load() != 1 || !bytes.Equal(cred.Password, make([]byte, len(cred.Password))) {
		t.Fatalf("lost ownership on cancellation: err=%v logouts=%d", err, loggedOut.Load())
	}
}

// TestRejectedLoginLogsOut verifies cleanup with a usable cookie even when login fails.
func TestRejectedLoginLogsOut(t *testing.T) {
	for _, tc := range []struct {
		name, body  string
		status      int
		want        error
		cookies     []string
		wantLogouts int32
	}{
		{"message with cookie", "ret=1&chal_msg=fixture", 200, ErrInvalidReply, nil, 1},
		{"redirect with challenge", redirectWithChallenge, 200, ErrInvalidReply, nil, 1},
		{"redirect with denial", redirectWithDenial, 200, ErrInvalidReply, nil, 1},
		{"denial after CRLF", crlfDenial, 200, ErrInvalidReply, nil, 1},
		{"push challenge after space", spacePush, 200, ErrInvalidReply, nil, 1},
		{"denial after BOM", bomDenial, 200, ErrInvalidReply, nil, 1},
		{"denial with spaced key", spacedKeyDenial, 200, ErrInvalidReply, nil, 1},
		{"denial after repeated BOMs", repeatedBOMDenial, 200, ErrInvalidReply, nil, 1},
		{"mixed-case auth keys", mixedCasePush, 200, ErrInvalidReply, nil, 1},
		{"bare challenge in HTML", "<html>a&=b\n==\nchallenge\n</html>", 200, ErrInvalidReply, nil, 1},
		{"duplicate auth field", "ret=1&ret=1", 200, ErrInvalidReply, nil, 1},
		{"oversized", strings.Repeat("x", maxLoginBody+1), 200, ErrInvalidReply, nil, 1},
		{"refused", "", 403, ErrSignInRefused, nil, 1},
		{"duplicate equal cookie", "", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture; Secure", "SVPNCOOKIE=fixture; Path=/"}, 1},
		{"distinct usable cookies", "", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture", "SVPNCOOKIE=other", "SVPNCOOKIE=fixture"}, 0},
		{"login-only path", "", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture; Path=/remote/logincheck"}, 0},
		{"unrelated domain", "", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture; Domain=other.example"}, 0},
		{"expired max age", "", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture; Max-Age = 0"}, 0},
		{"expired relative to gateway date", "ret=1", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture; Expires=Fri, 09 Jun 1995 11:59:00 GMT"}, 0},
		{"malformed expiry", "", 200, ErrInvalidReply, []string{"SVPNCOOKIE=fixture; Expires = invalid"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var loggedOut atomic.Int32
			_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/remote/logincheck":
					w.Header().Set("Date", cookieGatewayDate)
					cookies := tc.cookies
					if cookies == nil {
						cookies = []string{"SVPNCOOKIE=fixture"}
					}
					for _, cookie := range cookies {
						w.Header().Add("Set-Cookie", cookie)
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				case "/remote/logout":
					loggedOut.Add(1)
					if r.Method != http.MethodGet || r.Header.Get("Cookie") != "SVPNCOOKIE=fixture" {
						t.Error("logout used the wrong method or cookie")
					}
				default:
					t.Error("allocated after rejected login")
				}
			})
			c, err := NewClient(opts)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Login(t.Context(), loginCredentials()); !errors.Is(err, tc.want) || loggedOut.Load() != tc.wantLogouts {
				t.Fatalf("rejected login: error=%v, logout count=%d", err, loggedOut.Load())
			}
		})
	}
}

// TestRejectedLoginMetadata verifies coding and chunked trailer rejection, logout ownership,
// and value-free diagnostics on the wire path.
func TestRejectedLoginMetadata(t *testing.T) {
	const cookie = "SVPNCOOKIE=fixture"
	for _, tc := range []struct {
		name, header, trailer string
		codings               []string
		wantCookies           int
		wantLogouts           int32
	}{
		{"second coding field", cookie, "", []string{"identity", "gzip"}, 1, 1},
		{"second coding token", cookie, "", []string{"identity, gzip"}, 1, 1},
		{"identical trailer", cookie, cookie + "; Secure", nil, 2, 1},
		{"distinct trailer", cookie, "SVPNCOOKIE=other", nil, 2, 0},
		{"trailer only", "", cookie, nil, 1, 1},
		{"clearing trailer only", "", "SVPNCOOKIE=; Max-Age=0", nil, 0, 0},
		{"unsupported coding with distinct trailer", cookie, "SVPNCOOKIE=other", []string{"gzip"}, 2, 0},
		{"unsupported coding with trailer only", "", cookie, []string{"gzip"}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var loggedOut atomic.Int32
			_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/remote/logincheck":
					if tc.header != "" {
						w.Header().Set("Set-Cookie", tc.header)
					}
					for _, coding := range tc.codings {
						w.Header().Add("Content-Encoding", coding)
					}
					if tc.trailer != "" {
						w.(http.Flusher).Flush() // Force chunked framing before adding the trailer.
						w.Header().Set(http.TrailerPrefix+"Set-Cookie", tc.trailer)
					}
					_, _ = io.WriteString(w, "ret=1,message=PRIVATE")
				case "/remote/logout":
					loggedOut.Add(1)
					if r.Method != http.MethodGet || r.Header.Get("Cookie") != cookie {
						t.Error("logout used the wrong method or cookie")
					}
				default:
					t.Error("allocated after rejected login")
				}
			})
			c, err := NewClient(opts)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := c.Login(t.Context(), loginCredentials())
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, ErrInvalidReply) || loggedOut.Load() != tc.wantLogouts {
				t.Fatalf("rejected login: invalid reply=%t, logout count=%d", errors.Is(err, ErrInvalidReply), loggedOut.Load())
			}
			ret, fields := "ret1", "ret"
			if len(tc.codings) != 0 {
				ret, fields = "missing", ""
			}
			wantShape := fmt.Sprintf("status=2xx close=false cookies=%d ret=%s tokeninfo=absent fields=%s", tc.wantCookies, ret, fields)
			if err.Error() != ErrInvalidReply.Error() || LoginShape(err) != wantShape {
				t.Fatal("wrong or non-redacted diagnostic")
			}
		})
	}
}

// TestLoginUsernameCharacterLimit verifies that login and profile validation count UTF-8 characters.
func TestLoginUsernameCharacterLimit(t *testing.T) {
	_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != strings.Repeat("é", 129) {
			t.Error("unexpected username reached gateway")
		}
		_, _ = io.WriteString(w, "ret=0")
	})
	c, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		username string
		want     error
	}{
		{strings.Repeat("é", 129), ErrAuthentication},
		{strings.Repeat("a", 257), nil},
		{"bad\xff", nil},
	} {
		cred := loginCredentials()
		cred.Username = tc.username
		_, err := c.Login(t.Context(), cred)
		if tc.want == nil && (err == nil || err.Error() != "invalid native login credentials") || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("incorrect login result for %d username bytes: %v", len(tc.username), err)
		}
	}
}

// TestBareAndDuplicateSessionCookie rejects malformed occurrences in either order.
func TestBareAndDuplicateSessionCookie(t *testing.T) {
	for _, lines := range [][]string{{"SVPNCOOKIE"}, {"SVPNCOOKIE", "SVPNCOOKIE=x"}, {"SVPNCOOKIE=x", "SVPNCOOKIE"}} {
		if _, _, err := readCookie(&http.Response{Header: http.Header{"Set-Cookie": lines}}, "gateway.test"); err == nil {
			t.Fatal("accepted malformed session cookie")
		}
	}
}

// TestCookieOnlyEmptyBody acquires the session without allocating until requested.
func TestCookieOnlyEmptyBody(t *testing.T) {
	var count atomic.Int32
	_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/logincheck":
			w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
		case "/remote/logout":
			count.Add(1)
		default:
			t.Error("unexpected allocation")
		}
	})
	c, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.beginAuth(t.Context(), loginCredentials(), nil)
	if err != nil {
		t.Fatal(err)
	}
	a.close()
	a.close()
	if count.Load() != 1 {
		t.Fatal("expected one logout")
	}
}

// cookieGatewayDate fixes the response clock for cookie classification tests.
const cookieGatewayDate = "Fri, 09 Jun 1995 12:00:00 GMT"

// TestCookieExpiry covers gateway-relative expiry and rejects malformed directives.
func TestCookieExpiry(t *testing.T) {
	for _, tc := range []struct {
		name, date, cookie, want string
		invalid                  bool
	}{
		{"rfc1123 future", cookieGatewayDate, "fixture; Expires=Fri, 09 Jun 1995 12:01:00 GMT", "fixture", false},
		{"rfc850 future", "Friday, 09-Jun-95 12:00:00 GMT", "fixture; Expires=Friday, 09-Jun-95 12:01:00 GMT", "fixture", false},
		{"asctime future", "Fri Jun  9 12:00:00 1995", "fixture; Expires=Fri Jun  9 12:01:00 1995", "fixture", false},
		{"dash expires in future", cookieGatewayDate, "fixture; Expires=Fri, 09-Jun-1995 12:01:00 GMT", "fixture", false},
		{"rfc1123 past", cookieGatewayDate, "; Expires=Fri, 09 Jun 1995 11:59:00 GMT", "", false},
		{"rfc850 past", "Friday, 09-Jun-95 12:00:00 GMT", "fixture; Expires=Friday, 09-Jun-95 11:59:00 GMT", "", true},
		{"space-padded asctime past", "Fri Jun  9 12:00:00 1995", "fixture; Expires=Fri Jun  9 11:59:00 1995", "", true},
		{"zero-padded asctime past", "Fri Jun 09 12:00:00 1995", "fixture; Expires=Fri Jun  9 11:59:00 1995", "", true},
		{"dash expires in past", cookieGatewayDate, "fixture; Expires=Fri, 09-Jun-1995 11:59:00 GMT", "", true},
		{"gateway date far ahead", "Fri, 01 Jan 2100 12:00:00 GMT", "fixture; Expires=Fri, 01 Jan 2100 11:59:00 GMT", "", true},
		{"equals date", cookieGatewayDate, "fixture; Expires=Fri, 09 Jun 1995 12:00:00 GMT", "", true},
		{"padded date", " \t" + cookieGatewayDate + "\t ", "fixture; Expires=Fri, 09 Jun 1995 11:59:00 GMT", "", true},
		{"without date", "", "fixture; Expires=Fri, 09 Jun 1995 11:59:00 GMT", "fixture", false},
		{"invalid date", "Fri, 31 Feb 1995 12:00:00 GMT", "fixture; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "fixture", false},
		{"zero max age", "", "fixture; Max-Age=0", "", true},
		{"positive max age", "", "fixture; Max-Age=60", "fixture", false},
		{"positive max age and expires without date", "", "fixture; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "fixture", false},
		{"zero max age and expires without date", "", "; Max-Age=0; Expires=09-Jun-2037 10:18:14", "", false},
		{"negative max age", "", "; Max-Age=-1", "", false},
		{"negative max age nonempty", "", "fixture; Max-Age=-1", "", true},
		{"zero max age quoted empty", "", `""; Max-Age=0`, "", false},
		{"duplicate max age", "", "; Max-Age=1; max-age=1", "", true},
		{"duplicate expires", "", "; Expires=09-Jun-2037 10:18:14; Expires=09-Jun-2037 10:18:14", "", true},
		{"contradictory lifetime", cookieGatewayDate, "; Max-Age=0; Expires=09-Jun-2037 10:18:14", "", true},
		{"consistent live lifetime", cookieGatewayDate, "fixture; Max-Age=60; Expires=Fri, 09 Jun 1995 12:01:00 GMT", "fixture", false},
		{"consistent clearing lifetime", cookieGatewayDate, "; Max-Age=0; Expires=Fri, 09 Jun 1995 11:59:00 GMT", "", false},
		{"invalid calendar date", "", "fixture; Expires=31-Feb-2037 10:18:14", "", true},
		{"invalid time", "", "fixture; Expires=09-Jun-2037 24:18:14", "", true},
		{"invalid year", "", "; Expires=09-Jun-1600 10:18:14", "", true},
		{"missing time", "", "fixture; Expires=09-Jun-2037", "", true},
		{"malformed max age", "", "fixture; Max-Age=+1", "", true},
		{"non-HTTP whitespace in max age", "", "fixture; Max-Age=1\u00a0", "", true},
		{"non-HTTP whitespace before date time", "", "fixture; Expires=\u00a010:18:14 09-Jun-2037", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &http.Response{Header: http.Header{"Set-Cookie": {"SVPNCOOKIE=" + tc.cookie}}}
			if tc.date != "" {
				res.Header.Set("Date", tc.date)
			}
			got, count, err := readCookie(res, "gateway.test")
			want, wantCount := "", 0
			if tc.want != "" {
				want, wantCount = "SVPNCOOKIE="+tc.want, 1
			}
			if got != want || count != wantCount || (err != nil) != tc.invalid {
				t.Fatalf("unexpected cookie ownership: usable=%d, invalid=%t", count, err != nil)
			}
		})
	}
}

// TestCookieGatewayDate rejects unavailable or ambiguous gateway timestamps for expiry comparisons.
func TestCookieGatewayDate(t *testing.T) {
	const olderDate = "Fri, 09 Jun 1995 11:58:00 GMT"
	for _, tc := range []struct {
		name  string
		dates []string
	}{
		{"two field lines", []string{cookieGatewayDate, olderDate}},
		{"combined field line", []string{cookieGatewayDate + ", " + olderDate}},
		{"trailing garbage", []string{cookieGatewayDate + " extra"}},
		{"cookie date only", []string{"Fri, 09-Jun-1995 12:00:00 GMT"}},
		{"non-GMT RFC 850", []string{"Friday, 09-Jun-95 12:00:00 UTC"}},
		{"fractional seconds", []string{"Fri, 09 Jun 1995 12:00:00.5 GMT"}},
		{"wrong asctime weekday", []string{"Thu Jun  9 12:00:00 1995"}},
		{"wrong zero-padded asctime weekday", []string{"Thu Jun 09 12:00:00 1995"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &http.Response{Header: http.Header{
				"Date":       tc.dates,
				"Set-Cookie": {"SVPNCOOKIE=fixture; Expires=Fri, 09 Jun 1995 11:59:00 GMT"},
			}}
			if value, count, err := readCookie(res, "gateway.test"); value != "SVPNCOOKIE=fixture" || count != 1 || err != nil {
				t.Fatalf("unavailable Date affected cookie ownership: usable=%d, invalid=%t", count, err != nil)
			}
		})
	}
}

// TestRejectedTransferFraming checks rejection without allocation and cleanup only for usable cookies.
func TestRejectedTransferFraming(t *testing.T) {
	const cookie = `SVPNCOOKIE="fixture"`
	for _, tc := range []struct {
		name, framing, attributes, chunks string
		wantLogouts                       int
	}{
		{"unequal content lengths", "Content-Length: 5\r\ncontent-length: 9\r\n", "", "", 1},
		{"unequal length list", "Content-Length: 5, 9\r\n", "", "", 1},
		{"unequal length list with out-of-scope cookie", "Content-Length: 5, 9\r\n", "; Path=/remote/logincheck", "", 0},
		{"unequal length list with expired cookie", "Content-Length: 5, 9\r\n", "; Max-Age=0", "", 0},
		{"equal length list", "Content-Length: 5, 5\r\n", "", "", 1},
		{"equal length list with out-of-scope cookie", "Content-Length: 5, 5\r\n", "; Path=/remote/logincheck", "", 0},
		{"equal length list with expired cookie", "Content-Length: 5, 5\r\n", "; Max-Age=0", "", 0},
		{"non-numeric length", "Content-Length: abc\r\n", "", "", 1},
		{"non-numeric length with out-of-scope cookie", "Content-Length: abc\r\n", "; Path=/remote/logincheck", "", 0},
		{"non-numeric length with expired cookie", "Content-Length: abc\r\n", "; Max-Age=0", "", 0},
		{"non-numeric length with future expires", "Content-Length: abc\r\n", "; Expires=Fri, 09 Jun 1995 12:01:00 GMT", "", 1},
		{"non-numeric length with past expires", "Content-Length: abc\r\n", "; Expires=Fri, 09 Jun 1995 11:59:00 GMT", "", 0},
		{"length with chunked", "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", "", "", 1},
		{"duplicate fields", "Transfer-Encoding: chunked\r\ntransfer-encoding: chunked\r\n", "", "", 1},
		{"coding list", "Transfer-Encoding: chunked, chunked\r\n", "", "", 1},
		{"empty coding token", "Transfer-Encoding: chunked,\r\n", "", "", 1},
		{"other coding", "Transfer-Encoding: identity\r\n", "", "", 1},
		{"empty value", "Transfer-Encoding:\r\n", "", "", 1},
		{"folded list", "Transfer-Encoding: chunked,\r\n chunked\r\n", "", "", 1},
		{"scoped cookie", "Transfer-Encoding: identity\r\n", "; Path=/remote/logincheck", "", 0},
		{"length with distinct trailer", "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", "", "Set-Cookie: SVPNCOOKIE=other\r\n", 0},
		{"malformed length with distinct trailer", "Transfer-Encoding: chunked\r\nContent-Length: invalid\r\n", "", "Set-Cookie: SVPNCOOKIE=other\r\n", 0},
		{"length with trailer only", "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", "; Path=/remote/logincheck", "Set-Cookie: " + cookie + "\r\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "ret=1"
			if strings.Contains(tc.framing, "Transfer-Encoding:") {
				body = "5\r\nret=1\r\n0\r\n" + tc.chunks + "\r\n"
			}
			data := "HTTP/1.1 200 OK\r\nDate: " + cookieGatewayDate + "\r\nSet-Cookie: " + cookie + tc.attributes + "\r\n" + tc.framing + "\r\n" + body
			wire := wireHTTP{reader: bufio.NewReader(strings.NewReader(data))}
			if res, body, err := wire.reply(t.Context(), "/remote/fortisslvpn_xml", MaxConfigBytes); !errors.Is(err, ErrInvalidReply) || res != nil || body != nil {
				t.Errorf("bounded page accepted invalid framing: invalid=%t, headers available=%t, body length=%d", errors.Is(err, ErrInvalidReply), res != nil, len(body))
			}
			var logouts atomic.Int32
			_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/remote/logincheck":
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("could not write test reply")
						return
					}
					defer func() { _ = conn.Close() }()
					_, _ = io.WriteString(conn, data)
				case "/remote/logout":
					logouts.Add(1)
					if r.Method != http.MethodGet || r.Header.Get("Cookie") != cookie {
						t.Error("logout used the wrong method or cookie representation")
					}
				default:
					t.Error("allocated after invalid framing")
				}
			})
			client, err := NewClient(opts)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := client.Login(t.Context(), loginCredentials())
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, ErrInvalidReply) || int(logouts.Load()) != tc.wantLogouts {
				t.Fatalf("invalid framing: invalid=%t, logout count=%d", errors.Is(err, ErrInvalidReply), logouts.Load())
			}
			if err.Error() != ErrInvalidReply.Error() || LoginShape(err) == "" || strings.Contains(LoginShape(err), "fixture") {
				t.Fatal("missing or non-redacted diagnostic")
			}
		})
	}
}

// TestEqualContentLengths verifies that repeated identical lengths count as one.
func TestEqualContentLengths(t *testing.T) {
	const cookie = "SVPNCOOKIE=fixture"
	data := "HTTP/1.1 200 OK\r\nSet-Cookie: " + cookie + "\r\nContent-Length: 5\r\ncontent-length: \t5 \r\n\r\nret=1"
	wire := wireHTTP{reader: bufio.NewReader(strings.NewReader(data))}
	res, body, err := wire.reply(t.Context(), "/remote/logincheck", maxLoginBody)
	if err != nil || res.ContentLength != 5 || len(res.Header.Values("Content-Length")) != 1 || string(body) != "ret=1" {
		t.Fatalf("equal lengths did not yield one complete reply: %v", err)
	}
	a := authAttempt{client: &Client{host: "gateway.test"}}
	if err := a.accept(t.Context(), passwordStage, res, body); err != nil || a.cookie != cookie || a.next != nil {
		t.Fatalf("equal lengths did not establish a session: %v", err)
	}
}

// TestCookieScope checks DNS label boundaries, bare IP matching, and all allowed VPN paths.
func TestCookieScope(t *testing.T) {
	for _, tc := range []struct {
		host, attrs string
		usable      bool
	}{
		{"vpn.example.com", "Domain=.EXAMPLE.COM; Path=/remote", true},
		{"vpn.example.com", "Domain=VPN.EXAMPLE.COM; Path=/remote/", true},
		{"vpn.example.com", "Path=/", true},
		{"vpn.example.com", "Domain=pn.example.com", false},
		{"vpn.example.com", "Domain=", false},
		{"vpn.example.com", "Path=/remote/logincheck", false},
		{"vpn.example.com", "Path=/remot", false},
		{"vpn.example.com", "Path=/remote/\u00a0", false},
		{"vpn.example.com", "Domain=vpn.example.com\u00a0", false},
		{"vpn.example.com", "\tPath\t= \t/remote/ \t", true},
		{"vpn.example.com", "Path=/remote; Path=/", false},
		{"vpn.example.com", "Domain=example.com; Domain=vpn.example.com", false},
		{"192.0.2.1", "Domain=192.0.2.1", true},
		{"192.0.2.1", "Domain=0.2.1", false},
		{"2001:db8::1", "Domain=2001:DB8::1", true},
		{"2001:db8::1", "Domain=2001:db8::2", false},
	} {
		res := &http.Response{Header: http.Header{"Set-Cookie": {"SVPNCOOKIE=fixture; " + tc.attrs}}}
		value, count, err := readCookie(res, tc.host)
		if (value != "") != tc.usable || (count == 1) != tc.usable || (err == nil) != tc.usable {
			t.Errorf("host %s, attributes %s: unexpected cookie ownership (usable=%d, invalid=%t)", tc.host, tc.attrs, count, err != nil)
		}
	}
}
