package native

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HTTP limits cap authentication data and response headers independently of XML.
const (
	maxHTTPHeader = 32 * 1024
	maxLoginBody  = 16 * 1024
	maxCookie     = 4096
)

// userAgent matches the browser-style agent FortiGate portals accept. Some gateways
// close the connection without a response when they see Go's default agent.
const userAgent = "Mozilla/5.0 SV1"

// Credentials borrows one account password only for Login. Password is never retained
// by the returned connection; realm and username are form-encoded, never URL paths.
type Credentials struct {
	Username string
	Password []byte
	Realm    string
}

// UnsupportedMFA reports an unexpected second-factor challenge on a native session.
// It is actionable without exposing challenge text or silently changing backends.
type UnsupportedMFA struct{}

// Error reports an unsupported challenge without including gateway fields.
func (*UnsupportedMFA) Error() string {
	return "gateway challenge not supported by native login"
}

// ErrAuthentication identifies a rejected account password.
var ErrAuthentication = errors.New("authentication rejected")

// ErrTunnelDenied identifies an HTTP response where binary tunnel frames are required.
var ErrTunnelDenied = errors.New("gateway refused tunnel mode")

// HTTPError records a fixed request path and numeric non-success status. It excludes
// gateway response text, redirects, and cookies from display and diagnostic output.
type HTTPError struct {
	Path   string
	Status int
}

// Error returns the fixed request path and status without untrusted response text.
func (e *HTTPError) Error() string {
	return fmt.Sprintf("gateway request %s failed with HTTP status %d", e.Path, e.Status)
}

// Connection owns a verified TLS tunnel and XML fallback metadata. Close releases
// local transport resources; Logout separately invalidates the remote session using
// a fresh verified connection. Config must be treated as an immutable snapshot.
// Reads preserve bytes buffered during HTTP parsing and reject HTTP tunnel denials.
type Connection struct {
	net.Conn
	Config   VPNConfig
	client   *Client
	cookie   string
	peerAddr string
	reader   *bufio.Reader
	readMu   sync.Mutex
	prefix   bool
	denied   bool
}

// Read returns tunnel bytes, preserving fragmented or coalesced frame data. The first
// nonempty read checks for an HTTP/1 error prefix without discarding buffered bytes.
// Prefix checking is deferred so gateways waiting for a PPP request do not deadlock
// Login. Read deadlines and Close have their usual net.Conn cancellation semantics.
func (c *Connection) Read(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.denied {
		return 0, ErrTunnelDenied
	}
	if !c.prefix {
		prefix, err := c.reader.Peek(FrameHeaderSize)
		if err != nil {
			if errors.Is(err, io.EOF) && len(prefix) != 0 {
				// Preserve a truncated header so ReadFrame can report unexpected EOF.
				c.prefix = true
				return c.reader.Read(data)
			}
			return 0, err
		}
		c.prefix = true
		if bytes.Equal(prefix, []byte("HTTP/1")) {
			c.denied = true
			return 0, ErrTunnelDenied
		}
	}
	return c.reader.Read(data)
}

// wireHTTP tracks buffered HTTP bytes on one TLS connection until tunnel handoff.
// A bounded header reader prevents net/http's response parser from allocating freely.
type wireHTTP struct {
	conn   net.Conn
	reader *bufio.Reader
	client *Client
}

// Login performs password authentication, allocation, TLS reconnection, XML retrieval,
// and the binary tunnel switch on the configuration connection. ctx and the client
// timeout bound each operation. Failures close partial resources, attempt bounded
// logout after accepted authentication, and return typed trust, MFA, authentication,
// HTTP, or transport errors without server body text.
// Callers own Close and best-effort Logout after a successful return.
func (c *Client) Login(ctx context.Context, credentials Credentials) (*Connection, error) {
	if len(credentials.Password) > 4096 {
		return nil, errors.New("invalid native login credentials")
	}
	credentials.Password = bytes.Clone(credentials.Password)
	attempt, err := c.beginAuth(ctx, credentials)
	if err != nil {
		return nil, err
	}
	defer attempt.close()
	if attempt.next != nil {
		return nil, &UnsupportedMFA{}
	}
	return attempt.allocate(ctx)
}

// Logout sends the session cookie on a fresh connection with the identical TLS trust
// policy. The recorded TLS peer bypasses DNS and retains the gateway host exception
// while tunnel routes are still installed. It honors ctx and the client timeout and
// does not close the tunnel itself.
func (c *Connection) Logout(ctx context.Context) error {
	return c.client.logout(ctx, c.cookie, c.peerAddr)
}

// logout invalidates cookie using a fresh verified connection to the recorded TLS peer,
// independently of any failed or closed tunnel. The configured hostname still controls
// HTTP Host and TLS verification. ctx bounds dialing and the logout HTTP operation.
func (c *Client) logout(ctx context.Context, cookie, peerAddress string) error {
	conn, err := c.connectTo(ctx, peerAddress)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	wire := &wireHTTP{conn: conn, reader: bufio.NewReaderSize(conn, maxHTTPHeader), client: c}
	_, err = wire.get(ctx, "/remote/logout", cookie)
	return err
}

// get requests one bounded successful page without redirects or automatic retries.
func (w *wireHTTP) get(ctx context.Context, path, cookie string) ([]byte, error) {
	response, body, err := w.request(ctx, path, cookie, MaxConfigBytes)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, &HTTPError{Path: path, Status: response.StatusCode}
	}
	return body, nil
}

// send writes an HTTP/1.1 request directly to TLS, with no proxy, redirect, HTTP/2,
// compression, or credential-bearing URL. host overrides only the tunnel Host header.
func (w *wireHTTP) send(path, cookie, host string) error {
	request, err := http.NewRequest(http.MethodGet, "https://"+w.client.address+path, nil)
	if err != nil {
		return errors.New("invalid gateway request")
	}
	request.Header.Set("User-Agent", userAgent)
	if host != "" {
		request.Host = host
	}
	if cookie != "" {
		request.Header.Set("Cookie", cookie)
	}
	return request.Write(w.conn)
}

// request reads bounded headers and a bounded response body on the same connection.
// All parser errors are fixed diagnostics because raw errors may contain server text.
// Its shared reader retains prefetched bytes for the next HTTP request or PPP.
// Completed login replies may close the transport without invalidating authentication.
func (w *wireHTTP) request(ctx context.Context, path, cookie string, limit int64) (*http.Response, []byte, error) {
	finish := w.client.deadline(ctx, w.conn)
	defer finish()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := w.send(path, cookie, ""); err != nil {
		return nil, nil, err
	}
	return w.reply(ctx, path, limit)
}

// httpOWS is the optional whitespace allowed in HTTP header values.
const httpOWS = " \t"

// identityEncoding admits only identity codings and ignores empty HTTP list elements.
func identityEncoding(fields http.Header) bool {
	for _, field := range fields.Values("Content-Encoding") {
		for coding := range strings.SplitSeq(field, ",") {
			if coding = strings.Trim(coding, httpOWS); coding != "" && !strings.EqualFold(coding, "identity") {
				return false
			}
		}
	}
	return true
}

// peekHead bounds the raw response header and leaves prefetched bytes in the shared reader.
func (w *wireHTTP) peekHead() ([]byte, error) {
	for n := 1; ; n++ {
		if n > maxHTTPHeader {
			return nil, ErrInvalidReply
		}
		p, err := w.reader.Peek(n)
		if err != nil {
			if n > 1 && errors.Is(err, io.EOF) {
				return nil, ErrInvalidReply
			}
			return nil, err
		}
		if bytes.HasSuffix(p, []byte("\r\n\r\n")) {
			return p, nil
		}
	}
}

// reply reads one bounded HTTP response without discarding prefetched tunnel bytes.
func (w *wireHTTP) reply(ctx context.Context, path string, limit int64) (*http.Response, []byte, error) {
	head, err := w.peekHead()
	if err != nil {
		return nil, nil, err
	}
	// ReadResponse normalizes transfer framing and can drop both the length and the headers.
	status, fields, _ := bytes.Cut(head, []byte("\n"))
	raw, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(fields))).ReadMIMEHeader()
	if err != nil {
		return nil, nil, ErrInvalidReply
	}
	header := http.Header(raw)
	te := header.Values("Transfer-Encoding")
	lengths := header.Values("Content-Length")
	chunked := len(te) == 1 && strings.EqualFold(te[0], "chunked")
	badFraming := len(te) != 0 && (!chunked || len(lengths) != 0)
	login := path == "/remote/logincheck"
	reader := w.reader
	if badFraming {
		if !login {
			return nil, nil, ErrInvalidReply
		}
		if !chunked {
			return &http.Response{Header: header}, nil, ErrInvalidReply
		}
		reader, err = w.chunkedCleanupReader(len(head), status, header)
		if err != nil {
			return &http.Response{Header: header}, nil, ErrInvalidReply
		}
	}
	// ReadResponse collapses identical lengths but returns no response for conflicting lengths.
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		if login && (badFraming || len(lengths) > 1) {
			// These bounded headers are used only to recover a cookie for logout.
			return &http.Response{Header: header}, nil, ErrInvalidReply
		}
		return nil, nil, ErrInvalidReply
	}
	// Once headers are parsed, login must be able to recover a cookie even on body failure.
	if response.ProtoMajor != 1 || response.ProtoMinor != 1 {
		return response, nil, ErrInvalidReply
	}
	identity := identityEncoding(response.Header)
	// Read bounded chunk framing on rejected logins too: a trailer can change logout ownership.
	if (badFraming || !identity) && (!login || len(response.TransferEncoding) == 0) {
		return response, nil, ErrInvalidReply
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if badFraming || !identity || !identityEncoding(response.Trailer) {
		clear(body)
		return response, nil, ErrInvalidReply
	}
	if err != nil {
		clear(body)
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return response, nil, err
		}
		return response, nil, ErrInvalidReply
	}
	if int64(len(body)) > limit {
		// Do not drain an oversized body; the caller closes this connection on error.
		clear(body)
		return response, nil, ErrInvalidReply
	}
	if err := response.Body.Close(); err != nil {
		clear(body)
		return response, nil, errors.New("failed to close gateway HTTP body")
	}
	// Allocation is followed by TLS reconnection; logout has no subsequent request.
	if response.Close && path != "/remote/logincheck" && path != "/remote/fortisslvpn" && path != "/remote/logout" {
		return nil, nil, errors.New("gateway closed a required HTTP session")
	}
	if err := ctx.Err(); err != nil && path != "/remote/logincheck" {
		return nil, nil, err
	}
	return response, body, nil
}

// chunkedCleanupReader drops conflicting lengths from an already rejected login reply.
// A single chunked coding still permits a bounded trailer scan for logout ownership.
// The replacement reader is never used for a successful reply or subsequent request.
func (w *wireHTTP) chunkedCleanupReader(size int, status []byte, header http.Header) (*bufio.Reader, error) {
	var head bytes.Buffer
	head.Write(status)
	head.WriteByte('\n')
	header.Del("Content-Length")
	if err := header.Write(&head); err != nil {
		return nil, err
	}
	head.WriteString("\r\n")
	if _, err := w.reader.Discard(size); err != nil {
		return nil, err
	}
	return bufio.NewReaderSize(io.MultiReader(&head, w.reader), maxHTTPHeader), nil
}

// formField pairs a compiled form key with its unescaped value.
type formField struct {
	key   string
	value []byte
}

// encodeForm bounds the request and allocates once so growth cannot strand secret copies.
func encodeForm(fields ...formField) ([]byte, error) {
	size := 0
	for _, f := range fields {
		if len(f.value) > 4096 || len(f.key) > 32 || len(fields) > 64 {
			return nil, errors.New("invalid login form")
		}
		size += len(f.key) + 2 + 3*len(f.value)
	}
	out := make([]byte, 0, size)
	const hex = "0123456789ABCDEF"
	for i, f := range fields {
		if i > 0 {
			out = append(out, '&')
		}
		out = append(out, f.key...)
		out = append(out, '=')
		for _, b := range f.value {
			switch {
			case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '-', b == '_', b == '.', b == '~':
				out = append(out, b)
			case b == ' ':
				out = append(out, '+')
			default:
				out = append(out, '%', hex[b>>4], hex[b&15])
			}
		}
	}
	return out, nil
}

// postLogin consumes the form and clears it before waiting for the gateway.
func (w *wireHTTP) postLogin(ctx context.Context, body []byte, readBudget time.Duration) (*http.Response, []byte, error) {
	err := func() error {
		defer clear(body)
		finish := w.client.deadline(ctx, w.conn)
		defer finish()
		if err := ctx.Err(); err != nil {
			return err
		}
		header := "POST /remote/logincheck HTTP/1.1\r\nHost: " + w.client.address + "\r\nUser-Agent: " + userAgent + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
		if n, err := io.WriteString(w.conn, header); err == nil && n != len(header) {
			return io.ErrShortWrite
		} else if err != nil {
			return err
		}
		n, err := w.conn.Write(body)
		if err == nil && n != len(body) {
			return io.ErrShortWrite
		}
		return err
	}()
	if err != nil {
		return nil, nil, err
	}
	finish := ioDeadline(ctx, w.conn, readBudget)
	defer finish()
	res, data, err := w.reply(ctx, "/remote/logincheck", maxLoginBody)
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return res, nil, &loginReadTimeout{err}
	}
	if errors.Is(err, ErrInvalidReply) {
		shape := "headers=unavailable"
		if res != nil {
			if res.StatusCode == 0 {
				_, count, _ := readCookie(res, w.client.host)
				shape = fmt.Sprintf("headers=available framing=invalid cookies=%d", count)
			} else {
				r, _ := parseReply(res, nil, w.client.host)
				shape = r.shape()
			}
		}
		return res, nil, &replyError{err, shape}
	}
	return res, data, err
}
