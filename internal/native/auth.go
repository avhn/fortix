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
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/avhn/fortix/internal/profile"
)

// authAttempt owns the current transport and any accepted session until handoff.
type authAttempt struct {
	client                            *Client
	wire                              *wireHTTP
	peerAddr, cookie, username, realm string
	next                              *continuation
	closing, allocating, pushed       bool
	codes                             int
}

// beginAuth consumes the password and acquires a session without allocating a tunnel.
func (c *Client) beginAuth(ctx context.Context, credentials Credentials, sent *atomic.Bool) (*authAttempt, error) {
	if !profile.ValidUsername(credentials.Username) || len(credentials.Password) == 0 || len(credentials.Password) > 4096 || len(credentials.Realm) > 256 {
		clear(credentials.Password)
		return nil, errors.New("invalid native login credentials")
	}
	form, err := encodeForm(formField{"username", []byte(credentials.Username)}, formField{"credential", credentials.Password}, formField{"realm", []byte(credentials.Realm)}, formField{"ajax", []byte("1")})
	clear(credentials.Password)
	if err != nil {
		return nil, err
	}
	first, err := c.connect(ctx)
	if err != nil {
		clear(form)
		return nil, err
	}
	a := &authAttempt{client: c, username: credentials.Username, realm: credentials.Realm, peerAddr: first.RemoteAddr().String(), wire: &wireHTTP{conn: first, reader: bufio.NewReaderSize(first, maxHTTPHeader), client: c}}
	ok := false
	defer func() {
		if !ok {
			a.close()
		}
	}()
	if sent != nil {
		sent.Store(true)
	}
	response, body, err := a.postLogin(ctx, form, c.timeout)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	defer clear(body)
	if err := a.accept(ctx, passwordStage, response, body); err != nil {
		return nil, err
	}
	ok = true
	return a, nil
}

// close releases owned resources, logging out once even after caller cancellation.
func (a *authAttempt) close() {
	a.discardNext()
	if a.wire != nil {
		_ = a.wire.conn.Close()
		a.wire = nil
	}
	if a.cookie != "" {
		ctx, cancel := context.WithTimeout(context.Background(), min(a.client.timeout, 5*time.Second))
		defer cancel()
		_ = a.client.logout(ctx, a.cookie, a.peerAddr)
		a.cookie = ""
	}
}

// allocate transfers the authenticated session only after the binary tunnel switch.
func (a *authAttempt) allocate(ctx context.Context) (*Connection, error) {
	if a.cookie == "" || a.allocating {
		return nil, ErrInvalidReply
	}
	a.allocating = true
	if err := a.prepare(ctx); err != nil {
		return nil, err
	}
	wire, c, cookie := a.wire, a.client, a.cookie
	// Allocation statuses vary by firmware (current releases answer /remote/index with
	// 403), so any complete response is accepted; the configuration fetch must succeed.
	for _, path := range []string{"/remote/index", "/remote/fortisslvpn"} {
		if _, _, err := wire.request(ctx, path, cookie, MaxConfigBytes); err != nil {
			return nil, err
		}
	}
	// The gateway requires a new TLS connection before config, then reuses it for PPP.
	_ = wire.conn.Close()
	second, err := c.connectTo(ctx, a.peerAddr)
	if err != nil {
		return nil, err
	}
	wire = &wireHTTP{conn: second, reader: bufio.NewReaderSize(second, maxHTTPHeader), client: c}
	a.wire = wire
	xmlBody, err := wire.get(ctx, "/remote/fortisslvpn_xml", cookie)
	if err != nil {
		return nil, err
	}
	config, err := ParseConfig(bytes.NewReader(xmlBody))
	if err != nil {
		return nil, err
	}
	finish := c.deadline(ctx, second)
	err = wire.send("/remote/sslvpn-tunnel", cookie, "sslvpn")
	finish()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.cookie = ""
	a.wire = nil
	return &Connection{Conn: second, Config: config, client: c, cookie: cookie, peerAddr: a.peerAddr, reader: wire.reader}, nil
}

// loginReadTimeout distinguishes a held response from an interrupted request write.
type loginReadTimeout struct{ error }

// Unwrap preserves the underlying deadline for non-push operations.
func (e *loginReadTimeout) Unwrap() error { return e.error }

// Wire errors never classify a factor failure as a bad account password.
var (
	ErrCodeRejected    = errors.New("second-factor code rejected")
	ErrPushNotApproved = errors.New("push not approved; reconnect in prompt mode to enter a code")
	ErrSessionExpired  = errors.New("second-factor session expired; reconnect")
	ErrInvalidReply    = errors.New("invalid gateway reply")
	ErrSignInRefused   = errors.New("gateway refused sign-in")
)

// loginStage identifies the request that produced a reply.
type loginStage uint8

const (
	passwordStage loginStage = iota
	pushStage
	codeStage
)

// tokenClass distinguishes a missing field from an explicit empty challenge.
type tokenClass uint8

const (
	tokenAbsent tokenClass = iota
	tokenEmpty
	tokenPush
	tokenUnknown
)

// continuation owns only bounded fields required for one subsequent request.
type continuation struct {
	kind                                   tokenClass
	reqid, polid, grp, portal, peer, magic []byte
	shape                                  string // Value-free diagnostic if the reply cannot be used for code entry.
}

// discardNext clears the consumed challenge before another result can replace it.
func (a *authAttempt) discardNext() {
	if n := a.next; n != nil {
		for _, v := range [][]byte{n.reqid, n.polid, n.grp, n.portal, n.peer, n.magic} {
			clear(v)
		}
		a.next = nil
	}
}

// loginKeys are the only retained field names, in diagnostic sort order.
var loginKeys = [...]string{"chal_msg", "challenge", "grp", "magic", "peer", "polid", "portal", "reqid", "ret", "tokeninfo"}

// loginReply borrows values only while the response buffer remains live.
type loginReply struct {
	fields          map[string][]byte
	status, cookies int
	closing         bool
	token           tokenClass
	cookie          string
	htmlForm        bool
}

// loginWhitespace is the ASCII whitespace permitted at segment edges.
const loginWhitespace = " \t\v\f\r\n"

// loginSeparator identifies segment boundaries without guessing the reply format.
func loginSeparator(c rune) bool { return c == ',' || c == '&' || c == '\r' || c == '\n' }

// trimLoginPrefix skips leading ASCII whitespace and one BOM, or all BOMs for a cookie reply.
func trimLoginPrefix(part []byte, allBOMs bool) []byte {
	part = bytes.TrimLeft(part, loginWhitespace)
	for {
		after, ok := bytes.CutPrefix(part, []byte("\xEF\xBB\xBF"))
		if !ok {
			return part
		}
		part = bytes.TrimLeft(after, loginWhitespace)
		if !allBOMs {
			return part
		}
	}
}

// hasFormStart detects an HTML form start tag without matching longer tag names.
func hasFormStart(body []byte) bool {
	for {
		_, tag, ok := bytes.Cut(body, []byte("<"))
		if !ok {
			return false
		}
		if len(tag) > 4 && bytes.EqualFold(tag[:4], []byte("form")) && strings.IndexByte(loginWhitespace+">/", tag[4]) >= 0 {
			return true
		}
		body = tag
	}
}

// recordField retains a known field for classification or a value-free diagnostic.
func (r *loginReply) recordField(key string, value []byte) {
	r.fields[key] = value
	if key == "tokeninfo" {
		switch string(value) {
		case "":
			r.token = tokenEmpty
		case "ftm_push":
			r.token = tokenPush
		default:
			r.token = tokenUnknown
		}
	}
}

// scanCookieBody rejects auth segments that contradict success and ignores all other text.
func (r *loginReply) scanCookieBody(body []byte) error {
	var err error
	for part := range bytes.FieldsFuncSeq(body, loginSeparator) {
		part = bytes.TrimRight(trimLoginPrefix(part, true), loginWhitespace)
		name, value, has := bytes.Cut(part, []byte("="))
		if !has && !bytes.EqualFold(name, []byte("challenge")) {
			continue
		}
		key := strings.ToLower(string(bytes.Trim(name, loginWhitespace)))
		switch key {
		case "ret":
			if _, seen := r.fields[key]; seen || !bytes.Equal(value, []byte("1")) {
				err = ErrInvalidReply
			}
		case "tokeninfo", "reqid", "magic", "polid", "chal_msg", "challenge":
			err = ErrInvalidReply
		default:
			continue
		}
		// Keep the first occurrence of each auth key for the shape diagnostic.
		if _, seen := r.fields[key]; !seen {
			r.recordField(key, value)
		}
	}
	return err
}

// parseReply recognizes complete fields without decoding literal percent or plus bytes.
// The configured host controls whether any session cookie is usable.
func parseReply(res *http.Response, body []byte, host string) (loginReply, error) {
	r := loginReply{fields: make(map[string][]byte), status: res.StatusCode, closing: res.Close}
	var err error
	r.cookie, r.cookies, err = readCookie(res, host)
	if len(body) > maxLoginBody {
		return r, ErrInvalidReply
	}
	r.htmlForm = res.StatusCode == http.StatusUnauthorized && hasFormStart(body)
	if r.cookie != "" {
		if scanErr := r.scanCookieBody(body); scanErr != nil {
			return r, scanErr
		}
		return r, err
	}
	count := 0
	for part := range bytes.FieldsFuncSeq(body, loginSeparator) {
		part = trimLoginPrefix(part, false)
		if len(part) == 0 {
			continue
		}
		name, v, has := bytes.Cut(part, []byte("="))
		if len(name) == 0 || !r.htmlForm && (!has && r.status == 200 || has && bytes.IndexFunc(part, loginControl) >= 0) {
			return r, ErrInvalidReply
		}
		if has {
			count++
			if count > 64 {
				return r, ErrInvalidReply
			}
		}
		for _, key := range loginKeys {
			if !bytes.Equal(name, []byte(key)) {
				continue
			}
			if _, dup := r.fields[key]; !has || dup || len(v) > 2048 || bytes.IndexFunc(v, loginControl) >= 0 {
				return r, ErrInvalidReply
			}
			r.recordField(key, v)
			break
		}
	}
	return r, err
}

// loginControl reports controls forbidden in parsed login fields.
func loginControl(c rune) bool { return c < 32 || c == 127 }

// readCookie separates clearing cookies from usable session credentials. Duplicates
// across headers and trailers, or any session cookie in a trailer, invalidate login.
// A single distinct usable wire value is returned for cleanup; ambiguous values are not.
func readCookie(res *http.Response, host string) (string, int, error) {
	occurrences, usable := 0, 0
	value := ""
	invalid := false
	var gatewayDate time.Time
	if dates := res.Header.Values("Date"); len(dates) == 1 {
		gatewayDate = parseGatewayDate(dates[0])
	}
	for i, headers := range [...]http.Header{res.Header, res.Trailer} {
		for _, line := range headers.Values("Set-Cookie") {
			pair, attrs, _ := strings.Cut(line, ";")
			name, v, ok := strings.Cut(pair, "=")
			if strings.Trim(name, httpOWS) != "SVPNCOOKIE" {
				continue
			}
			occurrences++
			if i == 1 {
				invalid = true // A trailer value can be used only for logout.
			}
			v = strings.Trim(v, httpOWS)
			empty := v == "" || v == `""`
			if !ok || !validCookieValue(v) || !validCookieAttrs(attrs, host, empty, gatewayDate) {
				invalid = true
				continue
			}
			if !empty {
				usable++
				if usable == 1 {
					value = v
				} else if value != v {
					value = ""
				}
			}
		}
	}
	if value != "" {
		value = "SVPNCOOKIE=" + value
	}
	if invalid || occurrences > 1 {
		return value, usable, ErrInvalidReply
	}
	return value, usable, nil
}

// validCookieValue admits bounded cookie-octets, allowing one quote pair without changing the wire value.
func validCookieValue(value string) bool {
	if len(value) > maxCookie {
		return false
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	for i := range len(value) {
		b := value[i]
		if b < 0x21 || b > 0x7e || strings.ContainsRune("\";,\\", rune(b)) {
			return false
		}
	}
	return true
}

// validCookieAttrs rejects malformed, duplicate, or contradictory expiry attributes.
// A zero gatewayDate means Expires can be validated but cannot determine expiry.
// Empty cookies are clearing directives; only nonempty cookies must be live and in scope.
func validCookieAttrs(attrs, host string, empty bool, gatewayDate time.Time) bool {
	var haveAge, haveExpires, haveDomain, havePath bool
	var ageExpired, expiresExpired bool
	for attr := range strings.SplitSeq(attrs, ";") {
		key, v, _ := strings.Cut(attr, "=")
		v = strings.Trim(v, httpOWS)
		switch strings.ToLower(strings.Trim(key, httpOWS)) {
		case "expires":
			when, ok := parseCookieDate(v)
			if haveExpires || !ok {
				return false
			}
			haveExpires = true
			expiresExpired = !gatewayDate.IsZero() && !when.After(gatewayDate)
		case "max-age":
			digits, negative := strings.CutPrefix(v, "-")
			age, err := strconv.ParseUint(digits, 10, 63)
			if haveAge || err != nil || len(digits) > 1 && digits[0] == '0' {
				return false
			}
			haveAge = true
			ageExpired = negative || age == 0
		case "domain":
			if !empty && (haveDomain || !cookieDomainMatches(host, v)) {
				return false
			}
			haveDomain = true
		case "path":
			if !empty && (havePath || v != "/" && v != "/remote" && v != "/remote/") {
				return false
			}
			havePath = true
		}
	}
	if haveAge && haveExpires && !gatewayDate.IsZero() && ageExpired != expiresExpired {
		return false
	}
	return empty || !ageExpired && !expiresExpired
}

// cookieDomainMatches allows equal hosts or a DNS suffix at a label boundary, never an IP suffix.
func cookieDomainMatches(host, domain string) bool {
	domain = strings.TrimPrefix(domain, ".")
	if !validHost(domain) {
		return false
	}
	return strings.EqualFold(host, domain) || net.ParseIP(host) == nil && net.ParseIP(domain) == nil &&
		strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(domain))
}

// shape formats only semantic classes and compiled field names; no raw values escape.
func (r loginReply) shape() string {
	ret := "missing"
	if v, ok := r.fields["ret"]; ok {
		switch string(v) {
		case "0":
			ret = "ret0"
		case "1":
			ret = "ret1"
		case "2":
			ret = "ret2"
		case "6":
			ret = "ret6"
		default:
			ret = "other"
		}
	}
	names := []string{}
	for _, k := range loginKeys {
		if _, ok := r.fields[k]; ok && k != "chal_msg" {
			names = append(names, k)
		}
	}
	return fmt.Sprintf("status=%dxx close=%t cookies=%d ret=%s tokeninfo=%s fields=%s", r.status/100, r.closing, r.cookies, ret, [...]string{"absent", "E", "F", "X"}[r.token], strings.Join(names, ","))
}

// replyError carries only the fixed shape for later diagnostic wiring.
type replyError struct {
	cause error
	shape string
}

// Error excludes shape details from user-visible failures.
func (e *replyError) Error() string { return e.cause.Error() }

// Unwrap preserves fixed error identity for the caller.
func (e *replyError) Unwrap() error { return e.cause }

// Shape exposes only the preformatted, value-free diagnostic.
func (e *replyError) Shape() string { return e.shape }

// postLogin retains a uniquely usable cookie from parsed headers and trailers on wire failure.
func (a *authAttempt) postLogin(ctx context.Context, form []byte, budget time.Duration) (*http.Response, []byte, error) {
	res, body, err := a.wire.postLogin(ctx, form, budget)
	if err != nil && res != nil {
		a.cookie, _, _ = readCookie(res, a.client.host)
	}
	return res, body, err
}

// accept owns any uniquely usable cookie before classifying the reply or honoring cancellation.
func (a *authAttempt) accept(ctx context.Context, stage loginStage, res *http.Response, body []byte) error {
	r, err := parseReply(res, body, a.client.host)
	a.cookie = r.cookie
	if err == nil {
		err = a.decide(stage, r)
	}
	if ctx.Err() != nil {
		a.discardNext()
		return ctx.Err()
	}
	var unsupported *UnsupportedMFA
	if errors.Is(err, ErrInvalidReply) || errors.As(err, &unsupported) {
		return &replyError{err, r.shape()}
	}
	return err
}

// decide selects the sole legal transition for this stage and response shape.
func (a *authAttempt) decide(stage loginStage, r loginReply) error {
	f := r.fields
	ret := string(f["ret"])
	_, hasRet := f["ret"]
	_, named := f["challenge"]
	if named && r.token != tokenAbsent {
		return ErrInvalidReply
	}
	extra := len(f)
	if hasRet {
		extra--
	}
	a.closing = r.closing
	if named || ret == "6" || r.htmlForm {
		return &UnsupportedMFA{}
	}
	if r.status != 200 {
		// Older gateways can reject a password with a bare 405.
		if stage == passwordStage && r.status == http.StatusMethodNotAllowed && r.cookies == 0 && len(f) == 0 {
			return ErrAuthentication
		}
		return ErrSignInRefused
	}
	if r.cookies == 1 {
		return nil
	}
	if _, hasMessage := f["chal_msg"]; hasMessage {
		extra--
	}
	if r.token == tokenUnknown {
		return &UnsupportedMFA{}
	}
	if ret == "0" && extra == 0 {
		switch stage {
		case passwordStage:
			return ErrAuthentication
		case pushStage:
			return ErrPushNotApproved
		case codeStage:
			return ErrCodeRejected
		}
	}
	if r.token != tokenPush && r.token != tokenEmpty || len(f["reqid"]) == 0 {
		return ErrInvalidReply
	}
	switch stage {
	case passwordStage:
		if ret != "2" {
			return ErrInvalidReply
		}
	case pushStage:
		if ret != "2" && ret != "0" {
			return ErrInvalidReply
		}
	case codeStage:
		if ret != "0" {
			return ErrInvalidReply
		}
	}
	if (stage != passwordStage || r.token != tokenPush) && len(f["magic"]) == 0 {
		return ErrInvalidReply
	}
	if stage == codeStage && a.codes >= 2 {
		return ErrCodeRejected
	}
	a.next = &continuation{kind: r.token, reqid: bytes.Clone(f["reqid"]), magic: bytes.Clone(f["magic"]), polid: bytes.Clone(f["polid"]), grp: bytes.Clone(f["grp"]), portal: bytes.Clone(f["portal"]), peer: bytes.Clone(f["peer"])}
	if len(a.next.magic) == 0 {
		a.next.shape = r.shape()
	}
	return nil
}

// prepare probes only before writing. An observed closure permits a fresh verified dial.
func (a *authAttempt) prepare(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := a.wire
	if w == nil {
		return net.ErrClosed
	}
	if w.reader.Buffered() != 0 {
		return ErrInvalidReply
	}
	if !a.closing {
		finish := ioDeadline(ctx, w.conn, min(5*time.Millisecond, a.client.timeout))
		_, err := w.reader.Peek(1)
		finish()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var timeout net.Error
		// The system reports a dead connection as a reset, and Windows does so even after an
		// orderly close. Nothing was written since the last reply, so nothing can replay.
		var reset syscall.Errno
		switch {
		case err == nil:
			return ErrInvalidReply
		case errors.As(err, &timeout) && timeout.Timeout():
			return nil
		case !errors.Is(err, io.EOF) && !errors.As(err, &reset):
			return err
		}
	}
	_ = w.conn.Close()
	a.wire = nil
	conn, err := a.client.connectTo(ctx, a.peerAddr)
	if err != nil {
		return err
	}
	a.wire = &wireHTTP{conn: conn, reader: bufio.NewReaderSize(conn, maxHTTPHeader), client: a.client}
	a.closing = false
	return nil
}

// push submits a single authorized notification with a separately bounded human wait.
func (a *authAttempt) push(ctx context.Context, human time.Duration) error {
	return a.continueLogin(ctx, pushStage, nil, human)
}

// code consumes one answer without retransmitting the account password.
func (a *authAttempt) code(ctx context.Context, owned []byte) error {
	return a.continueLogin(ctx, codeStage, owned, a.client.timeout)
}

// continueLogin consumes the challenge even on write failure, so a request cannot replay.
func (a *authAttempt) continueLogin(ctx context.Context, stage loginStage, owned []byte, budget time.Duration) error {
	n := a.next
	if n == nil {
		clear(owned)
		return ErrSessionExpired
	}
	if err := ctx.Err(); err != nil {
		clear(owned)
		a.discardNext()
		return err
	}
	if stage == pushStage && (a.pushed || a.codes != 0 || n.kind != tokenPush || budget <= 0) || stage == codeStage && (len(n.magic) == 0 || len(owned) == 0 || len(owned) > 64 || bytes.IndexFunc(owned, func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0) {
		clear(owned)
		a.discardNext()
		return ErrInvalidReply
	}
	fields := []formField{{"username", []byte(a.username)}, {"realm", []byte(a.realm)}, {"reqid", n.reqid}, {"polid", n.polid}, {"grp", n.grp}, {"portal", n.portal}, {"peer", n.peer}}
	if stage == pushStage {
		a.pushed = true
		fields = append(fields, formField{"ftmpush", []byte("1")})
	} else {
		a.codes++
		fields = append(fields, formField{"code", owned}, formField{"code2", nil}, formField{"magic", n.magic})
	}
	form, err := encodeForm(fields...)
	clear(owned)
	a.discardNext()
	if err != nil {
		return err
	}
	if err = a.prepare(ctx); err != nil {
		clear(form)
		if errors.Is(err, ErrInvalidReply) {
			err = &replyError{err, "stage=continuation desync"}
		}
	} else {
		var res *http.Response
		var body []byte
		res, body, err = a.postLogin(ctx, form, budget)
		if err == nil {
			defer clear(body)
			return a.accept(ctx, stage, res, body)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var cert *CertificateRejected
	var held *loginReadTimeout
	switch {
	case errors.Is(err, ErrInvalidReply), errors.As(err, &cert):
		return err
	case stage == pushStage && errors.As(err, &held):
		return ErrPushNotApproved
	default:
		return ErrSessionExpired
	}
}
