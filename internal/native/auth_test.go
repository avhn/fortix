package native

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These reply fixtures exercise both classification and cleanup of rejected sessions.
const (
	redirectWithChallenge = "ret=1&redir=/portal?lang=en&tokeninfo=ftm_push&reqid=q"
	redirectWithDenial    = "redir=/portal?lang=en&ret=0&chal_msg=Denied, retry"
	crlfDenial            = "\r\nret=0,chal_msg=Denied"
	spacePush             = " ret=2,tokeninfo=ftm_push,reqid=q"
	bomDenial             = "\xEF\xBB\xBFret=0"
	spacedKeyDenial       = "ret = 0"
	repeatedBOMDenial     = "\xEF\xBB\xBF\xEF\xBB\xBFret=0"
	mixedCasePush         = "RET=0,TokenInfo=ftm_push"
)

// TestAuthDecisionMatrix pins stage-specific failures and valid continuation shapes.
func TestAuthDecisionMatrix(t *testing.T) {
	const code = "ret=2,tokeninfo=,reqid=q,magic=m"
	const push = "ret=2,tokeninfo=ftm_push,reqid=q"
	for i, tc := range []struct {
		stage        loginStage
		status       int
		body, cookie string
		want         error
	}{
		{passwordStage, 405, "", "", ErrAuthentication},
		{passwordStage, 405, "", "SVPNCOOKIE=; Max-Age=0", ErrAuthentication},
		{passwordStage, 405, "", "SVPNCOOKIE=x", ErrSignInRefused},
		{passwordStage, 405, code, "", ErrSignInRefused},
		{codeStage, 405, "", "", ErrSignInRefused},
		{pushStage, 405, "", "", ErrSignInRefused},
		{passwordStage, 200, code, "", nil},
		{passwordStage, 200, push, "", nil},
		{passwordStage, 200, code, "SVPNCOOKIE=; Max-Age=0", nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; Max-Age=0; Path=/remote/logincheck", nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; path=/remote/login; expires=Thu, 01 Jan 1970 00:00:00 GMT", nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; domain=other.example; expires=Thu, 01 Jan 1970 00:00:00 GMT", nil},
		{passwordStage, 200, push, `SVPNCOOKIE=""; Domain=other.example; Max-Age=-1`, nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; Path=/remote/logincheck; Domain=other.example", nil},
		{passwordStage, 200, push, `SVPNCOOKIE=""; Expires=Fri, 09 Jun 1995 11:59:00 GMT`, nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; Expires=Fri, 09 Jun 1995 12:01:00 GMT", nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; Path=/remote/logincheck; Max-Age=0; Expires=invalid", ErrInvalidReply},
		{passwordStage, 200, push, "SVPNCOOKIE=; Domain=other.example; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=1", ErrInvalidReply},
		{passwordStage, 200, code, "SVPNCOOKIE=; mAx-AgE = 0 ", nil},
		{passwordStage, 200, push, "SVPNCOOKIE=; eXpiRes = Thu, 01 Jan 1970 00:00:00 GMT ", nil},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Max-Age = 0", ErrInvalidReply},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Max-Age = invalid", ErrInvalidReply},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Max-Age", ErrInvalidReply},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Max-Age= 20", nil},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Expires = Thu, 01 Jan 1970 00:00:00 GMT", ErrInvalidReply},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Expires = invalid", ErrInvalidReply},
		{passwordStage, 200, "", "SVPNCOOKIE=x; Expires= Fri, 01 Jan 2100 00:00:00 GMT", nil},
		{passwordStage, 200, code, "SVPNCOOKIE=; Max-Age=2", nil},
		{passwordStage, 200, code, "SVPNCOOKIE=x; Max-Age=0", ErrInvalidReply},
		{passwordStage, 200, code, "SVPNCOOKIE=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=10", ErrInvalidReply},
		{passwordStage, 200, "", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "", "", ErrInvalidReply},
		{passwordStage, 200, "ret=1", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "<html>challenge portal</html>", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "<html>a&=b\n==\n</html>", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "<html>a&=b\n==\nchallenge\n</html>", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, redirectWithChallenge, "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, redirectWithChallenge, "", ErrInvalidReply},
		{passwordStage, 200, redirectWithDenial, "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, redirectWithDenial, "", ErrInvalidReply}, // The strict parser rejects the bare "retry" segment.
		{passwordStage, 200, "redir=/portal?lang=en&ret=0&chal_msg=Denied", "", ErrAuthentication},
		{passwordStage, 200, crlfDenial, "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, crlfDenial, "", ErrAuthentication},
		{passwordStage, 200, spacePush, "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, spacePush, "", nil},
		{passwordStage, 200, bomDenial, "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, bomDenial, "", ErrAuthentication},
		{passwordStage, 200, "ret=1&redir=/portal?lang=en&portal=x", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1,portal=x&peer=y", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1&portal=x,peer=y", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1,=unexpected", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1&=unexpected", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1,portal,ret,tokeninfo", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1&challenge", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=1,portal=x\r\npeer=y", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1,redir=/remote/hostcheck_install?auth_type=1&portal=x&rip=y", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1,redir=/remote/hostcheck_install?auth_type=1&portal=x&rip=y", "", ErrInvalidReply},
		{passwordStage, 200, "ret=1,redir=/remote/hostcheck_install?auth_type=1&portal=full-access&rip=192.0.2.1&ret=0&polid=1", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=1,redir=/remote/hostcheck_install?auth_type=1&portal=full-access,challenge=form", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=1&portal=full-access&peer=peer&grp=group&portal=other", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "<html><body data-options='" + strings.Repeat("&class=fixture", 65) + "'></body></html>", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "<html><body data-options='" + strings.Repeat("&class=fixture", 65) + "'></body></html>", "", ErrInvalidReply},
		{passwordStage, 200, "ret=1,chal_msg=fixture", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=1&ret=1", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, " ,\t\xEF\xBB\xBF \xEF\xBB\xBF ReT \t=1 \v\f&peer=bXk=", "SVPNCOOKIE=x", nil},
		{passwordStage, 200, "ret=1&ReT =1", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=1&ChAlLeNgE", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, spacedKeyDenial, "", ErrInvalidReply},
		{passwordStage, 200, repeatedBOMDenial, "", ErrInvalidReply},
		{passwordStage, 200, mixedCasePush, "", ErrInvalidReply},
		{passwordStage, 200, " \xEF\xBB\xBF ret=0", "", ErrAuthentication},
		{passwordStage, 200, "ret=1\r \xEF\xBB\xBF challenge \t", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=1\n\t\xEF\xBB\xBF  ret=1 ", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret= 1", "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, "ret=0", "", ErrAuthentication},
		{passwordStage, 200, "ret=0&=unexpected", "", ErrInvalidReply},
		{passwordStage, 200, "ret=0&chal_msg=fixture", "", ErrAuthentication},
		{passwordStage, 302, "", "", ErrSignInRefused},
		{passwordStage, 401, "chal_msg=<format>", "", ErrSignInRefused},
		{passwordStage, 401, "chal_msg=<forms>&message=<form", "", ErrSignInRefused},
		{passwordStage, 401, "<form>", "", &UnsupportedMFA{}},
		{passwordStage, 401, "<FoRm\taction=/remote/logincheck>", "", &UnsupportedMFA{}},
		{passwordStage, 401, "<form/>", "", &UnsupportedMFA{}},
		{passwordStage, 401, "<form action=/remote/logincheck>", "", &UnsupportedMFA{}},
		{passwordStage, 200, "ret=6", "", &UnsupportedMFA{}},
		{passwordStage, 200, "tokeninfo=ftm_push_extra", "", &UnsupportedMFA{}},
		{passwordStage, 200, "ret=1", "", ErrInvalidReply},
		{passwordStage, 200, code, "SVPNCOOKIE=x", ErrInvalidReply},
		{passwordStage, 200, push + ",reqid=b", "", ErrInvalidReply},
		{passwordStage, 200, push + ",tokeninfo=", "", ErrInvalidReply},
		{passwordStage, 200, "ret=2,reqid=q,tokeninfo=", "", ErrInvalidReply},
		{passwordStage, 200, "ret=2,tokeninfo=ftm_push", "", ErrInvalidReply},
		{passwordStage, 200, push + ",magic=" + strings.Repeat("a", 2049), "", ErrInvalidReply},
		{passwordStage, 200, strings.Repeat("x=1,", 64) + code, "", ErrInvalidReply},
		{pushStage, 200, "ret=0", "", ErrPushNotApproved},
		{pushStage, 200, "ret=0,chal_msg=fixture", "", ErrPushNotApproved},
		{pushStage, 200, code, "", nil},
		{pushStage, 200, strings.Replace(code, "ret=2", "ret=0", 1), "", nil},
		{codeStage, 200, code, "", ErrInvalidReply},
		{codeStage, 200, "ret=0", "", ErrCodeRejected},
		{codeStage, 200, "ret=0&reqid=q", "", ErrInvalidReply},
		{codeStage, 200, "ret=0,tokeninfo=,reqid=q,magic=m", "", nil}} {
		res := &http.Response{StatusCode: tc.status, Header: http.Header{"Date": {cookieGatewayDate}}}
		if tc.cookie != "" {
			res.Header.Add("Set-Cookie", tc.cookie)
		}
		a := authAttempt{client: &Client{host: "gateway.test"}, codes: 1}
		err := a.accept(t.Context(), tc.stage, res, []byte(tc.body))
		var unsupported *UnsupportedMFA
		matches := errors.Is(err, tc.want)
		if errors.As(tc.want, &unsupported) {
			matches = errors.As(err, &unsupported)
		}
		if !matches {
			t.Errorf("row %d stage %d status %d: got %v want %v", i, tc.stage, tc.status, err, tc.want)
		}
		if err == nil && (a.cookie != "") == (a.next != nil) || err != nil && a.next != nil {
			t.Errorf("row %d: wrong successor ownership", i)
		}
		if tc.body == push && tc.want == nil && (a.next == nil || a.next.kind != tokenPush) {
			t.Errorf("row %d: missing push continuation", i)
		}
		if errors.Is(err, ErrAuthentication) != (tc.want == ErrAuthentication) {
			t.Errorf("row %d: wrong password rejection class", i)
		}
		a.discardNext()
	}
}

// TestLoginShape excludes every raw value and uses fixed names and semantic labels.
func TestLoginShape(t *testing.T) {
	const body = "ret=47,tokeninfo=PRIVATE,reqid=PRIVATE,chal_msg=PRIVATE"
	res := &http.Response{StatusCode: 200, Close: true, Header: make(http.Header)}
	r, err := parseReply(res, []byte(body), "gateway.test")
	if err != nil || r.shape() != "status=2xx close=true cookies=0 ret=other tokeninfo=X fields=reqid,ret,tokeninfo" {
		t.Fatalf("unexpected diagnostic: %v %s", err, r.shape())
	}
	res.Header.Set("Set-Cookie", "SVPNCOOKIE=fixture")
	a := authAttempt{client: &Client{host: "gateway.test"}}
	err = a.accept(t.Context(), passwordStage, res, []byte("<html>\n"+body))
	if !errors.Is(err, ErrInvalidReply) || LoginShape(err) != "status=2xx close=true cookies=1 ret=other tokeninfo=X fields=reqid,ret,tokeninfo" {
		t.Fatalf("unexpected cookie-bearing diagnostic: %v %s", err, LoginShape(err))
	}
}

// FuzzLoginReply checks bounded parsing, exclusive ownership, and conflicting auth segments.
func FuzzLoginReply(f *testing.F) {
	f.Add("ret=2,tokeninfo=,reqid=%2B,magic=a+b", "SVPNCOOKIE=; Max-Age=0")
	f.Add("<html/>", `SVPNCOOKIE="x"; Domain=.gateway.test; Path=/remote; Expires=Tue, 09-Jun-2037 10:18:14 GMT`)
	f.Add(redirectWithChallenge, "SVPNCOOKIE=x")
	f.Add(redirectWithDenial, "SVPNCOOKIE=x")
	f.Add(bomDenial, "SVPNCOOKIE=x")
	f.Add(spacedKeyDenial, "SVPNCOOKIE=x")
	f.Add(repeatedBOMDenial, "SVPNCOOKIE=x")
	f.Add(mixedCasePush, "SVPNCOOKIE=x")
	f.Fuzz(func(t *testing.T, body, cookie string) {
		if len(cookie) > maxHTTPHeader {
			return
		}
		r, err := parseReply(&http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {cookie}}}, []byte(body), "gateway.test")
		if len(r.shape()) > 256 {
			t.Fatal("unbounded diagnostic")
		}
		if err != nil {
			return
		}
		conflict := false
		if r.cookie != "" {
			const space, bom = " \t\v\f\r\n", "\xEF\xBB\xBF"
			var seenRet bool
			for part := range strings.FieldsFuncSeq(body, func(c rune) bool { return strings.ContainsRune(",&\r\n", c) }) {
				part = strings.Trim(part, space)
				for strings.HasPrefix(part, bom) {
					part = strings.Trim(strings.TrimPrefix(part, bom), space)
				}
				key, value, hasValue := strings.Cut(part, "=")
				key = strings.ToLower(strings.Trim(key, space))
				switch key {
				case "challenge":
					conflict = true
				case "tokeninfo", "reqid", "magic", "polid", "chal_msg":
					conflict = hasValue
				case "ret":
					conflict = hasValue && (value != "1" || seenRet)
					seenRet = seenRet || hasValue
				}
				if conflict {
					break
				}
			}
		}
		for _, stage := range []loginStage{passwordStage, pushStage, codeStage} {
			a := authAttempt{codes: 1, cookie: r.cookie}
			if err = a.decide(stage, r); err == nil {
				if conflict {
					t.Fatal("accepted cookie with conflicting auth segment")
				}
				if (a.cookie != "") == (a.next != nil) {
					t.Fatal("ambiguous transition")
				}
			}
			a.discardNext()
		}
	})
}

// startChallenge obtains a tested attempt from a local TLS gateway.
func startChallenge(t *testing.T, opts Options) *authAttempt {
	t.Helper()
	c, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.beginAuth(t.Context(), loginCredentials(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.close)
	return a
}

// TestPushApproveDenyTimeout distinguishes rejection, approval, and a held read timeout.
func TestPushApproveDenyTimeout(t *testing.T) {
	for _, mode := range []string{"approve", "deny", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/remote/logout" {
					return
				}
				if err := r.ParseForm(); err != nil {
					t.Error(err)
					return
				}
				if r.Form.Has("credential") {
					_, _ = io.WriteString(w, "ret=2,tokeninfo=ftm_push,reqid=%2B+x")
					return
				}
				if r.Form.Get("reqid") != "%2B+x" || r.Form.Get("ftmpush") != "1" || r.Form.Has("code") || r.Form.Has("magic") {
					t.Error("wrong push form")
				}
				switch mode {
				case "approve":
					w.Header().Set("Set-Cookie", "SVPNCOOKIE=x")
				case "deny":
					_, _ = io.WriteString(w, "ret=0")
				case "timeout":
					w.Header().Set("Content-Length", "6")
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-release
				}
			})
			a := startChallenge(t, opts)
			err := a.push(t.Context(), 100*time.Millisecond)
			if mode == "approve" {
				if err != nil || a.cookie == "" {
					t.Fatal("missing approval", err)
				}
			} else if !errors.Is(err, ErrPushNotApproved) || errors.Is(err, ErrAuthentication) {
				t.Fatal("incorrect push failure", err)
			}
			if a.next != nil {
				t.Fatal("push remained replayable")
			}
		})
	}
}

// TestWrongCodeReplacement requires new continuation fields after the first rejection.
func TestWrongCodeReplacement(t *testing.T) {
	var calls atomic.Int32
	_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		i := calls.Add(1)
		if i == 1 {
			_, _ = io.WriteString(w, "ret=2,reqid=q1,tokeninfo=,magic=m1")
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		if r.Form.Has("credential") || r.Form.Has("ftmpush") || !r.Form.Has("code2") || r.Form.Get("magic") != fmt.Sprintf("m%d", i-1) || r.Form.Get("reqid") != fmt.Sprintf("q%d", i-1) || r.Form.Get("code") != "a+%" {
			t.Error("incorrect code fields")
		}
		_, _ = fmt.Fprintf(w, "ret=0,reqid=q%d,tokeninfo=ftm_push,magic=m%d", i, i)
	})
	a := startChallenge(t, opts)
	for i := range 2 {
		owned := []byte("a+%")
		err := a.code(t.Context(), owned)
		if !bytes.Equal(owned, []byte{0, 0, 0}) || i == 0 && err != nil || i == 1 && !errors.Is(err, ErrCodeRejected) {
			t.Fatal("incorrect retry or ownership", err)
		}
	}
	if a.next != nil {
		t.Fatal("third code permitted")
	}
}

// TestContinuationEOFAndBufferedBytes requires a clean stream before selecting a peer.
func TestContinuationEOFAndBufferedBytes(t *testing.T) {
	for _, mode := range []string{"eof", "reset", "close", "buffered", "buffered-close"} {
		t.Run(mode, func(t *testing.T) {
			var writes atomic.Int32
			read := make(chan struct{})
			server, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				if writes.Add(1) > 1 {
					_, _ = io.WriteString(w, "ret=0")
					return
				}
				c, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = c.Close() }()
				body := "ret=2,tokeninfo=,magic=m,reqid=q"
				closeHeader, extra := "", ""
				if strings.Contains(mode, "close") {
					closeHeader = "Connection: close\r\n"
				}
				if strings.Contains(mode, "buffered") {
					extra = "unsolicited"
				}
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s%s", closeHeader, len(body), body, extra)
				if mode == "reset" {
					<-read
					_ = c.(*tls.Conn).NetConn().(*net.TCPConn).SetLinger(0)
					_ = c.(*tls.Conn).NetConn().Close()
				}
			})
			dial := opts.DialContext
			var dials atomic.Int32
			opts.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if dials.Add(1) > 1 && address != server.Listener.Addr().String() {
					t.Error("fresh connection re-resolved hostname")
				}
				return dial(ctx, network, address)
			}
			a := startChallenge(t, opts)
			close(read)
			if mode == "eof" || mode == "reset" {
				// A person answers long after the gateway closed. Windows may report either
				// mode as a reset.
				if _, err := a.wire.reader.Peek(1); err == nil {
					t.Fatal("expected a closed connection")
				}
			}
			err := a.code(t.Context(), []byte("1"))
			if strings.Contains(mode, "buffered") {
				if !errors.Is(err, ErrInvalidReply) || dials.Load() != 1 || writes.Load() != 1 {
					t.Fatal("ignored buffered bytes", err)
				}
				if LoginShape(err) != "stage=continuation desync" {
					t.Fatal("missing fixed continuation diagnostic")
				}
			} else if !errors.Is(err, ErrCodeRejected) || dials.Load() != 2 || writes.Load() != 2 {
				t.Fatal("did not continue via fresh TLS", err)
			}
		})
	}
}

// failingWriter injects a failed first write without disturbing the pre-write probe.
type failingWriter struct {
	net.Conn
	n, calls int
}

// Write reports partial progress and a transport failure.
func (w *failingWriter) Write([]byte) (int, error) { w.calls++; return w.n, io.ErrClosedPipe }

// TestPartialWriteNeverReplays covers failures even before the first byte is confirmed.
func TestPartialWriteNeverReplays(t *testing.T) {
	for _, n := range []int{0, 1} {
		_, opts := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ret=2,tokeninfo=,magic=m,reqid=q")
		})
		a := startChallenge(t, opts)
		fail := &failingWriter{Conn: a.wire.conn, n: n}
		a.wire.conn = fail
		for range 2 {
			if err := a.code(t.Context(), []byte("1")); !errors.Is(err, ErrSessionExpired) {
				t.Fatal(err)
			}
		}
		if fail.calls != 1 {
			t.Fatal("replayed a failed write")
		}
	}
}

// deadlineRecorder records the budgets applied to the transport, excluding deadline resets.
type deadlineRecorder struct {
	net.Conn
	budgets []time.Duration
}

// SetDeadline records a nonzero deadline and applies it to the underlying connection.
func (c *deadlineRecorder) SetDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		c.budgets = append(c.budgets, time.Until(deadline))
	}
	return c.Conn.SetDeadline(deadline)
}

// TestPushReadOutlivesWriteBudget checks the actual probe, write, and held-read deadlines.
func TestPushReadOutlivesWriteBudget(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/remote/logout" {
			return
		}
		if r.FormValue("ftmpush") == "1" {
			close(entered)
			<-release
			w.Header().Set("Set-Cookie", "SVPNCOOKIE=x")
			return
		}
		_, _ = io.WriteString(w, "ret=2,tokeninfo=ftm_push,reqid=q")
	})
	a := startChallenge(t, opts)
	const ordinary, human = time.Minute, 2 * time.Minute
	a.client.timeout = ordinary
	conn := &deadlineRecorder{Conn: a.wire.conn}
	a.wire.conn = conn
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer unblock()
	done := make(chan struct{})
	var err error
	go func() { defer close(done); err = a.push(ctx, human) }()
	t.Cleanup(func() { <-done }) // Join before startChallenge closes the attempt.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	select {
	case <-entered:
		unblock()
	case <-done:
		t.Fatal("worker exited before writing its push", err)
	case <-deadline.C:
		t.Fatal("gateway did not receive the push")
	}
	select {
	case <-done:
		if err != nil || a.cookie == "" {
			t.Fatal("held push failed", err)
		}
	case <-deadline.C:
		t.Fatal("worker did not finish reading the push reply")
	}
	if b := conn.budgets; len(b) != 3 || b[0] > 5*time.Millisecond || b[1] <= ordinary/2 || b[1] > ordinary || b[2] <= ordinary || b[2] > human {
		t.Fatalf("unexpected probe, write, and read budgets: %v", b)
	}
}

// TestExpiredCode rejects an interrupted exchange without reusing its challenge.
func TestExpiredCode(t *testing.T) {
	_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code") == "" {
			_, _ = io.WriteString(w, "ret=2,tokeninfo=,reqid=q,magic=m")
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	})
	a := startChallenge(t, opts)
	err := a.code(t.Context(), []byte("1"))
	if !errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrAuthentication) || a.next != nil {
		t.Fatal("interrupted code remained valid", err)
	}
}
