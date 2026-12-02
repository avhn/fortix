package native

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/ppp"
	"github.com/avhn/fortix/internal/profile"
)

// TestNativeNegotiatedUnnumbered discards every advertised peer before metadata reaches
// the session, including a public gateway, LAN address, missing address and invalid IPv4.
// Negotiated local IP, DNS, MTU and pushed XML policy keep their original sources.
func TestNativeNegotiatedUnnumbered(t *testing.T) {
	local := netip.MustParseAddr("10.99.0.2")
	config := VPNConfig{AssignedIP: netip.MustParseAddr("10.99.0.90"), Domains: []string{"corp.example.com"}, SplitRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	for _, peer := range []string{"198.51.100.5", "192.0.2.1", "169.254.1.1", "10.99.0.2", "", "0.0.0.0", "2001:db8::1"} {
		t.Run(peer, func(t *testing.T) {
			advertised, _ := netip.ParseAddr(peer)
			info := ppp.Negotiated{LocalIP: local, PeerIP: advertised, MRU: 1400, PeerMRU: 1354, PrimaryDNS: netip.MustParseAddr("10.20.0.1"), SecondaryDNS: netip.MustParseAddr("10.20.0.2")}
			got, err := nativeNegotiated(info, config)
			want := backend.Negotiated{LocalIP: local, PeerIP: local, MTU: 1354, DNS: []netip.Addr{info.PrimaryDNS, info.SecondaryDNS}, Suffix: "corp.example.com", PushedPrefixes: config.SplitRoutes}
			if err != nil || !reflect.DeepEqual(got, want) || info.PeerIP != advertised {
				t.Fatalf("advertised peer escaped native boundary: %+v (%v)", got, err)
			}
		})
	}
}

// TestNativeNegotiatedRequiresLocal refuses missing or unusable PPP local addresses.
// Neither a valid advertised peer nor XML's assigned address can replace negotiation.
func TestNativeNegotiatedRequiresLocal(t *testing.T) {
	for _, local := range []string{"", "0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "2001:db8::1"} {
		t.Run(local, func(t *testing.T) {
			address, _ := netip.ParseAddr(local)
			info := ppp.Negotiated{LocalIP: address, PeerIP: netip.MustParseAddr("198.51.100.5"), MRU: 1354, PeerMRU: 1354}
			config := VPNConfig{AssignedIP: netip.MustParseAddr("10.99.0.2")}
			if _, err := nativeNegotiated(info, config); err == nil {
				t.Fatal("unusable negotiated local address accepted")
			}
		})
	}
}

// TestOutcomeTimeoutPhase distinguishes fatal setup deadlines from retryable data
// transport loss, preserving graceful cancellation after an explicit Stop.
func TestOutcomeTimeoutPhase(t *testing.T) {
	for _, activated := range []bool{false, true} {
		for _, err := range []error{context.DeadlineExceeded, fmt.Errorf("TLS write: %w", os.ErrDeadlineExceeded)} {
			tunnel := &Tunnel{ctx: context.Background(), activated: activated}
			want := backend.TimeoutFailure
			if activated {
				want = backend.TransportFailure
			}
			if got := tunnel.outcome(err); got.Failure != want {
				t.Fatalf("activated=%v error=%v outcome=%+v, want %s", activated, err, got, want)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tunnel := &Tunnel{ctx: ctx, activated: true}
	if got := tunnel.outcome(context.Canceled); got != (backend.Outcome{}) {
		t.Fatalf("explicit stop produced failure: %+v", got)
	}
	if got := tunnel.outcome(ppp.ErrRenegotiation); got.Failure != backend.TransportFailure {
		t.Fatalf("renegotiation is not transport loss: %+v", got)
	}
}

// factorTunnel bypasses only profile admission to exercise the real worker against local TLS.
func factorTunnel(t *testing.T, opts Options, mode string, ack func(context.Context) error) *Tunnel {
	t.Helper()
	p := profile.Profile{ID: "work", Username: "fixture", MFA: profile.MFA{Mode: mode}}
	b := NewBackend(BackendOptions{Client: func(profile.Profile) (*Client, error) { return NewClient(opts) }})
	attempt := backend.Attempt{Profile: p.ID, Generation: 7, Config: backend.Config{Profile: p, PushPermit: true, Human: time.Second}, Hooks: backend.Hooks{StartPush: ack}}
	tunnel, err := b.newTunnel(t.Context(), attempt, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnel.Stop(context.Background()); _ = tunnel.Wait() })
	return tunnel
}

// TestPushAckBeforeWrite checks both successful and refused actor acknowledgements.
func TestPushAckBeforeWrite(t *testing.T) {
	for _, grant := range []bool{true, false} {
		var permitted atomic.Bool
		var writes atomic.Int32
		entered, release := make(chan struct{}), make(chan struct{})
		_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("ftmpush") == "1" {
				if !permitted.Load() {
					t.Error("push written before permit")
				}
				writes.Add(1)
				_, _ = io.WriteString(w, "ret=0")
				return
			}
			_, _ = io.WriteString(w, "ret=2,reqid=q,tokeninfo=ftm_push")
		})
		tunnel := factorTunnel(t, opts, "push", func(ctx context.Context) error {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			permitted.Store(grant)
			if !grant {
				return ErrNewConnect
			}
			return nil
		})
		r := (<-tunnel.Events()).(backend.CredentialRequested).Request
		if err := tunnel.Answer(t.Context(), r, []byte("fixture")); err != nil {
			t.Fatal(err)
		}
		<-entered
		close(release)
		want := ErrNewConnect
		if grant {
			want = ErrPushNotApproved
		}
		for event := range tunnel.Events() {
			out, ok := event.(backend.Outcome)
			if !ok || out.Detail != want.Error() || out.Failure != backend.AuthFailure {
				t.Fatalf("unexpected push observation %T", event)
			}
		}
		if !errors.Is(tunnel.Wait(), want) || (writes.Load() == 1) != grant {
			t.Fatal("incorrect push completion")
		}
	}
}

// TestStaleCodeSequence rejects prior password, code and generation replies before copying.
func TestStaleCodeSequence(t *testing.T) {
	_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code") != "" {
			_, _ = io.WriteString(w, "ret=0,tokeninfo=,reqid=q2,magic=m2")
			return
		}
		_, _ = io.WriteString(w, "ret=2,tokeninfo=,reqid=q1,magic=m1")
	})
	tunnel := factorTunnel(t, opts, "prompt", nil)
	var previous backend.Request
	for i := range 3 {
		r := (<-tunnel.Events()).(backend.CredentialRequested).Request
		stale := r
		stale.Generation--
		if r.Seq != uint64(i+1) || tunnel.Answer(t.Context(), stale, []byte("1")) == nil || tunnel.Answer(t.Context(), previous, []byte("2")) == nil {
			t.Fatal("accepted a stale answer")
		}
		if err := tunnel.Answer(t.Context(), r, []byte("3")); err != nil {
			t.Fatal(err)
		}
		previous = r
	}
	for e := range tunnel.Events() {
		o, ok := e.(backend.Outcome)
		if !ok || o.Failure != backend.AuthFailure || o.Detail != ErrCodeRejected.Error() {
			t.Fatalf("wrong code failure %T", e)
		}
	}
	if !errors.Is(tunnel.Wait(), ErrCodeRejected) {
		t.Fatal("wrong terminal error")
	}
}

// TestMalformedLoginOutcome verifies fixed authentication outcomes and value-free diagnostics.
func TestMalformedLoginOutcome(t *testing.T) {
	for _, tc := range []struct{ name, body, shape string }{
		{"empty field", "ret=0&=unexpected", "status=2xx close=false cookies=0 ret=ret0 tokeninfo=absent fields=ret"},
		{"prompt without magic", "ret=2,tokeninfo=ftm_push,reqid=fixture", "status=2xx close=false cookies=0 ret=ret2 tokeninfo=F fields=reqid,ret,tokeninfo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, opts := fakeGateway(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			})
			tunnel := factorTunnel(t, opts, "prompt", nil)
			answerNativePassword(t, tunnel)
			for e := range tunnel.Events() {
				if e != (backend.Outcome{Failure: backend.AuthFailure, Detail: ErrInvalidReply.Error()}) {
					t.Fatalf("unexpected login observation %T", e)
				}
			}
			err := tunnel.Wait()
			if !errors.Is(err, ErrInvalidReply) || LoginShape(err) != tc.shape {
				t.Fatalf("unexpected login result: %v, shape %q", err, LoginShape(err))
			}
		})
	}
}

// TestInvalidHTTPReplyOutcome keeps malformed allocation and config replies out of authentication.
func TestInvalidHTTPReplyOutcome(t *testing.T) {
	for _, path := range []string{"/remote/logincheck", "/remote/index", "/remote/fortisslvpn_xml"} {
		t.Run(path, func(t *testing.T) {
			_, opts := fakeGateway(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case path:
					w.Header().Set("Content-Length", "2")
					_, _ = io.WriteString(w, "x")
				case "/remote/logincheck":
					w.Header().Set("Set-Cookie", "SVPNCOOKIE=fixture")
				}
			})
			tunnel := factorTunnel(t, opts, "none", nil)
			answerNativePassword(t, tunnel)
			want := backend.Outcome{ExitCode: 1}
			if path == "/remote/logincheck" {
				want = backend.Outcome{Failure: backend.AuthFailure, Detail: ErrInvalidReply.Error()}
			}
			for e := range tunnel.Events() {
				if e != want {
					t.Fatalf("unexpected HTTP observation %#v, want %#v", e, want)
				}
			}
			if err := tunnel.Wait(); !errors.Is(err, ErrInvalidReply) {
				t.Fatal("expected malformed HTTP error", err)
			}
		})
	}
}

// answerNativePassword satisfies the first request so a tunnel reaches logincheck.
func answerNativePassword(t *testing.T, tunnel *Tunnel) {
	t.Helper()
	r := (<-tunnel.Events()).(backend.CredentialRequested).Request
	if err := tunnel.Answer(t.Context(), r, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
}

// brokenProbeConn injects a read error at the pre-allocation probe.
type brokenProbeConn struct{ net.Conn }

// Read reports a neutral transport failure rather than EOF or an idle timeout.
func (brokenProbeConn) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestAllocateProbeFailure verifies password-only allocation reports a transport error.
func TestAllocateProbeFailure(t *testing.T) {
	conn, other := net.Pipe()
	defer func() { _ = conn.Close(); _ = other.Close() }()
	broken := brokenProbeConn{conn}
	a := authAttempt{cookie: "SVPNCOOKIE=fixture", client: &Client{timeout: time.Second}, wire: &wireHTTP{conn: broken, reader: bufio.NewReader(broken)}}
	_, err := a.allocate(t.Context())
	if !errors.Is(err, io.ErrClosedPipe) || errors.Is(err, ErrSessionExpired) {
		t.Fatal("allocation probe lost transport error", err)
	}
}

// TestNativeAuthOutcomeSignalsPasswordOnly ensures factors cannot emit password rejection.
func TestNativeAuthOutcomeSignalsPasswordOnly(t *testing.T) {
	for _, tc := range []struct {
		err      error
		failure  backend.Failure
		password bool
	}{
		{ErrAuthentication, backend.AuthFailure, true},
		{ErrCodeRejected, backend.AuthFailure, false},
		{ErrPushNotApproved, backend.AuthFailure, false},
		{ErrSessionExpired, backend.TimeoutFailure, false},
		{&UnsupportedMFA{}, backend.AuthFailure, false},
		{&replyError{cause: ErrInvalidReply}, backend.AuthFailure, false},
		{ErrSignInRefused, backend.AuthFailure, false},
		{ErrNewConnect, backend.AuthFailure, false},
	} {
		tunnel := &Tunnel{ctx: t.Context(), events: make(chan backend.Event, 4)}
		out := tunnel.outcome(fmt.Errorf("synthetic parser context: %w", tc.err))
		if out.Failure != tc.failure || out.Detail != tc.err.Error() {
			t.Fatalf("unstable outcome for %s", tc.err)
		}
		if tc.password {
			select {
			case event := <-tunnel.Events():
				if _, ok := event.(backend.AuthFailed); !ok {
					t.Fatalf("password failure emitted %T", event)
				}
			default:
				t.Fatal("password failure did not emit AuthFailed")
			}
		}
		if len(tunnel.events) != 0 {
			t.Fatalf("unexpected observation for %s", tc.err)
		}
	}
}
