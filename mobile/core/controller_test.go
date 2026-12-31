package core

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/native"
	"github.com/avhn/fortix/internal/profile"
)

// split enables the DNS forwarder for corp.example.com.
const split = `,"dns":{"mode":"split","domains":["corp.example.com"]}`

// TestConnectAndStop covers settings, packet flow, logout and interface removal.
func TestConnectAndStop(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, split)
	if event := s.until(stateConnected); !event.VPNDNS || event.Address != "10.8.0.2" {
		t.Fatalf("connected: %+v", event)
	}
	got := s.host.settings[0]
	wantRoutes := []string{"10.20.0.0/16", "10.8.0.53/32", "10.8.0.54/32", "198.18.53.53/32"}
	if got.Address != "10.8.0.2" || got.MTU != 1354 || got.Full || !slices.Equal(got.Routes, wantRoutes) || !slices.Equal(got.DNS, []string{"198.18.53.53"}) {
		t.Fatalf("settings: %+v", got)
	}
	s.echo()
	s.engine.Stop()
	s.until(stateDisconnected)
	_, device := s.host.interfaces()
	select {
	case <-device.closed:
	default:
		t.Fatal("interface left open after the final event")
	}
	if logins, logouts := s.gateway.counts(); logins != 1 || logouts != 1 {
		t.Fatalf("logins %d logouts %d", logins, logouts)
	}
}

// TestIdleTunnelStaysUp checks that answered keepalives keep a connection without traffic.
func TestIdleTunnelStaysUp(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.engine.options.ppp.EchoInterval = 100 * time.Millisecond
	s.start(s.gateway.pin, split)
	s.until(stateConnected)
	select {
	case event := <-s.host.events:
		t.Fatalf("idle tunnel changed: %+v", event)
	case <-time.After(time.Second):
	}
	s.echo()
}

// TestReconnectKeepsInterface checks that a gateway-side EOF is repaired without the
// user and without the OS interface, routes or DNS ever going away.
func TestReconnectKeepsInterface(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, split)
	s.until(stateConnected)
	for range 3 {
		s.gateway.drop()
		s.until(stateReconnecting)
		s.until(stateConnected)
		s.echo()
	}
	count, device := s.host.interfaces()
	select {
	case <-device.closed:
		t.Fatal("interface closed during reconnect")
	default:
	}
	if count != 1 {
		t.Fatalf("%d interfaces for unchanged settings", count)
	}
}

// TestNetworkChanges covers handover, going offline and coming back.
func TestNetworkChanges(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, "")
	s.until(stateConnected)
	// DNS changes alone keep the transport.
	_ = s.engine.SetNetwork(`{"id":"1","dns":["192.0.2.54"],"lan":["192.168.1.0/24"]}`)
	time.Sleep(100 * time.Millisecond)
	if logins, _ := s.gateway.counts(); logins != 1 {
		t.Fatal("DNS change replaced the transport")
	}
	_ = s.engine.SetNetwork(wifiB)
	s.until(stateReconnecting)
	s.until(stateConnected)
	_ = s.engine.SetNetwork("")
	s.until(stateWaitingNetwork)
	_ = s.engine.SetNetwork(wifiA)
	s.until(stateConnected)
	s.echo()
}

// TestStartOffline waits for a network and still stops promptly.
func TestStartOffline(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	_ = s.engine.SetNetwork("")
	s.start(s.gateway.pin, "")
	s.until(stateWaitingNetwork)
	s.engine.Stop()
	s.until(stateDisconnected)
	if logins, _ := s.gateway.counts(); logins != 0 {
		t.Fatal("dialed while offline")
	}
}

// TestLANConflictWaits holds instead of failing when only this network clashes.
func TestLANConflictWaits(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	_ = s.engine.SetNetwork(`{"id":"1","lan":["10.0.0.0/8"]}`)
	s.start(s.gateway.pin, "")
	if event := s.until(stateWaitingNetwork); event.Code != codeNetwork || event.Detail == "" {
		t.Fatalf("conflict: %+v", event)
	}
	_ = s.engine.SetNetwork(wifiB)
	s.until(stateConnected)
}

// TestPushedDefaultFails reports a policy no network can satisfy instead of waiting.
func TestPushedDefaultFails(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.split = `<addr ip="0.0.0.0" mask="0.0.0.0"/>`
	s.start(s.gateway.pin, "")
	if event := s.until(stateFailed); event.Code != codeGateway || event.Detail == "" {
		t.Fatalf("policy: %+v", event)
	}
}

// TestUnusedSecondFactorReconnects treats a profile that expects a code like a password
// login when the gateway never asked for one.
func TestUnusedSecondFactorReconnects(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, `,"mfa":{"mode":"prompt"}`)
	s.until(stateConnected)
	s.gateway.drop()
	s.until(stateConnected)
}

// TestStopDuringRestart must win over a Start that still waits for the earlier run.
func TestStopDuringRestart(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, "")
	s.until(stateConnected)
	s.engine.mu.Lock()
	first := s.engine.run
	s.engine.mu.Unlock()
	started := make(chan struct{})
	go func() { defer close(started); s.start(s.gateway.pin, "") }()
	<-first.ctx.Done()
	s.engine.Stop()
	<-started
	for s.until(stateDisconnected).Run != 2 {
	}
}

// TestWrongPassword must stop at once so retries cannot lock the account.
func TestWrongPassword(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.login = func(w http.ResponseWriter, _ *http.Request, _ int) { _, _ = io.WriteString(w, "ret=0") }
	s.start(s.gateway.pin, "")
	if event := s.until(stateFailed); event.Code != codePassword {
		t.Fatalf("failure: %+v", event)
	}
	time.Sleep(100 * time.Millisecond)
	if logins, _ := s.gateway.counts(); logins != 1 {
		t.Fatalf("%d logins with a rejected password", logins)
	}
}

// TestPasswordChangedWhileConnected must also stop during a reconnect.
func TestPasswordChangedWhileConnected(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.login = func(w http.ResponseWriter, _ *http.Request, attempt int) {
		if attempt == 1 {
			acceptLogin(w)
			return
		}
		_, _ = io.WriteString(w, "ret=0")
	}
	s.start(s.gateway.pin, "")
	s.until(stateConnected)
	s.gateway.drop()
	if event := s.until(stateFailed); event.Code != codePassword {
		t.Fatalf("failure: %+v", event)
	}
	if logins, _ := s.gateway.counts(); logins != 2 {
		t.Fatalf("%d logins", logins)
	}
}

// TestLingeringSessionRefusal retries refusals after a drop but only a bounded number.
func TestLingeringSessionRefusal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		refuse  int
		recover bool
	}{{"clears", 2, true}, {"persists", 100, false}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSession(t)
			s.gateway.login = func(w http.ResponseWriter, _ *http.Request, attempt int) {
				if attempt > 1 && attempt <= 1+tc.refuse {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				acceptLogin(w)
			}
			s.start(s.gateway.pin, "")
			s.until(stateConnected)
			s.gateway.drop()
			if tc.recover {
				s.until(stateConnected)
				return
			}
			if event := s.until(stateFailed); event.Code != codeSignIn {
				t.Fatalf("failure: %+v", event)
			}
			if logins, _ := s.gateway.counts(); logins != 1+maxSignInRefusals {
				t.Fatalf("%d logins", logins)
			}
		})
	}
}

// TestUntrustedCertificate asks for trust before any credential leaves the phone.
func TestUntrustedCertificate(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.answer = "synthetic"
	s.start("", "")
	event := s.until(stateFailed)
	if event.Code != codeTrust || event.Certificate == nil || event.Certificate.Digest != s.gateway.pin || !strings.HasPrefix(event.Certificate.Gateway, "vpn.example.com:") {
		t.Fatalf("trust: %+v", event)
	}
	if logins, _ := s.gateway.counts(); logins != 0 {
		t.Fatal("credentials sent to an untrusted gateway")
	}
}

// TestSecondFactorNeverRepeats asks the user again instead of prompting on its own.
func TestSecondFactorNeverRepeats(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.login = func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.FormValue("code") == "123456" {
			acceptLogin(w)
			return
		}
		_, _ = io.WriteString(w, "ret=2,reqid=q,magic=m,tokeninfo=")
	}
	s.start(s.gateway.pin, "")
	limit := time.After(10 * time.Second)
	for connected := false; !connected; {
		select {
		case event := <-s.host.events:
			if c := event.Challenge; c != nil {
				secret := map[string]string{"password": "synthetic", "code": "123456"}[c.Kind]
				if err := s.engine.Answer(c.Seq, []byte(secret)); err != nil {
					t.Fatal(err)
				}
			}
			if event.State == stateFailed {
				t.Fatalf("sign-in: %+v", event)
			}
			connected = event.State == stateConnected
		case <-limit:
			t.Fatal("not connected")
		}
	}
	before, _ := s.gateway.counts()
	s.gateway.drop()
	if event := s.until(stateFailed); event.Code != codeSignIn {
		t.Fatalf("failure: %+v", event)
	}
	if after, _ := s.gateway.counts(); after != before {
		t.Fatal("reconnected without the user")
	}
}

// TestAnswerOnlyLiveChallenge rejects old and repeated answers and clears the secret.
func TestAnswerOnlyLiveChallenge(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	secret := []byte("synthetic")
	if s.engine.Answer(1, secret) == nil || string(secret) == "synthetic" {
		t.Fatal("answered without a connect")
	}
	s.answer = ""
	s.start(s.gateway.pin, "")
	seq := s.until(stateSigningIn).Challenge.Seq
	if s.engine.Answer(seq+1, []byte("x")) == nil {
		t.Fatal("accepted a future sequence")
	}
	if err := s.engine.Answer(seq, []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	if s.engine.Answer(seq, []byte("synthetic")) == nil {
		t.Fatal("accepted a second answer")
	}
	s.until(stateConnected)
}

// TestInterfaceLoss reconfigures when the OS closes the descriptor.
func TestInterfaceLoss(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, "")
	s.until(stateConnected)
	_, device := s.host.interfaces()
	_ = device.Close()
	s.until(stateReconnecting)
	s.until(stateConnected)
	if count, _ := s.host.interfaces(); count != 2 {
		t.Fatalf("%d interfaces", count)
	}
	s.echo()
}

// TestInterfaceRefused ends instead of retrying, since only the user can grant it.
func TestInterfaceRefused(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.host.refuse = true
	s.start(s.gateway.pin, "")
	s.until(stateSigningIn) // Password challenge.
	if event := s.until(stateSigningIn); !event.SignedIn || event.Challenge != nil {
		t.Fatalf("authentication: %+v", event)
	}
	if event := s.until(stateFailed); event.Code != codeSystem {
		t.Fatalf("failure: %+v", event)
	}
}

// TestRestartReplacesRun checks that a second Start fully cleans up the first.
func TestRestartReplacesRun(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.start(s.gateway.pin, "")
	s.until(stateConnected)
	_, first := s.host.interfaces()
	s.start(s.gateway.pin, "")
	select {
	case <-first.closed:
	default:
		t.Fatal("first interface still open")
	}
	ended, second := s.until(stateDisconnected).Run, s.until(stateConnected).Run
	if ended != 1 || second != 2 {
		t.Fatalf("run numbers %d and %d", ended, second)
	}
	s.echo()
}

// TestProfileInputs covers validation and shared files at the binding boundary.
func TestProfileInputs(t *testing.T) {
	t.Parallel()
	const base = `{"schema_version":1,"id":"work","name":"Work","gateway":{"host":"vpn.example.com"},"username":"jane.doe"`
	full, err := ValidateProfile(base + "}")
	if err != nil || !strings.Contains(full, `"port":443`) {
		t.Fatalf("defaults: %s %v", full, err)
	}
	if _, err := NewEngine(nil).Start(base + `,"backend":"openfortivpn"}`); err == nil {
		t.Fatal("accepted the external backend")
	}
	pin := strings.Repeat("ab", 32)
	drafts, err := ImportProfiles(`{"format":"fortix-profile","version":1,"profiles":[{"schema_version":1,"id":"work","name":"Work","gateway":{"host":"vpn.example.com"},"backend":"openfortivpn","trusted_cert":"` + pin + `"}]}`)
	if err != nil || strings.Contains(drafts, pin) || !strings.Contains(drafts, "vpn.example.com") {
		t.Fatalf("import: %s %v", drafts, err)
	}
	var imported []map[string]any
	if err := json.Unmarshal([]byte(drafts), &imported); err != nil || len(imported) != 1 || imported[0]["backend"] != nil {
		t.Fatalf("desktop backend retained: %s", drafts)
	}
	imported[0]["username"] = "jane.doe"
	completed, err := json.Marshal(imported[0])
	if err != nil {
		t.Fatal(err)
	}
	if saved, err := ValidateProfile(string(completed)); err != nil || !strings.Contains(saved, `"backend":"native"`) {
		t.Fatalf("completed import: %s %v", saved, err)
	}
	if _, err := parseNetwork(`{"dns":["192.0.2.1"]}`); err == nil {
		t.Fatal("accepted a network without an id")
	}
}

// mustAddr parses a fixture address.
func mustAddr(text string) netip.Addr { return netip.MustParseAddr(text) }

// TestUnconfirmedSignInIsBounded limits repeats when the gateway drops every reply, since
// each one may count as a failed sign-in, and stops at once when it asked for a code.
func TestUnconfirmedSignInIsBounded(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.login = func(http.ResponseWriter, *http.Request, int) { panic(http.ErrAbortHandler) }
	s.start(s.gateway.pin, "")
	if event := s.until(stateFailed); event.Code != codeSignIn || event.Detail == "" {
		t.Fatalf("failure: %+v", event)
	}
	if logins, _ := s.gateway.counts(); logins != maxSignInRefusals {
		t.Fatalf("%d logins", logins)
	}
}

// TestUnansweredCode never signs in again by itself, which would send another code.
func TestUnansweredCode(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.engine.options.human = 300 * time.Millisecond
	s.gateway.login = func(w http.ResponseWriter, _ *http.Request, _ int) {
		_, _ = io.WriteString(w, "ret=2,reqid=q,magic=m,tokeninfo=")
	}
	s.start(s.gateway.pin, "")
	if event := s.until(stateFailed); event.Code != codeSignIn || !strings.Contains(event.Detail, "nobody answered") {
		t.Fatalf("failure: %+v", event)
	}
	if logins, _ := s.gateway.counts(); logins != 1 {
		t.Fatalf("%d logins", logins)
	}
}

// TestUnexpectedReply explains a refusal in a form the parser does not know, and traces
// it without any value.
func TestUnexpectedReply(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.login = func(w http.ResponseWriter, _ *http.Request, _ int) {
		_, _ = io.WriteString(w, "ret=47,redir=/remote/login?err=PRIVATE")
	}
	s.start(s.gateway.pin, "")
	event := s.until(stateFailed)
	if event.Code != codeSignIn || !strings.Contains(event.Detail, "check the username") || !strings.Contains(event.Trace, "ret=other") || strings.Contains(event.Trace, "PRIVATE") {
		t.Fatalf("failure: %+v", event)
	}
	if logins, _ := s.gateway.counts(); logins != 1 {
		t.Fatalf("%d logins", logins)
	}
}

// TestFullRoutingResolvesInside keeps lookups off the local network without split DNS.
func TestFullRoutingResolvesInside(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.gateway.split = ""
	s.start(s.gateway.pin, `,"routes":{"mode":"full"}`)
	s.until(stateConnected)
	if got := s.host.settings[0]; !got.Full || !slices.Equal(got.DNS, []string{"198.18.53.53"}) {
		t.Fatalf("settings: %+v", got)
	}
	forward := s.engine.run.forward
	forward.external, forward.query = refuseDial(t, "external"), nil
	forward.internal = dnsServer(t, 0, false)
	if answer := forward.resolve(t.Context(), dnsQuery("example.com", 1, 0)); answer == nil || answer[3]&15 != 0 {
		t.Fatalf("answer %x", answer)
	}
	forward.setInside(nil)
	if answer := forward.resolve(t.Context(), dnsQuery("example.com", 1, 0)); answer == nil || answer[3]&15 != rcodeServFail {
		t.Fatalf("answer while down %x", answer)
	}
}

// TestDialRecovery keeps retrying before a password POST and reloads trust each time.
func TestDialRecovery(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	client := s.engine.options.client
	attempts := 0
	s.engine.options.client = func(p profile.Profile, roots *x509.CertPool, dial dialFunc) (*native.Client, error) {
		attempts++
		if attempts > 1 && attempts <= maxSignInRefusals+1 {
			dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("offline") }
		}
		return client(p, roots, dial)
	}
	s.start(s.gateway.pin, "")
	if s.until(stateConnected).VPNDNS {
		t.Fatal("unexpected resolver")
	}
	s.gateway.drop()
	s.until(stateReconnecting)
	for range maxSignInRefusals {
		if event := s.until(stateReconnecting); event.Detail != "could not reach the gateway" {
			t.Fatalf("dial: %+v", event)
		}
	}
	s.until(stateConnected)
	if reads := s.host.rootReads.Load(); reads != maxSignInRefusals+2 {
		t.Fatalf("trust store reads: %d", reads)
	}
	if logins, _ := s.gateway.counts(); logins != 2 {
		t.Fatalf("%d logins", logins)
	}
}

// TestPortalThenLostReply keeps certificate failures outside the password budget.
func TestPortalThenLostReply(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	client := s.engine.options.client
	attempts := 0
	s.engine.options.client = func(p profile.Profile, roots *x509.CertPool, dial dialFunc) (*native.Client, error) {
		attempts++
		if attempts == 2 || attempts == 3 {
			p.TrustedCert = strings.Repeat("ab", 32)
		}
		return client(p, roots, dial)
	}
	s.gateway.login = func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 2 {
			panic(http.ErrAbortHandler)
		}
		acceptLogin(w)
	}
	s.start(s.gateway.pin, "")
	s.until(stateConnected)
	s.gateway.drop()
	s.until(stateReconnecting)
	for range 2 {
		if event := s.until(stateReconnecting); !strings.Contains(event.Detail, "certificate") {
			t.Fatalf("portal: %+v", event)
		}
	}
	s.until(stateConnected)
	if logins, _ := s.gateway.counts(); logins != 3 {
		t.Fatalf("%d logins", logins)
	}
}

// TestCodeNetworkChange requires a new user connect after a pending or spent code.
func TestCodeNetworkChange(t *testing.T) {
	t.Parallel()
	for _, conflict := range []bool{false, true} {
		s := newSession(t)
		s.gateway.login = func(w http.ResponseWriter, _ *http.Request, n int) {
			if n == 1 {
				_, _ = io.WriteString(w, "ret=2,reqid=q,magic=m,tokeninfo=")
				return
			}
			acceptLogin(w)
		}
		if conflict {
			if err := s.engine.SetNetwork(`{"id":"1","lan":["10.20.0.0/16"]}`); err != nil {
				t.Fatal(err)
			}
		}
		s.start(s.gateway.pin, "")
		s.until(stateSigningIn)
		c := s.until(stateSigningIn).Challenge
		if c == nil || c.Kind != "code" {
			t.Fatal("missing code challenge")
		}
		want, posts := codeSignIn, 1
		if conflict {
			want, posts = codeNetwork, 2
			if err := s.engine.Answer(c.Seq, []byte("123456")); err != nil {
				t.Fatal(err)
			}
		} else if err := s.engine.SetNetwork(wifiB); err != nil {
			t.Fatal(err)
		}
		if event := s.until(stateFailed); event.Code != want || !strings.Contains(event.Detail, "network") {
			t.Fatalf("code: %+v", event)
		}
		if logins, _ := s.gateway.counts(); logins != posts {
			t.Fatalf("%d logins", logins)
		}
	}
}

// TestMoveDuringTeardown models serve consuming the change before its debounce fires.
func TestMoveDuringTeardown(t *testing.T) {
	t.Parallel()
	used, err := parseNetwork(wifiA)
	if err != nil {
		t.Fatal(err)
	}
	current, err := parseNetwork(wifiB)
	if err != nil {
		t.Fatal(err)
	}
	r := &run{ctx: t.Context(), network: current, failures: 2}
	if !r.pause(time.Millisecond, used) || r.failures != 0 {
		t.Fatal("new path inherited transport backoff")
	}
}

// TestFullExclusions keeps only required DNS hosts inside the excluded range.
func TestFullExclusions(t *testing.T) {
	t.Parallel()
	keep := true
	r := &run{profile: profile.Profile{Routes: profile.Routes{Mode: "full", Exclude: []string{"10.20.0.0/16"}, PreserveLAN: &keep}}}
	lan := netip.MustParsePrefix("10.20.0.0/16").Addr().Prev()
	used := networkState{LAN: []netip.Prefix{netip.PrefixFrom(lan, 32)}}
	server := mustAddr("10.20.0.53")
	for _, pushed := range [][]netip.Prefix{nil, {netip.MustParsePrefix("0.0.0.0/0")}} {
		got, endpoint, err := r.settings(backend.Negotiated{PushedPrefixes: pushed, DNS: []netip.Addr{server}}, used)
		if err != nil || !got.Full || !endpoint.IsValid() || !slices.Equal(got.DNS, []string{endpoint.String()}) || !slices.Contains(got.Routes, server.String()+"/32") || !slices.Contains(got.Routes, endpoint.String()+"/32") {
			t.Fatalf("settings: %+v %v", got, err)
		}
		covered := false
		for _, text := range got.Routes {
			route := netip.MustParsePrefix(text)
			if route.Overlaps(netip.MustParsePrefix("10.20.0.0/16")) && route != netip.PrefixFrom(server, 32) {
				t.Fatalf("excluded route: %s", route)
			}
			covered = covered || route.Contains(lan)
		}
		if !covered {
			t.Fatal("LAN carved from default halves")
		}
	}
}
