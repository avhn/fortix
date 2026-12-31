package core

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/native"
	"github.com/avhn/fortix/internal/network"
	"github.com/avhn/fortix/internal/ppp"
	"github.com/avhn/fortix/internal/profile"
	"github.com/avhn/fortix/internal/tun"
)

// States reported to the host. Failed and disconnected are final for one Start.
const (
	stateWaitingNetwork = "waiting_network"
	stateConnecting     = "connecting"
	stateSigningIn      = "signing_in"
	stateConnected      = "connected"
	stateReconnecting   = "reconnecting"
	stateDisconnected   = "disconnected"
	stateFailed         = "failed"
)

// Failure codes tell the host which user action can help.
const (
	codePassword = "password"
	codeSignIn   = "sign_in"
	codeTrust    = "trust"
	codeGateway  = "gateway"
	codeNetwork  = "network"
	codeSystem   = "system"
)

// maxRefusals bounds consecutive gateway or certificate refusals after a working
// connection. A dropped session can block a new one for a while, and a captive portal
// presents a foreign certificate, so neither ends the VPN at once.
const maxRefusals = 6

// maxSignInRefusals is lower and its retries use the longest delay: some gateways answer
// a changed password with a bare refusal, and quick repeats would lock the account.
const maxSignInRefusals = 3

// errStaleChallenge rejects answers that no longer match a pending request.
var errStaleChallenge = errors.New("challenge is no longer pending")

// status is the JSON document sent through Host.Event.
type status struct {
	Run         int64  `json:"run"`
	State       string `json:"state"`
	Code        string `json:"code,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Address     string `json:"address,omitempty"`
	SignedIn    bool   `json:"signed_in,omitempty"`
	VPNDNS      bool   `json:"vpn_dns,omitempty"`
	RetryMillis int64  `json:"retry_ms,omitempty"`
	// Trace describes an unexpected login reply by field names only, for the log.
	Trace       string       `json:"trace,omitempty"`
	Challenge   *challenge   `json:"challenge,omitempty"`
	Certificate *certificate `json:"certificate,omitempty"`
}

// challenge asks the host for a password or code; Seq must accompany the answer.
type challenge struct {
	Seq    int64  `json:"seq"`
	Kind   string `json:"kind"`
	Prompt string `json:"prompt"`
}

// certificate describes a certificate the user may choose to trust for one gateway.
type certificate struct {
	Gateway string `json:"gateway"`
	Digest  string `json:"digest"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
}

// settings is the JSON document passed to Host.Configure.
type settings struct {
	Session string   `json:"session"`
	Address string   `json:"address"`
	MTU     int      `json:"mtu"`
	Routes  []string `json:"routes"`
	DNS     []string `json:"dns"`
	// Domains is set only when the system resolves names itself; empty text means every name.
	Domains []string `json:"domains,omitempty"`
	Full    bool     `json:"full"`
}

// runOptions holds timing budgets and the seams that tests replace.
type runOptions struct {
	client   func(profile.Profile, *x509.CertPool, dialFunc) (*native.Client, error)
	adopt    func(fd int32) (io.ReadWriteCloser, error)
	ppp      ppp.Config
	write    time.Duration
	stop     time.Duration
	debounce time.Duration
	setup    time.Duration
	human    time.Duration
	stable   time.Duration
	delays   []time.Duration
	// systemDNS leaves split DNS to the OS instead of the in-tunnel forwarder.
	systemDNS bool
}

// defaultRunOptions returns budgets for radio links. Writes may stall for 15 seconds
// because a cell handover often blocks TCP that long and then recovers; the ten-second
// PPP echo still detects a dead path within about 40 seconds.
func defaultRunOptions() runOptions {
	return runOptions{
		client: func(p profile.Profile, roots *x509.CertPool, dial dialFunc) (*native.Client, error) {
			return native.NewClient(native.Options{Host: p.Gateway.Host, Port: p.Gateway.Port, TrustedCert: p.TrustedCert, RootCAs: roots, DialContext: dial})
		},
		adopt: adoptDescriptor,
		ppp:   ppp.Config{WriteTimeout: 15 * time.Second},
		write: 15 * time.Second, stop: time.Second, debounce: 500 * time.Millisecond,
		setup: 45 * time.Second, human: 2 * time.Minute, stable: time.Minute,
		delays: []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second},
	}
}

// adoptDescriptor takes ownership of a TUN descriptor and makes its reads closable.
func adoptDescriptor(fd int32) (io.ReadWriteCloser, error) {
	if err := syscall.SetNonblock(int(fd), true); err != nil {
		_ = syscall.Close(int(fd))
		return nil, err
	}
	return os.NewFile(uintptr(fd), "tun"), nil
}

// run is one user-requested connect: it repeats attempts until cancelled or until a
// failure needs the user. Only loop's goroutine touches fields without a comment.
type run struct {
	host     Host
	number   int64
	profile  profile.Profile
	options  runOptions
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	changed  chan struct{}
	router   *router
	forward  *forwarder
	applied  string
	failures int
	refusals int
	signIns  int
	// connectedOnce, signedIn and interactive decide whether a loss may be retried
	// silently; interactive means the gateway really asked for a second factor.
	connectedOnce, signedIn, interactive bool

	mu      sync.Mutex // guards the fields below
	network networkState
	tunnel  backend.Tunnel
	request backend.Request
	seq     int64
	pending bool
	address netip.Addr
}

// newRun prepares an idle run; the caller starts loop exactly once.
func newRun(host Host, p profile.Profile, n networkState, options runOptions) *run {
	ctx, cancel := context.WithCancel(context.Background())
	r := &run{host: host, profile: p, network: n, options: options, ctx: ctx, cancel: cancel, done: make(chan struct{}), changed: make(chan struct{}, 1), router: newRouter(ctx)}
	r.forward = newForwarder(p.DNS.Domains, r.dialInside, r.dialOutside, r.router.write)
	r.forward.query = host.Query
	r.forward.setOutside(n.DNS, n.SystemDNS)
	r.router.forward = r.forward
	return r
}

// roots reloads the host's trust changes on every attempt, including reconnects.
func (r *run) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(r.host.Roots()) {
		return nil
	}
	return pool
}

// setNetwork records a new underlying network and wakes the loop.
func (r *run) setNetwork(n networkState) {
	r.mu.Lock()
	r.network = n
	r.mu.Unlock()
	r.forward.setOutside(n.DNS, n.SystemDNS)
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

// snapshot returns the current underlying network.
func (r *run) snapshot() networkState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.network
}

// answer passes a secret to the live challenge, which copies it.
func (r *run) answer(seq int64, secret []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pending || seq != r.seq {
		return errStaleChallenge
	}
	r.pending = false
	return r.tunnel.Answer(r.ctx, r.request, secret)
}

// lastSeq returns the latest challenge number, so a following run never reuses one.
func (r *run) lastSeq() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}

// emit sends one status document.
func (r *run) emit(s status) {
	s.Run = r.number
	data, err := json.Marshal(s)
	if err == nil {
		r.host.Event(string(data))
	}
}

// loop repeats attempts and reports the final state only after the interface is gone.
func (r *run) loop() {
	defer close(r.done)
	final := r.attempts()
	r.cancel()
	r.router.close()
	r.emit(final)
}

// attempts runs until cancellation or a final failure and returns the closing status.
func (r *run) attempts() status {
	stopped := status{State: stateDisconnected}
	for {
		if !r.awaitNetwork() {
			return stopped
		}
		result := r.attempt()
		if r.ctx.Err() != nil {
			return stopped
		}
		if result.final != nil {
			result.final.Trace = result.trace
			return *result.final
		}
		if result.uptime >= r.options.stable {
			r.failures = 0
		}
		if result.hold {
			// Only another network can resolve an address clash with this one.
			r.emit(status{State: stateWaitingNetwork, Code: codeNetwork, Detail: result.detail})
			for samePath(result.network, r.snapshot()) {
				select {
				case <-r.ctx.Done():
					return stopped
				case <-r.changed:
				}
			}
			continue
		}
		var delay time.Duration
		if !result.moved {
			last := len(r.options.delays) - 1
			delay = r.options.delays[min(r.failures, last)]
			if result.refused {
				delay = r.options.delays[last]
			}
			delay += time.Duration(float64(delay) * 0.2 * (2*rand.Float64() - 1))
			r.failures++
		}
		r.emit(status{State: stateReconnecting, Detail: result.detail, Trace: result.trace, RetryMillis: delay.Milliseconds()})
		if !r.pause(delay, result.network) {
			return stopped
		}
	}
}

// awaitNetwork blocks while offline and reports false after cancellation.
func (r *run) awaitNetwork() bool {
	announced := false
	for !r.snapshot().online() {
		if !announced {
			r.emit(status{State: stateWaitingNetwork})
			announced = true
		}
		select {
		case <-r.ctx.Done():
			return false
		case <-r.changed:
		}
	}
	return r.ctx.Err() == nil
}

// pause waits for delay, ending early when the network differs from used.
func (r *run) pause(delay time.Duration, used networkState) bool {
	// The old transport can close after serve consumes the change but before debounce.
	if !samePath(used, r.snapshot()) {
		r.failures = 0
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-r.changed:
			if !samePath(used, r.snapshot()) {
				r.failures = 0
				return true
			}
		}
	}
}

// samePath reports whether a transport built on a can keep running on b.
func samePath(a, b networkState) bool { return a.ID == b.ID && slices.Equal(a.LAN, b.LAN) }

// outcome summarizes one ended attempt. A nil final means it may be repeated.
type outcome struct {
	final   *status
	detail  string
	trace   string
	network networkState
	uptime  time.Duration
	moved   bool
	hold    bool
	refused bool
}

// progress collects one attempt's observations while its events are drained.
type progress struct {
	// link is written by the tunnel worker before TunnelUp, which orders the read.
	link                      *link
	negotiated                backend.Negotiated
	last                      backend.Outcome
	certificate               *certificate
	failure                   *status
	detail                    string
	connected                 time.Time
	rejected, moved, timedOut bool
	hold                      bool
	// authenticated, loginSent and unanswered tell a lost sign-in from a lost tunnel.
	authenticated, loginSent, unanswered bool
}

// attempt performs one login and serves it until the transport ends for any reason.
func (r *run) attempt() outcome {
	used := r.snapshot()
	p := &progress{}
	r.emit(status{State: stateConnecting})
	implementation := native.NewBackend(native.BackendOptions{
		Client: func(p profile.Profile) (*native.Client, error) { return r.options.client(p, r.roots(), r.dialGateway) },
		CreateTUN: func(_ context.Context, mtu int) (tun.Device, error) {
			p.link = r.router.open(mtu)
			return p.link, nil
		},
		PPP: r.options.ppp, StopTimeout: r.options.stop, WriteTimeout: r.options.write,
	})
	tunnel, err := implementation.Start(r.ctx, backend.Attempt{
		Profile: r.profile.ID, Generation: 1,
		Config: backend.Config{Profile: r.profile, Human: r.options.human, PushPermit: !r.signedIn},
		Hooks:  backend.Hooks{StartPush: r.startPush, RegisterLink: func(context.Context, backend.LinkIdentity) error { return nil }},
	})
	if err != nil {
		return outcome{final: &status{State: stateFailed, Code: codeSystem, Detail: err.Error()}, network: used}
	}
	r.mu.Lock()
	r.tunnel, r.pending = tunnel, false
	r.mu.Unlock()
	r.serve(tunnel, p, used)
	r.mu.Lock()
	p.unanswered = r.pending
	r.tunnel, r.pending = nil, false
	r.mu.Unlock()
	trace := native.LoginShape(tunnel.Wait())
	transport := tunnel.(*native.Tunnel)
	p.loginSent = transport.LoginSent()
	_ = transport.Release(context.Background())
	r.forward.setInside(nil)
	result := r.classify(p)
	result.network, result.trace = used, trace
	if !p.connected.IsZero() {
		result.uptime = time.Since(p.connected)
	}
	return result
}

// startPush authorizes a single phone approval per user-requested connect.
func (r *run) startPush(context.Context) error {
	if r.signedIn {
		return native.ErrNewConnect
	}
	r.signedIn, r.interactive = true, true
	return nil
}

// serve drains events until the tunnel ends. Every stop reason only requests shutdown,
// because the tunnel must finish its bounded logout before the next attempt.
func (r *run) serve(tunnel backend.Tunnel, p *progress, used networkState) {
	deadline := time.NewTimer(r.options.setup)
	defer deadline.Stop()
	settle := time.NewTimer(time.Hour)
	settle.Stop()
	defer settle.Stop()
	stop := func() { _ = tunnel.Stop(context.Background()) }
	for {
		select {
		case event, open := <-tunnel.Events():
			if !open {
				return
			}
			budget := r.observe(tunnel, p, used, event)
			if budget > 0 {
				deadline.Reset(budget)
			} else {
				deadline.Stop()
			}
			if p.failure != nil || p.hold {
				stop()
			}
		case <-deadline.C:
			p.timedOut = true
			stop()
		case <-r.changed:
			settle.Reset(r.options.debounce)
		case <-settle.C:
			if !samePath(used, r.snapshot()) {
				p.moved = true
				stop()
			}
		case <-r.router.lost:
			// The OS took the interface away; a new attempt configures a new one.
			r.applied = ""
			p.detail = "the system closed the VPN interface"
			stop()
		}
	}
}

// observe handles one event and returns the budget until the next, or zero when the
// tunnel is up and has no setup deadline.
func (r *run) observe(tunnel backend.Tunnel, p *progress, used networkState, event backend.Event) time.Duration {
	switch event := event.(type) {
	case backend.CredentialRequested:
		if event.Request.Kind == backend.Code {
			r.interactive = true
		}
		r.mu.Lock()
		r.seq++
		r.request, r.pending = event.Request, true
		request := challenge{Seq: r.seq, Kind: string(event.Request.Kind), Prompt: event.Request.Prompt}
		r.mu.Unlock()
		r.emit(status{State: stateSigningIn, Challenge: &request})
		return r.options.human
	case backend.Authenticated:
		r.signedIn, p.authenticated = true, true
		r.emit(status{State: stateSigningIn, SignedIn: true})
	case backend.AuthFailed:
		p.rejected = true
	case backend.CertificateRejected:
		p.certificate = &certificate{Gateway: net.JoinHostPort(r.profile.Gateway.Host, strconv.Itoa(r.profile.Gateway.Port)), Digest: event.Digest, Subject: event.Subject, Issuer: event.Issuer}
	case backend.Negotiated:
		p.negotiated = event
	case backend.TunnelUp:
		if p.moved || p.timedOut {
			return r.options.setup
		}
		if err := r.activate(tunnel, p, used); err != nil {
			return r.options.setup
		}
		return 0
	case backend.Outcome:
		p.last = event
	}
	if !p.connected.IsZero() {
		return 0
	}
	return r.options.setup
}

// activate configures the OS interface when its settings changed, opens the data path
// and reports the connection. Errors are recorded in p.
func (r *run) activate(tunnel backend.Tunnel, p *progress, used networkState) error {
	wanted, endpoint, err := r.settings(p.negotiated, used)
	if err != nil {
		var conflict *network.ConflictError
		p.hold, p.detail = errors.As(err, &conflict) && r.routable(p.negotiated), err.Error()
		if !p.hold {
			p.failure = &status{State: stateFailed, Code: codeGateway, Detail: err.Error()}
		}
		return err
	}
	data, err := json.Marshal(wanted)
	if err != nil {
		return err
	}
	document := string(data)
	if document != r.applied || !r.router.attached() {
		r.applied = ""
		fail := func(err error) error {
			p.failure = &status{State: stateFailed, Code: codeSystem, Detail: "the system refused the VPN interface"}
			return err
		}
		r.forward.setAll(wanted.Full)
		// The old interface stays up until the OS has replaced it, so traffic meant
		// for the VPN never has a moment to leave outside it.
		fd := r.host.Configure(document)
		if fd < 0 {
			return fail(errors.New("interface refused"))
		}
		device, err := r.options.adopt(fd)
		if err != nil {
			return fail(err)
		}
		r.router.attach(device, p.negotiated.MTU, endpoint)
		r.applied = document
	}
	if err := tunnel.(interface{ Activate(context.Context) error }).Activate(r.ctx); err != nil {
		return err
	}
	r.router.use(p.link)
	r.mu.Lock()
	r.address = p.negotiated.LocalIP
	r.mu.Unlock()
	r.forward.setInside(p.negotiated.DNS)
	p.connected, r.connectedOnce = time.Now(), true
	r.refusals, r.signIns = 0, 0
	r.emit(status{State: stateConnected, Address: p.negotiated.LocalIP.String(), VPNDNS: len(wanted.DNS) > 0})
	return nil
}

// routable reports whether the routes would be valid on a network without a LAN, which
// separates an address clash from a gateway policy that no network can satisfy.
func (r *run) routable(n backend.Negotiated) bool {
	_, err := network.TunnelRoutes(&r.profile, n.PushedPrefixes, nil)
	return err == nil
}

// settings converts negotiated metadata into the host document and the DNS endpoint. In
// full routing every name is resolved by the VPN's servers, as lookups would otherwise
// still reach the local network's resolver; a gateway without DNS servers leaves them there.
func (r *run) settings(n backend.Negotiated, used networkState) (settings, netip.Addr, error) {
	local := make([]network.InterfaceSubnet, 0, len(used.LAN))
	for _, prefix := range used.LAN {
		local = append(local, network.InterfaceSubnet{Interface: "local network", Prefix: prefix})
	}
	routes, err := network.TunnelRoutes(&r.profile, n.PushedPrefixes, local)
	if err != nil {
		return settings{}, netip.Addr{}, err
	}
	s := settings{Session: r.profile.Name, Address: n.LocalIP.String(), MTU: n.MTU, Routes: []string{}, DNS: []string{}}
	s.Full = slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Bits() <= 1 })
	var endpoint netip.Addr
	isSplit := r.profile.DNS.Mode == "split"
	if isSplit && len(n.DNS) == 0 {
		return settings{}, netip.Addr{}, errors.New("the gateway supplied no DNS server for split DNS")
	}
	managed := len(n.DNS) > 0 && (isSplit || s.Full)
	if managed && !r.options.systemDNS {
		if endpoint = dnsEndpoint(append(slices.Clone(n.DNS), n.LocalIP), routes, used); !endpoint.IsValid() {
			return settings{}, netip.Addr{}, errors.New("no free address for the DNS resolver")
		}
	}
	// Choose the resolver against the intact halves, then restore any excluded DNS hosts.
	if s.Full {
		routes, err = network.ExcludeDefaults(routes, r.profile.Routes.Exclude)
		if err != nil {
			return settings{}, netip.Addr{}, err
		}
	}
	if managed {
		for _, server := range n.DNS {
			if !slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(server) }) {
				routes = append(routes, netip.PrefixFrom(server, 32))
			}
		}
		if r.options.systemDNS {
			for _, server := range n.DNS {
				s.DNS = append(s.DNS, server.String())
			}
			s.Domains = r.profile.DNS.Domains
			if s.Full {
				s.Domains = []string{""}
			}
		} else {
			routes = append(routes, netip.PrefixFrom(endpoint, 32))
			s.DNS = append(s.DNS, endpoint.String())
		}
	}
	if len(routes) == 0 {
		return settings{}, netip.Addr{}, errors.New("the gateway supplied no routes; use full or custom routing")
	}
	for _, route := range routes {
		s.Routes = append(s.Routes, route.String())
	}
	return s, endpoint, nil
}

// dnsEndpoint picks an address for the in-tunnel resolver from the benchmarking range
// 198.18.0.0/16, which is never routed publicly, avoiding any network already in use. It
// returns an invalid address when every candidate is taken.
func dnsEndpoint(taken []netip.Addr, routes []netip.Prefix, used networkState) netip.Addr {
	for i := range 256 {
		candidate := netip.AddrFrom4([4]byte{198, 18, byte(53 + i), 53})
		covers := func(p netip.Prefix) bool { return p.Bits() > 1 && p.Contains(candidate) }
		if !slices.Contains(taken, candidate) && !slices.Contains(used.DNS, candidate) && !slices.ContainsFunc(routes, covers) && !slices.ContainsFunc(used.LAN, covers) {
			return candidate
		}
	}
	return netip.Addr{}
}

// classify decides whether an ended attempt may be repeated without the user.
func (r *run) classify(p *progress) outcome {
	fail := func(code, detail string) outcome {
		return outcome{final: &status{State: stateFailed, Code: code, Detail: detail}}
	}
	detail := p.detail
	if detail == "" {
		detail = p.last.Detail
	}
	if p.failure != nil {
		return outcome{final: p.failure}
	}
	if p.rejected {
		return fail(codePassword, "the gateway rejected the username or password")
	}
	// A second factor is spent by the first sign-in, so only the user can repeat it.
	if r.interactive && r.signedIn {
		if p.hold {
			return fail(codeNetwork, detail)
		}
		if detail == "" {
			detail = "connection lost; connect again to sign in"
		}
		return fail(codeSignIn, detail)
	}
	if p.hold {
		return outcome{hold: true, detail: detail}
	}
	if p.unanswered && !p.moved {
		return fail(codeSignIn, "nobody answered the sign-in request")
	}
	// A sign-in without a verdict may still have reached the gateway. Repeating it without
	// a bound could lock the account or flood the user with codes and approvals.
	if p.loginSent && !p.authenticated && p.certificate == nil {
		switch detail {
		case "":
			detail = "the gateway did not confirm the sign-in"
		case native.ErrInvalidReply.Error():
			// Some gateways refuse an unknown user in a form of their own.
			detail = "the gateway did not accept the sign-in; check the username and password"
		}
		if p.moved && r.interactive {
			detail = "the network changed during sign-in; connect again"
		}
		r.signIns++
		refusedFirst := p.last.Failure == backend.AuthFailure && !r.connectedOnce
		if r.signIns < maxSignInRefusals && !r.interactive && (p.moved || !refusedFirst) {
			return outcome{detail: detail, moved: p.moved, refused: !p.moved}
		}
		return fail(codeSignIn, detail)
	}
	if p.moved && p.last.Failure != backend.AuthFailure {
		return outcome{moved: true, detail: "network changed"}
	}
	refused := func(code, detail string, cert *certificate) outcome {
		count, limit := &r.refusals, maxRefusals
		if code == codeSignIn {
			count, limit = &r.signIns, maxSignInRefusals
		}
		*count++
		if r.connectedOnce && *count < limit {
			return outcome{detail: detail, refused: code == codeSignIn}
		}
		result := fail(code, detail)
		result.final.Certificate = cert
		return result
	}
	switch {
	case p.certificate != nil:
		return refused(codeTrust, "the gateway certificate is not trusted", p.certificate)
	case p.last.Failure == backend.AuthFailure:
		return refused(codeSignIn, detail, nil)
	case p.last.Failure == backend.TunnelFailure:
		return refused(codeGateway, "the gateway refused tunnel mode", nil)
	case detail != "":
	case p.timedOut || p.last.Failure == backend.TimeoutFailure:
		detail = "the gateway did not respond in time"
	case !p.connected.IsZero():
		detail = "connection lost"
	default:
		detail = "could not reach the gateway"
	}
	return outcome{detail: detail}
}

// dialGateway resolves the gateway below the VPN and connects a protected socket. The
// address is either the configured host or the peer of an earlier verified connection.
func (r *run) dialGateway(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return r.dialOutside(ctx, network, address)
	}
	found := make(chan string, 1)
	go func() { found <- r.host.Resolve(host) }()
	var list string
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case list = <-found:
	}
	failure := errors.New("gateway name could not be resolved")
	for text := range strings.SplitSeq(list, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(text))
		if err != nil {
			continue
		}
		conn, err := r.dialOutside(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		failure = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, failure
}

// dialInside connects through the VPN. Unprotected sockets of this app follow the VPN
// routes, which include the negotiated servers; a socket that did not get the VPN address
// missed the interface and is dropped before it can carry an internal name outside.
func (r *run) dialInside(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	own := r.address
	r.mu.Unlock()
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil || local.Addr().Unmap() != own {
		_ = conn.Close()
		return nil, errors.New("the VPN interface is not in use")
	}
	return conn, nil
}

// dialOutside connects a socket the host has bound to the underlying network.
func (r *run) dialOutside(ctx context.Context, network, address string) (net.Conn, error) {
	// Split the budget so one unreachable address cannot consume every alternative.
	dialer := net.Dialer{Timeout: 8 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		protected := false
		if err := raw.Control(func(fd uintptr) { protected = r.host.Protect(int32(fd)) }); err != nil {
			return err
		}
		if !protected {
			return errors.New("the system did not protect the gateway socket")
		}
		return nil
	}}
	return dialer.DialContext(ctx, network, address)
}
