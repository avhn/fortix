package helper

import (
	"context"
	"errors"
	"io"
	"net/netip"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/native"
	"github.com/avhn/fortix/internal/session"
)

// NativeNetwork extends owned routing with durable native link registration and
// address configuration. Both callbacks persist intent before privileged mutation.
type NativeNetwork interface {
	RegisterLink(context.Context, string, uint64, backend.LinkIdentity, *Journal, func(Journal) error) error
	ConfigureNative(context.Context, session.Effect, *Journal, func(Journal) error) error
}

// defaultNativeBackend disables kernel device creation in development roots.
// Tests can explicitly inject a fake backend; production uses the kernel allocator.
func defaultNativeBackend(development bool) backend.Backend {
	if development {
		return unavailableNative{}
	}
	return native.NewBackend(native.BackendOptions{})
}

// unavailableNative refuses privileged native setup in isolated development roots.
type unavailableNative struct{}

// Start fails without opening TLS or changing host links when native is disabled.
func (unavailableNative) Start(context.Context, backend.Attempt) (backend.Tunnel, error) {
	return nil, errors.New("native backend requires an owned network adapter")
}

// start selects the resolved profile backend without silently changing transports.
// A native attempt records child-free intent before its asynchronous setup starts.
func (a *supervisor) start() error {
	a.command = nil
	a.tunnel = nil
	a.journal = Journal{Profile: a.id, Attempt: a.state.Attempt, Backend: a.profile.Backend}
	implementation := a.server.opts.Backends[a.profile.Backend]
	if implementation == nil && a.profile.Backend == "openfortivpn" {
		implementation = openfortivpnBackend{actor: a}
	}
	if implementation == nil {
		return errors.New("selected VPN backend is unavailable")
	}
	if a.profile.Backend == "native" {
		log, err := openLogAt(a.server.logDir, a.id)
		if err != nil {
			return err
		}
		if a.log != nil {
			_ = a.log.Close()
		}
		a.log = log
		a.nativeDiagnostic(log, a.state.Attempt, "connecting to gateway")
		if err := a.checkNetworkUp(); err != nil {
			a.nativeDiagnostic(log, a.state.Attempt, "terminal error: network preflight failed")
			return err
		}
		if err := writeJournalAt(a.server.stateDir, a.journal); err != nil {
			return err
		}
	}
	generation := a.state.Attempt
	registrations := make(chan controlInput)
	attempt := backend.Attempt{Profile: a.id, Generation: generation, Config: backend.Config{Profile: *a.profile, Human: a.state.Deadlines.Human, PushPermit: a.state.PushPermit}}
	control := func(ctx context.Context, input controlInput) error {
		input.attempt = generation
		input.ctx = ctx
		// Native setup reaches this callback after Start returns its owned tunnel.
		input.reply = make(chan controlReply, 1)
		select {
		case registrations <- input:
		case <-ctx.Done():
			return ctx.Err()
		case <-a.stopped:
			return errors.New("supervisor stopped")
		}
		select {
		case reply := <-input.reply:
			return reply.err
		case <-ctx.Done():
			return ctx.Err()
		case <-a.stopped:
			return errors.New("supervisor stopped")
		}
	}
	attempt.Hooks.RegisterLink = func(ctx context.Context, link backend.LinkIdentity) error {
		return control(ctx, controlInput{op: "register_link", link: link})
	}
	attempt.Hooks.StartPush = func(ctx context.Context) error { return control(ctx, controlInput{op: "start_push"}) }
	tunnel, err := implementation.Start(context.Background(), attempt)
	if err != nil {
		return err
	}
	a.tunnel = tunnel
	nativeAttempt, log := a.profile.Backend == "native", a.log
	a.children.Add(1)
	go func() {
		defer a.children.Done()
		a.bridge(tunnel, generation, nativeAttempt, log, registrations)
	}()
	return nil
}

// bridge orders native observations, broker answers and synchronous acknowledgements.
// Only this goroutine consumes the worker stream. It withdraws routes before Wait.
func (a *supervisor) bridge(tunnel backend.Tunnel, generation uint64, nativeAttempt bool, log *rotatingLog, controls <-chan controlInput) {
	var pending *pendingPIN
	var replies <-chan pinReply
	var outcome backend.Outcome
	finished := false
	withdraw := func() {
		if pending == nil {
			return
		}
		a.call(controlInput{op: "withdraw", attempt: generation, ask: pending})
		pending.discardReply()
		pending, replies = nil, nil
	}
	forward := func(obs backend.Event) {
		if nativeAttempt {
			if finished {
				return
			}
			if terminal, ok := obs.(backend.Outcome); ok {
				finished, outcome = true, terminal
				withdraw()
				return
			}
			if pending != nil {
				// Only terminal observations may interrupt a live request.
				withdraw()
				_ = tunnel.Stop(context.Background())
				return
			}
			if v, ok := obs.(backend.CredentialRequested); ok {
				pending = &pendingPIN{request: v.Request, reply: make(chan pinReply, 1)}
				replies = pending.reply
				if r := a.call(controlInput{op: "ask", attempt: generation, ask: pending}); r.code != "" {
					withdraw()
					_ = tunnel.Stop(context.Background())
				}
				return
			}
		}
		a.send(session.Event{Profile: a.id, Attempt: generation, Kind: session.Output, Observation: obs, Jitter: 0.5})
	}
	observations := tunnel.Events()
	drain := func() {
		for {
			select {
			case obs, ok := <-observations:
				if !ok {
					observations = nil
					return
				}
				forward(obs)
			default:
				return
			}
		}
	}
	stopped := a.stopped
	for observations != nil {
		select {
		case obs, ok := <-observations:
			if !ok {
				observations = nil
			} else {
				forward(obs)
			}
		case answer := <-replies:
			// A closed worker or an already queued outcome invalidates this answer first.
			answered := pending
			drain()
			if observations == nil || pending != answered {
				clear(answer.Secret)
				continue
			}
			r := answered.request
			pending, replies = nil, nil
			if answer.Cancel || tunnel.Answer(context.Background(), r, answer.Secret) != nil {
				_ = tunnel.Stop(context.Background())
			}
			clear(answer.Secret)
		case <-stopped:
			stopped = nil
			_ = tunnel.Stop(context.Background())
		case input := <-controls:
			drain()
			reply := controlReply{}
			if observations == nil || finished || pending != nil {
				reply.err = errors.New("native operation is no longer active")
			} else {
				reply = a.call(input)
				if reply.code != "" {
					reply.err = errors.New("native operation refused during shutdown")
				}
			}
			input.reply <- reply
		}
	}
	withdraw()
	err := tunnel.Wait()
	if nativeAttempt {
		outcome = nativeOutcome(outcome, err)
		if shape := native.LoginShape(err); shape != "" {
			a.nativeDiagnostic(log, generation, shape)
		}
		if err != nil {
			detail := outcome.Detail
			if detail == "" {
				detail = "native backend stopped"
			}
			if errors.Is(err, io.EOF) {
				detail = "gateway EOF"
			}
			a.nativeDiagnostic(log, generation, "terminal error: "+detail)
		}
		a.send(session.Event{Profile: a.id, Attempt: generation, Kind: session.Output, Observation: outcome, Jitter: 0.5})
	}
}

// drainEvents applies earlier queued observations before acknowledging a synchronous control.
func (a *supervisor) drainEvents() {
	for {
		select {
		case event := <-a.events:
			a.reduce(event)
		default:
			return
		}
	}
}

// startPush consumes current actor authority before the worker may write a notification.
func (a *supervisor) startPush(input controlInput) error {
	a.drainEvents()
	if input.ctx.Err() != nil {
		return input.ctx.Err()
	}
	if input.attempt != a.state.Attempt || !a.state.PushPermit || a.state.Phase != session.Authenticating || a.state.Backend != "native" || a.state.MFAMode != "push" || !a.state.Wanted {
		return native.ErrNewConnect
	}
	a.reduce(a.event(session.StartPush))
	return nil
}

// registerLink serializes ownership registration with actor state and journal writes.
// Stale generations and stopping attempts cannot acquire or configure a new link.
func (a *supervisor) registerLink(input controlInput) error {
	// The bridge queued every setup milestone before requesting this barrier.
	a.drainEvents()
	if input.attempt != a.state.Attempt || a.state.Phase != session.Negotiating {
		return errors.New("native registration is no longer active")
	}
	network, ok := a.server.opts.Network.(NativeNetwork)
	if !ok {
		return errors.New("native network registration unavailable")
	}
	ctx, cancel := context.WithTimeout(input.ctx, a.state.Deadlines.Network)
	defer cancel()
	journal := a.journal
	if gateway, ok := a.tunnel.(interface{ GatewayIP() netip.Addr }); ok {
		ip := gateway.GatewayIP()
		if ip.Is4() {
			journal.GatewayIP = ip.String()
		}
	}
	persist := func(updated Journal) error {
		if updated.Profile != journal.Profile || updated.Attempt != journal.Attempt || updated.PID != 0 || updated.StartTime != "" {
			return errors.New("native registration changed attempt identity")
		}
		return writeJournalAt(a.server.stateDir, updated)
	}
	if err := network.RegisterLink(ctx, a.id, input.attempt, input.link, &journal, persist); err != nil {
		return err
	}
	a.journal = journal
	return nil
}

// stopTunnel requests graceful native closure or verified external escalation.
// No native backend ever signals the helper PID or falls back to another transport.
func (a *supervisor) stopTunnel(force bool) {
	if a.tunnel == nil {
		return
	}
	if force {
		if child, ok := a.tunnel.(interface{ Kill() }); ok {
			child.Kill()
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.state.Deadlines.Stop)
	defer cancel()
	_ = a.tunnel.Stop(ctx)
}
