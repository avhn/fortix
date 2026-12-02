package helper

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/native"
	"github.com/avhn/fortix/internal/profile"
	"github.com/avhn/fortix/internal/protocol"
	"github.com/avhn/fortix/internal/session"
)

// brokerActor provides an isolated, synchronously driven actor, without a transport or timers due.
func brokerActor(t *testing.T) *supervisor {
	t.Helper()
	s := &Server{challenges: make(map[string]*challengeRoute)}
	a := newSupervisor(s, &profile.Profile{ID: "work", Backend: "native", MFA: profile.MFA{Mode: "push"}})
	a.state, _ = session.Next(a.state, a.event(session.Up))
	a.publish()
	t.Cleanup(func() {
		if a.timer != nil {
			a.timer.Stop()
		}
	})
	return a
}

// driveControl runs one command to completion without actor scheduling nondeterminism.
func driveControl(a *supervisor, in controlInput) controlReply {
	in.reply = make(chan controlReply, 1)
	a.control(in)
	return <-in.reply
}

// codeAsk binds a fixture prompt to the same attempt identity as the worker.
func codeAsk(a *supervisor) *pendingPIN {
	return &pendingPIN{request: backend.Request{Kind: backend.Code, Generation: a.state.Attempt, Seq: 1}, reply: make(chan pinReply, 1)}
}

// TestAskDrainsPriorEvents rejects an ask after an already delivered negotiation milestone.
func TestAskDrainsPriorEvents(t *testing.T) {
	a := brokerActor(t)
	a.send(session.Event{Profile: a.id, Attempt: a.state.Attempt, Kind: session.Output, Observation: backend.Authenticated{}})
	r := driveControl(a, controlInput{op: "ask", attempt: a.state.Attempt, ask: codeAsk(a)})
	if r.code != protocol.Conflict || a.pending != nil || a.state.Phase != session.Negotiating {
		t.Fatal("ask overtook authentication milestone")
	}
}

// TestExpiredNativeSlot rejects an answer even if the timer callback is still queued.
func TestExpiredNativeSlot(t *testing.T) {
	a := brokerActor(t)
	ask := codeAsk(a)
	driveControl(a, controlInput{op: "ask", attempt: a.state.Attempt, ask: ask})
	ask.expires = time.Now().Add(-time.Minute)
	expiry := a.event(session.Deadline)
	expiry.TimerID = a.state.TimerID
	a.send(expiry)
	// Select the answer first, even though its deadline event is already queued.
	r := driveControl(a, controlInput{op: "answer", origin: &connection{}, challengeID: ask.id, secret: []byte("1234")})
	if r.code != protocol.NotFound || len(ask.reply) != 0 {
		t.Fatal("expired slot accepted an answer")
	}
	a.reduce(<-a.events)
	if a.pending != nil || !(<-ask.reply).Cancel {
		t.Fatal("expiry left a route installed")
	}
}

// TestDownRacesAnswer checks the actor order where down wins before a routed answer.
func TestDownRacesAnswer(t *testing.T) {
	a := brokerActor(t)
	ask := codeAsk(a)
	driveControl(a, controlInput{op: "ask", attempt: a.state.Attempt, ask: ask})
	driveControl(a, controlInput{op: "down"})
	r := driveControl(a, controlInput{op: "answer", origin: &connection{}, challengeID: ask.id, secret: []byte("1234")})
	if r.code != protocol.NotFound || !(<-ask.reply).Cancel || a.state.Target != session.Disconnected || a.state.PushPermit {
		t.Fatal("raced answer escaped cancellation")
	}
}

// TestQueuedUpOwnership ensures duplicate callers cannot take ownership or grant another push.
func TestQueuedUpOwnership(t *testing.T) {
	for _, cancel := range []bool{true, false} {
		a := brokerActor(t)
		a.state.LastAnswer = backend.Password // The old worker may still report password rejection.
		driveControl(a, controlInput{op: "down"})
		first, second := &connection{uid: 1}, &connection{uid: 2}
		driveControl(a, controlInput{op: "up", origin: first})
		driveControl(a, controlInput{op: "up", origin: second})
		if a.queuedOrigin != first || a.ownerUID == first.uid || a.state.PushPermit {
			t.Fatal("queue replaced owner or granted early permit")
		}
		for _, obs := range []backend.Event{backend.AuthFailed{}, backend.CertificateRejected{Digest: strings.Repeat("1", 64)}} {
			e := a.event(session.Output)
			e.Observation = obs
			a.reduce(e)
		}
		if a.state.Target != session.Disconnected || !a.state.PendingUp || a.state.PasswordRejected || a.state.Certificate.Digest != "" {
			t.Fatal("late authentication or certificate result changed the stop")
		}
		if cancel {
			driveControl(a, controlInput{op: "down"})
			if a.queuedOrigin != nil {
				t.Fatal("down retained reservation")
			}
		}
		a.state.Exited, a.state.CleanupStarted = true, true
		next, _ := session.Next(a.state, a.event(session.CleanupDone))
		if cancel {
			if next.Phase != session.Disconnected || next.PushPermit {
				t.Fatal("cancelled queue granted permit")
			}
		} else if next.Phase != session.Starting || !next.PushPermit || a.queuedOrigin != first {
			t.Fatal("reserved generation not authorized")
		}
	}
}

// TestPushControlAuthority rejects stale, duplicate and stopped push requests.
func TestPushControlAuthority(t *testing.T) {
	a := brokerActor(t)
	a.state.Phase = session.Authenticating
	in := controlInput{op: "start_push", attempt: a.state.Attempt, ctx: context.Background()}
	deadline := a.event(session.Deadline)
	deadline.TimerID = a.state.TimerID
	a.send(deadline)
	// An already queued deadline must win over a push acknowledgement.
	if driveControl(a, in).err == nil || a.state.Phase != session.Stopping {
		t.Fatal("push overtook an authentication deadline")
	}
	a = brokerActor(t)
	a.state.Phase = session.Authenticating
	stale := in
	stale.attempt++
	if driveControl(a, stale).err == nil || !a.state.PushPermit {
		t.Fatal("stale request spent permit")
	}
	if driveControl(a, in).err != nil || a.state.PushPermit || a.snapshot().Detail != "waiting for push approval" {
		t.Fatal("push acknowledged before effects")
	}
	timer := a.state.TimerID
	if driveControl(a, in).err == nil || a.state.TimerID != timer {
		t.Fatal("duplicate push reset timer")
	}
	expired := a.event(session.Deadline)
	expired.TimerID = timer
	a.reduce(expired)
	if a.state.Failure != session.TimeoutFailure || a.state.Detail != native.ErrPushNotApproved.Error() {
		t.Fatal("push deadline did not report fixed approval failure")
	}
}

// TestThirdNativeCodeAskWithdrawsRoute ensures the broker cancels a third code wait.
func TestThirdNativeCodeAskWithdrawsRoute(t *testing.T) {
	a := brokerActor(t)
	for i := range 3 {
		ask := codeAsk(a)
		ask.request.Seq = uint64(i + 1)
		driveControl(a, controlInput{op: "ask", attempt: a.state.Attempt, ask: ask})
		if i == 2 {
			if a.pending != nil || len(a.server.challenges) != 0 || !((<-ask.reply).Cancel) || a.state.Target != session.Failed || a.state.Detail != "second-factor code rejected" {
				t.Fatal("third code ask exposed a live challenge")
			}
			return
		}
		if r := driveControl(a, controlInput{op: "answer", origin: &connection{}, challengeID: ask.id, secret: []byte("1234")}); r.code != "" {
			t.Fatal("broker rejected a permitted code ask")
		}
		ask.discardReply()
	}
}

// TestCallReturnsOnStopped covers shutdown before dispatch and before acknowledgement.
func TestCallReturnsOnStopped(t *testing.T) {
	a := brokerActor(t)
	result := make(chan controlReply, 1)
	go func() { result <- a.call(controlInput{op: "withdraw"}) }()
	select {
	case <-a.controls:
	case <-time.After(time.Second):
		t.Fatal("call did not reach the actor")
	}
	close(a.stopped) // done remains open while a real actor waits for children.
	select {
	case reply := <-result:
		if reply.code != protocol.Busy {
			t.Fatal("unacknowledged call did not report shutdown")
		}
	case <-time.After(time.Second):
		t.Fatal("call waited for done after stopped")
	}
	secret := []byte("discarded")
	if reply := a.call(controlInput{op: "answer", secret: secret}); reply.code != protocol.Busy || bytes.Count(secret, []byte{0}) != len(secret) {
		t.Fatal("undelivered answer survived shutdown")
	}
}

// nativeFixedMessages checks the outcomes and returns the literals to test through both logs.
func nativeFixedMessages(t *testing.T, sentinel string) []string {
	t.Helper()
	cases := []struct {
		cause   error
		failure backend.Failure
		detail  string
	}{
		{native.ErrCodeRejected, backend.AuthFailure, "second-factor code rejected"},
		{native.ErrPushNotApproved, backend.AuthFailure, "push not approved; reconnect in prompt mode to enter a code"},
		{native.ErrSessionExpired, backend.TimeoutFailure, "second-factor session expired; reconnect"},
		{native.ErrNewConnect, backend.AuthFailure, "push approval requires a new connect"},
		{native.ErrInvalidReply, backend.AuthFailure, "invalid gateway reply"},
		{native.ErrSignInRefused, backend.AuthFailure, "gateway refused sign-in"},
		{native.ErrAuthentication, backend.AuthFailure, "authentication rejected"},
		{&native.UnsupportedMFA{}, backend.AuthFailure, "gateway challenge not supported by native login"},
	}
	messages := make([]string, 0, 7+len(cases))
	messages = append(messages,
		"status=2xx close=false cookies=0 ret=other tokeninfo=X fields=reqid,ret,tokeninfo",
		"waiting for push approval", "VPN password", "Enter your second-factor code",
		"Code rejected. Enter a new second-factor code", "enter 1 to 64 visible ASCII characters", "connection cancelled",
	)
	for _, tc := range cases {
		out := nativeOutcome(backend.Outcome{Detail: sentinel}, fmt.Errorf("%s: %w", sentinel, tc.cause))
		if out.Detail != tc.detail || out.Failure != tc.failure {
			t.Fatalf("unexpected native outcome for %s", tc.detail)
		}
		messages = append(messages, "terminal error: "+tc.detail)
	}
	return messages
}
