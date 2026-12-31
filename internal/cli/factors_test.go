//go:build darwin || linux

// Package cli tests credential sequences and generation ownership over the helper protocol.
package cli

import (
	"bytes"
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/avhn/fortix/internal/protocol"
	"github.com/avhn/fortix/internal/secrets"
)

// TestCLISequentialFactorPrompts checks distinct details, allowlisted labels, and same-ID retries.
// A second-factor result never overwrites the accepted password or persists a code.
func TestCLISequentialFactorPrompts(t *testing.T) {
	for _, exhausted := range []bool{false, true} {
		t.Run(map[bool]string{false: "accepted", true: "retry limit"}[exhausted], func(t *testing.T) {
			store := &secrets.Memory{}
			p := &fakePrompt{responses: []string{"fixture-password", "first-code", "retry-code", "local-retry", "last-code"}}
			invalid := 0
			push := protocol.Event{Type: "state", Profile: "work", Attempt: 1, State: "authenticating", Detail: "waiting for push approval", Initiated: true}
			socket := fakeSocket(t, func(req protocol.Request) (any, []protocol.Event, *protocol.Error) {
				switch req.Op {
				case "subscribe":
					return nil, nil, nil
				case "status":
					return []statusEntry{}, nil, nil
				case "up":
					return map[string]any{"attempt": 1}, []protocol.Event{
						{Type: "state", Profile: "work", Attempt: 1, State: "starting", Initiated: true},
						{Type: "challenge", Profile: "work", Attempt: 1, Kind: "password", ChallengeID: "password", Prompt: "untrusted prompt"},
					}, nil
				case "answer":
					switch req.ChallengeID {
					case "password":
						return nil, []protocol.Event{
							{Type: "state", Profile: "work", Attempt: 1, State: "authenticating", Detail: "authenticating", Initiated: true},
							push, push,
							{Type: "challenge", Profile: "work", Attempt: 1, Kind: "code", ChallengeID: "first", Prompt: "Enter your second-factor code"},
						}, nil
					case "first":
						return nil, []protocol.Event{{Type: "challenge", Profile: "work", Attempt: 1, Kind: "code", ChallengeID: "second", Prompt: "Code rejected. Enter a new second-factor code"}}, nil
					case "second":
						invalid++
						if invalid == 1 || exhausted {
							return nil, nil, &protocol.Error{Code: protocol.Invalid, Message: "invalid code"}
						}
						return nil, []protocol.Event{{Type: "challenge", Profile: "work", Attempt: 1, Kind: "code", ChallengeID: "third", Prompt: "untrusted prompt"}}, nil
					case "third":
						return nil, []protocol.Event{{Type: "state", Profile: "work", Attempt: 1, State: "connected", Initiated: true}}, nil
					}
				case "cancel":
					if exhausted && req.ChallengeID == "second" && invalid == 3 {
						return nil, nil, nil
					}
				}
				t.Errorf("unexpected %s operation", req.Op)
				return nil, nil, &protocol.Error{Code: protocol.Invalid, Message: "unexpected operation"}
			})
			code, out, diag := runCommand(t, []string{"up", "work", "--save"}, testOptions(socket, store, p, false))
			want := []string{"password for work: ", "Enter your second-factor code for work: ",
				"Code rejected. Enter a new second-factor code for work: ", "Code rejected. Enter a new second-factor code for work: "}
			if exhausted {
				want = append(want, want[len(want)-1])
			} else {
				want = append(want, "code for work: ")
			}
			if !slices.Equal(p.labels, want) || strings.Count(out, "waiting for push approval") != 1 {
				t.Fatalf("incorrect prompt labels or transition details: %q, %q", p.labels, out)
			}
			password, err := store.Get(secrets.Key(credentialProfile("work")))
			if exhausted {
				if code != 1 || !strings.Contains(diag, "invalid code") || err != secrets.ErrNotFound {
					t.Fatal("invalid retry limit did not end the attempt without saving")
				}
			} else if code != 0 || diag != "" || err != nil || password != "fixture-password" {
				t.Fatal("successful sequence did not save only its password")
			}
		})
	}
}

// TestCLIQueuedUpGenerations verifies ownership is established only by the intended successor.
// Old and foreign challenges, queue cancellation, and cleanup failure never trigger a mutation.
func TestCLIQueuedUpGenerations(t *testing.T) {
	stopping := protocol.Event{Type: "state", Profile: "work", Attempt: 4, State: "stopping", Wanted: true}
	started := protocol.Event{Type: "state", Profile: "work", Attempt: 5, State: "starting", Wanted: true, Initiated: true}
	old := protocol.Event{Type: "challenge", Profile: "work", Attempt: 4, Kind: "code", ChallengeID: "old"}
	next := protocol.Event{Type: "challenge", Profile: "work", Attempt: 5, Kind: "code", ChallengeID: "next"}
	foreign := started
	foreign.Initiated = false
	cancelled := stopping
	cancelled.Wanted = false
	failed := stopping
	failed.Detail = "network cleanup failed"
	waitingTrust := stopping
	waitingTrust.State = "waiting_trust"
	backoff := stopping
	backoff.State = "backoff"
	backoff.Detail = "connection lost"
	oldStart := started
	oldStart.Attempt = 4
	oldConnected := protocol.Event{Type: "state", Profile: "work", Attempt: 4, State: "connected"}
	nextPassword := next
	nextPassword.Kind = "password"
	for _, tc := range []struct {
		name           string
		before, after  statusEntry
		recheck        statusEntry
		events         []protocol.Event
		recheckEvents  []protocol.Event
		wantSuccess    bool
		wantDiagnostic string
	}{
		{name: "matching start", events: []protocol.Event{stopping, oldStart, old, next, started, next}, wantSuccess: true},
		{name: "stopped after preflight", before: statusEntry{Attempt: 4, State: "connected"}, events: []protocol.Event{cancelled, old, stopping, started, next}, wantSuccess: true},
		{name: "authoritative successor", after: statusEntry{Attempt: 5, State: "waiting_code", Wanted: true, Initiated: true}, events: []protocol.Event{old, next}, wantSuccess: true},
		{name: "both snapshots miss the stop", before: statusEntry{Attempt: 4, State: "connected"}, after: statusEntry{Attempt: 5, State: "waiting_password", Wanted: true, Initiated: true}, events: []protocol.Event{old, nextPassword, oldConnected}, wantSuccess: true},
		{name: "both snapshots miss a foreign stop", before: statusEntry{Attempt: 4, State: "connected"}, after: statusEntry{Attempt: 5, State: "waiting_password", Wanted: true}, events: []protocol.Event{old, nextPassword, oldConnected}, wantDiagnostic: "queued start did not proceed"},
		{name: "foreign successor", events: []protocol.Event{stopping, foreign, next}, wantDiagnostic: "queued start was superseded"},
		{name: "foreign snapshot", after: statusEntry{Attempt: 5, State: "waiting_code", Wanted: true}, events: []protocol.Event{next}, wantDiagnostic: "queued start did not proceed"},
		// Both reservations emit the same uninitiated wanted stop; the recheck distinguishes them.
		{name: "stale cancellation before our reservation", events: []protocol.Event{stopping, cancelled, stopping}, recheck: statusEntry{Attempt: 4, State: "stopping", Wanted: true}, recheckEvents: []protocol.Event{started, next}, wantSuccess: true},
		{name: "stale cancellation before our successor", events: []protocol.Event{stopping, cancelled, stopping}, recheck: statusEntry{Attempt: 5, State: "waiting_code", Wanted: true, Initiated: true}, recheckEvents: []protocol.Event{started, next}, wantSuccess: true},
		{name: "cancelled", events: []protocol.Event{stopping, old, cancelled, started, next}, recheck: statusEntry{Attempt: 4, State: "stopping"}, wantDiagnostic: "queued start did not proceed"},
		{name: "cancelled after joining", before: statusEntry{Attempt: 4, State: "stopping", Wanted: true}, events: []protocol.Event{cancelled}, recheck: statusEntry{Attempt: 4, State: "stopping"}, wantDiagnostic: "queued start did not proceed"},
		{name: "cleanup failure", events: []protocol.Event{stopping, failed}, wantDiagnostic: "network cleanup failed"},
		{name: "certificate after joining a wanted stop", before: statusEntry{Attempt: 4, State: "starting", Wanted: true}, events: []protocol.Event{waitingTrust}, wantDiagnostic: "certificate requires confirmation; run fortix trust work"},
		{name: "certificate stops queue by event", events: []protocol.Event{stopping, waitingTrust}, wantDiagnostic: "certificate requires confirmation; run fortix trust work"},
		{name: "certificate stops queue by recheck", events: []protocol.Event{cancelled}, recheck: statusEntry{Attempt: 4, State: "waiting_trust", Wanted: true}, wantDiagnostic: "certificate requires confirmation; run fortix trust work"},
		{name: "certificate stops queue by snapshot", after: statusEntry{Attempt: 4, State: "waiting_trust", Wanted: true}, wantDiagnostic: "certificate requires confirmation; run fortix trust work"},
		{name: "foreign certificate snapshot", after: statusEntry{Attempt: 5, State: "waiting_trust", Wanted: true}, wantDiagnostic: `queued start did not proceed (waiting_trust "")`},
		{name: "failure stops queue by snapshot", after: statusEntry{Attempt: 4, State: "failed", Detail: "network cleanup failed"}, wantDiagnostic: `queued start did not proceed (failed "network cleanup failed")`},
		{name: "backoff stops queue by event", events: []protocol.Event{stopping, backoff}, wantDiagnostic: `queued start did not proceed (backoff "connection lost")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusCalls := 0
			socket := fakeSocket(t, func(req protocol.Request) (any, []protocol.Event, *protocol.Error) {
				switch req.Op {
				case "subscribe":
					return nil, nil, nil
				case "status":
					statusCalls++
					s := statusEntry{Attempt: 4, State: "stopping", Wanted: statusCalls > 1}
					switch {
					case statusCalls == 1 && tc.before.State != "":
						s = tc.before
					case statusCalls == 2 && tc.after.State != "":
						s = tc.after
					case statusCalls > 2 && tc.recheck.State != "":
						s = tc.recheck
					}
					s.Profile = "work"
					if statusCalls == 3 {
						return []statusEntry{s}, tc.recheckEvents, nil
					}
					return []statusEntry{s}, nil, nil
				case "up":
					return map[string]any{"attempt": 4}, tc.events, nil
				case "answer":
					if tc.wantSuccess && req.ChallengeID == "next" && req.Secret == "fixture-code" {
						return nil, []protocol.Event{{Type: "state", Profile: "work", Attempt: 5, State: "connected", Initiated: true}}, nil
					}
				}
				t.Errorf("unexpected %s operation", req.Op)
				return nil, nil, &protocol.Error{Code: protocol.Invalid, Message: "unexpected operation"}
			})
			p := &fakePrompt{responses: []string{"fixture-code"}}
			code, out, diag := runCommand(t, []string{"up", "work"}, testOptions(socket, &secrets.Memory{}, p, false))
			if tc.wantSuccess {
				if code != 0 || diag != "" || !strings.Contains(out, "connected") || len(p.labels) != 1 {
					t.Fatalf("code %d, output %q, diagnostics %q, prompt count %d", code, out, diag, len(p.labels))
				}
			} else if code != 1 || !strings.Contains(diag, tc.wantDiagnostic) || len(p.labels) != 0 || p.confirms != 0 {
				t.Fatalf("code %d, diagnostics %q, prompt count %d, confirmations %d", code, diag, len(p.labels), p.confirms)
			}
		})
	}
}

// TestCLIHumanBudgetAndCancellation uses virtual time to cross the old whole-flow limit.
// Owned progress extends the wait, unrelated progress cannot, and expiry never sends down.
func TestCLIHumanBudgetAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name          string
		owned, finish bool
		elapsed       time.Duration
	}{
		{"success after five minutes", true, true, 6 * time.Minute},
		{"idle after owned progress", true, false, 9 * time.Minute},
		{"unowned progress does not reset", false, false, 5 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, remote := net.Pipe()
				defer func() { _ = local.Close() }()
				go serveCLIBudget(t, remote, tc.owned, tc.finish)
				options := testOptions("/tmp/example.sock", &secrets.Memory{}, &fakePrompt{}, false)
				options.Client.Dial = func(context.Context, string, string) (net.Conn, error) { return local, nil }
				start := time.Now()
				var out, diag bytes.Buffer
				code := RunContext(t.Context(), []string{"up", "work"}, &out, &diag, options)
				if elapsed := time.Since(start); elapsed != tc.elapsed {
					t.Fatalf("elapsed %v, want %v; diagnostics %q", elapsed, tc.elapsed, &diag)
				}
				if tc.finish {
					if code != 0 || !strings.Contains(out.String(), "connected") || diag.Len() != 0 {
						t.Fatalf("code %d, output %q, diagnostics %q", code, &out, &diag)
					}
				} else if code != 1 || !strings.Contains(diag.String(), "attempt left running; use fortix down work") {
					t.Fatalf("code %d, diagnostics %q", code, &diag)
				}
			})
		})
	}
}

// serveCLIBudget emits progress after the post-up snapshot and accepts no credential mutations.
func serveCLIBudget(t *testing.T, conn net.Conn, owned, finish bool) {
	defer func() { _ = conn.Close() }()
	reader := protocol.NewReader(conn)
	up := false
	for {
		var req protocol.Request
		if err := reader.Read(&req); err != nil {
			return
		}
		var data any
		switch req.Op {
		case "hello":
			data = map[string]any{"protocol": 1}
		case "subscribe":
		case "status":
			data = []statusEntry{}
		case "up":
			data = map[string]any{"attempt": 1}
			up = true
		default:
			t.Errorf("unexpected %s operation", req.Op)
		}
		if err := protocol.Write(conn, protocol.Result{Type: "result", ID: req.ID, OK: true, Data: data}); err != nil {
			return
		}
		if req.Op != "status" || !up {
			continue
		}
		state := protocol.Event{Type: "state", Profile: "work", Attempt: 1, State: "starting", Initiated: owned}
		if err := protocol.Write(conn, state); err != nil {
			return
		}
		time.Sleep(4 * time.Minute)
		state.State = "authenticating"
		if err := protocol.Write(conn, state); err != nil {
			return
		}
		if finish {
			time.Sleep(2 * time.Minute)
			state.State = "connected"
			if err := protocol.Write(conn, state); err != nil {
				return
			}
		}
	}
}
