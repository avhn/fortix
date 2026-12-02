//go:build darwin || linux

package helper

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/protocol"
	"github.com/avhn/fortix/internal/session"
)

// Synthetic login values are distinct so a disclosure can be located without printing it.
const (
	mfaProfile  = "native-mfa"
	mfaPassword = "fixture-private-mfa-password"
	mfaWrong    = "fixture-private-mfa-wrong-code"
	mfaCode     = "fixture-private-mfa-good-code"
	mfaCookie   = "fixture-private-mfa-cookie"
	mfaReqA     = "fixture-private-mfa-request-a"
	mfaReqB     = "fixture-private-mfa-request-b"
	mfaMagicA   = "fixture-private-mfa-magic-a"
	mfaMagicB   = "fixture-private-mfa-magic-b"
)

// mfaPOST specifies the exact form and response for one login step. An empty reply issues a cookie.
type mfaPOST struct {
	kind, reply string
	form        url.Values
}

// mfaGateway validates the login sequence and refuses all session requests before authentication.
type mfaGateway struct {
	t             *testing.T
	script        []mfaPOST
	push, approve chan struct{}
	mu            sync.Mutex
	posts         []string
	issued        bool
}

// handle intercepts authentication and admits only authenticated GETs to the assembly peer.
func (g *mfaGateway) handle(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/remote/logincheck" {
		g.mu.Lock()
		allowed := g.issued && r.Method == http.MethodGet && r.Header.Get("Cookie") == "SVPNCOOKIE="+mfaCookie
		g.mu.Unlock()
		if !allowed {
			g.t.Error("gateway session request lacked the issued cookie or used the wrong method")
			http.Error(w, "unexpected session request", http.StatusForbidden)
		}
		return !allowed
	}
	kind := "unexpected"
	if r.Method == http.MethodPost && r.ParseForm() == nil {
		switch {
		case r.PostForm.Has("credential"):
			kind = "password"
		case r.PostForm.Has("ftmpush"):
			kind = "push"
		case r.PostForm.Has("code"):
			kind = "code"
		}
	}
	g.mu.Lock()
	i := len(g.posts)
	g.posts = append(g.posts, kind)
	g.mu.Unlock()
	if i >= len(g.script) || g.script[i].kind != kind || !equalMFAForm(r.PostForm, g.script[i].form) || r.Header.Get("Cookie") != "" {
		g.t.Errorf("unexpected login request %d (%s)", i+1, kind)
		http.Error(w, "unexpected login request", http.StatusBadRequest)
		return true
	}
	if kind == "push" {
		close(g.push)
		select {
		case <-g.approve:
		case <-r.Context().Done():
			return true
		}
	}
	if reply := g.script[i].reply; reply != "" {
		_, _ = io.WriteString(w, reply)
	} else {
		g.mu.Lock()
		g.issued = true
		g.mu.Unlock()
		w.Header().Set("Set-Cookie", "SVPNCOOKIE="+mfaCookie)
	}
	return true
}

// equalMFAForm compares keys, values and multiplicity without putting secrets in diagnostics.
func equalMFAForm(got, want url.Values) bool {
	if len(got) != len(want) {
		return false
	}
	for key, values := range want {
		if !slices.Equal(got[key], values) {
			return false
		}
	}
	return true
}

// codePOST expects the exact, single-use routing fields from the latest code challenge.
func codePOST(reqid, magic, code, reply string) mfaPOST {
	return mfaPOST{"code", reply, url.Values{
		"username": {"jane.doe"}, "realm": {""}, "reqid": {reqid}, "polid": {""}, "grp": {""}, "portal": {""}, "peer": {""},
		"code": {code}, "code2": {""}, "magic": {magic},
	}}
}

// TestNativeHelperPushAndCodeLifecycle drives native authentication, PPP and cleanup through the Unix actor.
func TestNativeHelperPushAndCodeLifecycle(t *testing.T) {
	const (
		pushChallenge = "ret=2,tokeninfo=ftm_push,reqid=" + mfaReqA
		codeChallenge = "ret=2,tokeninfo=,reqid=" + mfaReqA + ",magic=" + mfaMagicA
		replacement   = "ret=0,tokeninfo=,reqid=" + mfaReqB + ",magic=" + mfaMagicB
	)
	pushApproved := mfaPOST{"push", "", url.Values{
		"username": {"jane.doe"}, "realm": {""}, "reqid": {mfaReqA}, "polid": {""}, "grp": {""}, "portal": {""}, "peer": {""}, "ftmpush": {"1"},
	}}
	pushDenied := pushApproved
	pushDenied.reply = replacement
	goodCode := codePOST(mfaReqA, mfaMagicA, mfaCode, "")
	newCode := codePOST(mfaReqB, mfaMagicB, mfaCode, "")
	wrongCode := codePOST(mfaReqA, mfaMagicA, mfaWrong, replacement)
	for _, tc := range []struct {
		name, mode, firstReply   string
		steps                    []mfaPOST
		cancel, loss, checkOwner bool
	}{
		{name: "password-only", mode: "none"},
		{name: "push-approved", mode: "push", firstReply: pushChallenge, steps: []mfaPOST{pushApproved}},
		{name: "push-denied-code", mode: "push", firstReply: pushChallenge, steps: []mfaPOST{pushDenied, newCode}},
		{name: "wrong-code-replaced", mode: "prompt", firstReply: pushChallenge + ",magic=" + mfaMagicA, steps: []mfaPOST{wrongCode, newCode}},
		{name: "none-still-prompts", mode: "none", firstReply: codeChallenge, steps: []mfaPOST{goodCode}},
		{name: "cancel-code-wait", mode: "prompt", firstReply: codeChallenge, cancel: true},
		{name: "loss-does-not-reconnect", mode: "push", firstReply: pushChallenge, steps: []mfaPOST{pushApproved}, loss: true},
		{name: "non-owner-cannot-answer", mode: "prompt", firstReply: codeChallenge, steps: []mfaPOST{goodCode}, checkOwner: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			password := mfaPOST{"password", tc.firstReply, url.Values{"username": {"jane.doe"}, "realm": {""}, "credential": {mfaPassword}, "ajax": {"1"}}}
			g := &mfaGateway{t: t, script: append([]mfaPOST{password}, tc.steps...), push: make(chan struct{}), approve: make(chan struct{})}
			n := &assemblyNetwork{drop: tc.loss}
			allocating, allocated := make(chan struct{}), make(chan struct{})
			implementation, _ := assemblyBackendWithGateway(t, n, "", func(w http.ResponseWriter, r *http.Request) bool {
				if g.handle(w, r) {
					return true
				}
				if r.URL.Path == "/remote/index" {
					close(allocating)
					select {
					case <-allocated:
					case <-r.Context().Done():
					}
				}
				return false
			})
			h := startHarness(t, nil, func(o *Options) {
				o.Network = n
				o.Backends = map[string]backend.Backend{"native": implementation}
				o.Deadlines.Human = 5 * time.Second
			})
			// Release held HTTP handlers even if an assertion fails before approval or allocation.
			releasePush := sync.OnceFunc(func() { close(g.approve) })
			releaseAllocation := sync.OnceFunc(func() { close(allocated) })
			t.Cleanup(releasePush)
			t.Cleanup(releaseAllocation)
			c := h.client(t)
			var wire bytes.Buffer
			c.decoder = json.NewDecoder(io.TeeReader(c.socket, &wire))
			t.Cleanup(func() {
				for i, secret := range []string{mfaPassword, mfaWrong, mfaCode, mfaCookie, mfaReqA, mfaReqB, mfaMagicA, mfaMagicB} {
					if bytes.Contains(wire.Bytes(), []byte(secret)) {
						t.Errorf("sentinel %d leaked to a helper result, snapshot, event or log", i)
					}
				}
			})
			data := bytes.Replace(profileJSON(mfaProfile, ""), []byte(`"backend":"openfortivpn"`), []byte(`"backend":"native","mfa":{"mode":"`+tc.mode+`"}`), 1)
			c.success(t, protocol.Request{Op: "profile.put", ProfileJSON: data})
			c.success(t, protocol.Request{Op: "subscribe", Logs: true})
			c.success(t, protocol.Request{Op: "up", Profile: mfaProfile})
			challenge := awaitMFAEvent(t, c, "challenge", "", "")
			if challenge.Kind != "password" || challenge.ChallengeID == "" {
				t.Fatal("first challenge was not a password request")
			}
			checkMFAStatus(t, c, session.WaitingPassword)
			if tc.checkOwner {
				checkMFAOwner(t, h, challenge, mfaPassword)
			}
			c.success(t, protocol.Request{Op: "answer", ChallengeID: challenge.ChallengeID, Secret: mfaPassword})
			if tc.mode == "push" {
				awaitMFAEvent(t, c, "state", "authenticating", "waiting for push approval")
				select {
				case <-g.push:
				case <-time.After(5 * time.Second):
					t.Fatal("fake gateway did not receive push POST")
				}
				if checkMFAStatus(t, c, session.Authenticating).Detail != "waiting for push approval" {
					t.Fatal("snapshot did not report the held push")
				}
				releasePush()
			}
			for _, post := range tc.steps {
				if post.kind != "code" {
					continue
				}
				challenge = nextMFACode(t, c, challenge)
				if tc.checkOwner {
					checkMFAOwner(t, h, challenge, post.form.Get("code"))
				}
				c.success(t, protocol.Request{Op: "answer", ChallengeID: challenge.ChallengeID, Secret: post.form.Get("code")})
			}
			state, detail := session.Disconnected, ""
			switch {
			case tc.cancel:
				challenge = nextMFACode(t, c, challenge)
				c.success(t, protocol.Request{Op: "cancel", ChallengeID: challenge.ChallengeID})
				state, detail = session.Failed, "connection cancelled"
			default:
				select {
				case <-allocating:
				case <-time.After(5 * time.Second):
					t.Fatal("fake gateway did not receive allocation request")
				}
				if tc.steps != nil && tc.steps[len(tc.steps)-1].kind == "push" {
					// Do not finish allocation until the actor has left the held push phase.
					awaitMFAEvent(t, c, "state", "negotiating", "")
					checkMFAStatus(t, c, session.Negotiating)
				} else {
					checkMFAStatus(t, c, session.Authenticating)
				}
				releaseAllocation()
				awaitMFAEvent(t, c, "state", "connected", "")
				checkMFAStatus(t, c, session.Connected)
				if tc.loss {
					dropMFATransport(t, n)
					state, detail = session.Failed, "transport failure"
				} else {
					c.success(t, protocol.Request{Op: "down", Profile: mfaProfile})
				}
			}
			awaitMFAEvent(t, c, "state", string(state), detail)
			checkMFACleanup(t, h, c, n, state, tc.cancel, tc.loss)
			if tc.cancel {
				result := c.request(t, protocol.Request{Op: "answer", ChallengeID: challenge.ChallengeID, Secret: mfaCode})
				if result.OK || result.Error == nil || result.Error.Code != protocol.NotFound {
					t.Fatal("cancelled challenge remained answerable")
				}
			}
			logs := c.success(t, protocol.Request{Op: "logs", Profile: mfaProfile, Lines: 500}).Data
			const milestone = "native: connecting to gateway"
			if !bytes.Contains(logs, []byte(milestone)) || !bytes.Contains(wire.Bytes(), []byte(`"line":"`+milestone+`"`)) {
				t.Fatal("did not observe both stored and live native diagnostics")
			}
			want := make([]string, 0, len(g.script))
			for _, post := range g.script {
				want = append(want, post.kind)
			}
			g.mu.Lock()
			got := slices.Clone(g.posts)
			g.mu.Unlock()
			if !slices.Equal(got, want) {
				t.Errorf("login POST kinds %v, want %v", got, want)
			}
		})
	}
}

// awaitMFAEvent consumes the event stream through a barrier, refusing retries and unexpected prompts.
func awaitMFAEvent(t *testing.T, c *testClient, kind, state, detail string) wireMessage {
	t.Helper()
	for {
		var e wireMessage
		if len(c.events) > 0 {
			e, c.events = c.events[0], c.events[1:]
		} else {
			e = c.read(t)
		}
		if e.Profile != mfaProfile {
			continue
		}
		if e.Attempt != 1 || e.State == "backoff" || e.Code == backend.AuthenticationFailedCode {
			t.Fatalf("unexpected retry or password rejection: attempt=%d state=%s code=%s", e.Attempt, e.State, e.Code)
		}
		if e.Type == kind && (state == "" || e.State == state) && (detail == "" || e.Detail == detail) {
			return e
		}
		if e.State == "failed" || e.Type == "challenge" {
			t.Fatalf("unexpected %s event (state=%s, kind=%s) waiting for %s %s", e.Type, e.State, e.Kind, kind, state)
		}
	}
}

// checkMFAStatus verifies the public state before the current phase's next release.
func checkMFAStatus(t *testing.T, c *testClient, want session.Phase) Status {
	t.Helper()
	r := c.success(t, protocol.Request{Op: "status"})
	var statuses []Status
	if json.Unmarshal(r.Data, &statuses) != nil || len(statuses) != 1 {
		t.Fatal("expected one native status snapshot")
	}
	s := statuses[0]
	if s.Profile != mfaProfile || s.Attempt != 1 || s.State != want || s.CleanupPending {
		t.Fatalf("status did not show attempt 1 in %s without pending cleanup", want)
	}
	return s
}

// nextMFACode requires a new opaque challenge and a replacement-specific prompt after a rejected code.
func nextMFACode(t *testing.T, c *testClient, previous wireMessage) wireMessage {
	t.Helper()
	e := awaitMFAEvent(t, c, "challenge", "", "")
	prompt := "Enter your second-factor code"
	if previous.Kind == "code" {
		prompt = "Code rejected. Enter a new second-factor code"
	}
	if e.Kind != "code" || e.Prompt != prompt || e.ChallengeID == "" || e.ChallengeID == previous.ChallengeID {
		t.Fatal("missing fresh native code challenge or incorrect prompt")
	}
	checkMFAStatus(t, c, session.WaitingCode)
	return e
}

// checkMFAOwner injects an admitted non-root UID at the dispatch boundary. The real
// actor and broker decide whether that peer can answer a known pending challenge.
func checkMFAOwner(t *testing.T, h *harness, challenge wireMessage, secret string) {
	t.Helper()
	h.server.opMu.Lock()
	result := h.server.dispatch(&connection{uid: uint32(os.Geteuid()) + 1}, protocol.Request{Op: "answer", ChallengeID: challenge.ChallengeID, Secret: secret})
	h.server.opMu.Unlock()
	if result.OK || result.Error == nil || result.Error.Code != protocol.Unauthorized {
		t.Fatalf("non-owner could answer a live %s challenge", challenge.Kind)
	}
}

// dropMFATransport triggers the fake peer to close after reading one real PPP data frame.
func dropMFATransport(t *testing.T, n *assemblyNetwork) {
	t.Helper()
	n.mu.Lock()
	device := n.device
	n.mu.Unlock()
	if device == nil {
		t.Fatal("missing connected native device")
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := device.Inject(ctx, packet); err != nil {
		t.Fatal(err)
	}
}

// checkMFACleanup uses the terminal event as a barrier for logout, network teardown and device release.
func checkMFACleanup(t *testing.T, h *harness, c *testClient, n *assemblyNetwork, state session.Phase, cancelled, lost bool) {
	t.Helper()
	s := checkMFAStatus(t, c, state)
	if s.Interface != "" || s.LocalIP != "" || !h.server.actor(mfaProfile).idle() {
		t.Fatal("terminal attempt still owns a link or remains active")
	}
	if _, err := os.Stat(filepath.Join(h.paths.State, mfaProfile+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("attempt journal was not removed: %v", err)
	}
	want := []string{"register", "configure", "apply", "terminate", "logout", "teardown", "close"}
	if cancelled {
		want = []string{"teardown"}
	} else if lost {
		want = []string{"register", "configure", "apply", "logout", "teardown", "close"}
	}
	n.mu.Lock()
	steps := slices.Clone(n.steps)
	n.mu.Unlock()
	if !slices.Equal(steps, want) {
		t.Errorf("native lifecycle %v, want %v", steps, want)
	}
}
