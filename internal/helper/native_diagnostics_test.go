//go:build darwin || linux

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/avhn/fortix/internal/backend"
	"github.com/avhn/fortix/internal/native"
	"github.com/avhn/fortix/internal/network"
	"github.com/avhn/fortix/internal/protocol"
)

// TestNativeDiagnosticRedaction verifies native terminal messages use the same
// known-secret, cookie-label and control filtering as external process output.
func TestNativeDiagnosticRedaction(t *testing.T) {
	dir := t.TempDir()
	log, err := openLog(dir, "work")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	log.protect([]byte("fixture-private-password"))
	a := supervisor{id: "work", server: &Server{}}
	a.nativeDiagnostic(log, 1, "terminal error: fixture-private-password\nSVPNCOOKIE=fixture-cookie")
	data, err := os.ReadFile(filepath.Join(dir, "work.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "fixture-private-password") || strings.Contains(string(data), "fixture-cookie") || strings.Count(string(data), "\n") != 1 {
		t.Fatalf("unsafe diagnostic: %q", data)
	}
	if !strings.Contains(string(data), "terminal error:") || !strings.Contains(string(data), "[redacted]") {
		t.Fatalf("diagnostic missing: %q", data)
	}
}

// TestNativeOutcomeDetails checks typed, body-free causes and preserves the empty
// failure category needed for the reducer's connected-transport retry inference.
func TestNativeOutcomeDetails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		failure backend.Failure
		detail  string
	}{
		{"authentication", native.ErrAuthentication, backend.AuthFailure, "authentication rejected"},
		{"MFA", &native.UnsupportedMFA{}, backend.AuthFailure, "gateway challenge not supported by native login"},
		{"HTTP", &native.HTTPError{Status: 403}, backend.ProcessFailure, "gateway HTTP status 403"},
		{"conflict", &network.ConflictError{Detail: "fixture collision"}, backend.ConflictFailure, "network conflict; see profile log"},
		{"transport", errors.New("EOF"), "", "native backend failed; see profile log"},
		{"cancelled", context.Canceled, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := nativeOutcome(backend.Outcome{ExitCode: 1}, tc.err)
			if got.Failure != tc.failure || got.Detail != tc.detail {
				t.Fatalf("outcome %+v, want %q %q", got, tc.failure, tc.detail)
			}
		})
	}
}

// TestNativeInvalidLoginDiagnostics verifies wire failures reach disk and live logs without raw bytes.
func TestNativeInvalidLoginDiagnostics(t *testing.T) {
	const (
		sentinel = "fixture-private-wire-content"
		code     = "ret=2,tokeninfo=,reqid=q,magic=m"
	)
	for _, tc := range []struct {
		name, response, shape string
		answerCode            bool
	}{
		{"malformed header", "HTTP/1.1 200 OK\r\n" + sentinel + "\r\n\r\n", "headers=unavailable", false},
		{"truncated header", "HTTP/1.1 200 OK\r\nX-Fixture: " + sentinel + "\r\n", "headers=unavailable", false},
		{"buffered before code", fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s%s", len(code), code, sentinel), "stage=continuation desync", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &assemblyNetwork{}
			implementation, _ := assemblyBackendWithGateway(t, n, "", func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/remote/logincheck" || r.ParseForm() != nil || !r.PostForm.Has("credential") {
					t.Error("unexpected request after invalid reply")
					w.WriteHeader(http.StatusBadRequest)
					return true
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return true
				}
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, tc.response)
				return true
			})
			h := startHarness(t, nil, func(o *Options) { o.Network = n; o.Backends = map[string]backend.Backend{"native": implementation} })
			c := h.client(t)
			var live bytes.Buffer
			c.decoder = json.NewDecoder(io.TeeReader(c.socket, &live))
			challenge := startNativeProfile(t, c, "invalid-login", false)
			c.success(t, protocol.Request{Op: "subscribe", Logs: true})
			c.success(t, protocol.Request{Op: "answer", ChallengeID: challenge.ChallengeID, Secret: "fixture-password"})
			if tc.answerCode {
				challenge = c.event(t, "challenge", "invalid-login", "")
				if challenge.Kind != "code" {
					t.Fatal("missing code prompt")
				}
				c.success(t, protocol.Request{Op: "answer", ChallengeID: challenge.ChallengeID, Secret: "fixture-code"})
			}
			e := c.event(t, "state", "invalid-login", "failed")
			if e.Code != "" || e.Detail != "invalid gateway reply" {
				t.Errorf("unexpected failure: code=%q detail=%q", e.Code, e.Detail)
			}
			disk, err := os.ReadFile(filepath.Join(h.paths.Logs, "invalid-login.log"))
			if err != nil {
				t.Fatal(err)
			}
			line := "native: " + tc.shape
			if bytes.Count(disk, []byte(line+"\n")) != 1 || bytes.Count(live.Bytes(), []byte(`"line":"`+line+`"`)) != 1 {
				t.Error("fixed shape missing or repeated on disk or live output")
			}
			if bytes.Contains(disk, []byte(sentinel)) || bytes.Contains(live.Bytes(), []byte(sentinel)) {
				t.Error("raw gateway bytes reached disk or live output")
			}
		})
	}
}

// TestNativeAuthSentinelsAbsent checks both publication boundaries without a secret mask list.
func TestNativeAuthSentinelsAbsent(t *testing.T) {
	dir := t.TempDir()
	log, err := openLog(dir, "work")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	peer := &connection{open: true, subscribed: true, logs: true, events: make(chan protocol.Event, 1)}
	a := supervisor{id: "work", server: &Server{clients: map[*connection]bool{peer: true}}}
	const sentinel = "PRIVATE-fake-factor"
	messages := nativeFixedMessages(t, sentinel)
	for _, message := range messages {
		a.nativeDiagnostic(log, 1, message)
		if (<-peer.events).Line != "native: "+message {
			t.Fatal("fixed diagnostic changed on live output")
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "work.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), sentinel) {
		t.Fatal("raw error reached disk")
	}
	for _, message := range messages {
		if !strings.Contains(string(data), "native: "+message+"\n") {
			t.Fatal("fixed diagnostic changed on disk")
		}
	}
}
