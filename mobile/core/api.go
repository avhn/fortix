// Package core runs one fortix tunnel inside a mobile VPN service. It owns gateway
// sign-in, PPP, reconnects and split DNS; the host service owns the OS interface,
// permissions, notifications and stored credentials. Its exported API is limited to
// types gomobile can bind to Kotlin and Swift.
package core

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"

	"github.com/avhn/fortix/internal/profile"
)

// Host is implemented by the mobile VPN service. Calls arrive on Go threads, may
// overlap, and must neither wait for the main thread nor call back into Engine.
type Host interface {
	// Protect binds a socket to the underlying network and keeps it out of the VPN.
	// Returning false aborts that connection.
	Protect(fd int32) bool
	// Resolve looks name up on the underlying network, returning comma-separated IPs.
	Resolve(name string) string
	// Query sends one DNS message through the underlying network's own resolver, which
	// keeps its encryption, and returns the reply or nothing. It is called only when the
	// network document sets system_dns.
	Query(message []byte) []byte
	// Roots returns the certificate authorities the system trusts now, as PEM. Without any,
	// the core falls back to the files it finds itself.
	Roots() []byte
	// Configure applies settings JSON and returns an owned, detached TUN descriptor,
	// or a negative value when the OS refused. It replaces any earlier interface.
	Configure(settings string) int32
	// Event delivers status JSON. It never contains credentials or gateway text.
	Event(status string)
}

// Engine serializes connects for one host. Use NewEngine; the zero value is not usable.
type Engine struct {
	host     Host
	flow     *flowHost // set only by NewPacketEngine
	options  runOptions
	starting sync.Mutex // serializes Start, which may wait for an earlier run
	mu       sync.Mutex // guards the fields below and is never held while waiting
	run      *run
	number   int64
	stops    int
	network  networkState
}

// NewEngine returns an idle engine for host.
func NewEngine(host Host) *Engine { return &Engine{host: host, options: defaultRunOptions()} }

// Start validates profileJSON, ends any earlier connect, waits for its cleanup, and
// begins a new one that reconnects until Stop or a failure needing the user. Call it
// off the main thread. Only the native backend is available on mobile. The returned number
// is the run in every status of this connect, so the host can drop those of earlier ones.
func (e *Engine) Start(profileJSON string) (int64, error) {
	p, err := profile.Decode(strings.NewReader(profileJSON))
	if err != nil {
		return 0, err
	}
	if p.Backend != "native" {
		return 0, errors.New("mobile supports only the native backend")
	}
	e.starting.Lock()
	defer e.starting.Unlock()
	e.mu.Lock()
	old, stops := e.run, e.stops
	e.mu.Unlock()
	if old != nil {
		old.cancel()
		<-old.done
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	next := newRun(e.host, *p, e.network, e.options)
	if old != nil {
		next.seq = old.lastSeq()
	}
	if e.stops != stops {
		// Stop arrived while the earlier run was ending; this one only reports that.
		next.cancel()
	}
	e.number++
	next.number = e.number
	e.run = next
	go e.run.loop()
	return e.number, nil
}

// Stop requests shutdown and returns without waiting; a final status event follows once
// the gateway logout was attempted and the interface is closed.
func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stops++
	if e.run != nil {
		e.run.cancel()
	}
}

// Answer supplies the secret for challenge seq and clears the passed copy. It fails when
// that challenge is no longer pending.
func (e *Engine) Answer(seq int64, secret []byte) error {
	defer clear(secret)
	e.mu.Lock()
	r := e.run
	e.mu.Unlock()
	if r == nil {
		return errStaleChallenge
	}
	return r.answer(seq, secret)
}

// SetNetwork reports the underlying (non-VPN) network as JSON with id, dns and lan, or
// an empty string while offline. A different id or lan replaces the transport.
func (e *Engine) SetNetwork(networkJSON string) error {
	n, err := parseNetwork(networkJSON)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.network = n
	if e.run != nil {
		e.run.setNetwork(n)
	}
	return nil
}

// ValidateProfile returns profileJSON with defaults filled, or every invalid field.
func ValidateProfile(profileJSON string) (string, error) {
	p, err := profile.Decode(strings.NewReader(profileJSON))
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	return string(data), err
}

// ImportProfiles reads a shared fortix profile file and returns its drafts as a JSON
// array. Drafts never carry a username or password, so the user completes them. A
// certificate pin from a shared file proves nothing and is dropped. Desktop backend
// choices are dropped too so the native default applies.
func ImportProfiles(shared string) (string, error) {
	drafts, err := profile.Parse([]byte(shared))
	if err != nil {
		return "", err
	}
	for i := range drafts {
		drafts[i].TrustedCert = nil
		drafts[i].Backend = nil
	}
	data, err := json.Marshal(drafts)
	return string(data), err
}

// networkState is an immutable snapshot of the network below the VPN.
type networkState struct {
	ID  string         `json:"id"`
	DNS []netip.Addr   `json:"dns"`
	LAN []netip.Prefix `json:"lan"`
	// SystemDNS sends outside names through Host.Query instead of DNS directly.
	SystemDNS bool `json:"system_dns"`
}

// parseNetwork decodes the host's snapshot; an empty string means offline.
func parseNetwork(text string) (networkState, error) {
	var n networkState
	if text == "" {
		return n, nil
	}
	if err := json.Unmarshal([]byte(text), &n); err != nil {
		return networkState{}, errors.New("invalid network description")
	}
	if n.ID == "" {
		return networkState{}, errors.New("network description lacks an id")
	}
	return n, nil
}

// online reports whether an underlying network exists.
func (n networkState) online() bool { return n.ID != "" }
