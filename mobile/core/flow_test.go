package core

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// flowRecorder is a PacketHost that records what the system would see.
type flowRecorder struct {
	*fakeHost
	applied  chan settings
	packets  chan []byte
	released chan struct{}
}

// Apply records settings.
func (h *flowRecorder) Apply(text string) bool {
	var s settings
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		h.t.Error(err)
	}
	h.applied <- s
	return true
}

// Deliver records a copy of one packet.
func (h *flowRecorder) Deliver(packet []byte) { h.packets <- slices.Clone(packet) }

// ReleaseSettings records the removal of the settings.
func (h *flowRecorder) ReleaseSettings() { h.released <- struct{}{} }

// TestPacketEngine covers packets, system DNS, reconnects and release without a TUN.
func TestPacketEngine(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	host := &flowRecorder{fakeHost: s.host, applied: make(chan settings, 4), packets: make(chan []byte, 16), released: make(chan struct{}, 4)}
	engine, options := NewPacketEngine(host), s.engine.options
	options.adopt, options.systemDNS = engine.options.adopt, true
	engine.options = options
	engine.Input([]byte("early"))
	s.engine = engine
	if err := engine.SetNetwork(wifiA); err != nil {
		t.Fatal(err)
	}
	packet := buildIPv4(mustAddr("10.8.0.2"), mustAddr("10.20.1.1"), 99, []byte("payload"))
	echo := func() {
		t.Helper()
		for range 50 {
			engine.Input(packet)
			select {
			case got := <-host.packets:
				if string(got) != string(packet) {
					t.Fatalf("echo %x", got)
				}
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatal("no echo")
	}
	s.start(s.gateway.pin, split)
	s.until(stateConnected)
	got := <-host.applied
	if !slices.Equal(got.DNS, []string{"10.8.0.53", "10.8.0.54"}) || !slices.Equal(got.Domains, []string{"corp.example.com"}) || !slices.Contains(got.Routes, "10.8.0.53/32") {
		t.Fatalf("settings %+v", got)
	}
	echo()
	s.gateway.drop()
	s.until(stateConnected)
	echo()
	if len(host.applied) != 0 || len(host.released) != 0 {
		t.Fatal("a reconnect touched the system settings")
	}
	engine.Stop()
	s.until(stateDisconnected)
	if len(host.released) != 1 {
		t.Fatalf("released %d times", len(host.released))
	}
	s.gateway.split = ""
	s.start(s.gateway.pin, `,"routes":{"mode":"full"}`)
	s.until(stateConnected)
	// Full routing sends every name to the VPN's servers, which an empty domain means.
	if got := <-host.applied; !got.Full || !slices.Equal(got.Domains, []string{""}) || len(got.DNS) != 2 {
		t.Fatalf("full settings %+v", got)
	}
	engine.Stop()
	s.until(stateDisconnected)
}
