package core

import (
	"io"
	"os"
	"runtime/debug"
	"sync"
)

// PacketHost is the host of a system that hands packets over instead of a TUN descriptor,
// as the iOS packet tunnel does. The rules of Host apply to every call.
type PacketHost interface {
	Protect(fd int32) bool
	Resolve(name string) string
	// Apply installs settings JSON and reports whether the system accepted them. The
	// document names the split DNS domains, which the system resolves by itself.
	Apply(settings string) bool
	// Deliver hands one IPv4 packet from the VPN to the system. It must copy the packet
	// before returning.
	Deliver(packet []byte)
	// ReleaseSettings removes the settings of a finished connect. Plain Release would
	// clash with Objective-C memory management.
	ReleaseSettings()
	Event(status string)
}

// flowQueue bounds packets the system has handed over but the tunnel did not take yet.
const flowQueue = 256

// flowHost adapts a PacketHost to Host. Its descriptors are placeholders for adopt.
type flowHost struct {
	PacketHost
	mu      sync.Mutex
	current *flowDevice
}

// packetMemory is the soft limit for Go memory. iOS ends a packet tunnel at about 50 MiB,
// which also has to hold the binary and the system's own buffers.
const packetMemory = 20 << 20

// NewPacketEngine returns an idle engine for a system without TUN descriptors. The
// system does split DNS there, so the engine does not intercept lookups.
func NewPacketEngine(host PacketHost) *Engine {
	debug.SetMemoryLimit(packetMemory)
	flow := &flowHost{PacketHost: host}
	e := NewEngine(flow)
	e.flow = flow
	e.options.systemDNS = true
	e.options.adopt = func(int32) (io.ReadWriteCloser, error) { return flow.open(), nil }
	return e
}

// Configure implements Host through Apply.
func (h *flowHost) Configure(settings string) int32 {
	if h.Apply(settings) {
		return 0
	}
	return -1
}

// Query implements Host. It is never used, since the system does split DNS there.
func (h *flowHost) Query([]byte) []byte { return nil }

// Roots implements Host. Go asks Apple's own verifier when no roots are given.
func (h *flowHost) Roots() []byte { return nil }

// open replaces the current device; the earlier one no longer releases the settings.
func (h *flowHost) open() *flowDevice {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.current = &flowDevice{host: h, queue: make(chan []byte, flowQueue), closed: make(chan struct{})}
	return h.current
}

// Input takes one packet from the system. It copies the packet and never blocks; without
// a tunnel, or when it is busy, the packet is dropped. Only NewPacketEngine uses it.
func (e *Engine) Input(packet []byte) {
	if e.flow == nil {
		return
	}
	e.flow.mu.Lock()
	device := e.flow.current
	e.flow.mu.Unlock()
	if device == nil {
		return
	}
	select {
	case device.queue <- append([]byte(nil), packet...):
	default:
	}
}

// flowDevice is the OS interface of a PacketHost as the router sees it.
type flowDevice struct {
	host   *flowHost
	queue  chan []byte
	closed chan struct{}
	once   sync.Once
}

// Read returns one packet from the system.
func (d *flowDevice) Read(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case packet := <-d.queue:
		return copy(p, packet), nil
	}
}

// Write delivers one packet to the system.
func (d *flowDevice) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	default:
		d.host.Deliver(p)
		return len(p), nil
	}
}

// Close ends the device and releases the settings unless a newer device replaced it.
func (d *flowDevice) Close() error {
	d.once.Do(func() {
		close(d.closed)
		d.host.mu.Lock()
		last := d.host.current == d
		if last {
			d.host.current = nil
		}
		d.host.mu.Unlock()
		if last {
			d.host.ReleaseSettings()
		}
	})
	return nil
}
