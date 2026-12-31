package core

import (
	"context"
	"io"
	"net/netip"
	"os"
	"sync"

	"github.com/avhn/fortix/internal/tun"
)

// linkQueue bounds packets waiting for the gateway. Excess is dropped like on any busy
// network card, so a stalled tunnel cannot delay DNS for other traffic.
const linkQueue = 256

// router owns the OS interface for a whole connect, across reconnects. Packets for the
// DNS endpoint go to the forwarder and the rest to the current gateway link, if any.
// Set forward before the first attach.
type router struct {
	ctx     context.Context
	forward *forwarder
	lost    chan struct{}
	mu      sync.Mutex
	device  io.ReadWriteCloser
	link    *link
}

// newRouter returns a router without an interface; ctx bounds DNS work.
func newRouter(ctx context.Context) *router {
	return &router{ctx: ctx, lost: make(chan struct{}, 1)}
}

// attach takes ownership of device, replacing and closing an earlier one. endpoint is
// the DNS address on this device, or invalid when DNS is unmanaged.
func (r *router) attach(device io.ReadWriteCloser, mtu int, endpoint netip.Addr) {
	r.mu.Lock()
	old := r.device
	r.device = device
	r.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go r.read(device, mtu, endpoint)
}

// attached reports whether an OS interface is present.
func (r *router) attached() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.device != nil
}

// close releases the interface, which removes the VPN from the OS.
func (r *router) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.device != nil {
		_ = r.device.Close()
	}
	r.device = nil
}

// read dispatches packets until device closes. An unexpected loss drops the interface
// and is reported once, so the next attempt asks the OS for a new one.
func (r *router) read(device io.ReadWriteCloser, mtu int, endpoint netip.Addr) {
	buffer := make([]byte, 65535)
	for {
		n, err := device.Read(buffer)
		if err != nil {
			r.mu.Lock()
			current := r.device == device
			if current {
				// Closing under the lock keeps a final status behind the closure.
				r.device = nil
				_ = device.Close()
			}
			r.mu.Unlock()
			if current {
				select {
				case r.lost <- struct{}{}:
				default:
				}
			}
			return
		}
		r.dispatch(buffer[:n], mtu, endpoint)
	}
}

// dispatch routes one outgoing packet, which it copies before returning if retained.
func (r *router) dispatch(packet []byte, mtu int, endpoint netip.Addr) {
	if to := destination(packet); r.forward != nil && to.IsValid() && to == endpoint {
		// Whatever does not parse, such as a fragment, is dropped: it may carry a
		// name that must not reach the gateway.
		info, ok := parseIPv4(packet)
		switch {
		case ok && info.protocol == protocolUDP:
			r.forward.handle(r.ctx, info, mtu)
		case ok && info.protocol == protocolTCP:
			if reset := buildReset(info); reset != nil {
				r.write(reset)
			}
		}
		return
	}
	r.mu.Lock()
	current := r.link
	r.mu.Unlock()
	if current != nil {
		current.offer(packet)
	}
}

// write sends one packet to the OS; packets without an interface are dropped.
func (r *router) write(packet []byte) {
	r.mu.Lock()
	device := r.device
	r.mu.Unlock()
	if device != nil {
		_, _ = device.Write(packet)
	}
}

// open creates the packet endpoint for one attempt. It receives traffic only after use.
func (r *router) open(mtu int) *link {
	return &link{router: r, mtu: mtu, queue: make(chan []byte, linkQueue), closed: make(chan struct{})}
}

// use directs traffic to l.
func (r *router) use(l *link) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.link = l
}

// link is the tun.Device one attempt sees. Closing it never closes the OS interface.
type link struct {
	router *router
	mtu    int
	queue  chan []byte
	closed chan struct{}
	once   sync.Once
}

// offer queues a copy of packet or drops it when the gateway cannot keep up.
func (l *link) offer(packet []byte) {
	owned := append([]byte(nil), packet...)
	select {
	case l.queue <- owned:
	default:
	}
}

// ReadContext returns one packet bound for the gateway.
func (l *link) ReadContext(ctx context.Context, p []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-l.closed:
		return 0, os.ErrClosed
	case packet := <-l.queue:
		if len(packet) > l.mtu {
			return 0, tun.ErrPacketTooLarge
		}
		if len(p) < len(packet) {
			return 0, io.ErrShortBuffer
		}
		return copy(p, packet), nil
	}
}

// WriteContext delivers one packet from the gateway to the OS.
func (l *link) WriteContext(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case <-l.closed:
		return 0, os.ErrClosed
	default:
	}
	l.router.write(p)
	return len(p), nil
}

// Read implements tun.Device without cancellation.
func (l *link) Read(p []byte) (int, error) { return l.ReadContext(context.Background(), p) }

// Write implements tun.Device without cancellation.
func (l *link) Write(p []byte) (int, error) { return l.WriteContext(context.Background(), p) }

// Name returns a fixed label, since the OS interface outlives this link.
func (l *link) Name() string { return "fortix" }

// Index is always one: mobile hosts never expose or mutate a kernel index.
func (l *link) Index() int { return 1 }

// MTU returns the negotiated packet limit.
func (l *link) MTU() int { return l.mtu }

// Close detaches the link and unblocks pending reads.
func (l *link) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.router.mu.Lock()
		if l.router.link == l {
			l.router.link = nil
		}
		l.router.mu.Unlock()
	})
	return nil
}
