package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// DNS limits bound memory, concurrency and the time one lookup may hold a slot.
const (
	dnsHeader      = 12
	dnsMinimumUDP  = 512
	dnsConcurrency = 64
	dnsTimeout     = 4 * time.Second
	dnsMaxDatagram = 4096
	typeOPT        = 41
	rcodeServFail  = 2
	rcodeRefused   = 5
)

// dialFunc opens one upstream DNS connection over udp or tcp.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// forwarder answers the synthetic DNS address. Names under domains go only to the VPN's
// servers through the tunnel; every other name goes to the underlying network's servers.
// An internal name is never sent outside, even while the tunnel is down. With all set,
// every name is internal.
type forwarder struct {
	domains            []string
	internal, external dialFunc
	reply              func(packet []byte)
	query              func(message []byte) []byte
	slots              chan struct{}
	mu                 sync.RWMutex
	inside, outside    []netip.Addr
	system, all        bool
}

// newForwarder returns an idle forwarder; the dialers choose the path for each side.
func newForwarder(domains []string, internal, external dialFunc, reply func([]byte)) *forwarder {
	return &forwarder{domains: domains, internal: internal, external: external, reply: reply, slots: make(chan struct{}, dnsConcurrency)}
}

// setInside replaces the VPN servers; nil makes internal names fail until reconnected.
func (f *forwarder) setInside(servers []netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inside = servers
}

// setOutside replaces the underlying network's servers; system uses query instead.
func (f *forwarder) setOutside(servers []netip.Addr, system bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outside, f.system = servers, system
}

// setAll makes every name internal, which full routing needs.
func (f *forwarder) setAll(all bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.all = all
}

// handle takes one UDP segment addressed to the DNS endpoint. Work is asynchronous and
// bounded: excess queries are dropped and the resolver retries them.
func (f *forwarder) handle(ctx context.Context, info ipv4Info, mtu int) {
	segment := info.payload
	if len(segment) < udpHeader+dnsHeader || binary.BigEndian.Uint16(segment[2:]) != dnsPort {
		return
	}
	length := int(binary.BigEndian.Uint16(segment[4:]))
	if length < udpHeader+dnsHeader || length > len(segment) {
		return
	}
	client := netip.AddrPortFrom(info.src, binary.BigEndian.Uint16(segment))
	server := netip.AddrPortFrom(info.dst, dnsPort)
	query := bytes.Clone(segment[udpHeader:length])
	select {
	case f.slots <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-f.slots }()
		if answer := f.resolve(ctx, query); answer != nil {
			// Fragments never leave the phone; they spare the client a TCP retry, which
			// this endpoint does not serve.
			for _, packet := range fragment(buildUDP(server, client, answer), mtu) {
				f.reply(packet)
			}
		}
	}()
}

// resolve returns the reply for query limited to what the client accepts, or nil when
// the message is not a well-formed query. Failed upstreams produce SERVFAIL.
func (f *forwarder) resolve(ctx context.Context, query []byte) []byte {
	name, end, ok := question(query)
	if !ok {
		return nil
	}
	limit := udpLimit(query, end)
	fit := func(answer []byte) []byte {
		if len(answer) > limit {
			return emptyReply(query, end, answer[2]|2, answer[3])
		}
		return answer
	}
	f.mu.RLock()
	servers, dial := f.outside, f.external
	if f.all || matchesDomain(name, f.domains) {
		servers, dial = f.inside, f.internal
	} else if f.system {
		f.mu.RUnlock()
		if answer := f.query(query); len(answer) >= dnsHeader {
			// The system resolver may use its own identifier.
			copy(answer, query[:2])
			if answers(query, answer, end) {
				return fit(answer)
			}
		}
		return failure(query, end)
	}
	f.mu.RUnlock()
	var fallback []byte
	for _, server := range servers {
		answer, err := exchange(ctx, dial, netip.AddrPortFrom(server, dnsPort).String(), query, end)
		if err != nil {
			continue
		}
		switch answer[3] & 15 {
		case rcodeServFail, rcodeRefused:
			fallback = answer
		default:
			return fit(answer)
		}
	}
	if fallback != nil {
		return fit(fallback)
	}
	return failure(query, end)
}

// failure returns SERVFAIL, keeping the opcode and recursion-desired bits as a server would.
func failure(query []byte, end int) []byte {
	return emptyReply(query, end, 0x80|query[2]&0x79, 0x80|rcodeServFail)
}

// emptyReply returns only the header and question with the given flag bytes.
func emptyReply(query []byte, end int, high, low byte) []byte {
	reply := bytes.Clone(query[:end])
	reply[2], reply[3] = high, low
	clear(reply[6:dnsHeader])
	return reply
}

// exchange asks one server over UDP and repeats over TCP when the reply is truncated.
func exchange(ctx context.Context, dial dialFunc, address string, query []byte, end int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	answer, err := exchangeOver(ctx, dial, "udp", address, query, end)
	if err != nil || answer[2]&2 == 0 {
		return answer, err
	}
	if whole, err := exchangeOver(ctx, dial, "tcp", address, query, end); err == nil {
		return whole, nil
	}
	return answer, nil
}

// exchangeOver performs one bounded query, ignoring datagrams that answer another one.
func exchangeOver(ctx context.Context, dial dialFunc, network, address string, query []byte, end int) ([]byte, error) {
	conn, err := dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })()
	if network == "tcp" {
		framed := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(query)), uint16(len(query)))
		if _, err := conn.Write(append(framed, query...)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		answer := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, answer); err != nil {
			return nil, err
		}
		if !answers(query, answer, end) {
			return nil, errors.New("mismatched DNS reply")
		}
		return answer, nil
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	// An extra byte distinguishes a clipped datagram from an exact fit.
	buffer := make([]byte, dnsMaxDatagram+1)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return nil, err
		}
		if answers(query, buffer[:n], end) {
			if n > dnsMaxDatagram {
				return emptyReply(query, end, buffer[2]|2, buffer[3]), nil
			}
			return bytes.Clone(buffer[:n]), nil
		}
	}
}

// answers checks the response bit, identifier and echoed question. Servers may omit the
// question only when they report an error.
func answers(query, answer []byte, end int) bool {
	if len(answer) < dnsHeader || answer[2]&0x80 == 0 || !bytes.Equal(answer[:2], query[:2]) {
		return false
	}
	if binary.BigEndian.Uint16(answer[4:]) == 0 {
		return answer[3]&15 != 0
	}
	return len(answer) >= end && bytes.EqualFold(answer[dnsHeader:end], query[dnsHeader:end])
}

// question returns the lowercase name of a single-question query and the offset after
// it. Compressed names are not valid in a question and are refused.
func question(message []byte) (string, int, bool) {
	if len(message) < dnsHeader || message[2]&0x80 != 0 || binary.BigEndian.Uint16(message[4:]) != 1 {
		return "", 0, false
	}
	var name strings.Builder
	offset := dnsHeader
	for {
		if offset >= len(message) {
			return "", 0, false
		}
		size := int(message[offset])
		offset++
		if size == 0 {
			break
		}
		if size > 63 || offset+size > len(message) || name.Len()+size > 253 {
			return "", 0, false
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.Write(bytes.ToLower(message[offset : offset+size]))
		offset += size
	}
	if offset+4 > len(message) {
		return "", 0, false
	}
	return name.String(), offset + 4, true
}

// udpLimit reads the client's EDNS payload size, from the classic 512 bytes up to our own
// buffer size.
func udpLimit(query []byte, end int) int {
	hasRecords := binary.BigEndian.Uint32(query[6:]) != 0
	if len(query) < end+11 || hasRecords || query[end] != 0 || binary.BigEndian.Uint16(query[end+1:]) != typeOPT {
		return dnsMinimumUDP
	}
	return min(dnsMaxDatagram, max(dnsMinimumUDP, int(binary.BigEndian.Uint16(query[end+3:]))))
}

// matchesDomain reports whether name equals a domain or sits below it at a label edge.
func matchesDomain(name string, domains []string) bool {
	for _, domain := range domains {
		if name == domain || strings.HasSuffix(name, "."+domain) {
			return true
		}
	}
	return false
}
