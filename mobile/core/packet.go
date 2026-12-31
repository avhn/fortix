package core

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"
)

// Protocol numbers and header sizes used by the in-tunnel DNS endpoint.
const (
	protocolTCP = 6
	protocolUDP = 17
	ipv4Header  = 20
	udpHeader   = 8
	tcpHeader   = 20
	dnsPort     = 53
)

// TCP flag bits needed to answer a segment with a reset.
const (
	flagFIN = 1
	flagSYN = 2
	flagRST = 4
	flagACK = 16
)

// ipv4Info is the part of a validated, unfragmented IPv4 packet the router needs.
type ipv4Info struct {
	src, dst netip.Addr
	protocol byte
	payload  []byte
}

// destination returns the address an IPv4 packet is for without validating the rest, or
// an invalid address for anything else.
func destination(packet []byte) netip.Addr {
	if len(packet) < ipv4Header || packet[0]>>4 != 4 {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(packet[16:20]))
}

// parseIPv4 checks lengths and returns header fields that borrow packet. Fragments are
// refused because a DNS query always fits one packet.
func parseIPv4(packet []byte) (ipv4Info, bool) {
	if len(packet) < ipv4Header || packet[0]>>4 != 4 {
		return ipv4Info{}, false
	}
	header, total := int(packet[0]&15)*4, int(binary.BigEndian.Uint16(packet[2:]))
	if header < ipv4Header || total < header || total > len(packet) || binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 {
		return ipv4Info{}, false
	}
	return ipv4Info{
		src: netip.AddrFrom4([4]byte(packet[12:16])), dst: netip.AddrFrom4([4]byte(packet[16:20])),
		protocol: packet[9], payload: packet[header:total],
	}, true
}

// buildIPv4 wraps payload in a minimal IPv4 header with a valid checksum.
func buildIPv4(src, dst netip.Addr, protocol byte, payload []byte) []byte {
	packet := make([]byte, ipv4Header+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	from, to := src.As4(), dst.As4()
	copy(packet[12:], from[:])
	copy(packet[16:], to[:])
	binary.BigEndian.PutUint16(packet[10:], ^foldSum(0, packet[:ipv4Header]))
	copy(packet[ipv4Header:], payload)
	return packet
}

// fragmentID keeps concurrent replies distinct until the 16-bit field wraps.
var fragmentID atomic.Uint32

// fragment splits a packet from buildIPv4 so that every part fits mtu.
func fragment(packet []byte, mtu int) [][]byte {
	if len(packet) <= mtu {
		return [][]byte{packet}
	}
	var parts [][]byte
	size := (mtu - ipv4Header) &^ 7
	// All parts of one packet share an identifier that differs from recent packets.
	id := uint16(fragmentID.Add(1))
	for offset, rest := 0, packet[ipv4Header:]; len(rest) > 0; offset += size {
		length := min(size, len(rest))
		part := append(append(make([]byte, 0, ipv4Header+length), packet[:ipv4Header]...), rest[:length]...)
		rest = rest[length:]
		position := uint16(offset / 8)
		if len(rest) > 0 {
			position |= 0x2000
		}
		binary.BigEndian.PutUint16(part[2:], uint16(len(part)))
		binary.BigEndian.PutUint16(part[4:], id)
		binary.BigEndian.PutUint16(part[6:], position)
		part[10], part[11] = 0, 0
		binary.BigEndian.PutUint16(part[10:], ^foldSum(0, part[:ipv4Header]))
		parts = append(parts, part)
	}
	return parts
}

// buildUDP returns one IPv4 UDP packet.
func buildUDP(src, dst netip.AddrPort, payload []byte) []byte {
	segment := make([]byte, udpHeader+len(payload))
	binary.BigEndian.PutUint16(segment, src.Port())
	binary.BigEndian.PutUint16(segment[2:], dst.Port())
	binary.BigEndian.PutUint16(segment[4:], uint16(len(segment)))
	copy(segment[udpHeader:], payload)
	sum := ^transportSum(src.Addr(), dst.Addr(), protocolUDP, segment)
	if sum == 0 {
		// Zero means "no checksum" for UDP, so its one's-complement twin is sent.
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(segment[6:], sum)
	return buildIPv4(src.Addr(), dst.Addr(), protocolUDP, segment)
}

// buildReset answers a TCP segment with RST so a resolver fails fast instead of waiting.
// It returns nil for malformed segments and for resets.
func buildReset(info ipv4Info) []byte {
	in := info.payload
	if len(in) < tcpHeader || in[13]&flagRST != 0 {
		return nil
	}
	offset := int(in[12]>>4) * 4
	if offset < tcpHeader || offset > len(in) {
		return nil
	}
	out := make([]byte, tcpHeader)
	copy(out, in[2:4])
	copy(out[2:], in[:2])
	out[12] = 5 << 4
	if in[13]&flagACK != 0 {
		copy(out[4:], in[8:12])
		out[13] = flagRST
	} else {
		// SYN and FIN each occupy one sequence number.
		length := uint32(len(in) - offset)
		if in[13]&flagSYN != 0 {
			length++
		}
		if in[13]&flagFIN != 0 {
			length++
		}
		binary.BigEndian.PutUint32(out[8:], binary.BigEndian.Uint32(in[4:])+length)
		out[13] = flagRST | flagACK
	}
	binary.BigEndian.PutUint16(out[16:], ^transportSum(info.dst, info.src, protocolTCP, out))
	return buildIPv4(info.dst, info.src, protocolTCP, out)
}

// transportSum computes the folded pseudo-header and segment sum.
func transportSum(src, dst netip.Addr, protocol byte, segment []byte) uint16 {
	from, to := src.As4(), dst.As4()
	sum := uint32(protocol) + uint32(len(segment))
	sum += uint32(foldSum(0, from[:])) + uint32(foldSum(0, to[:]))
	return foldSum(sum, segment)
}

// foldSum adds data to an initial sum and folds it to sixteen bits, uninverted.
func foldSum(sum uint32, data []byte) uint16 {
	for ; len(data) >= 2; data = data[2:] {
		sum += uint32(binary.BigEndian.Uint16(data))
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}
