package core

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// dnsQuery builds an A or AAAA question, with an EDNS size when edns is positive.
func dnsQuery(name string, kind uint16, edns uint16) []byte {
	message := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for label := range strings.SplitSeq(name, ".") {
		message = append(append(message, byte(len(label))), label...)
	}
	message = binary.BigEndian.AppendUint16(append(message, 0), kind)
	message = binary.BigEndian.AppendUint16(message, 1)
	if edns > 0 {
		message[11] = 1
		message = binary.BigEndian.AppendUint16(append(message, 0), typeOPT)
		message = binary.BigEndian.AppendUint16(message, edns)
		message = append(message, 0, 0, 0, 0, 0, 0)
	}
	return message
}

// dnsServer answers on loopback UDP and TCP. Over UDP it returns size bytes, or a
// truncated reply when truncate is set; over TCP it always returns size bytes.
func dnsServer(t *testing.T, size int, truncate bool) dialFunc {
	return dnsServerCode(t, size, truncate, 0)
}

// dnsServerCode models servers returning different verdicts for the same question.
func dnsServerCode(t *testing.T, size int, truncate bool, rcode byte) dialFunc {
	t.Helper()
	reply := func(query []byte, short bool) []byte {
		answer := append([]byte(nil), query...)
		answer[2] |= 0x80
		answer[3] |= rcode
		if short {
			answer[2] |= 2
			return answer
		}
		return append(answer, make([]byte, max(0, size-len(answer)))...)
	}
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = packets.Close(), stream.Close() })
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, peer, err := packets.ReadFrom(buffer)
			if err != nil {
				return
			}
			// A reply for another query must be ignored by the client.
			stray := reply(buffer[:n], false)
			stray[0]++
			_, _ = packets.WriteTo(stray[:min(len(stray), 1200)], peer)
			_, _ = packets.WriteTo(reply(buffer[:n], truncate), peer)
		}
	}()
	go func() {
		for {
			conn, err := stream.Accept()
			if err != nil {
				return
			}
			var length [2]byte
			_, _ = io.ReadFull(conn, length[:])
			query := make([]byte, binary.BigEndian.Uint16(length[:]))
			_, _ = io.ReadFull(conn, query)
			answer := reply(query, false)
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
			_ = conn.Close()
		}
	}()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		address := packets.LocalAddr().String()
		if network == "tcp" {
			address = stream.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
}

// refuseDial fails the test when a query takes a path it must never take.
func refuseDial(t *testing.T, side string) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		t.Errorf("query left through the %s path", side)
		return nil, errors.New("refused")
	}
}

// TestSplitDecision checks the domain boundary and that names never cross sides.
func TestSplitDecision(t *testing.T) {
	t.Parallel()
	servers := []netip.Addr{mustAddr("192.0.2.1")}
	for _, tc := range []struct {
		name     string
		internal bool
	}{
		{"corp.example.com", true}, {"Git.CORP.example.com", true}, {"a.b.corp.example.com", true},
		{"notcorp.example.com", false}, {"example.com", false}, {"corp.example.com.evil.test", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inside, outside := dnsServer(t, 0, false), refuseDial(t, "external")
			if !tc.internal {
				inside, outside = refuseDial(t, "internal"), inside
			}
			f := newForwarder([]string{"corp.example.com"}, inside, outside, nil)
			f.setInside(servers)
			f.setOutside(servers, false)
			for _, kind := range []uint16{1, 28} {
				if answer := f.resolve(t.Context(), dnsQuery(tc.name, kind, 0)); answer == nil || answer[3]&15 != 0 {
					t.Fatalf("answer %x", answer)
				}
			}
		})
	}
}

// TestInternalNamesWhileDown must fail fast and must not leak outside.
func TestInternalNamesWhileDown(t *testing.T) {
	t.Parallel()
	f := newForwarder([]string{"corp.example.com"}, refuseDial(t, "internal"), refuseDial(t, "external"), nil)
	f.setOutside([]netip.Addr{mustAddr("192.0.2.1")}, false)
	query := dnsQuery("git.corp.example.com", 1, 1232)
	answer := f.resolve(t.Context(), query)
	if len(answer) != len(query)-11 || answer[2] != 0x81 || answer[3] != 0x82 || answer[11] != 0 {
		t.Fatalf("answer %x", answer)
	}
}

// TestReplySizes covers EDNS limits, TCP fallback and truncation towards the client.
func TestReplySizes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		size      int
		edns      uint16
		truncated bool
		wantSize  int
	}{
		{"small", 200, 0, false, 200},
		{"over classic limit", 900, 0, false, 34},
		{"edns allows", 900, 1232, false, 900},
		{"tcp fallback fits", 1000, 1232, true, 1000},
		{"tcp fallback over one packet", 3000, 4096, true, 3000},
		{"tcp fallback too large", 5000, 4096, true, 34},
		{"absurd client limit", 20000, 65535, true, 34},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newForwarder(nil, nil, dnsServer(t, tc.size, tc.truncated), nil)
			f.setOutside([]netip.Addr{mustAddr("192.0.2.1")}, false)
			answer := f.resolve(t.Context(), dnsQuery("www.example.com", 1, tc.edns))
			if tc.wantSize == 34 {
				// Header, the encoded name and its type and class.
				tc.wantSize = dnsHeader + len("www.example.com") + 2 + 4
				if answer[2]&2 == 0 {
					t.Fatal("missing truncation bit")
				}
			}
			if len(answer) != tc.wantSize {
				t.Fatalf("%d bytes, want %d", len(answer), tc.wantSize)
			}
		})
	}
}

// TestSystemResolver sends outside names only through the host, never in the clear, and
// keeps internal names away from it.
func TestSystemResolver(t *testing.T) {
	t.Parallel()
	servers := []netip.Addr{mustAddr("192.0.2.1")}
	f := newForwarder([]string{"corp.example.com"}, dnsServer(t, 0, false), refuseDial(t, "external"), nil)
	f.setInside(servers)
	f.setOutside(servers, true)
	asked := 0
	f.query = func(query []byte) []byte {
		asked++
		answer := append([]byte(nil), query...)
		answer[0], answer[1], answer[2] = 0, 0, answer[2]|0x80
		return answer
	}
	query := dnsQuery("www.example.com", 1, 0)
	if answer := f.resolve(t.Context(), query); answer[3]&15 != 0 || string(answer[:2]) != string(query[:2]) || asked != 1 {
		t.Fatalf("answer %x after %d queries", answer, asked)
	}
	if answer := f.resolve(t.Context(), dnsQuery("git.corp.example.com", 1, 0)); answer[3]&15 != 0 || asked != 1 {
		t.Fatalf("internal answer %x after %d queries", answer, asked)
	}
	f.query = func([]byte) []byte { return nil }
	if answer := f.resolve(t.Context(), query); answer[3]&15 != rcodeServFail {
		t.Fatalf("failed lookup returned %x", answer)
	}
}

// TestFragment reassembles the parts the way a receiving IP stack does.
func TestFragment(t *testing.T) {
	t.Parallel()
	payload := make([]byte, 5000)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	parts := fragment(buildIPv4(mustAddr("198.18.53.53"), mustAddr("10.8.0.2"), protocolUDP, payload), 1354)
	var whole []byte
	for i, part := range parts {
		field := binary.BigEndian.Uint16(part[6:])
		more, offset := field&0x2000 != 0, int(field&0x1fff)*8
		if len(part) > 1354 || int(binary.BigEndian.Uint16(part[2:])) != len(part) || foldSum(0, part[:ipv4Header]) != 0xffff ||
			offset != len(whole) || more != (i < len(parts)-1) || string(part[4:6]) != string(parts[0][4:6]) {
			t.Fatalf("part %d: %x", i, part[:ipv4Header])
		}
		whole = append(whole, part[ipv4Header:]...)
	}
	if len(parts) != 4 || string(whole) != string(payload) {
		t.Fatalf("%d parts, %d bytes", len(parts), len(whole))
	}
}

// TestDNSThroughInterface sends real packets and verifies addresses and checksums.
func TestDNSThroughInterface(t *testing.T) {
	t.Parallel()
	r := newRouter(t.Context())
	r.forward = newForwarder(nil, nil, dnsServer(t, 0, false), r.write)
	r.forward.setOutside([]netip.Addr{mustAddr("192.0.2.1")}, false)
	device := newFakeTUN()
	r.attach(device, 1354, mustAddr("198.18.53.53"))
	defer r.close()
	client, server := netip.MustParseAddrPort("10.8.0.2:40000"), netip.MustParseAddrPort("198.18.53.53:53")
	device.in <- buildUDP(client, server, dnsQuery("www.example.com", 1, 0))
	info := received(t, device)
	if info.src != server.Addr() || info.dst != client.Addr() || info.protocol != protocolUDP || binary.BigEndian.Uint16(info.payload[2:]) != client.Port() {
		t.Fatalf("reply %+v", info)
	}
	if transportSum(info.src, info.dst, protocolUDP, info.payload) != 0xffff {
		t.Fatal("bad UDP checksum")
	}
	// A fragment for the resolver must vanish instead of reaching the gateway.
	current := r.open(1354)
	r.use(current)
	fragment := buildUDP(client, server, dnsQuery("www.example.com", 1, 0))
	fragment[6] = 0x20
	device.in <- fragment
	device.in <- buildIPv4(client.Addr(), mustAddr("10.20.1.1"), 99, []byte("payload"))
	if packet := <-current.queue; destination(packet) != mustAddr("10.20.1.1") {
		t.Fatalf("fragment reached the gateway: %x", packet)
	}
	syn := make([]byte, tcpHeader)
	binary.BigEndian.PutUint16(syn, 40001)
	binary.BigEndian.PutUint16(syn[2:], 53)
	binary.BigEndian.PutUint32(syn[4:], 1000)
	syn[12], syn[13] = 5<<4, flagSYN
	device.in <- buildIPv4(client.Addr(), server.Addr(), protocolTCP, syn)
	info = received(t, device)
	if info.protocol != protocolTCP || info.payload[13] != flagRST|flagACK || binary.BigEndian.Uint32(info.payload[8:]) != 1001 {
		t.Fatalf("reset %+v", info)
	}
	if transportSum(info.src, info.dst, protocolTCP, info.payload) != 0xffff {
		t.Fatal("bad TCP checksum")
	}
}

// received returns the next valid packet the router gave the OS.
func received(t *testing.T, device *fakeTUN) ipv4Info {
	t.Helper()
	select {
	case packet := <-device.out:
		info, ok := parseIPv4(packet)
		if !ok || foldSum(0, packet[:ipv4Header]) != 0xffff {
			t.Fatalf("invalid packet %x", packet)
		}
		return info
	case <-time.After(5 * time.Second):
		t.Fatal("no packet")
		return ipv4Info{}
	}
}

// FuzzDNSPacket feeds hostile packets through parsing and reply construction.
func FuzzDNSPacket(f *testing.F) {
	client, server := netip.MustParseAddrPort("10.8.0.2:40000"), netip.MustParseAddrPort("198.18.53.53:53")
	f.Add(buildUDP(client, server, dnsQuery("www.example.com", 1, 1232)))
	f.Add(buildIPv4(client.Addr(), server.Addr(), protocolTCP, make([]byte, tcpHeader)))
	f.Add([]byte{0x45})
	forward := newForwarder([]string{"corp.example.com"}, nil, nil, nil)
	f.Fuzz(func(t *testing.T, packet []byte) {
		info, ok := parseIPv4(packet)
		if !ok {
			return
		}
		if reset := buildReset(info); reset != nil {
			if _, ok := parseIPv4(reset); !ok {
				t.Fatal("invalid reset")
			}
		}
		if len(info.payload) > udpHeader {
			if answer := forward.resolve(context.Background(), info.payload[udpHeader:]); len(answer) > dnsMinimumUDP {
				t.Fatal("oversized failure reply")
			}
		}
	})
}

// TestClippedReply retries an unmarked oversized UDP datagram without leaking partial records.
func TestClippedReply(t *testing.T) {
	t.Parallel()
	udp, tcp := dnsServer(t, 5000, false), dnsServer(t, 200, false)
	query := dnsQuery("corp.example.com", 1, 8192)
	_, end, _ := question(query)
	for _, fail := range []bool{false, true} {
		retried := false
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			if network == "udp" {
				return udp(ctx, network, address)
			}
			retried = true
			if fail {
				return nil, errors.New("no TCP")
			}
			return tcp(ctx, network, address)
		}
		f := newForwarder(nil, nil, dial, nil)
		f.setOutside([]netip.Addr{mustAddr("10.20.0.53")}, false)
		answer := f.resolve(t.Context(), query)
		if !retried || (fail && (len(answer) != end || answer[2]&2 == 0)) || (!fail && len(answer) != 200) {
			t.Fatalf("TCP retry %v, answer length %d", retried, len(answer))
		}
	}
}

// TestResolverFailover retries server errors but preserves terminal negative answers.
func TestResolverFailover(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		first, want byte
		calls       int
		offline     bool
	}{
		{rcodeServFail, 0, 2, false}, {rcodeRefused, 0, 2, false}, {rcodeRefused, rcodeRefused, 2, true}, {3, 3, 1, false}, {0, 0, 1, false},
	} {
		first, second := dnsServerCode(t, 0, false, tc.first), dnsServer(t, 0, false)
		calls := 0
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			calls++
			if calls == 1 {
				return first(ctx, network, address)
			}
			if tc.offline {
				return nil, errors.New("offline")
			}
			return second(ctx, network, address)
		}
		f := newForwarder(nil, dial, refuseDial(t, "external"), nil)
		f.setAll(true)
		f.setInside([]netip.Addr{mustAddr("10.20.0.53"), mustAddr("10.20.0.54")})
		answer := f.resolve(t.Context(), dnsQuery("corp.example.com", 1, 0))
		if calls != tc.calls || len(answer) < dnsHeader || answer[3]&15 != tc.want {
			t.Fatalf("first %d: %d calls, answer %x", tc.first, calls, answer)
		}
	}
}

// TestFragmentSequence checks consecutive allocations without parallel packet writers.
func TestFragmentSequence(t *testing.T) {
	packet := buildIPv4(mustAddr("10.20.0.53"), mustAddr("10.20.0.1"), protocolUDP, make([]byte, 1500))
	next := func() uint16 { return binary.BigEndian.Uint16(fragment(packet, 1354)[0][4:]) }
	first := next()
	if next() != first+1 {
		t.Fatal("non-sequential fragment identifiers")
	}
}
