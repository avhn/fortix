package core

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"testing"
)

// TestDemoGateway serves the fake gateway on loopback so an emulator can use the whole app
// without a real VPN. It runs only when FORTIX_DEMO_GATEWAY holds a loopback address and
// ends on interrupt. The password is "synthetic"; /demo/drop cuts every tunnel. Inside the
// VPN every address answers pings, and 10.8.0.53 resolves any name to 10.20.1.1.
func TestDemoGateway(t *testing.T) {
	address := os.Getenv("FORTIX_DEMO_GATEWAY")
	if address == "" {
		t.Skip("manual: set FORTIX_DEMO_GATEWAY=127.0.0.1:8443")
	}
	if at, err := netip.ParseAddrPort(address); err != nil || !at.Addr().IsLoopback() {
		t.Fatal("FORTIX_DEMO_GATEWAY must be a loopback address")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	g := newGatewayOn(t, listener)
	g.respond = demoReply
	g.login = func(w http.ResponseWriter, r *http.Request, attempt int) {
		if r.FormValue("credential") != "synthetic" {
			t.Logf("login %d rejected", attempt)
			_, _ = io.WriteString(w, "ret=0")
			return
		}
		t.Logf("login %d accepted", attempt)
		acceptLogin(w)
	}
	t.Logf("gateway %s, certificate %s", address, g.pin)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	<-stop
}

// demoReply answers pings to any address and DNS queries to 10.8.0.53.
func demoReply(packet []byte) []byte {
	info, ok := parseIPv4(packet)
	if !ok {
		return nil
	}
	const icmp = 1
	switch {
	case info.protocol == icmp && len(info.payload) >= 8 && info.payload[0] == 8:
		reply := append([]byte(nil), info.payload...)
		reply[0], reply[2], reply[3] = 0, 0, 0
		binary.BigEndian.PutUint16(reply[2:], ^foldSum(0, reply))
		return buildIPv4(info.dst, info.src, icmp, reply)
	case info.protocol == protocolUDP && info.dst == mustAddr("10.8.0.53") && len(info.payload) > udpHeader:
		query := info.payload[udpHeader:]
		_, end, ok := question(query)
		if !ok {
			return nil
		}
		answer := emptyReply(query, end, 0x81, 0x80)
		if binary.BigEndian.Uint16(query[end-4:]) == 1 {
			answer[7] = 1
			answer = append(answer, 0xc0, dnsHeader, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 20, 1, 1)
		}
		from := netip.AddrPortFrom(info.dst, dnsPort)
		return buildUDP(from, netip.AddrPortFrom(info.src, binary.BigEndian.Uint16(info.payload)), answer)
	}
	return nil
}

// TestDemoReply keeps the manual gateway's answers valid for the real parsers.
func TestDemoReply(t *testing.T) {
	t.Parallel()
	client, server := netip.MustParseAddrPort("10.8.0.2:40000"), netip.MustParseAddrPort("10.8.0.53:53")
	query := dnsQuery("host.corp.example.com", 1, 0)
	info, ok := parseIPv4(demoReply(buildUDP(client, server, query)))
	if _, end, _ := question(query); !ok || info.dst != client.Addr() || !answers(query, info.payload[udpHeader:], end) {
		t.Fatalf("DNS reply %+v", info)
	}
	ping := append([]byte{8, 0, 0, 0, 0, 1, 0, 1}, strings.Repeat("x", 57)...)
	info, ok = parseIPv4(demoReply(buildIPv4(client.Addr(), mustAddr("10.20.1.1"), 1, ping)))
	if !ok || info.payload[0] != 0 || foldSum(0, info.payload) != 0xffff {
		t.Fatalf("ping reply %+v", info)
	}
}
