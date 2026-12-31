package network

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/avhn/fortix/internal/profile"
)

// TestTunnelRoutes checks that OS-owned interfaces get the helper's route policy,
// using caller-classified local networks instead of interface names.
func TestTunnelRoutes(t *testing.T) {
	keep, drop := true, false
	parse := func(texts ...string) []netip.Prefix {
		result := make([]netip.Prefix, 0, len(texts))
		for _, text := range texts {
			result = append(result, netip.MustParsePrefix(text))
		}
		return result
	}
	local := []InterfaceSubnet{{Interface: "radio", Prefix: netip.MustParsePrefix("10.20.0.0/17")}}
	for _, tc := range []struct {
		name     string
		routes   profile.Routes
		pushed   []netip.Prefix
		local    []InterfaceSubnet
		want     []netip.Prefix
		conflict bool
	}{
		{"pushed", profile.Routes{Mode: "gateway"}, parse("10.20.0.0/16"), nil, parse("10.20.0.0/16"), false},
		{"carved", profile.Routes{Mode: "gateway", PreserveLAN: &keep}, parse("10.20.0.0/16"), local, parse("10.20.128.0/17"), false},
		{"lan not preserved", profile.Routes{Mode: "gateway", PreserveLAN: &drop}, parse("10.20.0.0/16"), local, parse("10.20.0.0/16"), false},
		{"excluded", profile.Routes{Mode: "gateway", Exclude: []string{"10.20.0.0/17"}}, parse("10.20.0.0/16"), nil, parse("10.20.128.0/17"), false},
		{"custom", profile.Routes{Mode: "custom", Include: []string{"10.20.0.0/16"}}, nil, local, parse("10.20.0.0/16"), false},
		{"full", profile.Routes{Mode: "full"}, nil, local, parse("0.0.0.0/1", "128.0.0.0/1"), false},
		{"default refused", profile.Routes{Mode: "gateway"}, parse("0.0.0.0/0"), nil, nil, true},
		{"covered by lan", profile.Routes{Mode: "gateway"}, parse("10.20.1.0/24"), local, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TunnelRoutes(&profile.Profile{Routes: tc.routes}, tc.pushed, tc.local)
			var conflict *ConflictError
			if errors.As(err, &conflict) != tc.conflict || !tc.conflict && err != nil {
				t.Fatalf("error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("routes %v, want %v", got, tc.want)
			}
		})
	}
}

// TestExcludeDefaults applies the mobile carve only after the shared planner, and accepts
// the longest valid exclusion list however scattered it is.
func TestExcludeDefaults(t *testing.T) {
	excluded := make([]string, 0, profile.MaxExclude)
	for i := range profile.MaxExclude {
		excluded = append(excluded, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(4 * i), 85, 170, 85}), 32).String())
	}
	routes, err := TunnelRoutes(&profile.Profile{Routes: profile.Routes{Mode: "full", Exclude: excluded}}, nil, nil)
	if err != nil || len(routes) != 2 || routes[0].Bits() != 1 || routes[1].Bits() != 1 {
		t.Fatalf("shared defaults: %v %v", routes, err)
	}
	if routes, err = ExcludeDefaults(routes, excluded); err != nil {
		t.Fatal(err)
	}
	covered := func(ip netip.Addr) bool {
		return slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	for _, text := range excluded {
		ip := netip.MustParsePrefix(text).Addr()
		if covered(ip) || !covered(ip.Next()) || !covered(ip.Prev()) {
			t.Fatalf("wrong carve around %s", text)
		}
	}
}
