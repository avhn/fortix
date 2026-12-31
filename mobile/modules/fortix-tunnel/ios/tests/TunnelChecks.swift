import Foundation
import NetworkExtension

/// Checks settings, status reconciliation and account changes without starting a VPN.
@main
struct TunnelChecks {
  static func main() throws {
    let full = TunnelSettings(address: "10.8.0.2", mtu: 1370, routes: ["0.0.0.0/0", "10.9.0.0/24"],
      dns: ["10.9.0.53"], domains: ["corp.example.com"], full: true)
    let settings = try full.makeSettings()
    precondition(settings.ipv4Settings?.subnetMasks == ["255.255.255.255"])
    precondition(settings.ipv4Settings?.includedRoutes?.map(\.destinationSubnetMask) == ["0.0.0.0", "255.255.255.0"])
    precondition(settings.mtu == 1370)
    precondition(settings.ipv6Settings?.includedRoutes?.first?.destinationNetworkPrefixLength == 0)
    precondition(settings.dnsSettings?.matchDomains == ["corp.example.com"])
    precondition(settings.dnsSettings?.matchDomainsNoSearch == true)
    let split = try TunnelSettings(address: "10.8.0.2", mtu: 1400, routes: ["10.0.0.0/8"],
      dns: [], domains: [], full: false).makeSettings()
    precondition(split.ipv6Settings == nil && split.dnsSettings == nil)
    let invalid = TunnelSettings(address: "10.8.0.2", mtu: 1400, routes: ["10.0.0.0/33"],
      dns: nil, domains: nil, full: false)
    precondition((try? invalid.makeSettings()) == nil)

    let stale = #"{"state":"connected","profile":"a","address":"10.8.0.2","private_dns":false}"#
    let disconnected = TunnelStatus.current(stale, system: .disconnected, profile: "a")
    let fields = try TunnelStore.object(Data(disconnected.utf8))
    precondition(fields["state"] as? String == "disconnected" && fields["address"] == nil)
    let challenge = #"{"state":"signing_in","profile":"a","challenge":{"seq":1,"kind":"code","prompt":"Code"}}"#
    precondition(TunnelStatus.current(challenge, system: .connecting, profile: "a") == challenge)
    precondition(TunnelStatus.current(challenge, system: .connecting, profile: "b") != challenge)
    let failure = #"{"state":"failed","profile":"a","certificate":{"gateway":"vpn.example.com:443"}}"#
    precondition(TunnelStatus.current(failure, system: .disconnected, profile: "a") == failure)

    func account(host: String = "vpn.example.com", port: Int = 443, realm: String = "", user: String = "jane.doe") throws -> TunnelAccount {
      try TunnelAccount(["gateway": ["host": host, "port": port], "realm": realm, "username": user])
    }
    let original = try account()
    let changed = try [account(host: "other.example.com"), account(port: 444), account(realm: "new"), account(user: "other")]
    precondition(changed.allSatisfy { $0 != original })

    let saved = TunnelConfiguration.make(profile: "a", host: "vpn.example.com")
    precondition(saved.enforceRoutes && !saved.excludeLocalNetworks)
    precondition(TunnelConfiguration.matches(saved, profile: "a", host: "vpn.example.com"))
    precondition(!TunnelConfiguration.matches(saved, profile: "b", host: "vpn.example.com"))
    precondition(!TunnelConfiguration.matches(saved, profile: "a", host: "other.example.com"))
    saved.enforceRoutes = false
    precondition(!TunnelConfiguration.matches(saved, profile: "a", host: "vpn.example.com"))
    print("Tunnel settings, configuration, status and account checks passed.")
  }
}
