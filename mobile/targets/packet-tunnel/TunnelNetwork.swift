import Darwin
import Foundation
import Network
import NetworkExtension

/// Converts core settings to an IPv4 tunnel with an IPv6 sink in full mode.
struct TunnelSettings: Decodable {
  let address: String
  let mtu: Int
  let routes: [String]?
  let dns: [String]?
  let domains: [String]?
  let full: Bool

  func makeSettings() throws -> NEPacketTunnelNetworkSettings {
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: address)
    let ipv4 = NEIPv4Settings(addresses: [address], subnetMasks: ["255.255.255.255"])
    ipv4.includedRoutes = try (routes ?? []).map { cidr in
      let parts = cidr.split(separator: "/")
      guard parts.count == 2, let bits = Int(parts[1]), (0...32).contains(bits) else {
        throw TunnelNetwork.invalidRoute
      }
      let mask = bits == 0 ? UInt32(0) : UInt32.max << (32 - bits)
      return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: TunnelNetwork.ipv4(mask))
    }
    settings.ipv4Settings = ipv4
    settings.mtu = NSNumber(value: mtu)
    if full {
      let ipv6 = NEIPv6Settings(addresses: ["fd38:1d07:43b1::1"], networkPrefixLengths: [128])
      ipv6.includedRoutes = [NEIPv6Route.default()]
      settings.ipv6Settings = ipv6
    }
    if let dns, !dns.isEmpty {
      let resolver = NEDNSSettings(servers: dns)
      resolver.matchDomains = domains ?? []
      resolver.matchDomainsNoSearch = true
      settings.dnsSettings = resolver
    }
    return settings
  }
}

/// Describes the physical path and resolves hosts with the system resolver.
enum TunnelNetwork {
  static let invalidRoute = NSError(domain: "com.github.avhn.fortix.tunnel", code: 2,
    userInfo: [NSLocalizedDescriptionKey: "The VPN supplied an invalid IPv4 route."])

  /// Encodes the core network document without reporting the tunnel as its own uplink.
  private struct Path: Encodable {
    let id: String
    let dns: [String] = []
    let lan: [String]
  }

  /// Records an interface IPv4 address and mask in host byte order.
  private struct Link {
    let name: String
    let address: UInt32
    let mask: UInt32
  }

  static func document(_ path: Network.NWPath, tunnelAddress: String?) -> String? {
    let used = path.availableInterfaces.filter { path.usesInterfaceType($0.type) }
    let interfaces = Set(used.lazy.map(\.name).filter { !$0.hasPrefix("utun") })
    // A satisfied path visible only through utun is not a physical network change.
    if !used.isEmpty && interfaces.isEmpty { return nil }
    guard path.status == .satisfied else { return "" }
    guard !interfaces.isEmpty else { return nil }
    let links = ipv4Links().filter { ipv4($0.address) != tunnelAddress }
    let addresses = links.filter { interfaces.contains($0.name) }
      .map { "\($0.name)=\(ipv4($0.address))" }
    let lan = Set(links.filter { $0.name.hasPrefix("en") }
      .map { "\(ipv4($0.address & $0.mask))/\($0.mask.nonzeroBitCount)" })
    let id = interfaces.sorted().joined(separator: ",") + ":" + Set(addresses).sorted().joined(separator: ",")
    guard let data = try? JSONEncoder().encode(Path(id: id, lan: lan.sorted())) else { return nil }
    return String(decoding: data, as: UTF8.self)
  }

  /// Names the kind of network for the connection log, never the network itself.
  static func kind(_ path: Network.NWPath) -> String {
    guard path.status == .satisfied else { return "none" }
    if path.usesInterfaceType(.wifi) { return "wifi" }
    if path.usesInterfaceType(.cellular) { return "cellular" }
    return path.usesInterfaceType(.wiredEthernet) ? "ethernet" : "other"
  }

  private static func ipv4Links() -> [Link] {
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0, let first = list else { return [] }
    defer { freeifaddrs(first) }
    var links: [Link] = []
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let node = cursor {
      let item = node.pointee
      cursor = item.ifa_next
      guard item.ifa_flags & UInt32(IFF_UP) != 0, let name = item.ifa_name,
        let address = item.ifa_addr, address.pointee.sa_family == UInt8(AF_INET),
        let mask = item.ifa_netmask else { continue }
      let ip = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr.s_addr
      let netmask = UnsafeRawPointer(mask).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr.s_addr
      links.append(Link(name: String(cString: name), address: UInt32(bigEndian: ip), mask: UInt32(bigEndian: netmask)))
    }
    return links
  }

  static func ipv4(_ address: UInt32) -> String {
    [24, 16, 8, 0].map { String((address >> $0) & 255) }.joined(separator: ".")
  }

  static func resolve(_ name: String) -> String {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_STREAM
    var list: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(name, nil, &hints, &list) == 0, let first = list else { return "" }
    defer { freeaddrinfo(first) }
    var addresses: [String] = []
    var cursor: UnsafeMutablePointer<addrinfo>? = first
    while let node = cursor {
      let item = node.pointee
      cursor = item.ai_next
      var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      if getnameinfo(item.ai_addr, item.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
        let address = String(cString: buffer)
        if !addresses.contains(address) { addresses.append(address) }
      }
    }
    return addresses.joined(separator: ",")
  }
}
