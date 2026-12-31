import Foundation
import NetworkExtension

/// Describes the tunnel of one profile to the system.
enum TunnelConfiguration {
  /// VPN routes win over those of the local network. By default iOS prefers the local ones,
  /// so a Wi-Fi network could claim an internal address range and receive its traffic.
  static func make(profile id: String, host: String) -> NETunnelProviderProtocol {
    let configuration = NETunnelProviderProtocol()
    configuration.providerBundleIdentifier = TunnelStore.providerBundle
    configuration.serverAddress = host
    configuration.providerConfiguration = [TunnelStore.profileKey: id]
    configuration.enforceRoutes = true
    configuration.excludeLocalNetworks = false
    return configuration
  }

  /// Whether a saved configuration can be used as it is, also after an app update.
  static func matches(_ saved: NEVPNProtocol?, profile id: String, host: String) -> Bool {
    guard let saved = saved as? NETunnelProviderProtocol else { return false }
    return saved.providerConfiguration?[TunnelStore.profileKey] as? String == id && saved.serverAddress == host
      && saved.enforceRoutes && !saved.excludeLocalNetworks
  }
}

/// Reconciles provider details with the system's live VPN status.
enum TunnelStatus {
  static func current(_ text: String, system: NEVPNStatus, profile: String?) -> String {
    let stored = try? TunnelStore.object(Data(text.utf8))
    let matching = profile != nil && stored?[TunnelStore.profileKey] as? String == profile
    let state = matching ? stored?["state"] as? String : nil
    let fallback: String
    switch system {
    case .invalid, .disconnected:
      if state == "failed" { return text }
      fallback = "disconnected"
    case .disconnecting:
      if state == "failed" { return text }
      fallback = "disconnecting"
    case .connecting:
      if let state, ["connecting", "signing_in", "waiting_network", "reconnecting", "failed"].contains(state) {
        return text
      }
      fallback = "connecting"
    case .reasserting:
      if let state, ["connecting", "signing_in", "waiting_network", "reconnecting", "failed"].contains(state) {
        return text
      }
      fallback = "reconnecting"
    case .connected:
      if let state, state != "disconnected" { return text }
      fallback = "connected"
    @unknown default:
      fallback = "disconnected"
    }
    var fields: [String: Any] = ["state": fallback, "private_dns": false]
    fields[TunnelStore.profileKey] = profile
    guard let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]) else {
      return TunnelStore.idle
    }
    return String(decoding: data, as: UTF8.self)
  }
}
