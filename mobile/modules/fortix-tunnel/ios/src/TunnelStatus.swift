import Foundation
import NetworkExtension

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
