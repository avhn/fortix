import Foundation

/// A short history of states and networks that the user can share to explain a drop. It
/// holds no password, address of a visited site or traffic, and never leaves the phone alone.
/// Only the tunnel writes it, one entry at a time.
public final class ConnectionLog {
  private static let limit = 64 * 1024
  private static let keep = 400
  private var last = ""

  public init() {}

  private static func file() throws -> URL { try TunnelStore.container().appendingPathComponent("connection.log") }

  /// Records a status. Repeats, such as a new retry delay, are left out.
  public func status(_ status: [String: Any]) {
    note(["state", "code", "detail", "address", "trace"].compactMap { status[$0] as? String }
      .filter { !$0.isEmpty }.joined(separator: " "))
  }

  public func note(_ entry: String) {
    guard entry != last else { return }
    last = entry
    let clock = DateFormatter()
    clock.locale = Locale(identifier: "en_US_POSIX")
    clock.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
    // A full disk must not end the VPN.
    guard let file = try? Self.file() else { return }
    var text = (try? String(contentsOf: file, encoding: .utf8)) ?? ""
    if text.utf8.count > Self.limit {
      text = text.split(separator: "\n").suffix(Self.keep).joined(separator: "\n") + "\n"
    }
    text += "\(clock.string(from: Date())) \(entry.replacingOccurrences(of: "\n", with: " "))\n"
    try? Data(text.utf8).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }

  /// Returns the history, or nothing before the first connection.
  public static func read() throws -> String { (try? String(contentsOf: file(), encoding: .utf8)) ?? "" }
}
