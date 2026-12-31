import Foundation
import Security

/// Shares atomic profile and status files plus device-only passwords.
public enum TunnelStore {
  /// The app's identifier, also inside the tunnel extension, whose own one extends it.
  public static let bundle: String = {
    let own = Bundle.main.bundleIdentifier ?? "com.github.avhn.fortix"
    return own.hasSuffix(extensionSuffix) ? String(own.dropLast(extensionSuffix.count)) : own
  }()
  public static let providerBundle = bundle + extensionSuffix
  public static let profileKey = "profile"
  public static let statusNotification = bundle + ".tunnel.status"
  public static let idle = "{\"state\":\"disconnected\",\"private_dns\":false}"
  private static let extensionSuffix = ".packet-tunnel"
  /// Marks a keychain entry whose password signed in to the gateway it was meant for.
  private static let used = "used"

  public static func error(_ detail: String) -> NSError {
    NSError(domain: "com.github.avhn.fortix.tunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: detail])
  }

  public static func object(_ data: Data) throws -> [String: Any] {
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw error("Expected a JSON object.")
    }
    return object
  }

  static func container() throws -> URL {
    guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group." + bundle) else {
      throw error("Fortix App Group is unavailable.")
    }
    return url
  }

  private static func directory() throws -> URL {
    let url = try container().appendingPathComponent("profiles", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true,
      attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
    return url
  }

  private static func profileURL(_ id: String) throws -> URL {
    let filename = Data(id.utf8).base64EncodedString().replacingOccurrences(of: "/", with: "_")
    return try directory().appendingPathComponent("profile-\(filename).json")
  }

  public static func profile(_ id: String) throws -> String {
    do {
      return try String(contentsOf: profileURL(id), encoding: .utf8)
    } catch CocoaError.fileReadNoSuchFile {
      throw error("The selected VPN profile was not found.")
    }
  }

  public static func profiles() throws -> String {
    let files = try FileManager.default.contentsOfDirectory(at: directory(), includingPropertiesForKeys: nil)
    let profiles = try files.filter { $0.pathExtension == "json" }.map { file in
      var profile = try object(Data(contentsOf: file))
      if let id = profile["id"] as? String {
        profile["password_saved"] = hasPassword(id, account: try TunnelAccount(profile))
      }
      return profile
    }.sorted {
      ($0["name"] as? String ?? "").localizedCaseInsensitiveCompare($1["name"] as? String ?? "") == .orderedAscending
    }
    return String(decoding: try JSONSerialization.data(withJSONObject: profiles), as: UTF8.self)
  }

  /// Stores a profile. Its password is dropped when it would go to another account. Once it
  /// has worked, a newly trusted certificate drops it too: otherwise someone holding the
  /// phone could have it sent to a gateway of their own.
  public static func saveProfile(_ id: String, _ document: String, account: TunnelAccount) throws {
    let old = try? object(Data(profile(id).utf8))
    let samePin = try old?["trusted_cert"] as? String == object(Data(document.utf8))["trusted_cert"] as? String
    if storedAccount(id) != account || !samePin && passwordUsed(id) { try forgetPassword(id) }
    try Data(document.utf8).write(to: profileURL(id), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
  }

  public static func removeProfile(_ id: String) throws {
    try forgetPassword(id)
    do { try FileManager.default.removeItem(at: profileURL(id)) } catch CocoaError.fileNoSuchFile {}
  }

  private static func storedAccount(_ id: String) -> TunnelAccount? {
    try? TunnelAccount(object(Data(profile(id).utf8)))
  }

  /// Finds the entry in the keychain group that the app and its tunnel share, the only one
  /// that both name in their entitlements.
  private static func passwordQuery(_ id: String, account: TunnelAccount?) -> [String: Any] {
    var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "fortix-passwords", kSecAttrAccount as String: id]
    query[kSecAttrGeneric as String] = account?.binding
    return query
  }

  private static func hasPassword(_ id: String, account: TunnelAccount) -> Bool {
    SecItemCopyMatching(passwordQuery(id, account: account) as CFDictionary, nil) == errSecSuccess
  }

  private static func passwordUsed(_ id: String) -> Bool {
    var query = passwordQuery(id, account: nil)
    query[kSecReturnAttributes as String] = true
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return false }
    return (item as? [String: Any])?[kSecAttrComment as String] as? String == used
  }

  /// Records that the saved password signed in to the gateway it was meant for.
  public static func passwordWorked(_ id: String, account: TunnelAccount) {
    _ = SecItemUpdate(passwordQuery(id, account: account) as CFDictionary, [kSecAttrComment as String: used] as CFDictionary)
  }

  public static func password(_ id: String, account: TunnelAccount) -> Data? {
    var query = passwordQuery(id, account: account)
    query[kSecReturnData as String] = true
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
    return item as? Data
  }

  public static func savePassword(_ id: String, _ password: Data, account: TunnelAccount) throws {
    guard storedAccount(id) == account else { throw error("The VPN profile changed before its password could be saved.") }
    let query = passwordQuery(id, account: account)
    // A new password has not signed in yet, whatever the one before it did.
    let attributes: [String: Any] = [kSecValueData as String: password, kSecAttrComment as String: "",
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
    var result = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    if result == errSecItemNotFound {
      result = SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
    }
    guard result == errSecSuccess else { throw error("Could not save the VPN password (\(result)).") }
  }

  public static func forgetPassword(_ id: String, account: TunnelAccount? = nil) throws {
    let result = SecItemDelete(passwordQuery(id, account: account) as CFDictionary)
    guard result == errSecSuccess || result == errSecItemNotFound else {
      throw error("Could not remove the VPN password (\(result)).")
    }
  }

  public static func status() -> String {
    guard let url = try? container().appendingPathComponent("status.json") else { return idle }
    return (try? String(contentsOf: url, encoding: .utf8)) ?? idle
  }

  public static func publish(_ fields: [String: Any]) throws {
    var fields = fields
    fields["private_dns"] = false
    let data = try JSONSerialization.data(withJSONObject: fields)
    try data.write(to: container().appendingPathComponent("status.json"),
      options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),
      CFNotificationName(statusNotification as CFString), nil, nil, true)
  }
}

/// Identifies the gateway account to which a stored password belongs.
public struct TunnelAccount: Equatable {
  public let host: String
  private let port: Int
  private let realm: String
  private let username: String

  public init(_ profile: [String: Any]) throws {
    guard let gateway = profile["gateway"] as? [String: Any], let host = gateway["host"] as? String,
      let port = gateway["port"] as? Int, let username = profile["username"] as? String else {
      throw TunnelStore.error("The VPN profile has no valid gateway account.")
    }
    self.host = host
    self.port = port
    self.realm = profile["realm"] as? String ?? ""
    self.username = username
  }

  fileprivate var binding: Data {
    Data([host, String(port), realm, username].map { "\($0.utf8.count):\($0)" }.joined().utf8)
  }
}

/// Carries a challenge answer only in a provider message, never in shared files.
public struct TunnelAnswer: Codable {
  public let seq: Int64
  public var secret: Data
  public let remember: Bool

  public init(seq: Int64, secret: Data, remember: Bool) {
    self.seq = seq
    self.secret = secret
    self.remember = remember
  }
}
