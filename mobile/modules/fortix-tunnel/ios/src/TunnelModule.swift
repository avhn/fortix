import Core
import ExpoModulesCore
import NetworkExtension
import UIKit
import os

/// Implements the Fortix Expo contract with one reusable system VPN configuration.
public final class TunnelModule: Module {
  private let manager = OSAllocatedUnfairLock<NETunnelProviderManager?>(initialState: nil)
  @MainActor private var observing = false
  @MainActor private var observers: [NSObjectProtocol] = []
  @MainActor private var lastStatus: String?
  @MainActor private var connecting = false
  @MainActor private var cancelConnect = false
  @MainActor private var managerRevision = 0

  /// Keeps notification callbacks from retaining the module.
  @MainActor private final class ObservedModule {
    weak var module: TunnelModule?

    init(_ module: TunnelModule) { self.module = module }
  }

  public func definition() -> ModuleDefinition {
    Name("FortixTunnel")
    Events("onStatus")

    OnStartObserving { Task { @MainActor in self.observe() } }
    OnStopObserving { Task { @MainActor in self.unobserve() } }
    OnDestroy { Task { @MainActor in self.unobserve() } }

    Function("status") { self.status() }
    AsyncFunction("profiles") { try TunnelStore.profiles() }
    // Returns the profile with defaults filled, or rejects with every invalid field.
    AsyncFunction("save") { (document: String, password: String?) async throws -> String in
      var error: NSError?
      let valid = CoreValidateProfile(document, &error)
      if let error {
        throw Exception(name: "Invalid profile", description: error.localizedDescription, code: "ERR_PROFILE")
      }
      let profile = try TunnelStore.object(Data(valid.utf8))
      guard let id = profile["id"] as? String else { throw TunnelStore.error("The profile has no ID.") }
      try await self.requireIdle(id)
      let account = try TunnelAccount(profile)
      var secret = try Self.secretBytes(password ?? "")
      defer { secret.resetBytes(in: 0..<secret.count) }
      try TunnelStore.saveProfile(id, valid, account: account)
      if !secret.isEmpty { try TunnelStore.savePassword(id, secret, account: account) }
      return valid
    }
    AsyncFunction("remove") { (id: String) async throws in
      try await self.requireIdle(id)
      try TunnelStore.removeProfile(id)
    }
    AsyncFunction("forgetPassword") { (id: String) async throws in
      try await self.requireIdle(id)
      try TunnelStore.forgetPassword(id)
    }
    AsyncFunction("disclosureAccepted") { UserDefaults.standard.bool(forKey: Self.disclosed) }
    AsyncFunction("acceptDisclosure") { UserDefaults.standard.set(true, forKey: Self.disclosed) }
    AsyncFunction("parseShared") { (text: String) -> String in
      var error: NSError?
      let drafts = CoreImportProfiles(text, &error)
      if let error {
        throw Exception(name: "Invalid shared profile file", description: error.localizedDescription, code: "ERR_SHARED_FILE")
      }
      return drafts
    }
    AsyncFunction("connect") { (id: String) async throws -> Bool in try await self.connect(id) }
    AsyncFunction("disconnect") { () async throws in try await self.disconnect() }
    AsyncFunction("answer") { (seq: Double, secret: String, remember: Bool) async throws in
      try await self.answer(seq, secret: secret, remember: remember)
    }
    AsyncFunction("connectionLog") { () -> String in
      let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
      let system = ProcessInfo.processInfo.operatingSystemVersion
      return "Fortix \(version), iOS \(system.majorVersion).\(system.minorVersion).\(system.patchVersion), \(Self.hardware())\n" + (try ConnectionLog.read())
    }
  }

  private static let disclosed = "disclosed"

  /// The longest password or code the core accepts.
  private static let secretLimit = 4096

  /// Refuses what the core would not send, which otherwise looks like a silent gateway.
  private static func secretBytes(_ text: String) throws -> Data {
    let bytes = Data(text.utf8)
    guard bytes.count <= secretLimit else { throw TunnelStore.error("This password or code is too long.") }
    return bytes
  }

  private static func hardware() -> String {
    var system = utsname()
    uname(&system)
    return withUnsafeBytes(of: &system.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
  }

  /// A running tunnel belongs to the stored profile, so it must not change underneath it.
  @MainActor private func requireIdle(_ id: String) async throws {
    if manager.withLock({ $0 }) == nil, let found = try? await loadManager() { manager.withLock { $0 = found } }
    let current = try TunnelStore.object(Data(status().utf8))
    guard current[TunnelStore.profileKey] as? String == id, let state = current["state"] as? String else { return }
    guard ["disconnected", "failed"].contains(state) else {
      throw TunnelStore.error("Disconnect this profile before you change it.")
    }
  }

  private func status() -> String {
    guard let current = manager.withLock({ $0 }) else { return TunnelStore.idle }
    return TunnelStatus.current(TunnelStore.status(), system: current.connection.status, profile: profileID(current))
  }

  private func profileID(_ manager: NETunnelProviderManager) -> String? {
    (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[TunnelStore.profileKey] as? String
  }

  @MainActor private func loadManager() async throws -> NETunnelProviderManager? {
    try await NETunnelProviderManager.loadAllFromPreferences().first {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == TunnelStore.providerBundle
    }
  }

  @MainActor private func connect(_ id: String) async throws -> Bool {
    guard !connecting else { throw TunnelStore.error("A VPN connection request is already in progress.") }
    connecting = true
    managerRevision += 1
    cancelConnect = false
    defer { connecting = false; emitStatus() }
    let document = try TunnelStore.object(Data(try TunnelStore.profile(id).utf8))
    let account = try TunnelAccount(document)
    let current = try await loadManager() ?? NETunnelProviderManager()
    manager.withLock { $0 = current }
    guard !cancelConnect else { return false }
    let sameProfile = profileID(current) == id
    let connection = current.connection
    if ![.invalid, .disconnected].contains(connection.status) {
      if sameProfile && connection.status != .disconnecting { return true }
      connection.stopVPNTunnel()
      for _ in 0..<50 {
        if [.invalid, .disconnected].contains(connection.status) { break }
        try await Task.sleep(for: .milliseconds(100))
      }
      guard [.invalid, .disconnected].contains(connection.status) else {
        throw TunnelStore.error("The previous VPN tunnel did not stop.")
      }
    }
    guard !cancelConnect else { return false }
    if !sameProfile || !current.isEnabled || current.protocolConfiguration?.serverAddress != account.host {
      let firstSave = current.protocolConfiguration == nil
      let configuration = NETunnelProviderProtocol()
      configuration.providerBundleIdentifier = TunnelStore.providerBundle
      configuration.serverAddress = account.host
      configuration.providerConfiguration = [TunnelStore.profileKey: id]
      current.protocolConfiguration = configuration
      current.localizedDescription = "Fortix"
      current.isEnabled = true
      do {
        try await current.saveToPreferences()
      } catch {
        let failure = error as NSError
        if firstSave && failure.domain == NEVPNErrorDomain && failure.code == NEVPNError.configurationReadWriteFailed.rawValue {
          return false
        }
        throw error
      }
      try await current.loadFromPreferences()
    }
    guard !cancelConnect else { return false }
    guard let session = current.connection as? NETunnelProviderSession else {
      throw TunnelStore.error("The system did not create a VPN session.")
    }
    try TunnelStore.publish(["state": "connecting", TunnelStore.profileKey: id])
    do { try session.startTunnel(options: nil) }
    catch {
      try? TunnelStore.publish(["state": "disconnected", TunnelStore.profileKey: id])
      throw error
    }
    return true
  }

  @MainActor private func disconnect() async throws {
    cancelConnect = true
    if let current = manager.withLock({ $0 }) { current.connection.stopVPNTunnel() }
    else { try await loadManager()?.connection.stopVPNTunnel() }
  }

  @MainActor private func answer(_ seq: Double, secret: String, remember: Bool) async throws {
    guard let seq = Int64(exactly: seq),
      let session = manager.withLock({ $0 })?.connection as? NETunnelProviderSession else { return }
    var answer = TunnelAnswer(seq: seq, secret: try Self.secretBytes(secret), remember: remember)
    defer { answer.secret.resetBytes(in: 0..<answer.secret.count) }
    var message = try JSONEncoder().encode(answer)
    defer { message.resetBytes(in: 0..<message.count) }
    let response: Data? = try await withCheckedThrowingContinuation { reply in
      do { try session.sendProviderMessage(message) { reply.resume(returning: $0) } }
      catch { reply.resume(throwing: error) }
    }
    if let response, response != Data([1]) { throw TunnelStore.error(String(decoding: response, as: UTF8.self)) }
  }

  @MainActor private func observe() {
    guard !observing else { return }
    observing = true
    let center = NotificationCenter.default
    let observed = ObservedModule(self)
    observers.append(center.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { _ in
      Task { @MainActor in observed.module?.emitStatus() }
    })
    for event in [UIApplication.didBecomeActiveNotification, .NEVPNConfigurationChange] {
      observers.append(center.addObserver(forName: event, object: nil, queue: .main) { _ in
        Task { @MainActor in await observed.module?.refreshManager() }
      })
    }
    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),
      Unmanaged.passUnretained(self).toOpaque(), { _, observer, _, _, _ in
        guard let observer else { return }
        let module = Unmanaged<TunnelModule>.fromOpaque(observer).takeUnretainedValue()
        Task { @MainActor in module.emitStatus() }
      }, TunnelStore.statusNotification as CFString, nil, .deliverImmediately)
    Task { @MainActor in await self.refreshManager() }
  }

  @MainActor private func unobserve() {
    guard observing else { return }
    observing = false
    observers.forEach(NotificationCenter.default.removeObserver)
    observers.removeAll()
    CFNotificationCenterRemoveObserver(CFNotificationCenterGetDarwinNotifyCenter(),
      Unmanaged.passUnretained(self).toOpaque(), CFNotificationName(TunnelStore.statusNotification as CFString), nil)
    lastStatus = nil
  }

  @MainActor private func refreshManager() async {
    if !connecting {
      let revision = managerRevision
      do {
        let result = try await loadManager()
        if !connecting && observing && revision == managerRevision { manager.withLock { $0 = result } }
      } catch {
        // Keep the last live manager if preferences are temporarily unavailable.
      }
    }
    emitStatus()
  }

  @MainActor private func emitStatus() {
    guard observing else { return }
    let current = status()
    guard current != lastStatus else { return }
    lastStatus = current
    sendEvent("onStatus", ["status": current])
  }
}
