import Core
import FortixPacketSupport
import Network
import NetworkExtension
import os

/// Runs one Go packet engine for each system VPN session.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let queue = DispatchQueue(label: TunnelStore.providerBundle)
  private let log = Logger(subsystem: TunnelStore.bundle, category: "packet-tunnel")
  private let history = ConnectionLog()
  private var session: Session?
  private var reading = false
  private let stopGeneration = OSAllocatedUnfairLock(initialState: 0)

  /// Holds session state confined to the provider queue.
  private final class Session {
    let profile: String
    let account: TunnelAccount
    let host: PacketHost
    let engine: CoreEngine
    let monitor = NWPathMonitor()
    var start: ((Error?) -> Void)?
    var stops: [() -> Void] = []
    var run: Int64 = 0
    var connected = false
    var stopping = false
    var address: String?
    var password: Data?
    var challenge: (publicSeq: Int64, coreSeq: Int64, password: Bool)?

    init(profile: String, account: TunnelAccount, host: PacketHost, engine: CoreEngine, start: @escaping (Error?) -> Void) {
      self.profile = profile
      self.account = account
      self.host = host
      self.engine = engine
      self.start = start
    }
  }

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
    let generation = stopGeneration.withLock { $0 }
    queue.async { [self] in
      guard generation == self.stopGeneration.withLock({ $0 }) else {
        completionHandler(TunnelStore.error("VPN startup was cancelled."))
        return
      }
      guard self.session == nil else {
        completionHandler(TunnelStore.error("A VPN session is already running."))
        return
      }
      let configuration = (self.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
      guard let id = configuration?[TunnelStore.profileKey] as? String else {
        completionHandler(TunnelStore.error("No VPN profile was selected."))
        return
      }
      do {
        let document = try TunnelStore.profile(id)
        let account = try TunnelAccount(TunnelStore.object(Data(document.utf8)))
        let host = PacketHost(provider: self)
        guard let engine = CoreNewPacketEngine(host) else {
          throw TunnelStore.error("Could not create the VPN engine.")
        }
        let session = Session(profile: id, account: account, host: host, engine: engine, start: completionHandler)
        try engine.start(document, ret0_: &session.run)
        self.session = session
        self.history.note("service started")
        self.publish(["state": "connecting"], for: id)
        session.monitor.pathUpdateHandler = { [weak self, weak session] path in
          guard let self, let session, self.session === session, !session.stopping,
            let network = TunnelNetwork.document(path, tunnelAddress: session.address) else { return }
          self.history.note("network \(TunnelNetwork.kind(path))")
          do { try session.engine.setNetwork(network) }
          catch { self.log.error("Could not report the underlying VPN network") }
        }
        session.monitor.start(queue: self.queue)
      } catch {
        self.publish(["state": "failed", "code": "system", "detail": error.localizedDescription], for: id)
        completionHandler(error)
      }
    }
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    stopGeneration.withLock { $0 += 1 }
    queue.async { [self] in
      self.history.note("stop requested, reason \(reason.rawValue)")
      guard let session = self.session else { completionHandler(); return }
      session.stops.append(completionHandler)
      guard !session.stopping else { return }
      session.stopping = true
      session.challenge = nil
      self.reasserting = false
      self.publish(["state": "disconnecting"], for: session.profile)
      session.monitor.cancel()
      session.engine.stop()
      self.queue.asyncAfter(deadline: .now() + 5) { [weak self, weak session] in
        guard let self, let session, self.session === session else { return }
        self.finish(session, status: ["state": "disconnected"], error: nil)
      }
    }
  }

  override func sleep(completionHandler: @escaping () -> Void) { completionHandler() }
  override func wake() {}

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    queue.async {
      guard let session = self.session, let pending = session.challenge,
        var answer = try? JSONDecoder().decode(TunnelAnswer.self, from: messageData),
        answer.seq == pending.publicSeq else { completionHandler?(nil); return }
      defer { answer.secret.resetBytes(in: 0..<answer.secret.count) }
      do {
        try self.answer(session, seq: pending.coreSeq, secret: answer.secret)
      } catch {
        completionHandler?(nil)
        return
      }
      session.challenge = nil
      do {
        if pending.password {
          self.clearPassword(session)
          session.password = answer.secret.withUnsafeBytes { Data($0) }
          if answer.remember { try TunnelStore.savePassword(session.profile, answer.secret, account: session.account) }
          else { try TunnelStore.forgetPassword(session.profile, account: session.account) }
        }
        completionHandler?(Data([1]))
      } catch {
        completionHandler?(Data(error.localizedDescription.utf8))
      }
    }
  }

  fileprivate func event(_ text: String, from host: PacketHost) {
    queue.async {
      guard let session = self.session, session.host === host,
        var status = try? TunnelStore.object(Data(text.utf8)),
        (status["run"] as? NSNumber)?.int64Value == session.run,
        let state = status["state"] as? String else { return }
      if state == "failed" || state == "disconnected" {
        if status["code"] as? String == "password" {
          do { try TunnelStore.forgetPassword(session.profile, account: session.account) }
          catch { self.log.error("Could not remove the rejected VPN password") }
        }
        let error = state == "failed"
          ? TunnelStore.error(status["detail"] as? String ?? "The VPN connection failed.") : nil
        self.finish(session, status: status, error: error)
        return
      }
      // Before the interface exists, because a later failure does not make the password wrong.
      if status["signed_in"] as? Bool == true { TunnelStore.passwordWorked(session.profile, account: session.account) }
      guard !session.stopping else { return }
      session.challenge = nil
      if var request = status["challenge"] as? [String: Any], let seq = (request["seq"] as? NSNumber)?.int64Value {
        let password = request["kind"] as? String == "password"
        if password && self.answerSavedPassword(session, seq: seq) {
          status.removeValue(forKey: "challenge")
        } else {
          // A late app message must not answer a new engine's challenge.
          let publicSeq = Int64.random(in: 1..<(1 << 52))
          session.challenge = (publicSeq, seq, password)
          request["seq"] = publicSeq
          status["challenge"] = request
        }
      }
      self.reasserting = session.connected && ["reconnecting", "connecting", "signing_in", "waiting_network"].contains(state)
      self.publish(status, for: session.profile)
      if state == "connected" && !session.connected {
        session.connected = true
        let started = session.start
        session.start = nil
        started?(nil)
        self.readPackets()
      }
    }
  }

  private func answer(_ session: Session, seq: Int64, secret: Data) throws {
    var copy = secret.withUnsafeBytes { Data($0) }
    defer { copy.resetBytes(in: 0..<copy.count) }
    try session.engine.answer(seq, secret: copy)
  }

  private func answerSavedPassword(_ session: Session, seq: Int64) -> Bool {
    if let password = session.password { return (try? answer(session, seq: seq, secret: password)) != nil }
    guard var password = TunnelStore.password(session.profile, account: session.account) else { return false }
    defer { password.resetBytes(in: 0..<password.count) }
    return (try? answer(session, seq: seq, secret: password)) != nil
  }

  private func clearPassword(_ session: Session) {
    if let size = session.password?.count { session.password?.resetBytes(in: 0..<size) }
    session.password = nil
  }

  private func finish(_ session: Session, status: [String: Any], error: Error?) {
    self.session = nil
    session.monitor.cancel()
    clearPassword(session)
    reasserting = false
    publish(status, for: session.profile)
    setTunnelNetworkSettings(nil)
    if let start = session.start { start(error ?? TunnelStore.error("VPN startup was cancelled.")) }
    else if let error, !session.stopping { cancelTunnelWithError(error) }
    session.stops.forEach { $0() }
  }

  private func publish(_ status: [String: Any], for id: String) {
    var status = status
    history.status(status)
    status[TunnelStore.profileKey] = id
    do { try TunnelStore.publish(status) }
    catch { log.error("Could not publish the VPN status") }
  }

  private func readPackets() {
    guard !reading, let session, session.connected, !session.stopping else { return }
    reading = true
    packetFlow.readPacketObjects { [weak self, weak session] packets in
      guard let self else { return }
      self.queue.async {
        self.reading = false
        if let session, self.session === session, !session.stopping {
          for packet in packets where packet.protocolFamily == sa_family_t(AF_INET) {
            session.engine.input(packet.data)
          }
        }
        self.readPackets()
      }
    }
  }

  fileprivate func configure(_ settings: NEPacketTunnelNetworkSettings?, from host: PacketHost) -> Bool {
    guard !Thread.isMainThread else { return false }
    let done = DispatchSemaphore(value: 0)
    let accepted = OSAllocatedUnfairLock(initialState: false)
    queue.async {
      guard let session = self.session, session.host === host, settings == nil || !session.stopping else {
        done.signal()
        return
      }
      session.address = settings?.ipv4Settings?.addresses.first
      self.setTunnelNetworkSettings(settings) { error in
        accepted.withLock { $0 = error == nil }
        done.signal()
      }
    }
    return done.wait(timeout: .now() + (settings == nil ? 2 : 4)) == .success && accepted.withLock { $0 }
  }
}

/// Adapts Go callbacks without retaining the provider or reentering the engine.
private final class PacketHost: NSObject, CorePacketHostProtocol {
  private weak var provider: PacketTunnelProvider?

  init(provider: PacketTunnelProvider) { self.provider = provider }

  func protect(_ fd: Int32) -> Bool { true }
  func resolve(_ name: String?) -> String { name.map(TunnelNetwork.resolve) ?? "" }

  func apply(_ settings: String?) -> Bool {
    guard let settings, let decoded = try? JSONDecoder().decode(TunnelSettings.self, from: Data(settings.utf8)),
      let networkSettings = try? decoded.makeSettings() else { return false }
    return provider?.configure(networkSettings, from: self) ?? false
  }

  func releaseSettings() { _ = provider?.configure(nil, from: self) }

  func deliver(_ packet: Data?) {
    guard let packet else { return }
    let copy = packet.withUnsafeBytes { Data($0) }
    provider?.packetFlow.writePackets([copy], withProtocols: [NSNumber(value: AF_INET)])
  }

  func event(_ status: String?) {
    guard let status else { return }
    provider?.event(status, from: self)
  }
}
