package com.github.avhn.fortix.tunnel

import android.content.Intent
import android.net.DnsResolver
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Base64
import android.util.Log
import com.github.avhn.fortix.core.Core
import com.github.avhn.fortix.core.Engine
import com.github.avhn.fortix.core.Host
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.Inet4Address
import java.security.KeyStore
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Hosts the Go engine as an Android VPN. The app starts it with CONNECT; the system starts
 * it for always-on VPN and after killing the process, and then the last profile is used.
 *
 * Host callbacks arrive on Go threads and never call the engine. Everything else below
 * without a comment belongs to the single work thread.
 */
class TunnelService : VpnService(), Host {
  private val work = Executors.newSingleThreadExecutor()
  private val networkThread = HandlerThread("fortix-network")
  private lateinit var networkHandler: Handler
  private lateinit var engine: Engine
  private lateinit var store: Store
  private lateinit var notifications: Notifications
  private lateinit var history: ConnectionLog
  private lateinit var underlying: UnderlyingNetwork

  /** The network that carries the gateway connection, written by the network thread. */
  @Volatile
  private var network: Network? = null

  @Volatile
  private var destroyed = false

  /** The user turned on always-on VPN for this app, which older versions do not tell. */
  internal val alwaysOn: Boolean
    get() = Build.VERSION.SDK_INT >= 29 && isAlwaysOn

  private var profile: String? = null

  /** The profile document this run signs in with, which an open editor may replace. */
  private var running = ""
  private var name = ""
  private var run = 0L

  /** The start command that ends with the current run, so a newer one keeps the service. */
  private var started = 0
  private var stopping = false
  private var password: ByteArray? = null
  private var challenge = 0L
  private var challengeKind = ""

  override fun onCreate() {
    super.onCreate()
    store = Store(this)
    notifications = Notifications(this)
    history = ConnectionLog(this)
    submit { history.started() }
    engine = Core.newEngine(this)
    networkThread.start()
    networkHandler = Handler(networkThread.looper)
    underlying = UnderlyingNetwork(this, networkHandler, ::refresh) { current, document, kind ->
      network = current
      // Lets the system judge metering and connectivity by the network actually used.
      if (current != null) setUnderlyingNetworks(arrayOf(current))
      submit { history.network(kind) }
      engine.setNetwork(document)
    }
    underlying.start()
    Tunnel.service = this
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == DISCONNECT) {
      disconnect(startId)
      return START_NOT_STICKY
    }
    val id = intent?.getStringExtra(PROFILE) ?: store.active
    val document = id?.let(store::profile)
    val title = document?.let { JSONObject(it).optString("name") } ?: getString(R.string.fortix_vpn)
    if (id == null || document == null || prepare(this) != null) {
      val reason = getString(if (document == null) R.string.fortix_no_profile else R.string.fortix_no_consent)
      submit {
        started = startId
        // A command that cannot start anything must not end a connect that is running.
        if (run == 0L) finish(failure(reason))
      }
      return START_NOT_STICKY
    }
    // Every start may send one approval request, so a restart by the system must not repeat it.
    val push = JSONObject(document).optJSONObject("mfa")?.optString("mode") == "push"
    if (intent == null && push && !alwaysOn) {
      submit {
        started = startId
        if (run == 0L) {
          profile = id
          name = title
          finish(failure(getString(R.string.fortix_connect_again)))
        }
      }
      return START_NOT_STICKY
    }
    store.active = id
    notifications.startForeground(title, R.string.fortix_connecting)
    submit { connect(startId, id, title, document) }
    return START_STICKY
  }

  /** Another VPN took over or the user removed the permission in system settings. */
  override fun onRevoke() {
    submit { history.note("stopped by the system or another VPN") }
    disconnect(null)
  }

  override fun onDestroy() {
    Tunnel.service = null
    underlying.stop()
    networkThread.quitSafely()
    destroyed = true
    engine.stop()
    submit {
      forget()
      if (run != 0L) {
        run = 0
        publish(JSONObject().put("state", "disconnected"))
      }
    }
    work.shutdown()
    super.onDestroy()
  }

  private fun connect(startId: Int, id: String, title: String, document: String) {
    if (destroyed) return
    started = startId
    if (profile != id) forget()
    profile = id
    running = document
    name = title
    stopping = false
    challenge = 0
    // An earlier run may just have ended the foreground state.
    notifications.startForeground(title, R.string.fortix_connecting)
    publish(JSONObject().put("state", "connecting"))
    try {
      // Events of the new run queue behind this call, so none is missed or misfiled.
      run = engine.start(document)
      if (destroyed) engine.stop()
    } catch (e: Exception) {
      finish(failure(e.message.orEmpty()))
    }
  }

  /** Asks the engine to log out; its final status then ends the service. */
  private fun disconnect(startId: Int?) {
    engine.stop()
    submit {
      if (startId != null) started = startId
      // A connect queued before this one started only after the stop above.
      engine.stop()
      if (run == 0L) {
        finish(JSONObject().put("state", "disconnected"))
      } else {
        stopping = true
        publish(JSONObject().put("state", "disconnecting"))
        notifications.clearAlert()
        notifications.update(name, R.string.fortix_disconnecting)
      }
    }
  }

  /** Answers the challenge shown to the user. A password also serves later reconnects. */
  internal fun answer(seq: Long, secret: ByteArray, remember: Boolean) = submit {
    val id = profile
    if (seq == challenge && id != null) {
      if (challengeKind == "password") {
        forget()
        password = secret.copyOf()
        store.forgetPassword(id)
        if (remember) remember(id, secret)
      }
      reply(seq, secret)
      notifications.clearAlert()
      publish(JSONObject().put("state", "signing_in"))
    }
    secret.fill(0)
  }

  /** Signing in matters more than saving, so a broken Keystore only costs a question later. */
  private fun remember(id: String, secret: ByteArray) = try {
    store.savePassword(id, secret)
  } catch (e: Exception) {
    history.note("password not saved: ${e.javaClass.simpleName}")
  }

  private fun failure(detail: String) = JSONObject().put("state", "failed").put("code", "system").put("detail", detail)

  private fun reply(seq: Long, secret: ByteArray) {
    challenge = 0
    try {
      engine.answer(seq, secret)
    } catch (_: Exception) {
      // The attempt ended meanwhile; the next one asks again.
      Log.i(TAG, "challenge expired")
    }
  }

  private fun onStatus(status: JSONObject) {
    if (status.optLong("run") != run) return
    val state = status.getString("state")
    if (state == "disconnected" || state == "failed") return finish(status)
    // Before the interface exists, because a later failure does not make the password wrong.
    if (status.optBoolean("signed_in") && unchanged()) profile?.let(store::passwordWorked)
    if (stopping) return
    challenge = 0
    status.optJSONObject("challenge")?.let { request ->
      challengeKind = request.getString("kind")
      val isPassword = challengeKind == "password"
      val saved = if (isPassword) password?.copyOf() ?: savedPassword() else null
      if (saved != null) {
        reply(request.getLong("seq"), saved)
        saved.fill(0)
        status.remove("challenge")
      } else {
        challenge = request.getLong("seq")
        notifications.alert(name, getString(if (isPassword) R.string.fortix_password_needed else R.string.fortix_code_needed))
      }
    }
    notifications.update(name, LABELS[state] ?: R.string.fortix_connecting)
    publish(status)
  }

  /** Whether the saved password still belongs to the profile this run uses. */
  private fun unchanged() = profile?.let(store::profile) == running

  /** Saving writes the profile before the password, so one read before this check is not newer. */
  private fun savedPassword(): ByteArray? {
    val saved = profile?.let(store::password) ?: return null
    if (unchanged()) return saved
    saved.fill(0)
    return null
  }

  /** Publishes a final status and ends the service. The interface is already closed. */
  private fun finish(status: JSONObject) {
    run = 0
    challenge = 0
    if (status.optString("code") == "password" && unchanged()) {
      // Asking again is safer than repeating a rejected password until the account locks.
      profile?.let(store::forgetPassword)
    }
    forget()
    // An unanswered question is over, and it would keep the alert below silent.
    notifications.clearAlert()
    if (status.getString("state") == "failed" && !stopping) {
      notifications.alert("$name ${getString(R.string.fortix_failed)}".trim(), status.optString("detail"))
    }
    stopForeground(STOP_FOREGROUND_REMOVE)
    publish(status)
    stopSelf(started)
  }

  private fun publish(status: JSONObject) {
    history.status(status)
    Tunnel.publish(describe(status.put("profile", profile)))
  }

  /** Adds the system settings that the app's screens explain. */
  private fun describe(status: JSONObject): JSONObject =
    status.put("private_dns", underlying.strictPrivateDns).put("always_on", alwaysOn)

  /** Shows changed system settings without waiting for the next event of the tunnel. */
  internal fun refresh() = submit {
    if (run != 0L) {
      val status = describe(JSONObject(Tunnel.status))
      Tunnel.publish(status)
      if (!stopping) notifications.update(name, LABELS[status.getString("state")] ?: R.string.fortix_connecting)
    }
  }

  private fun forget() {
    password?.fill(0)
    password = null
  }

  private fun submit(task: () -> Unit) {
    try {
      work.execute(task)
    } catch (_: RejectedExecutionException) {
      // Only a late event of an already destroyed service gets here.
    }
  }

  override fun event(status: String) = submit { onStatus(JSONObject(status)) }

  /** Keeps a gateway or DNS socket out of the VPN and on the current network. */
  override fun protect(fd: Int): Boolean {
    val current = network ?: return false
    if (!super<VpnService>.protect(fd)) return false
    return try {
      ParcelFileDescriptor.fromFd(fd).use { current.bindSocket(it.fileDescriptor) }
      true
    } catch (_: IOException) {
      false
    }
  }

  override fun resolve(name: String): String = try {
    network?.getAllByName(name).orEmpty().sortedBy { it !is Inet4Address }.joinToString(",") { it.hostAddress.orEmpty() }
  } catch (_: IOException) {
    ""
  }

  override fun query(message: ByteArray): ByteArray {
    val current = network
    if (Build.VERSION.SDK_INT < 29 || current == null) return ByteArray(0)
    val reply = CompletableFuture<ByteArray>()
    val cancel = CancellationSignal()
    DnsResolver.getInstance().rawQuery(
      current, message, DnsResolver.FLAG_EMPTY, Runnable::run, cancel,
      object : DnsResolver.Callback<ByteArray> {
        override fun onAnswer(answer: ByteArray, rcode: Int) {
          reply.complete(answer)
        }

        override fun onError(error: DnsResolver.DnsException) {
          reply.complete(ByteArray(0))
        }
      }
    )
    return try {
      reply.get(DNS_SECONDS, TimeUnit.SECONDS)
    } catch (_: TimeoutException) {
      cancel.cancel()
      ByteArray(0)
    }
  }

  /** Go only finds the certificates of the system image, not updated or disabled ones. */
  override fun roots(): ByteArray = try {
    val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
    store.aliases().asSequence().filter { it.startsWith("system:") }.joinToString("") {
      "-----BEGIN CERTIFICATE-----\n${Base64.encodeToString(store.getCertificate(it).encoded, Base64.DEFAULT)}-----END CERTIFICATE-----\n"
    }.toByteArray()
  } catch (e: Exception) {
    Log.w(TAG, "system certificates: ${e.javaClass.simpleName}")
    ByteArray(0)
  }

  override fun configure(settings: String): Int = try {
    establish(JSONObject(settings))
  } catch (e: Exception) {
    Log.w(TAG, "interface refused: ${e.javaClass.simpleName}")
    -1
  }

  private fun establish(settings: JSONObject): Int {
    val builder = Builder()
      .setSession(settings.getString("session"))
      .setMtu(settings.getInt("mtu"))
      .addAddress(settings.getString("address"), 32)
    settings.getJSONArray("routes").strings().forEach {
      builder.addRoute(it.substringBefore('/'), it.substringAfter('/').toInt())
    }
    settings.getJSONArray("dns").strings().forEach { builder.addDnsServer(it) }
    // The gateway carries IPv4 only. Split tunnels leave IPv6 alone; a full tunnel keeps
    // it blocked, as it would otherwise leave outside the VPN.
    if (!settings.getBoolean("full")) builder.allowFamily(OsConstants.AF_INET6)
    if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
    network?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
    Notifications.openApp(this)?.let { builder.setConfigureIntent(it) }
    val fd = builder.establish()?.detachFd() ?: return -1
    // A network change during the setup above could not be applied to an unfinished VPN.
    networkHandler.post { network?.let { setUnderlyingNetworks(arrayOf(it)) } }
    return fd
  }

  internal companion object {
    const val CONNECT = "com.github.avhn.fortix.CONNECT"
    const val DISCONNECT = "com.github.avhn.fortix.DISCONNECT"
    const val PROFILE = "profile"
    private const val TAG = "fortix"
    private const val DNS_SECONDS = 8L
    private val LABELS = mapOf(
      "connecting" to R.string.fortix_connecting,
      "signing_in" to R.string.fortix_signing_in,
      "connected" to R.string.fortix_connected,
      "reconnecting" to R.string.fortix_reconnecting,
      "waiting_network" to R.string.fortix_waiting,
    )

    private fun JSONArray.strings(): List<String> = List(length(), ::getString)
  }
}
