package com.github.avhn.fortix.tunnel

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.core.app.ActivityCompat
import com.github.avhn.fortix.core.Core
import expo.modules.kotlin.activityresult.AppContextActivityResultContract
import expo.modules.kotlin.activityresult.AppContextActivityResultLauncher
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.functions.Coroutine
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import org.json.JSONObject

/** The bridge between the app's screens and the VPN service. Documents cross it as JSON. */
class TunnelModule : Module() {
  private val context: Context
    get() = appContext.reactContext ?: throw Exceptions.ReactContextLost()
  private lateinit var consent: AppContextActivityResultLauncher<String, Boolean>

  override fun definition() = ModuleDefinition {
    Name("FortixTunnel")
    Events(STATUS)

    OnStartObserving { Tunnel.listener = { sendEvent(STATUS, mapOf("status" to it)) } }
    OnStopObserving { Tunnel.listener = null }
    OnDestroy { Tunnel.listener = null }

    // The user may come back from the system's VPN settings.
    OnActivityEntersForeground { Tunnel.service?.refresh() }

    RegisterActivityContracts {
      consent = registerForActivityResult(Consent())
    }

    Function("status") { Tunnel.status }

    AsyncFunction("profiles") { Store(context).profiles().toString() }

    // Returns the profile with defaults filled, or rejects with every invalid field.
    AsyncFunction("save") { document: String, password: String? ->
      val valid = try {
        Core.validateProfile(document)
      } catch (e: Exception) {
        throw CodedException("ERR_PROFILE", e.message, e)
      }
      val store = Store(context)
      val id = JSONObject(valid).getString("id")
      requireIdle(id)
      val secret = secretBytes(password.orEmpty())
      store.save(id, valid)
      if (secret.isNotEmpty()) store.savePassword(id, secret)
      valid
    }

    AsyncFunction("remove") { id: String ->
      requireIdle(id)
      Store(context).remove(id)
    }

    AsyncFunction("forgetPassword") { id: String ->
      requireIdle(id)
      Store(context).forgetPassword(id)
    }

    AsyncFunction("disclosureAccepted") { Store(context).disclosureAccepted }

    AsyncFunction("acceptDisclosure") { Store(context).disclosureAccepted = true }

    AsyncFunction("parseShared") { text: String ->
      try {
        Core.importProfiles(text)
      } catch (e: Exception) {
        throw CodedException("ERR_SHARED_FILE", e.message, e)
      }
    }

    // Resolves to false when the user declines the system's VPN question.
    AsyncFunction("connect") Coroutine { id: String ->
      if (VpnService.prepare(context) != null && !consent.launch(id)) return@Coroutine false
      askForNotifications()
      context.startService(
        Intent(context, TunnelService::class.java).setAction(TunnelService.CONNECT).putExtra(TunnelService.PROFILE, id)
      )
      true
    }

    AsyncFunction("disconnect") {
      if (Tunnel.service != null) {
        context.startService(Intent(context, TunnelService::class.java).setAction(TunnelService.DISCONNECT))
      }
      Unit
    }

    AsyncFunction("answer") { seq: Double, secret: String, remember: Boolean ->
      Tunnel.service?.answer(seq.toLong(), secretBytes(secret), remember)
      Unit
    }

    AsyncFunction("connectionLog") { ConnectionLog(context).read() }

    AsyncFunction("notices") {
      context.assets.open("THIRD_PARTY_NOTICES.txt").bufferedReader().use { it.readText() }
    }

    // Always-on VPN and its kill switch can only be changed there.
    AsyncFunction("openVpnSettings") {
      context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
  }

  /** A running tunnel reads the stored password by id, so it must not change underneath it. */
  private fun requireIdle(id: String) {
    val status = JSONObject(Tunnel.status)
    if (status.optString("profile") == id && status.getString("state") !in setOf("disconnected", "failed")) {
      throw CodedException("ERR_PROFILE_IN_USE", "Disconnect this profile before you change it.", null)
    }
  }

  /** Refuses what the core would not send, which otherwise looks like a silent gateway. */
  private fun secretBytes(text: String): ByteArray = text.toByteArray().also {
    if (it.size > SECRET_BYTES) throw CodedException("ERR_SECRET", "This password or code is too long.", null)
  }

  /** The VPN also works without the permission, only its notification stays hidden. */
  private fun askForNotifications() {
    val activity = appContext.currentActivity ?: return
    if (Build.VERSION.SDK_INT >= 33) {
      ActivityCompat.requestPermissions(activity, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
    }
  }

  /** Shows the system question that allows this app to be a VPN. */
  private class Consent : AppContextActivityResultContract<String, Boolean> {
    override fun createIntent(context: Context, input: String): Intent = VpnService.prepare(context) ?: Intent()

    override fun parseResult(input: String, resultCode: Int, intent: Intent?): Boolean = resultCode == Activity.RESULT_OK
  }

  private companion object {
    const val STATUS = "onStatus"

    /** The longest password or code the core accepts. */
    const val SECRET_BYTES = 4096
  }
}
