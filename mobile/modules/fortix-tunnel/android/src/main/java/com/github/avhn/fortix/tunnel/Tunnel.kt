package com.github.avhn.fortix.tunnel

import org.json.JSONObject

/** The latest tunnel status, shared by the service and the app's screens in one process. */
internal object Tunnel {
  @Volatile
  var status: String = JSONObject().put("state", "disconnected").toString()
    private set

  @Volatile
  var listener: ((String) -> Unit)? = null

  /** The running service, or null; the module answers challenges through it. */
  @Volatile
  var service: TunnelService? = null

  fun publish(document: JSONObject) {
    status = document.toString()
    listener?.invoke(status)
  }
}
