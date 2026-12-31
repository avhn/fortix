package com.github.avhn.fortix.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Follows the best non-VPN network and reports it as the core's network document, or an
 * empty string while there is none, with a word for its kind. A change of strictPrivateDns is
 * reported apart, as the core does not depend on it. Callbacks arrive on handler's thread.
 */
internal class UnderlyingNetwork(
  context: Context,
  private val handler: Handler,
  private val onPrivateDns: () -> Unit,
  private val onChange: (Network?, String, String) -> Unit,
) {
  private val manager = context.getSystemService(ConnectivityManager::class.java)

  /** True when the user forces a DNS-over-TLS server, which bypasses split DNS. */
  @Volatile
  var strictPrivateDns = false
    private set

  private val callback = object : ConnectivityManager.NetworkCallback() {
    private var network: Network? = null
    private var kind = OTHER
    private var link: LinkProperties? = null
    private var reported: String? = null

    override fun onAvailable(network: Network) {
      if (network != this.network) {
        this.network = network
        link = null
      }
    }

    override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
      if (network != this.network) return
      kind = when {
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> WIFI
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> ETHERNET
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        else -> OTHER
      }
      report()
    }

    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
      if (network != this.network) return
      link = properties
      val strict = Build.VERSION.SDK_INT >= 28 && properties.privateDnsServerName != null
      if (strict != strictPrivateDns) {
        strictPrivateDns = strict
        onPrivateDns()
      }
      report()
    }

    override fun onLost(network: Network) {
      if (network != this.network) return
      this.network = null
      link = null
      report()
    }

    /** Link properties follow a new network at once, so nothing is reported before them. */
    private fun report() {
      val current = network
      val properties = link
      if (current != null && properties == null) return
      val document = if (current == null || properties == null) "" else describe(current, properties, kind == WIFI || kind == ETHERNET)
      if (document == reported) return
      reported = document
      onChange(current, document, if (current == null) "none" else kind)
    }
  }

  fun start() {
    val request = NetworkRequest.Builder()
      .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
      .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
      .build()
    if (Build.VERSION.SDK_INT >= 31) {
      manager.registerBestMatchingNetworkCallback(request, callback, handler)
    } else {
      // Before API 31 only a request is told about the single best network.
      manager.requestNetwork(request, callback, handler)
    }
  }

  fun stop() = manager.unregisterNetworkCallback(callback)

  private companion object {
    const val WIFI = "wifi"
    const val ETHERNET = "ethernet"
    const val OTHER = "other"

    /**
     * The id includes the IPv4 addresses because a new address breaks open connections
     * even on the same network. Rotating IPv6 privacy addresses do not, so they are left out.
     */
    fun describe(network: Network, link: LinkProperties, local: Boolean): String {
      val addresses = link.linkAddresses.filter { it.address is Inet4Address }
      val id = (listOf(network.networkHandle.toString()) + addresses.map { it.address.hostAddress.orEmpty() }.sorted()).joinToString("/")
      val lan = if (local) addresses.filter { it.prefixLength in 1..31 }.map { subnet(it.address, it.prefixLength) } else emptyList()
      return JSONObject()
        .put("id", id)
        .put("dns", JSONArray(link.dnsServers.map(::numeric)))
        .put("lan", JSONArray(lan))
        // The system resolver keeps Private DNS for names outside the VPN.
        .put("system_dns", Build.VERSION.SDK_INT >= 29)
        .toString()
    }

    fun subnet(address: InetAddress, bits: Int): String {
      val value = address.address.fold(0) { sum, byte -> (sum shl 8) or (byte.toInt() and 0xff) }
      val masked = value and (-1 shl (32 - bits))
      return (3 downTo 0).joinToString(".") { ((masked shr (it * 8)) and 0xff).toString() } + "/$bits"
    }

    /** Uses a numeric IPv6 zone, since apps may not look interfaces up by name. */
    fun numeric(address: InetAddress): String {
      val text = address.hostAddress.orEmpty()
      return if (address is Inet6Address && '%' in text) "${text.substringBefore('%')}%${address.scopeId}" else text
    }
  }
}
