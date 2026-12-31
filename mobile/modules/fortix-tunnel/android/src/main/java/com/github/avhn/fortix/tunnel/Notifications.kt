package com.github.avhn.fortix.tunnel

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat

/** The ongoing status notification and alerts for what only the user can solve. */
internal class Notifications(private val service: TunnelService) {
  private val manager = service.getSystemService(NotificationManager::class.java)

  init {
    manager.createNotificationChannel(
      NotificationChannel(STATUS, service.getString(R.string.fortix_channel_status), NotificationManager.IMPORTANCE_LOW)
    )
    manager.createNotificationChannel(
      NotificationChannel(ALERTS, service.getString(R.string.fortix_channel_alerts), NotificationManager.IMPORTANCE_HIGH)
    )
  }

  /** Makes the service a foreground one, which keeps the tunnel alive in the background. */
  fun startForeground(title: String, text: Int) {
    clearAlert()
    if (Build.VERSION.SDK_INT >= 34) {
      service.startForeground(STATUS_ID, status(title, text), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
    } else {
      service.startForeground(STATUS_ID, status(title, text))
    }
  }

  fun update(title: String, text: Int) = manager.notify(STATUS_ID, status(title, text))

  /** Tells the user about a problem, unless the app's own screen already shows it. */
  fun alert(title: String, text: String) {
    val process = ActivityManager.RunningAppProcessInfo().also(ActivityManager::getMyMemoryState)
    if (process.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND) return
    val style = NotificationCompat.BigTextStyle().bigText(text)
    manager.notify(ALERT_ID, builder(ALERTS, title, text).setAutoCancel(true).setStyle(style).build())
  }

  fun clearAlert() = manager.cancel(ALERT_ID)

  private fun status(title: String, text: Int): Notification {
    val disconnect = PendingIntent.getService(
      service, 1, Intent(service, TunnelService::class.java).setAction(TunnelService.DISCONNECT), PendingIntent.FLAG_IMMUTABLE
    )
    val status = builder(STATUS, title, service.getString(text))
      .setOngoing(true)
      .setShowWhen(false)
      .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
    // Stopping an always-on VPN here could leave the phone offline; the system settings end it.
    if (!service.alwaysOn) status.addAction(0, service.getString(R.string.fortix_disconnect), disconnect)
    return status.build()
  }

  private fun builder(channel: String, title: String, text: String) = NotificationCompat.Builder(service, channel)
    .setSmallIcon(R.drawable.ic_stat_fortix)
    .setContentTitle(title)
    .setContentText(text)
    .setContentIntent(openApp(service))
    .setOnlyAlertOnce(true)

  companion object {
    private const val STATUS = "status"
    private const val ALERTS = "alerts"
    private const val STATUS_ID = 1
    private const val ALERT_ID = 2

    /** Opens the app's screens. */
    fun openApp(service: TunnelService): PendingIntent? =
      service.packageManager.getLaunchIntentForPackage(service.packageName)?.let {
        PendingIntent.getActivity(service, 0, it, PendingIntent.FLAG_IMMUTABLE)
      }
  }
}
