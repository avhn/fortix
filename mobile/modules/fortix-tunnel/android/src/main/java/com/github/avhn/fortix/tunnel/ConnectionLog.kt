package com.github.avhn.fortix.tunnel

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.time.LocalDateTime
import java.time.temporal.ChronoUnit

/**
 * A short history of states and networks that the user can share to explain a drop. It
 * holds no password, address of a visited site or traffic, and never leaves the phone alone.
 */
internal class ConnectionLog(private val context: Context) {
  private val file = File(context.filesDir, "connection.log")
  private var last = ""

  /** Records a status. Repeats, such as a new retry delay, are left out. */
  fun status(status: JSONObject) {
    val parts = listOf("state", "code", "detail", "address", "trace").map(status::optString)
    note(parts.filter(String::isNotEmpty).joinToString(" "))
  }

  fun network(kind: String) = note("network $kind")

  /** Records why the system ended the previous process, which explains an unseen drop. */
  fun started() {
    val exit = if (Build.VERSION.SDK_INT >= 30) {
      context.getSystemService(ActivityManager::class.java)
        .getHistoricalProcessExitReasons(null, 0, 1).firstOrNull()?.let(::describe)
    } else {
      null
    }
    note("service started" + exit.orEmpty())
  }

  private fun describe(exit: ApplicationExitInfo): String =
    if (Build.VERSION.SDK_INT >= 30) ", last exit reason ${exit.reason} ${exit.description.orEmpty()}".trimEnd() else ""

  fun note(entry: String): Unit = synchronized(lock) {
    if (entry != last) {
      last = entry
      try {
        if (file.length() > LIMIT) file.writeText(file.readLines().takeLast(KEEP).joinToString("\n", postfix = "\n"))
        file.appendText("${LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS)} ${entry.replace('\n', ' ')}\n")
      } catch (e: IOException) {
        // A full disk must not end the VPN.
        Log.w("fortix", "connection log: ${e.javaClass.simpleName}")
      }
    }
  }

  /** Returns the history below a line naming the app, Android and phone versions. */
  fun read(): String = synchronized(lock) {
    val version = context.packageManager.getPackageInfo(context.packageName, 0).versionName
    val header = "Fortix $version, Android ${Build.VERSION.RELEASE}, ${Build.MANUFACTURER} ${Build.MODEL}\n"
    header + if (file.exists()) file.readText() else ""
  }

  private companion object {
    const val LIMIT = 64 * 1024
    const val KEEP = 400

    /** The service writes while the app's screens read. */
    val lock = Any()
  }
}
