package com.github.avhn.fortix.tunnel

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Profiles and encrypted passwords in app-private preferences. The service reads them
 * without the app's screens, which always-on VPN needs. Passwords are sealed with a
 * Keystore key that never leaves the device, so a copied file is useless elsewhere.
 */
internal class Store(context: Context) {
  private val preferences = context.applicationContext.getSharedPreferences("fortix", Context.MODE_PRIVATE)

  /** The profile that always-on VPN and a restarted service connect. */
  var active: String?
    get() = preferences.getString(ACTIVE, null)
    set(value) = preferences.edit().putString(ACTIVE, value).apply()

  /** Whether the user agreed to the app's own explanation of what the VPN does. */
  var disclosureAccepted: Boolean
    get() = preferences.getBoolean(DISCLOSED, false)
    set(value) = preferences.edit().putBoolean(DISCLOSED, value).apply()

  /** Returns the profile document, or null when it does not exist. */
  fun profile(id: String): String? = preferences.getString(PROFILE + id, null)

  /** Lists profile documents by name, each with password_saved added. */
  fun profiles(): JSONArray {
    val documents = preferences.all
      .filterKeys { it.startsWith(PROFILE) }
      .map { (key, value) ->
        val id = key.removePrefix(PROFILE)
        JSONObject(value as String).put("password_saved", preferences.contains(SECRET + id))
      }
      .sortedBy { it.optString("name").lowercase() }
    return JSONArray(documents)
  }

  /**
   * Stores a profile. Its password is dropped when it would go to another account. Once it
   * has worked, a newly trusted certificate drops it too: otherwise someone holding the
   * phone could have it sent to a gateway of their own.
   */
  fun save(id: String, document: String) {
    val old = profile(id)
    val moved = old == null || account(old) != account(document)
    if (moved || preferences.getBoolean(USED + id, false) && pin(old) != pin(document)) forgetPassword(id)
    preferences.edit().putString(PROFILE + id, document).apply()
  }

  /** Records that the saved password signed in to the gateway it was meant for. */
  fun passwordWorked(id: String) {
    if (preferences.contains(SECRET + id)) preferences.edit().putBoolean(USED + id, true).apply()
  }

  private fun pin(document: String): String = JSONObject(document).optString("trusted_cert")

  private fun account(document: String): List<String> {
    val profile = JSONObject(document)
    val gateway = profile.getJSONObject("gateway")
    return listOf(gateway.getString("host"), gateway.getString("port"), profile.optString("realm"), profile.getString("username"))
  }

  /** Deletes the profile and its password. */
  fun remove(id: String) {
    val edit = preferences.edit().remove(PROFILE + id).remove(SECRET + id).remove(USED + id)
    if (active == id) edit.remove(ACTIVE)
    edit.apply()
  }

  /** Seals password for id; the id is authenticated, so entries cannot be swapped. */
  fun savePassword(id: String, password: ByteArray) {
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, key())
    cipher.updateAAD(id.toByteArray())
    val sealed = cipher.iv + cipher.doFinal(password)
    // A new password has not signed in yet, whatever the one before it did.
    preferences.edit().putString(SECRET + id, Base64.encodeToString(sealed, Base64.NO_WRAP)).remove(USED + id).apply()
  }

  /** Opens the password; an entry whose key is gone is dropped and the user is asked. */
  fun password(id: String): ByteArray? {
    val stored = preferences.getString(SECRET + id, null) ?: return null
    return try {
      val sealed = Base64.decode(stored, Base64.NO_WRAP)
      val cipher = Cipher.getInstance(TRANSFORMATION)
      cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
      cipher.updateAAD(id.toByteArray())
      cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    } catch (_: Exception) {
      // Keystore failures range from checked to runtime exceptions, depending on the vendor.
      forgetPassword(id)
      null
    }
  }

  fun forgetPassword(id: String) = preferences.edit().remove(SECRET + id).remove(USED + id).apply()

  private fun key(): SecretKey = synchronized(Store::class.java) {
    val keys = KeyStore.getInstance(KEYSTORE).apply { load(null) }
    (keys.getKey(KEY, null) as? SecretKey) ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
      init(
        KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
          .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
          .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
          .setKeySize(256)
          .build()
      )
      generateKey()
    }
  }

  private companion object {
    const val PROFILE = "profile:"
    const val SECRET = "secret:"
    const val USED = "used:"
    const val ACTIVE = "active"
    const val DISCLOSED = "disclosed"
    const val KEYSTORE = "AndroidKeyStore"
    const val KEY = "fortix-passwords"
    const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val TAG_BITS = 128
    const val IV_BYTES = 12
  }
}
