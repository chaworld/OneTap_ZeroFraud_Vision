package com.example.one_fraud_vision.cloud

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.example.one_fraud_vision.BuildConfig

/** 把 SharedPreferences 包成 [SettingsStore]。取得 prefs 失敗時([prefs] 回 null)讀回 null、寫入回 false。 */
internal class PrefsSettingsStore(private val prefs: () -> SharedPreferences?) : SettingsStore {
    override fun get(key: String): String? = try {
        prefs()?.getString(key, null)
    } catch (e: Exception) {
        null
    }

    override fun set(key: String, value: String): Boolean = try {
        prefs()?.edit()?.putString(key, value)?.commit() ?: false
    } catch (e: Exception) {
        false
    }

    override fun remove(key: String) {
        try {
            prefs()?.edit()?.remove(key)?.commit()
        } catch (e: Exception) {
            // 儲存不可用時沒有東西可清
        }
    }
}

/** 正式環境的 [BackendConfig]:網址存一般偏好、金鑰存 EncryptedSharedPreferences,預設網址來自 BuildConfig.CLOUD_BASE_URL。 */
object AndroidBackendConfig {
    private const val URL_FILE = "backend_prefs"
    private const val KEY_FILE = "backend_secret_prefs"

    fun create(context: Context): BackendConfig {
        val app = context.applicationContext
        return BackendConfig(
            urlStore = PrefsSettingsStore { app.getSharedPreferences(URL_FILE, Context.MODE_PRIVATE) },
            keyStore = encryptedStore(app, KEY_FILE),
            defaultBaseUrl = BuildConfig.CLOUD_BASE_URL.takeIf { it.isNotBlank() }
        )
    }

    /** 以 EncryptedSharedPreferences([fileName])存放的 [SettingsStore];加密儲存不可用時讀回 null、寫入回 false。 */
    fun encryptedStore(context: Context, fileName: String): SettingsStore {
        val app = context.applicationContext
        val encrypted: SharedPreferences? by lazy {
            try {
                val master = MasterKey.Builder(app).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
                EncryptedSharedPreferences.create(
                    app, fileName, master,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (e: Exception) {
                null
            }
        }
        return PrefsSettingsStore { encrypted }
    }
}
