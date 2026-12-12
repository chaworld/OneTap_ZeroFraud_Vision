package com.example.one_fraud_vision.defense.vpn

import com.example.one_fraud_vision.cloud.SettingsStore
import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyFormatException
import com.wireguard.crypto.KeyPair
import java.util.UUID

/**
 * 這支手機的 VPN 身分:裝置 ID 與 Curve25519 金鑰對都在手機上產生,私鑰只存加密儲存區([store]),
 * 不寫進程式或設定檔;後端只拿到公鑰。對應 iOS 的 VPNIdentity(Keychain)。
 */
class VpnIdentity(private val store: SettingsStore) {
    data class Keys(val privateKey: String, val publicKey: String)

    fun deviceId(): String {
        store.get(KEY_DEVICE_ID)?.takeIf { it.isNotBlank() }?.let { return it }
        val id = UUID.randomUUID().toString().uppercase()
        store.set(KEY_DEVICE_ID, id)
        return id
    }

    /** 取已存的金鑰對;沒有、壞掉或 [regenerate] 時產生新的並存起來。 */
    fun keyPair(regenerate: Boolean = false): Keys {
        if (!regenerate) {
            store.get(KEY_PRIVATE)?.let { saved ->
                try {
                    return KeyPair(Key.fromBase64(saved)).toKeys()
                } catch (e: KeyFormatException) {
                    // 存的金鑰壞了就重產
                }
            }
        }
        val keys = KeyPair().toKeys()
        store.set(KEY_PRIVATE, keys.privateKey)
        return keys
    }

    private fun KeyPair.toKeys() = Keys(privateKey.toBase64(), publicKey.toBase64())

    companion object {
        const val KEY_DEVICE_ID = "vpn_device_id"
        const val KEY_PRIVATE = "vpn_private_key"
    }
}
