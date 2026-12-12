package com.example.one_fraud_vision.defense

import java.io.Closeable

/** VPN 虛擬網卡的封包出入口(不依賴 Android,方便測試以假通道取代)。 */
internal interface PacketChannel : Closeable {
    /** 讀入一個 IP 封包到 [buf]。回傳封包長度;0 = 等候逾時沒有資料;-1 = 通道已關閉。 */
    fun read(buf: ByteArray): Int

    /** 寫回一個完整的 IP 封包;可被多執行緒同時呼叫。 */
    fun write(buf: ByteArray, off: Int, len: Int)
}
