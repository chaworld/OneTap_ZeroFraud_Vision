package com.example.one_fraud_vision.defense

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

/**
 * VpnService 虛擬網卡的 [PacketChannel]。讀之前先 poll 並設逾時,讓 [DnsVpnEngine] 能在不依賴
 * 「關閉 fd 會喚醒阻塞中的 read」的前提下定時檢查停止旗標。
 */
internal class TunPacketChannel(private val pfd: ParcelFileDescriptor) : PacketChannel {
    private val input = FileInputStream(pfd.fileDescriptor)
    private val output = FileOutputStream(pfd.fileDescriptor)
    private val pollFd = StructPollfd().apply {
        fd = pfd.fileDescriptor
        events = OsConstants.POLLIN.toShort()
    }

    override fun read(buf: ByteArray): Int {
        pollFd.revents = 0
        val ready = try {
            Os.poll(arrayOf(pollFd), POLL_TIMEOUT_MS)
        } catch (e: ErrnoException) {
            if (e.errno == OsConstants.EINTR) return 0
            throw IOException("poll 失敗", e)
        }
        if (ready <= 0) return 0
        val revents = pollFd.revents.toInt()
        val broken = OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL
        if (revents and OsConstants.POLLIN == 0 && revents and broken != 0) return -1
        return input.read(buf)
    }

    override fun write(buf: ByteArray, off: Int, len: Int) {
        synchronized(output) { output.write(buf, off, len) }
    }

    override fun close() {
        pfd.close()
    }

    private companion object {
        const val POLL_TIMEOUT_MS = 300
    }
}
