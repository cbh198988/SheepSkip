package com.shielddns.android

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * DNS 缓存落盘读写。
 *
 * 文件格式（big-endian）：
 *   magic(int) + version(int) + count(int)
 *   每条：key(UTF) + payloadLen(int) + payload(bytes) + expiresWallMs(long) + bornWallMs(long)
 *
 * 时间统一用墙钟（System.currentTimeMillis）保存，加载时再换算回 pipeline 使用的单调时钟，
 * 这样设备重启后（elapsedRealtime 归零）也不会把旧记录当成有效缓存。
 * 文件先写同目录下的 .tmp，再原子重命名替换；损坏或截断的文件直接忽略并删除。
 */
internal class DnsCacheStore(private val file: File) {

    data class Record(
        val key: String,
        val payload: ByteArray,
        val expiresAtWall: Long,
        val bornAtWall: Long
    )

    private val tmpFile: File
        get() = File(file.parentFile ?: file.absoluteFile.parentFile, file.name + ".tmp")

    fun load(): List<Record> {
        if (!file.isFile) return emptyList()
        if (file.length() > MAX_FILE_BYTES) {
            runCatching { file.delete() }
            return emptyList()
        }
        return try {
            DataInputStream(BufferedInputStream(FileInputStream(file), 64 * 1024)).use { input ->
                if (input.readInt() != MAGIC || input.readInt() != VERSION) {
                    runCatching { file.delete() }
                    return emptyList()
                }
                val count = input.readInt()
                if (count !in 0..MAX_RECORDS) {
                    runCatching { file.delete() }
                    return emptyList()
                }
                val out = ArrayList<Record>(minOf(count, 1024))
                var totalPayload = 0L
                repeat(count) {
                    val key = input.readUTF()
                    val len = input.readInt()
                    if (key.length !in 1..MAX_KEY_CHARS || len !in MIN_PAYLOAD..MAX_PAYLOAD) {
                        runCatching { file.delete() }
                        return emptyList()
                    }
                    totalPayload += len
                    if (totalPayload > MAX_TOTAL_PAYLOAD) {
                        runCatching { file.delete() }
                        return emptyList()
                    }
                    val payload = ByteArray(len)
                    input.readFully(payload)
                    val expiresAtWall = input.readLong()
                    val bornAtWall = input.readLong()
                    if (expiresAtWall > 0L && bornAtWall <= expiresAtWall) {
                        out.add(Record(key, payload, expiresAtWall, bornAtWall))
                    }
                }
                out
            }
        } catch (_: Throwable) {
            // 半截文件、校验失败、IO 异常都按缓存未命中处理，顺带清掉坏文件
            runCatching { file.delete() }
            emptyList()
        }
    }

    fun save(records: List<Record>): Boolean {
        if (records.size > MAX_RECORDS) return false
        val tmp = tmpFile
        return try {
            (file.parentFile ?: file.absoluteFile.parentFile)?.mkdirs()
            DataOutputStream(BufferedOutputStream(FileOutputStream(tmp), 64 * 1024)).use { out ->
                out.writeInt(MAGIC)
                out.writeInt(VERSION)
                out.writeInt(records.size)
                for (r in records) {
                    out.writeUTF(r.key)
                    out.writeInt(r.payload.size)
                    out.write(r.payload)
                    out.writeLong(r.expiresAtWall)
                    out.writeLong(r.bornAtWall)
                }
                out.flush()
            }
            // Linux/Android 上 rename 会原子替换已存在的目标文件
            if (!tmp.renameTo(file)) {
                runCatching { tmp.delete() }
                false
            } else {
                true
            }
        } catch (_: Throwable) {
            runCatching { tmp.delete() }
            false
        }
    }

    fun delete() {
        runCatching { if (file.exists()) file.delete() }
        runCatching { tmpFile.delete() }
    }

    private companion object {
        const val MAGIC = 0x53444331 // "SDC1"
        const val VERSION = 1
        const val MAX_RECORDS = 8000
        const val MAX_KEY_CHARS = 512
        const val MAX_FILE_BYTES = 16L * 1024 * 1024
        const val MIN_PAYLOAD = 12
        const val MAX_PAYLOAD = 65535
        const val MAX_TOTAL_PAYLOAD = 8L * 1024 * 1024
    }
}
