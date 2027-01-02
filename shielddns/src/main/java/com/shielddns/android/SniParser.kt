package com.shielddns.android

object SniParser {

    private const val REC_HANDSHAKE = 0x16
    private const val HS_CLIENT_HELLO = 0x01
    private const val EXT_SERVER_NAME = 0x0000
    private const val EXT_ECH = 0xFE0D
    private const val MAX_SNI = 255

    /** 一个 ClientHello 通常几 KB 就够；允许跨多个 TLS record，64KB 以上按异常处理。 */
    private const val MAX_COLLECT = 64 * 1024

    data class Result(val sni: String, val ech: Boolean)

    /**
     * 从连续 TLS 记录中提取并解析 ClientHello，支持 ClientHello 跨多个 handshake record 分片。
     * 数据不完整（等待后续分片）或格式非法时返回 null。
     */
    fun parse(buf: ByteArray, offset: Int = 0, length: Int = buf.size): Result? {
        if (length < 5 || offset < 0 || offset + length > buf.size) return null
        val end = offset + length
        val hs = ByteArray(length)
        var hlen = 0
        var p = offset
        while (p + 5 <= end) {
            if ((buf[p].toInt() and 0xFF) != REC_HANDSHAKE) return null
            if ((buf[p + 1].toInt() and 0xFF) != 3) return null
            val recLen = u16(buf, p + 3, end) ?: return null
            val dataStart = p + 5
            val dataEnd = dataStart + recLen
            if (dataEnd > end) return null
            if (hlen + recLen > hs.size) return null
            if (recLen > 0) {
                System.arraycopy(buf, dataStart, hs, hlen, recLen)
                hlen += recLen
            }
            p = dataEnd
            if (hlen >= 4) {
                if ((hs[0].toInt() and 0xFF) != HS_CLIENT_HELLO) return null
                val bodyLen = u24(hs, 1, 4) ?: return null
                val total = 4 + bodyLen
                if (total > hs.size) return null
                if (hlen >= total) return parseClientHello(hs, total)
            }
        }
        return null
    }

    private fun parseClientHello(hs: ByteArray, end: Int): Result? {
        var p = 4
        p += 34
        if (p + 1 > end) return null
        p += 1 + (hs[p].toInt() and 0xFF)
        if (p + 2 > end) return null
        p += 2 + (u16(hs, p, end) ?: return null)
        if (p + 1 > end) return null
        p += 1 + (hs[p].toInt() and 0xFF)
        // 旧版 ClientHello 可以没有 extensions 字段，按无 SNI 的有效握手放行。
        if (p == end) return Result("", false)
        if (p + 2 > end) return null
        val extLen = u16(hs, p, end) ?: return null
        p += 2
        val extEnd = minOf(end, p + extLen)

        var sni: String? = null
        var ech = false
        while (p + 4 <= extEnd) {
            val type = u16(hs, p, extEnd) ?: return null
            val len = u16(hs, p + 2, extEnd) ?: return null
            val dataStart = p + 4
            val dataEnd = dataStart + len
            if (dataEnd > extEnd) return null
            if (type == EXT_SERVER_NAME) {
                sni = readServerName(hs, dataStart, dataEnd) ?: sni
            } else if (type == EXT_ECH) {
                ech = true
            }
            p = dataEnd
        }
        return when {
            sni != null -> Result(sni, ech)
            // 带 ECH 但没有外层 SNI 也是有效 ClientHello，需要返回结果让上层按策略阻断。
            ech -> Result("", true)
            // 完整但既无 SNI 也无 ECH（如按 IP 直连）：返回有效结果，与「数据未收齐」的 null 区分。
            else -> Result("", false)
        }
    }

    fun looksLikeTls(buf: ByteArray, offset: Int = 0, length: Int = buf.size): Boolean {
        if (length < 6) return false
        return (buf[offset].toInt() and 0xFF) == REC_HANDSHAKE &&
            (buf[offset + 1].toInt() and 0xFF) == 3
    }

    class Collector(private val maxBytes: Int = MAX_COLLECT) {

        private var buf = ByteArray(minOf(1024, maxBytes.coerceAtLeast(1)))
        private var len = 0

        val size: Int get() = len

        var overflowed = false
            private set

        fun feed(chunk: ByteArray): Result? {
            if (overflowed) return null
            if (len + chunk.size > maxBytes) {
                overflowed = true
                return null
            }
            if (len + chunk.size > buf.size) {
                var cap = buf.size
                while (cap < len + chunk.size) cap *= 2
                buf = buf.copyOf(minOf(cap, maxBytes))
            }
            if (chunk.isNotEmpty()) {
                chunk.copyInto(buf, len)
                len += chunk.size
            }
            return SniParser.parse(buf, 0, len)
        }

        fun looksLikeTls(): Boolean = SniParser.looksLikeTls(buf, 0, len)
    }

    private fun readServerName(buf: ByteArray, start: Int, end: Int): String? {
        if (end - start < 2) return null
        val listLen = u16(buf, start, end) ?: return null
        val listEnd = minOf(end, start + 2 + listLen)
        var p = start + 2
        var found: String? = null
        while (p + 3 <= listEnd) {
            val nameType = buf[p].toInt() and 0xFF
            val nameLen = u16(buf, p + 1, listEnd) ?: return null
            val nameEnd = p + 3 + nameLen
            if (nameEnd > listEnd) return null
            if (nameType == 0 && nameLen in 1..MAX_SNI) {
                found = String(buf, p + 3, nameLen, Charsets.US_ASCII).lowercase()
            }
            p = nameEnd
        }
        return found
    }

    private fun u16(d: ByteArray, p: Int, end: Int): Int? {
        if (p + 2 > end) return null
        return ((d[p].toInt() and 0xFF) shl 8) or (d[p + 1].toInt() and 0xFF)
    }

    private fun u24(d: ByteArray, p: Int, end: Int): Int? {
        if (p + 3 > end) return null
        return ((d[p].toInt() and 0xFF) shl 16) or
            ((d[p + 1].toInt() and 0xFF) shl 8) or (d[p + 2].toInt() and 0xFF)
    }
}
