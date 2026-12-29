package com.shielddns.android

object SniParser {

    private const val REC_HANDSHAKE = 0x16
    private const val HS_CLIENT_HELLO = 0x01
    private const val EXT_SERVER_NAME = 0x0000
    private const val EXT_ECH = 0xFE0D
    private const val MAX_SNI = 255

    private const val MAX_COLLECT = 16 * 1024

    data class Result(val sni: String, val ech: Boolean)

    fun parse(buf: ByteArray, offset: Int = 0, length: Int = buf.size): Result? {
        if (length < 9) return null
        val end = offset + length
        if ((buf[offset].toInt() and 0xFF) != REC_HANDSHAKE) return null
        val recLen = u16(buf, offset + 3, end) ?: return null
        val recEnd = minOf(end, offset + 5 + recLen)
        if ((buf[offset + 5].toInt() and 0xFF) != HS_CLIENT_HELLO) return null
        val hsLen = u24(buf, offset + 6, recEnd) ?: return null
        val hsEnd = minOf(recEnd, offset + 9 + hsLen)

        var p = offset + 9
        p += 34
        if (p + 1 > hsEnd) return null
        p += 1 + (buf[p].toInt() and 0xFF)
        if (p + 2 > hsEnd) return null
        p += 2 + (u16(buf, p, hsEnd) ?: return null)
        if (p + 1 > hsEnd) return null
        p += 1 + (buf[p].toInt() and 0xFF)
        if (p + 2 > hsEnd) return null
        val extLen = u16(buf, p, hsEnd) ?: return null
        p += 2
        val extEnd = minOf(hsEnd, p + extLen)

        var sni: String? = null
        var ech = false
        while (p + 4 <= extEnd) {
            val type = u16(buf, p, extEnd) ?: return null
            val len = u16(buf, p + 2, extEnd) ?: return null
            val dataStart = p + 4
            val dataEnd = dataStart + len
            if (dataEnd > extEnd) return null
            if (type == EXT_SERVER_NAME) {
                sni = readServerName(buf, dataStart, dataEnd) ?: sni
            } else if (type == EXT_ECH) {
                ech = true
            }
            p = dataEnd
        }
        return sni?.let { Result(it, ech) }
    }

    fun looksLikeTls(buf: ByteArray, offset: Int = 0, length: Int = buf.size): Boolean {
        if (length < 6) return false
        return (buf[offset].toInt() and 0xFF) == REC_HANDSHAKE &&
            (buf[offset + 1].toInt() and 0xFF) == 3
    }

    class Collector(private val maxBytes: Int = MAX_COLLECT) {

        private val buf = ByteArray(maxBytes)
        private var len = 0

        val size: Int get() = len

        var overflowed = false
            private set

        fun feed(chunk: ByteArray): Result? {
            if (overflowed) return null
            val room = maxBytes - len
            val n = minOf(room, chunk.size)
            chunk.copyInto(buf, len, 0, n)
            len += n
            if (n < chunk.size) overflowed = true
            return parse(buf, 0, len)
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
