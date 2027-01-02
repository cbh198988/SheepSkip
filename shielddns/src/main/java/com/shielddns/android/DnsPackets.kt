package com.shielddns.android

import java.net.InetAddress

object DnsPackets {

    enum class BlockMode {
        NXDOMAIN, ZERO, NODATA;

        companion object {

            fun of(raw: String?): BlockMode = when (raw) {
                "zero" -> ZERO
                "nodata" -> NODATA
                else -> NXDOMAIN
            }

            fun keyOf(mode: BlockMode): String = when (mode) {
                NXDOMAIN -> "nxdomain"
                ZERO -> "zero"
                NODATA -> "nodata"
            }
        }
    }

    data class Query(
        val id: Int,
        val name: String,
        val questionEnd: Int,

        val hasOpt: Boolean = false,

        val optSize: Int = 0,

        val dnssecOk: Boolean = false,

        val qclass: Int = 1
    )

    const val PLAIN_UDP_SIZE = 512
    const val EDNS_UDP_SIZE = 1232

    /** 当前查询可接收的最大 UDP DNS 应答长度（不含 IP/UDP 头）。 */
    fun udpLimit(q: Query): Int =
        if (!q.hasOpt) PLAIN_UDP_SIZE else q.optSize.coerceIn(PLAIN_UDP_SIZE, EDNS_UDP_SIZE)

    fun parseQuery(data: ByteArray, offset: Int, length: Int): Query? {
        if (length < 12) return null
        val qd = ((data[offset + 4].toInt() and 0xFF) shl 8) or (data[offset + 5].toInt() and 0xFF)
        if (qd != 1) return null
        val flags = ((data[offset + 2].toInt() and 0xFF) shl 8) or (data[offset + 3].toInt() and 0xFF)
        if ((flags and 0x8000) != 0) return null
        if (((flags shr 11) and 0xF) != 0) return null

        val sb = StringBuilder()
        var pos = offset + 12
        val end = offset + length
        var jumps = 0
        var cur = pos
        while (true) {
            if (cur >= end) return null
            val len = data[cur].toInt() and 0xFF
            if (len == 0) {
                cur++
                break
            }
            if (len and 0xC0 == 0xC0) return null
            if (len > 63 || cur + 1 + len > end) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) sb.append((data[cur + 1 + i].toInt() and 0xFF).toChar())
            cur += 1 + len
            jumps++
            if (jumps > 128) return null
        }

        val questionEnd = cur + 4
        if (questionEnd > end) return null
        val id = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

        val qclass = ((data[questionEnd - 2].toInt() and 0xFF) shl 8) or
            (data[questionEnd - 1].toInt() and 0xFF)
        val opt = scanOpt(data, offset, questionEnd, end)
        return Query(
            id, sb.toString().lowercase(), questionEnd,
            opt.first, opt.second, opt.third, qclass
        )
    }

    private fun scanOpt(data: ByteArray, offset: Int, questionEnd: Int, end: Int): Triple<Boolean, Int, Boolean> {
        val p = findOpt(data, offset, questionEnd, end)
        if (p < 0) return Triple(false, 0, false)
        val doBit = p + 6 < end && (data[p + 6].toInt() and 0x80) != 0
        return Triple(true, u16(data, p + 2), doBit)
    }

    fun answersQuery(query: ByteArray, resp: ByteArray): Boolean {
        if (query.size < 12 || resp.size < 12) return false
        if (query[0] != resp[0] || query[1] != resp[1]) return false
        if (resp[2].toInt() and 0x80 == 0) return false

        val qd = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
        val rd = ((resp[4].toInt() and 0xFF) shl 8) or (resp[5].toInt() and 0xFF)
        if (qd != rd) return false

        var p = 12
        var i = 12
        var labels = 0
        while (true) {
            if (p >= query.size || i >= resp.size) return false
            val qlen = query[p].toInt() and 0xFF
            val rlen = resp[i].toInt() and 0xFF
            if (qlen and 0xC0 == 0xC0 || rlen and 0xC0 == 0xC0) return false
            if (qlen != rlen) return false
            if (qlen == 0) {
                p++
                i++
                break
            }
            if (p + 1 + qlen > query.size || i + 1 + rlen > resp.size) return false
            for (k in 0 until qlen) {
                if (lowerAscii(query[p + 1 + k]) != lowerAscii(resp[i + 1 + k])) return false
            }
            p += 1 + qlen
            i += 1 + rlen
            if (++labels > 128) return false
        }

        if (p + 4 > query.size || i + 4 > resp.size) return false
        for (k in 0 until 4) if (query[p + k] != resp[i + k]) return false
        return true
    }

    private fun lowerAscii(b: Byte): Int {
        val v = b.toInt() and 0xFF
        return if (v in 65..90) v + 32 else v
    }

    private fun u16(d: ByteArray, p: Int): Int =
        ((d[p].toInt() and 0xFF) shl 8) or (d[p + 1].toInt() and 0xFF)

    private fun findOpt(data: ByteArray, offset: Int, questionEnd: Int, end: Int): Int {
        if (end - offset < 12) return -1
        val ar = u16(data, offset + 10)
        if (ar <= 0) return -1
        var pos = questionEnd
        var skip = u16(data, offset + 6) + u16(data, offset + 8)
        while (skip-- > 0) {
            pos = readRr(data, pos, end)?.second ?: return -1
        }
        var left = ar
        while (left-- > 0) {
            val rr = readRr(data, pos, end) ?: return -1
            if (u16(data, rr.first) == 41) return rr.first
            pos = rr.second
        }
        return -1
    }

    private fun readRr(data: ByteArray, pos: Int, end: Int): Pair<Int, Int>? {
        var p = pos
        var guard = 0

        while (p < end) {
            val len = data[p].toInt() and 0xFF
            if (len == 0) {
                p++
                break
            }
            if (len and 0xC0 == 0xC0) {
                p += 2
                break
            }
            if (len > 63) return null
            p += 1 + len
            if (++guard > 128) return null
        }

        if (p + 10 > end) return null
        val next = p + 10 + u16(data, p + 8)
        if (next > end) return null
        return p to next
    }

    fun clampEdnsSize(query: ByteArray, questionEnd: Int, max: Int = EDNS_UDP_SIZE): ByteArray? {
        val p = findOpt(query, 0, questionEnd, query.size)
        if (p < 0) return null
        if (u16(query, p + 2) <= max) return null
        val out = query.copyOf()
        out[p + 2] = (max shr 8).toByte()
        out[p + 3] = max.toByte()
        return out
    }

    const val MAX_UDP_DNS = 1472

    /** 对畸形/无法解析的 TCP 查询回 FORMERR，避免客户端和连接一起挂住。 */
    fun buildFormError(query: ByteArray, queryOffset: Int = 0): ByteArray {
        val out = ByteArray(12)
        if (query.size >= queryOffset + 2) {
            out[0] = query[queryOffset]
            out[1] = query[queryOffset + 1]
        }
        val rd = if (query.size >= queryOffset + 3) query[queryOffset + 2].toInt() and 0x01 else 0
        out[2] = (0x80 or rd).toByte()
        out[3] = 0x81.toByte()
        return out
    }

    fun buildTruncated(query: ByteArray, queryOffset: Int, questionEnd: Int, hasOpt: Boolean): ByteArray {
        val questionLen = questionEnd - queryOffset
        val optLen = if (hasOpt) OPT_LEN else 0
        val out = ByteArray(questionLen + optLen)
        out[0] = query[queryOffset]
        out[1] = query[queryOffset + 1]

        out[2] = (0x82 or (query[queryOffset + 2].toInt() and 0x01)).toByte()
        out[3] = 0x80.toByte()
        out[4] = 0
        out[5] = 1
        out[6] = 0
        out[7] = 0
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = if (optLen > 0) 1 else 0
        System.arraycopy(query, queryOffset + 12, out, 12, questionLen - 12)
        if (optLen > 0) putOpt(out, questionLen)
        return out
    }

    private fun putOpt(out: ByteArray, at: Int): Int {
        var p = at
        out[p++] = 0
        out[p++] = 0
        out[p++] = 41
        out[p++] = (EDNS_UDP_SIZE shr 8).toByte()
        out[p++] = EDNS_UDP_SIZE.toByte()
        out[p++] = 0
        out[p++] = 0
        out[p++] = 0
        out[p++] = 0
        out[p++] = 0
        out[p++] = 0
        return p
    }

    fun buildResponse(
        query: ByteArray,
        queryOffset: Int,
        questionEnd: Int,
        rcode: Int,
        zeroAddress: Boolean
    ): ByteArray {
        val questionLen = questionEnd - queryOffset
        val answerLen = if (zeroAddress && rcode == 0) 16 else 0

        val out = ByteArray(questionLen + answerLen)

        out[0] = query[queryOffset]
        out[1] = query[queryOffset + 1]

        out[2] = (0x80 or (query[queryOffset + 2].toInt() and 0x01)).toByte()
        out[3] = (0x80 or (rcode and 0x0F)).toByte()

        out[4] = 0
        out[5] = 1

        out[6] = 0
        out[7] = if (answerLen > 0) 1 else 0

        System.arraycopy(query, queryOffset + 12, out, 12, questionLen - 12)
        if (answerLen > 0) {
            var p = questionLen
            out[p++] = 0xC0.toByte()
            out[p++] = 0x0C.toByte()
            out[p++] = 0
            out[p++] = 1
            out[p++] = 0
            out[p++] = 1
            out[p++] = 0
            out[p++] = 0
            out[p++] = 0
            out[p++] = 60
            out[p++] = 0
            out[p++] = 4

            out[p++] = 0
            out[p++] = 0
            out[p++] = 0
            out[p] = 0
        }
        return out
    }

    private const val SOA_LEN = 34

    private const val OPT_LEN = 11

    private const val NEG_TTL = 60

    private const val NEG_TTL_NXDOMAIN = 15

    fun buildBlocked(
        query: ByteArray,
        queryOffset: Int,
        questionEnd: Int,
        mode: BlockMode,
        hasOpt: Boolean,
        qtype: Int = 1
    ): ByteArray {
        val questionLen = questionEnd - queryOffset

        val zeroAddr = mode == BlockMode.ZERO && (qtype == 1 || qtype == 28)
        val aaaa = qtype == 28
        val answerLen = if (zeroAddr) (if (aaaa) 28 else 16) else 0

        val authLen = if (mode == BlockMode.ZERO && zeroAddr) 0 else SOA_LEN
        val negTtl = if (mode == BlockMode.NXDOMAIN) NEG_TTL_NXDOMAIN else NEG_TTL
        val optLen = if (hasOpt) OPT_LEN else 0
        val out = ByteArray(questionLen + answerLen + authLen + optLen)

        out[0] = query[queryOffset]
        out[1] = query[queryOffset + 1]

        out[2] = (0x80 or (query[queryOffset + 2].toInt() and 0x01)).toByte()
        out[3] = (0x80 or (if (mode == BlockMode.NXDOMAIN) 3 else 0)).toByte()
        out[4] = 0
        out[5] = 1
        out[6] = 0
        out[7] = if (answerLen > 0) 1 else 0
        out[8] = 0
        out[9] = if (authLen > 0) 1 else 0
        out[10] = 0
        out[11] = if (optLen > 0) 1 else 0
        System.arraycopy(query, queryOffset + 12, out, 12, questionLen - 12)

        // 输出报文里题名固定从偏移 12 开始，压缩指针恒为 0xC00C，与输入 queryOffset 无关。
        var p = questionLen

        if (answerLen > 0) {
            out[p++] = 0xC0.toByte()
            out[p++] = 0x0C
            out[p++] = 0
            out[p++] = if (aaaa) 28 else 1
            out[p++] = 0
            out[p++] = 1
            out[p++] = 0
            out[p++] = 0
            out[p++] = 0
            out[p++] = 60
            out[p++] = 0
            out[p++] = if (aaaa) 16 else 4

            p += if (aaaa) 16 else 4
        }

        if (authLen > 0) {
            out[p++] = 0xC0.toByte()
            out[p++] = 0x0C
            out[p++] = 0
            out[p++] = 6
            out[p++] = 0
            out[p++] = 1
            out[p++] = 0
            out[p++] = 0
            out[p++] = 0
            out[p++] = negTtl.toByte()
            out[p++] = 0
            out[p++] = 22
            out[p++] = 0
            out[p++] = 0
            p = putInt(out, p, 1)
            p = putInt(out, p, negTtl)
            p = putInt(out, p, negTtl)
            p = putInt(out, p, negTtl)
            p = putInt(out, p, negTtl)
        }

        if (optLen > 0) putOpt(out, p)
        return out
    }

    private fun putInt(d: ByteArray, p: Int, v: Int): Int {
        d[p] = (v shr 24).toByte()
        d[p + 1] = (v shr 16).toByte()
        d[p + 2] = (v shr 8).toByte()
        d[p + 3] = v.toByte()
        return p + 4
    }

    fun minTtl(response: ByteArray): Int {

        if (response.size < 12) return 300
        val an = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        if (an <= 0) return 300
        var pos = 12
        val qd = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        repeat(qd) {
            pos = skipName(response, pos)
            pos += 4
        }
        var ttl = Int.MAX_VALUE

        for (i in 0 until an) {
            if (pos + 10 > response.size) break
            pos = skipName(response, pos)
            if (pos + 10 > response.size) break
            val t = ((response[pos + 4].toInt() and 0xFF) shl 24) or
                ((response[pos + 5].toInt() and 0xFF) shl 16) or
                ((response[pos + 6].toInt() and 0xFF) shl 8) or
                (response[pos + 7].toInt() and 0xFF)

            if (t in 0 until ttl) ttl = t
            val rdlen = ((response[pos + 8].toInt() and 0xFF) shl 8) or (response[pos + 9].toInt() and 0xFF)
            pos += 10 + rdlen
        }
        return if (ttl == Int.MAX_VALUE) 300 else ttl
    }

    fun soaNegativeTtl(resp: ByteArray): Int {
        if (resp.size < 12) return -1
        if (u16(resp, 2) and 0x0200 != 0) return -1
        val qd = u16(resp, 4)
        val an = u16(resp, 6)
        val ns = u16(resp, 8)
        if (ns <= 0) return -1
        var pos = 12
        var left = qd
        while (left-- > 0) {
            pos = skipName(resp, pos) + 4
            if (pos > resp.size) return -1
        }
        left = an
        while (left-- > 0) {
            val rr = readRr(resp, pos, resp.size) ?: return -1
            pos = rr.second
        }
        left = ns
        while (left-- > 0) {
            val rr = readRr(resp, pos, resp.size) ?: return -1
            val t = rr.first
            if (u16(resp, t) == 6) {

                val ttl = ((resp[t + 4].toLong() and 0xFF) shl 24) or
                    ((resp[t + 5].toLong() and 0xFF) shl 16) or
                    ((resp[t + 6].toLong() and 0xFF) shl 8) or
                    (resp[t + 7].toLong() and 0xFF)
                val rdLen = u16(resp, t + 8)
                val rdata = t + 10
                if (rdLen < 22 || rdata + rdLen > resp.size) return -1
                val m = rdata + rdLen - 4
                val minimum = ((resp[m].toLong() and 0xFF) shl 24) or
                    ((resp[m + 1].toLong() and 0xFF) shl 16) or
                    ((resp[m + 2].toLong() and 0xFF) shl 8) or
                    (resp[m + 3].toLong() and 0xFF)
                val v = minOf(ttl, minimum)
                return if (v > 3600L) 3600 else v.toInt()
            }
            pos = rr.second
        }
        return -1
    }

    fun chainTargets(resp: ByteArray, max: Int = MAX_CHAIN_TARGETS): List<String> {
        if (resp.size < 12) return emptyList()
        val an = u16(resp, 6)
        if (an <= 0) return emptyList()
        var pos = 12

        var qd = u16(resp, 4)
        while (qd-- > 0) {
            pos = skipName(resp, pos)
            pos += 4
            if (pos > resp.size) return emptyList()
        }
        var out: ArrayList<String>? = null
        val seen = HashSet<String>(4)
        var left = an
        while (left-- > 0 && (out == null || out.size < max)) {
            pos = skipName(resp, pos)
            if (pos < 0 || pos + 10 > resp.size) break
            val type = u16(resp, pos)
            val rdlen = u16(resp, pos + 8)
            val rdata = pos + 10
            if (rdata + rdlen > resp.size) break
            val nameStart = when (type) {
                TYPE_CNAME, TYPE_DNAME -> rdata

                TYPE_SVCB, TYPE_HTTPS -> if (rdlen > 3) rdata + 2 else -1
                else -> -1
            }
            if (nameStart > 0) {
                val parsed = readName(resp, nameStart, rdata + rdlen)
                if (parsed != null) {
                    val name = parsed.first

                    if (name.isNotEmpty() && seen.add(name)) {
                        if (out == null) out = ArrayList(4)
                        out.add(name)
                    }
                }
            }
            pos = rdata + rdlen
        }
        return out ?: emptyList()
    }

    private fun readName(data: ByteArray, start: Int, end: Int): Pair<String, Int>? {
        val sb = StringBuilder(48)
        var pos = start
        var after = -1

        var budget = 128
        while (pos in 0 until end && pos < data.size) {
            if (budget-- <= 0) return null
            val len = data[pos].toInt() and 0xFF
            if (len == 0) {
                if (after < 0) after = pos + 1
                break
            }
            if (len and 0xC0 == 0xC0) {
                if (pos + 1 >= end) return null
                val ptr = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (after < 0) after = pos + 2

                if (ptr >= pos || ptr >= data.size) return null
                pos = ptr
                continue
            }
            if (len > 63 || pos + 1 + len > end) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (k in 0 until len) {
                val b = data[pos + 1 + k].toInt() and 0xFF
                if (b == 0) return null
                sb.append(if (b in 65..90) (b + 32).toChar() else b.toChar())
            }
            pos += 1 + len
        }
        if (after < 0) return null
        return sb.toString() to after
    }

    fun clampAnswerTtl(resp: ByteArray, maxTtl: Long): ByteArray {
        if (maxTtl >= Int.MAX_VALUE) return resp
        if (resp.size < 12) return resp
        val an = u16(resp, 6)
        val ns = u16(resp, 8)

        if (an == 0 && ns == 0) return resp
        var pos = 12
        var qd = u16(resp, 4)
        while (qd-- > 0) {
            pos = skipName(resp, pos)
            pos += 4
            if (pos > resp.size) return resp
        }
        var left = an + ns
        while (left-- > 0) {
            pos = skipName(resp, pos)
            if (pos < 0 || pos + 10 > resp.size) break

            val ttl = ((resp[pos + 4].toLong() and 0xFF) shl 24) or
                ((resp[pos + 5].toLong() and 0xFF) shl 16) or
                ((resp[pos + 6].toLong() and 0xFF) shl 8) or
                (resp[pos + 7].toLong() and 0xFF)
            if (ttl > maxTtl) {
                val v = maxTtl.coerceAtLeast(0).toInt()
                resp[pos + 4] = (v shr 24).toByte()
                resp[pos + 5] = (v shr 16).toByte()
                resp[pos + 6] = (v shr 8).toByte()
                resp[pos + 7] = v.toByte()
            }
            val rdlen = u16(resp, pos + 8)
            pos += 10 + rdlen
        }
        return resp
    }

    fun isUpstreamFailure(resp: ByteArray): Boolean {
        if (resp.size < 12) return false
        if (resp[2].toInt() and 0x80 == 0) return false
        return when (resp[3].toInt() and 0x0F) {
            2, 4, 5 -> true
            else -> false
        }
    }

    private const val MAX_CHAIN_TARGETS = 8

    private const val TYPE_CNAME = 5
    private const val TYPE_DNAME = 39
    private const val TYPE_SVCB = 64
    private const val TYPE_HTTPS = 65

    private fun skipName(data: ByteArray, start: Int): Int {
        var pos = start
        while (pos < data.size) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if (len and 0xC0 == 0xC0) return pos + 2
            pos += 1 + len
        }
        return pos
    }

    fun wrapUdp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val total = 20 + udpLen
        val p = ByteArray(total)
        p[0] = 0x45
        p[1] = 0
        p[2] = (total shr 8).toByte()
        p[3] = total.toByte()
        p[4] = 0
        p[5] = 0
        p[6] = 0x40
        p[7] = 0
        p[8] = 64
        p[9] = 17
        p[10] = 0
        p[11] = 0
        System.arraycopy(srcIp, 0, p, 12, 4)
        System.arraycopy(dstIp, 0, p, 16, 4)

        var sum = 0
        var i = 0
        while (i < 20) {
            sum += ((p[i].toInt() and 0xFF) shl 8) or (p[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val ck = sum.inv() and 0xFFFF
        p[10] = (ck shr 8).toByte()
        p[11] = ck.toByte()

        p[20] = (srcPort shr 8).toByte()
        p[21] = srcPort.toByte()
        p[22] = (dstPort shr 8).toByte()
        p[23] = dstPort.toByte()
        p[24] = (udpLen shr 8).toByte()
        p[25] = udpLen.toByte()
        p[26] = 0
        p[27] = 0
        System.arraycopy(payload, 0, p, 28, payload.size)
        return p
    }

    fun ipToBytes(ip: InetAddress): ByteArray = ip.address

    fun udpSrcKey(pkt: ByteArray, len: Int): Long {
        if (len < 20) return -1L
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return -1L
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 4) return -1L
        if ((pkt[9].toInt() and 0xFF) != 17) return -1L
        val frag = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
        if (frag and 0x1FFF != 0) return -1L
        var key = 0L
        for (i in 12..15) key = (key shl 8) or (pkt[i].toLong() and 0xFF)
        key = key shl 16
        key = key or (((pkt[ihl].toLong() and 0xFF) shl 8) or (pkt[ihl + 1].toLong() and 0xFF))
        return key
    }

    fun udpDstPort(pkt: ByteArray, len: Int): Int {
        if (len < 20) return -1
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return -1
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 4) return -1
        if ((pkt[9].toInt() and 0xFF) != 17) return -1

        val frag = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
        if (frag and 0x1FFF != 0) return -1
        return ((pkt[ihl + 2].toInt() and 0xFF) shl 8) or (pkt[ihl + 3].toInt() and 0xFF)
    }

    fun wrapIcmpPortUnreachable(pkt: ByteArray, len: Int): ByteArray? {
        if (len < 20) return null
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return null
        if ((pkt[9].toInt() and 0xFF) != 17) return null
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8) return null
        val quote = ihl + 8
        val total = 20 + 8 + quote
        val p = ByteArray(total)
        p[0] = 0x45
        p[2] = (total shr 8).toByte()
        p[3] = total.toByte()
        p[8] = 64
        p[9] = 1

        System.arraycopy(pkt, 16, p, 12, 4)
        System.arraycopy(pkt, 12, p, 16, 4)
        val ipck = checksum(p, 0, 20, 0)
        p[10] = (ipck shr 8).toByte()
        p[11] = ipck.toByte()

        p[20] = 3
        p[21] = 3

        System.arraycopy(pkt, 0, p, 28, quote)
        val tck = checksum(p, 20, total, 0)
        p[22] = (tck shr 8).toByte()
        p[23] = tck.toByte()
        return p
    }

    fun icmpSrcKey(pkt: ByteArray, len: Int): Long {
        if (len < 20) return -1L
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return -1L
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8) return -1L
        if ((pkt[9].toInt() and 0xFF) != 1) return -1L

        val frag = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
        if (frag and 0x3FFF != 0) return -1L
        if ((pkt[ihl].toInt() and 0xFF) != 8) return -1L
        if ((pkt[ihl + 1].toInt() and 0xFF) != 0) return -1L
        var key = 0L
        for (i in 12..15) key = (key shl 8) or (pkt[i].toLong() and 0xFF)
        key = key shl 16
        return key or (((pkt[ihl + 4].toLong() and 0xFF) shl 8) or (pkt[ihl + 5].toLong() and 0xFF))
    }

    fun wrapIcmpEchoReply(pkt: ByteArray, len: Int): ByteArray? {
        if (len < 20) return null
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return null
        if ((pkt[9].toInt() and 0xFF) != 1) return null
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20) return null

        val frag = ((pkt[6].toInt() and 0xFF) shl 8) or (pkt[7].toInt() and 0xFF)
        if (frag and 0x3FFF != 0) return null

        val ipTotal = ((pkt[2].toInt() and 0xFF) shl 8) or (pkt[3].toInt() and 0xFF)
        val end = if (ipTotal in (ihl + 8)..len) ipTotal else len
        if (end < ihl + 8) return null

        if ((pkt[ihl].toInt() and 0xFF) != 8) return null
        if ((pkt[ihl + 1].toInt() and 0xFF) != 0) return null
        val payload = end - ihl - 8
        val total = 20 + 8 + payload
        val p = ByteArray(total)
        p[0] = 0x45
        p[2] = (total shr 8).toByte()
        p[3] = total.toByte()
        p[8] = 64
        p[9] = 1

        System.arraycopy(pkt, 16, p, 12, 4)
        System.arraycopy(pkt, 12, p, 16, 4)
        val ipck = checksum(p, 0, 20, 0)
        p[10] = (ipck shr 8).toByte()
        p[11] = ipck.toByte()

        System.arraycopy(pkt, ihl + 4, p, 24, 4 + payload)
        val tck = checksum(p, 20, total, 0)
        p[22] = (tck shr 8).toByte()
        p[23] = tck.toByte()
        return p
    }

    fun wrapTcpReset(pkt: ByteArray, len: Int): ByteArray? {
        val seg = parseTcp(pkt, len) ?: return null
        if (seg.flags and TCP_RST != 0) return null

        val ack = seg.seq + seg.payload.size +
            (if (seg.flags and TCP_SYN != 0) 1 else 0) +
            (if (seg.flags and TCP_FIN != 0) 1 else 0)
        return wrapTcp(
            TcpSegment(
                srcIp = seg.dstIp,
                dstIp = seg.srcIp,
                srcPort = seg.dstPort,
                dstPort = seg.srcPort,

                seq = if (seg.flags and TCP_ACK != 0) seg.ack else 0,
                ack = ack,
                flags = TCP_RST or TCP_ACK,
                payload = ByteArray(0),
                window = 0
            )
        )
    }

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    data class TcpSegment(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val seq: Int,
        val ack: Int,
        val flags: Int,
        val payload: ByteArray,

        val window: Int = 65535,

        /** 非 0 时在 SYN 段携带 MSS 选项（RFC 879）。 */
        val mss: Int = 0
    )

    fun parseTcp(buf: ByteArray, len: Int): TcpSegment? {
        if (len < 40) return null
        if ((buf[0].toInt() shr 4) and 0x0F != 4) return null
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 20) return null
        if ((buf[9].toInt() and 0xFF) != 6) return null
        var total = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
        if (total > len) total = len
        val thl = ((buf[ihl + 12].toInt() and 0xFF) shr 4) * 4
        if (thl < 20 || ihl + thl > total) return null

        val seq = readInt(buf, ihl + 4)
        val ack = readInt(buf, ihl + 8)
        val flags = buf[ihl + 13].toInt() and 0xFF
        val payloadOff = ihl + thl
        return TcpSegment(
            srcIp = buf.copyOfRange(12, 16),
            dstIp = buf.copyOfRange(16, 20),
            srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF),
            dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF),
            seq = seq,
            ack = ack,
            flags = flags,
            payload = if (payloadOff < total) buf.copyOfRange(payloadOff, total) else ByteArray(0),
            window = u16(buf, ihl + 14)
        )
    }

    private fun readInt(d: ByteArray, p: Int): Int =
        ((d[p].toInt() and 0xFF) shl 24) or ((d[p + 1].toInt() and 0xFF) shl 16) or
            ((d[p + 2].toInt() and 0xFF) shl 8) or (d[p + 3].toInt() and 0xFF)

    private fun writeInt(d: ByteArray, p: Int, v: Int) {
        d[p] = (v shr 24).toByte()
        d[p + 1] = (v shr 16).toByte()
        d[p + 2] = (v shr 8).toByte()
        d[p + 3] = v.toByte()
    }

    fun wrapTcp(seg: TcpSegment): ByteArray {
        val withMss = seg.mss > 0 && (seg.flags and TCP_SYN) != 0
        val tcpHdr = if (withMss) 24 else 20
        val tcpLen = tcpHdr + seg.payload.size
        val total = 20 + tcpLen
        val p = ByteArray(total)
        p[0] = 0x45
        p[2] = (total shr 8).toByte()
        p[3] = total.toByte()
        p[6] = 0x40
        p[8] = 64
        p[9] = 6
        System.arraycopy(seg.srcIp, 0, p, 12, 4)
        System.arraycopy(seg.dstIp, 0, p, 16, 4)
        val ipck = checksum(p, 0, 20, 0)
        p[10] = (ipck shr 8).toByte()
        p[11] = ipck.toByte()

        p[20] = (seg.srcPort shr 8).toByte()
        p[21] = seg.srcPort.toByte()
        p[22] = (seg.dstPort shr 8).toByte()
        p[23] = seg.dstPort.toByte()
        writeInt(p, 24, seg.seq)
        writeInt(p, 28, seg.ack)
        p[32] = ((tcpHdr / 4) shl 4).toByte()
        p[33] = seg.flags.toByte()

        val win = seg.window.coerceIn(0, 65535)
        p[34] = (win shr 8).toByte()
        p[35] = win.toByte()
        if (withMss) {
            val mss = seg.mss.coerceIn(536, 65535)
            p[40] = 2
            p[41] = 4
            p[42] = (mss shr 8).toByte()
            p[43] = mss.toByte()
        }
        System.arraycopy(seg.payload, 0, p, 20 + tcpHdr, seg.payload.size)

        var seed = 6 + tcpLen
        var i = 12
        while (i < 20) {
            seed += ((p[i].toInt() and 0xFF) shl 8) or (p[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (seed shr 16 != 0) seed = (seed and 0xFFFF) + (seed shr 16)
        val tck = checksum(p, 20, total, seed)
        p[36] = (tck shr 8).toByte()
        p[37] = tck.toByte()
        return p
    }

    private fun checksum(data: ByteArray, start: Int, end: Int, seed: Int): Int {
        var sum = seed
        var i = start
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    fun adoptId(payload: ByteArray, query: ByteArray, queryOffset: Int, questionEnd: Int = 0): ByteArray {
        val out = payload.copyOf()
        if (out.size >= 2 && query.size > queryOffset + 1) {
            out[0] = query[queryOffset]
            out[1] = query[queryOffset + 1]
        }

        val qLen = questionEnd - queryOffset - 12
        if (qLen > 0 && query.size >= questionEnd && 12 + qLen <= out.size) {
            System.arraycopy(query, queryOffset + 12, out, 12, qLen)
        }
        return out
    }
}
