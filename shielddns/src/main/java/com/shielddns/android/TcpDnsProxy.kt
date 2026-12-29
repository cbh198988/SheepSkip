package com.shielddns.android

import java.util.concurrent.ConcurrentHashMap

class TcpDnsProxy(
    private val deliver: (ByteArray) -> Unit,
    private val log: (String) -> Unit = {}
) {

    companion object {
        private const val STALE_MS = 30_000L

        private const val MAX_MSG = 16 * 1024

        private const val MSS = 1400

        private const val CLEANUP_GAP_MS = 1_000L

        private const val CLEANUP_SIZE_LIMIT = 64
    }

    private class Conn(
        var clientNext: Int,
        var serverSeq: Int,
        var buf: MsgBuf = MsgBuf(),
        var lastActive: Long = System.currentTimeMillis()
    )

    private class MsgBuf {
        private var a = ByteArray(512)
        var size = 0
            private set

        fun append(p: ByteArray) {
            if (size + p.size > a.size) {
                var cap = a.size
                while (cap < size + p.size) cap *= 2
                a = a.copyOf(cap)
            }
            System.arraycopy(p, 0, a, size, p.size)
            size += p.size
        }

        fun u16at(i: Int): Int = ((a[i].toInt() and 0xFF) shl 8) or (a[i + 1].toInt() and 0xFF)

        fun copyRange(from: Int, to: Int): ByteArray = a.copyOfRange(from, to)

        fun drop(n: Int) {
            if (n >= size) {
                size = 0
                return
            }
            System.arraycopy(a, n, a, 0, size - n)
            size -= n
        }

        fun clear() {
            size = 0
        }
    }

    private val conns = ConcurrentHashMap<Long, Conn>()

    var onMessage: ((ByteArray, (ByteArray) -> Unit) -> Unit)? = null

    fun onPacket(buf: ByteArray, len: Int) {
        val seg = DnsPackets.parseTcp(buf, len) ?: return
        if (seg.dstPort != 53) return
        cleanupStale()

        val key = keyOf(seg.srcIp, seg.srcPort)
        val isSyn = seg.flags and DnsPackets.TCP_SYN != 0
        val isAck = seg.flags and DnsPackets.TCP_ACK != 0
        val isFin = seg.flags and DnsPackets.TCP_FIN != 0
        val isRst = seg.flags and DnsPackets.TCP_RST != 0

        if (isSyn && !isAck) {

            conns.remove(key)
            val isn = (System.nanoTime() and 0xFFFFFFFFL).toInt()

            val conn = Conn(clientNext = seg.seq + 1, serverSeq = isn + 1)
            conns[key] = conn
            send(seg, DnsPackets.TCP_SYN or DnsPackets.TCP_ACK, isn, conn.clientNext, ByteArray(0))
            return
        }

        val conn = conns[key]
        if (conn == null) {

            if (isRst || (isAck && !isFin && seg.payload.isEmpty())) return

            send(
                seg,
                DnsPackets.TCP_RST or DnsPackets.TCP_ACK,
                seg.ack,
                seg.seq + seg.payload.size + if (isSyn) 1 else 0,
                ByteArray(0)
            )
            return
        }
        conn.lastActive = System.currentTimeMillis()

        if (isFin) {

            send(
                seg,
                DnsPackets.TCP_FIN or DnsPackets.TCP_ACK,
                conn.serverSeq,
                conn.clientNext + 1,
                ByteArray(0)
            )
            conns.remove(key)
            return
        }

        if (seg.payload.isNotEmpty()) {

            if (seg.seq != conn.clientNext) {
                log("tcp: 丢弃乱序段 seq=${seg.seq} expect=${conn.clientNext}")
                synchronized(conn) {
                    send(seg, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientNext, ByteArray(0))
                }
                return
            }
            conn.clientNext = seg.seq + seg.payload.size
            conn.buf.append(seg.payload)

            synchronized(conn) {
                send(seg, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientNext, ByteArray(0))
            }
            drain(seg, conn, key)
        }
    }

    private fun drain(seg: DnsPackets.TcpSegment, conn: Conn, key: Long) {
        while (conn.buf.size >= 2) {
            val msgLen = conn.buf.u16at(0)
            if (msgLen <= 0 || msgLen > MAX_MSG) {

                log("tcp: 长度前缀异常 $msgLen，断开该连接")
                conn.buf.clear()
                conns.remove(key, conn)
                send(
                    seg,
                    DnsPackets.TCP_RST or DnsPackets.TCP_ACK,
                    conn.serverSeq,
                    conn.clientNext,
                    ByteArray(0)
                )
                return
            }
            if (conn.buf.size < 2 + msgLen) return
            val msg = conn.buf.copyRange(2, 2 + msgLen)
            conn.buf.drop(2 + msgLen)
            dispatch(seg, conn, msg)
        }
    }

    private fun dispatch(seg: DnsPackets.TcpSegment, conn: Conn, msg: ByteArray) {
        val handler = onMessage ?: return
        handler(msg) { resp ->
            if (resp.isEmpty()) return@handler
            val framed = ByteArray(2 + resp.size)
            framed[0] = (resp.size shr 8).toByte()
            framed[1] = resp.size.toByte()
            System.arraycopy(resp, 0, framed, 2, resp.size)

            synchronized(conn) {

                var off = 0
                while (off < framed.size) {
                    val n = minOf(MSS, framed.size - off)
                    val part = if (off == 0 && n == framed.size) framed
                    else framed.copyOfRange(off, off + n)
                    send(
                        seg, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                        conn.serverSeq, conn.clientNext, part
                    )
                    conn.serverSeq += n
                    off += n
                }
            }
        }
    }

    private fun send(
        seg: DnsPackets.TcpSegment,
        flags: Int,
        seq: Int,
        ack: Int,
        payload: ByteArray
    ) {
        val out = DnsPackets.TcpSegment(

            srcIp = seg.dstIp,
            dstIp = seg.srcIp,
            srcPort = 53,
            dstPort = seg.srcPort,
            seq = seq,
            ack = ack,
            flags = flags,
            payload = payload
        )
        deliver(DnsPackets.wrapTcp(out))
    }

    @Volatile
    private var lastCleanupAt = 0L

    private fun cleanupStale() {
        val now = System.currentTimeMillis()

        if (conns.size <= CLEANUP_SIZE_LIMIT && now - lastCleanupAt < CLEANUP_GAP_MS) return
        lastCleanupAt = now
        conns.entries.removeIf { now - it.value.lastActive > STALE_MS }
    }

    private fun keyOf(ip: ByteArray, port: Int): Long =
        ((ip[0].toLong() and 0xFF) shl 40) or
            ((ip[1].toLong() and 0xFF) shl 32) or
            ((ip[2].toLong() and 0xFF) shl 24) or
            ((ip[3].toLong() and 0xFF) shl 16) or
            (port.toLong() and 0xFFFF)

    fun clear() = conns.clear()
}
