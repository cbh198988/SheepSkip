package com.shielddns.android

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

class TcpDnsProxy(
    private val deliver: (ByteArray) -> Unit,
    private val log: (String) -> Unit = {}
) {

    companion object {
        private const val STALE_MS = 30_000L

        private const val MAX_MSG = 16 * 1024

        private const val MSS = 1460

        private const val CLEANUP_GAP_MS = 1_000L

        private const val CLEANUP_SIZE_LIMIT = 64
    }

    private class Conn(
        var clientNext: Int,
        var serverSeq: Int,
        var buf: MsgBuf = MsgBuf(),
        var lastActive: Long = System.currentTimeMillis()
    ) {
        var pending = 0

        var clientFin = false

        var serverFin = false

        var closed = false

        /** 最近一条已完成的查询（带 2 字节长度前缀），用于响应丢失后的重传回放。 */
        var lastReqFrame: ByteArray? = null

        var lastRespFrame: ByteArray? = null

        var lastRespSeq = 0
    }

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

            conns.remove(key)?.closed = true
            val isn = (System.nanoTime() and 0xFFFFFFFFL).toInt()

            val conn = Conn(clientNext = seg.seq + 1, serverSeq = isn + 1)
            conns[key] = conn
            send(
                seg, DnsPackets.TCP_SYN or DnsPackets.TCP_ACK,
                isn, conn.clientNext, ByteArray(0), mss = MSS
            )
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

        if (isRst) {
            conn.closed = true
            conns.remove(key, conn)
            return
        }

        if (seg.payload.isNotEmpty()) {
            if (seg.seq != conn.clientNext) {
                val replay = synchronized(conn) {
                    val req = conn.lastReqFrame
                    val resp = conn.lastRespFrame
                    if (seg.seq < conn.clientNext && req != null && resp != null &&
                        req.contentEquals(seg.payload)
                    ) resp else null
                }
                if (replay != null) {
                    log("tcp: 回放最近应答 seq=${seg.seq}")
                    synchronized(conn) {
                        if (!conn.closed) {
                            sendFramed(seg, conn, replay, conn.lastRespSeq, advance = false)
                        }
                    }
                    return
                }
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

            // 带数据的 FIN：先消费完 payload 并派发查询，再按半关闭处理 FIN。
            if (isFin && conns[key] === conn) {
                handleFin(seg, conn, key, seg.seq + seg.payload.size)
            }
            return
        }

        if (isFin) {
            val finSeq = seg.seq
            if (finSeq == conn.clientNext) {
                handleFin(seg, conn, key, finSeq)
            } else {
                synchronized(conn) {
                    send(seg, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientNext, ByteArray(0))
                }
            }
            return
        }
    }

    private fun handleFin(
        seg: DnsPackets.TcpSegment,
        conn: Conn,
        key: Long,
        finSeq: Int
    ) {
        synchronized(conn) {
            if (conn.closed) return
            if (conn.clientFin) {
                send(seg, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientNext, ByteArray(0))
                return
            }
            conn.clientFin = true
            conn.clientNext = finSeq + 1
            send(seg, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientNext, ByteArray(0))
            if (conn.pending == 0) sendFinLocked(seg, conn, key)
        }
    }

    private fun sendFinLocked(seg: DnsPackets.TcpSegment, conn: Conn, key: Long) {
        if (conn.serverFin || conn.closed) return
        conn.serverFin = true
        conn.closed = true
        send(
            seg, DnsPackets.TCP_FIN or DnsPackets.TCP_ACK,
            conn.serverSeq, conn.clientNext, ByteArray(0)
        )
        conn.serverSeq += 1
        conns.remove(key, conn)
    }

    private fun drain(seg: DnsPackets.TcpSegment, conn: Conn, key: Long) {
        while (true) {
            val msg: ByteArray
            synchronized(conn) {
                if (conn.closed || conn.buf.size < 2) return
                val msgLen = conn.buf.u16at(0)
                if (msgLen <= 0 || msgLen > MAX_MSG) {

                    log("tcp: 长度前缀异常 $msgLen，断开该连接")
                    conn.buf.clear()
                    conn.closed = true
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
                msg = conn.buf.copyRange(2, 2 + msgLen)
                conn.buf.drop(2 + msgLen)
                conn.pending++
            }
            dispatch(seg, conn, key, msg)
        }
    }

    private fun dispatch(
        seg: DnsPackets.TcpSegment,
        conn: Conn,
        key: Long,
        msg: ByteArray
    ) {
        val handler = onMessage
        if (handler == null) {
            completeQuery(seg, conn, key, msg, ByteArray(0))
            return
        }
        val done = AtomicBoolean(false)
        val cb: (ByteArray) -> Unit = { resp ->
            if (done.compareAndSet(false, true)) {
                completeQuery(seg, conn, key, msg, resp)
            }
        }
        try {
            handler(msg, cb)
        } catch (_: Throwable) {
            if (done.compareAndSet(false, true)) {
                completeQuery(seg, conn, key, msg, ByteArray(0))
            }
        }
    }

    private fun completeQuery(
        seg: DnsPackets.TcpSegment,
        conn: Conn,
        key: Long,
        msg: ByteArray,
        resp: ByteArray
    ) {
        synchronized(conn) {
            if (!conn.closed) {
                if (resp.isNotEmpty()) {
                    val framed = ByteArray(2 + resp.size)
                    framed[0] = (resp.size shr 8).toByte()
                    framed[1] = resp.size.toByte()
                    System.arraycopy(resp, 0, framed, 2, resp.size)

                    val req = ByteArray(2 + msg.size)
                    req[0] = (msg.size shr 8).toByte()
                    req[1] = msg.size.toByte()
                    System.arraycopy(msg, 0, req, 2, msg.size)
                    conn.lastReqFrame = req
                    conn.lastRespFrame = framed
                    conn.lastRespSeq = conn.serverSeq

                    sendFramed(seg, conn, framed, conn.serverSeq, advance = true)
                }
                if (conn.pending > 0) conn.pending--
                if (conn.clientFin && conn.pending == 0) sendFinLocked(seg, conn, key)
            }
        }
    }

    private fun sendFramed(
        seg: DnsPackets.TcpSegment,
        conn: Conn,
        framed: ByteArray,
        startSeq: Int,
        advance: Boolean
    ) {
        var seq = startSeq
        var off = 0
        while (off < framed.size) {
            val n = minOf(MSS, framed.size - off)
            val part = if (off == 0 && n == framed.size) framed
            else framed.copyOfRange(off, off + n)
            send(
                seg, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                seq, conn.clientNext, part
            )
            seq += n
            off += n
        }
        if (advance) conn.serverSeq = seq
    }

    private fun send(
        seg: DnsPackets.TcpSegment,
        flags: Int,
        seq: Int,
        ack: Int,
        payload: ByteArray,
        mss: Int = 0
    ) {
        val out = DnsPackets.TcpSegment(

            srcIp = seg.dstIp,
            dstIp = seg.srcIp,
            srcPort = 53,
            dstPort = seg.srcPort,
            seq = seq,
            ack = ack,
            flags = flags,
            payload = payload,
            mss = mss
        )
        deliver(DnsPackets.wrapTcp(out))
    }

    @Volatile
    private var lastCleanupAt = 0L

    private fun cleanupStale() {
        val now = System.currentTimeMillis()

        if (conns.size <= CLEANUP_SIZE_LIMIT && now - lastCleanupAt < CLEANUP_GAP_MS) return
        lastCleanupAt = now
        val it = conns.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (now - e.value.lastActive > STALE_MS) {
                e.value.closed = true
                it.remove()
            }
        }
    }

    private fun keyOf(ip: ByteArray, port: Int): Long =
        ((ip[0].toLong() and 0xFF) shl 40) or
            ((ip[1].toLong() and 0xFF) shl 32) or
            ((ip[2].toLong() and 0xFF) shl 24) or
            ((ip[3].toLong() and 0xFF) shl 16) or
            (port.toLong() and 0xFFFF)

    fun clear() {
        conns.values.forEach { it.closed = true }
        conns.clear()
    }
}
