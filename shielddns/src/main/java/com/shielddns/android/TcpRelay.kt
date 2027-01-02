package com.shielddns.android

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class TcpRelay(
    private val protect: (Socket) -> Boolean,
    private val deliver: (ByteArray) -> Unit,
) {

    companion object {

        private const val STALE_MS = 300_000L
        private const val MAX_CONN = 300
        private const val MAX_PENDING = 8
        private const val READ_CHUNK = 1400
        private const val MSS = 1460

        private const val WINDOW_WAIT_MS = 5_000L
    }

    private class Conn(
        val clientIp: ByteArray,
        val clientPort: Int,
        val targetIp: ByteArray,
        val targetPort: Int,
        var clientNext: Int,
        var serverSeq: Int,
    ) {
        var socket: Socket? = null

        val pending = ArrayDeque<ByteArray>()

        val outQ = ArrayDeque<ByteArray>()
        var draining = false

        var sniDone = false

        var sniCollector: SniParser.Collector? = null

        var ready = false

        var clientAcked: Int = clientNext

        var serverAcked: Int = serverSeq

        var clientWindow: Int = 65535

        var zeroWinSent = false

        var clientFin = false

        var outShutdown = false

        val lock = java.lang.Object()

        @Volatile
        var closed = false

        @Volatile
        var lastActive = System.currentTimeMillis()
    }

    private val conns = ConcurrentHashMap<Long, Conn>()
    private var lastCleanup = 0L

    private val writePool = Executors.newFixedThreadPool(4) { r ->
        Thread(r, "relay-write").apply { isDaemon = true }
    }

    var onSni: ((host: String, ech: Boolean) -> Unit)? = null

    var onConnect: ((Boolean) -> Unit)? = null

    var onRelayError: ((target: String, reason: String) -> Unit)? = null

    /** 返回 true 时阻断连接；overflow 表示 ClientHello 超过收集上限，ech 表示外层 SNI 是假名。 */
    var blockPolicy: ((host: String, ech: Boolean, overflow: Boolean) -> Boolean)? = null

    var onBlock: ((String) -> Unit)? = null

    var log: (String) -> Unit = {}

    fun onPacket(buf: ByteArray, len: Int) {
        val seg = DnsPackets.parseTcp(buf, len) ?: return

        val nowMs = System.currentTimeMillis()
        if (nowMs - lastCleanup > 10_000L) {
            lastCleanup = nowMs
            cleanup()
        }

        val key = keyOf(seg.srcIp, seg.srcPort)
        val isSyn = seg.flags and DnsPackets.TCP_SYN != 0
        val isAck = seg.flags and DnsPackets.TCP_ACK != 0
        val isFin = seg.flags and DnsPackets.TCP_FIN != 0
        val isRst = seg.flags and DnsPackets.TCP_RST != 0

        if (isSyn && !isAck) {
            if (conns.size >= MAX_CONN) {
                cleanup()

                if (conns.size >= MAX_CONN) {
                    conns.entries.minByOrNull { it.value.lastActive }?.let {
                        reap(it.value, it.key, "conn-limit")
                    }
                }
            }

            conns.remove(key)?.let { old ->
                old.closed = true
                synchronized(old.lock) { old.lock.notifyAll() }
                runCatching { old.socket?.close() }
            }
            val isn = (System.nanoTime() and 0x7FFFFFFF).toInt()
            val conn = Conn(seg.srcIp, seg.srcPort, seg.dstIp, seg.dstPort, seg.seq + 1, isn + 1)
            conns[key] = conn

            reply(
                conn, DnsPackets.TCP_SYN or DnsPackets.TCP_ACK, isn, conn.clientNext,
                ByteArray(0), MAX_PENDING * READ_CHUNK, MSS
            )
            openSocket(conn, key)
            return
        }

        val conn = conns[key]
        if (conn == null) {

            if (isRst || (isAck && !isFin && seg.payload.isEmpty())) return

            val rst = DnsPackets.TcpSegment(
                srcIp = seg.dstIp, dstIp = seg.srcIp,
                srcPort = seg.dstPort, dstPort = seg.srcPort,
                seq = seg.ack, ack = seg.seq + seg.payload.size + if (isSyn) 1 else 0,
                flags = DnsPackets.TCP_RST or DnsPackets.TCP_ACK,
                payload = ByteArray(0)
            )
            deliver(DnsPackets.wrapTcp(rst))
            return
        }
        conn.lastActive = nowMs
        noteAck(conn, seg, isAck)

        if (isRst) {
            close(conn, key)
            return
        }

        val payload = seg.payload
        if (payload.isNotEmpty()) {
            if (seg.seq != conn.clientNext) {
                reply(conn, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked, ByteArray(0), ackWindow(conn))
                return
            }

            if (conn.targetPort == 443 && !conn.sniDone) {

                val c = conn.sniCollector ?: SniParser.Collector().also { conn.sniCollector = it }
                val r = c.feed(payload)
                if (r != null) {
                    conn.sniDone = true
                    conn.sniCollector = null
                    if (r.sni.isNotEmpty() || r.ech) {
                        val label = r.sni.ifEmpty { "(ech)" }
                        onSni?.invoke(label, r.ech)
                        if (blockPolicy?.invoke(r.sni, r.ech, false) == true) {
                            onBlock?.invoke(label)
                            blockConnection(conn, key)
                            return
                        }
                    }
                } else if (c.size >= 6 && !c.looksLikeTls()) {
                    conn.sniDone = true
                    conn.sniCollector = null
                } else if (c.overflowed) {
                    // 超长/填充 ClientHello 不允许静默放行，SNI 拦截开启时按不明证书直接阻断。
                    conn.sniDone = true
                    conn.sniCollector = null
                    if (blockPolicy?.invoke("", false, true) == true) {
                        onBlock?.invoke("(oversize ClientHello)")
                        blockConnection(conn, key)
                        return
                    }
                }
            }

            var accepted = false
            var schedule = false
            var winNow = 0
            synchronized(conn.lock) {
                val s = conn.socket
                if (conn.ready && s != null) {
                    if (conn.outQ.size < MAX_PENDING) {
                        conn.outQ.addLast(payload)
                        accepted = true
                        if (!conn.draining) {
                            conn.draining = true
                            schedule = true
                        }
                    }
                } else if (conn.pending.size < MAX_PENDING) {

                    conn.pending.addLast(payload)
                    accepted = true
                }
                if (accepted) {

                    conn.clientNext = seg.seq + payload.size
                    conn.clientAcked = conn.clientNext
                    if (isFin) {
                        // FIN 占一个序号，等数据真正写入目标并 shutdownOutput 后再走半关闭。
                        conn.clientNext += 1
                        conn.clientAcked = conn.clientNext
                        conn.clientFin = true
                        if (conn.ready && s != null && !conn.draining) {
                            conn.draining = true
                            schedule = true
                        }
                    }
                }
                winNow = ackWindowLocked(conn)
                if (winNow == 0) conn.zeroWinSent = true
            }

            if (!accepted) {
                reply(conn, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked, ByteArray(0), winNow)
                return
            }

            reply(conn, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked, ByteArray(0), winNow)
            if (schedule) writePool.execute { drainLoop(conn, key) }
            return
        }

        if (isFin) {
            var schedule = false
            synchronized(conn.lock) {
                if (!conn.clientFin && seg.seq == conn.clientNext) {
                    conn.clientNext += 1
                    conn.clientAcked = conn.clientNext
                    conn.clientFin = true
                    if (conn.ready && conn.socket != null && !conn.draining) {
                        conn.draining = true
                        schedule = true
                    }
                }
            }
            reply(conn, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked, ByteArray(0), ackWindow(conn))
            if (schedule) writePool.execute { drainLoop(conn, key) }
            return
        }

    }

    private fun noteAck(conn: Conn, seg: DnsPackets.TcpSegment, isAck: Boolean) {
        if (!isAck) return
        synchronized(conn.lock) {
            val d = seg.ack - conn.serverAcked

            if (d > 0 && seg.ack - conn.serverSeq <= 0) conn.serverAcked = seg.ack
            conn.clientWindow = seg.window
            conn.lock.notifyAll()
        }
    }

    private fun openSocket(conn: Conn, key: Long) {
        Thread({
            val s = Socket()
            val target = "${ip4(conn.targetIp)}:${conn.targetPort}"

            val protected = try {
                protect(s)
            } catch (e: Exception) {
                false
            }
            if (!protected) {
                onRelayError?.invoke(target, "protect=false")
                onConnect?.invoke(false)
                conn.closed = true
                synchronized(conn.lock) { conn.lock.notifyAll() }
                conns.remove(key, conn)
                reply(conn, DnsPackets.TCP_RST or DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked)
                runCatching { s.close() }
                return@Thread
            }
            try {
                s.tcpNoDelay = true
                s.connect(
                    InetSocketAddress(InetAddress.getByAddress(conn.targetIp), conn.targetPort),
                    5000
                )
                onConnect?.invoke(true)
                conn.socket = s
                val out = s.getOutputStream()

                while (true) {
                    val batch = synchronized(conn.lock) {
                        if (conn.pending.isEmpty()) {
                            conn.ready = true
                            null
                        } else {
                            val b = ArrayList<ByteArray>(conn.pending.size)
                            while (conn.pending.isNotEmpty()) b.add(conn.pending.removeFirst())
                            b
                        }
                    } ?: break
                    for (chunk in batch) out.write(chunk)
                    out.flush()
                }
                var needShutdown = false
                synchronized(conn.lock) {

                    if (conn.zeroWinSent) {
                        conn.zeroWinSent = false
                        reply(
                            conn, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked,
                            ByteArray(0), ackWindowLocked(conn)
                        )
                    }
                    if (conn.clientFin && !conn.outShutdown) {
                        conn.outShutdown = true
                        needShutdown = true
                    }
                }
                if (needShutdown) runCatching { s.shutdownOutput() }
                pump(conn, s, key)
            } catch (e: Exception) {
                onConnect?.invoke(false)
                onRelayError?.invoke(target, "${e.javaClass.simpleName}: ${e.message}"
                    .take(72))
                log("relay $target 失败: ${e.message}")

                if (conn.closed) {
                    runCatching { s.close() }
                } else {
                    conn.closed = true
                    conns.remove(key, conn)
                    reply(conn, DnsPackets.TCP_RST or DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked)
                    runCatching { s.close() }
                }
            }
        }, "relay-${conn.targetPort}").apply {
            isDaemon = true
            start()
        }
    }

    private fun ip4(b: ByteArray): String =
        (b[0].toInt() and 0xFF).toString() + "." + (b[1].toInt() and 0xFF) +
            "." + (b[2].toInt() and 0xFF) + "." + (b[3].toInt() and 0xFF)

    private fun pump(conn: Conn, s: Socket, key: Long) {
        val input = s.getInputStream()
        val buf = ByteArray(READ_CHUNK)
        while (!conn.closed) {
            val n = try {
                input.read(buf)
            } catch (_: Exception) {
                break
            }
            if (n < 0) break
            if (n == 0) continue
            conn.lastActive = System.currentTimeMillis()
            var off = 0
            while (off < n && !conn.closed) {

                val room = waitForWindow(conn, n - off)
                if (room <= 0) {
                    abort(conn, key, "window-stuck")
                    return
                }
                synchronized(conn.lock) {
                    if (conn.closed) return
                    reply(
                        conn,
                        DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                        conn.serverSeq,
                        conn.clientAcked,
                        buf.copyOfRange(off, off + room),
                        ackWindowLocked(conn)
                    )
                    conn.serverSeq += room
                }
                off += room
            }
        }
        synchronized(conn.lock) {
            if (!conn.closed) {
                reply(
                    conn, DnsPackets.TCP_FIN or DnsPackets.TCP_ACK, conn.serverSeq,
                    conn.clientAcked, ByteArray(0), ackWindowLocked(conn)
                )
                conn.serverSeq += 1
            }
        }
        close(conn, key)
    }

    private fun waitForWindow(conn: Conn, want: Int): Int {
        var waited = 0L
        synchronized(conn.lock) {
            while (!conn.closed) {
                val outstanding = conn.serverSeq - conn.serverAcked
                val win = conn.clientWindow.coerceIn(0, 65535)
                val room = win - outstanding
                if (room > 0) return minOf(room, want)
                if (waited >= WINDOW_WAIT_MS) return 0
                conn.lock.wait(200L)
                waited += 200L
            }
            return -1
        }
    }

    private fun drainLoop(conn: Conn, key: Long) {
        while (true) {
            val chunk = synchronized(conn.lock) {
                if (conn.closed || conn.outQ.isEmpty()) {
                    conn.draining = false
                    null
                } else {
                    conn.outQ.removeFirst()
                }
            } ?: break

            val s = conn.socket
            if (s == null) {
                abort(conn, key, "socket-null")
                return
            }
            try {
                val out = s.getOutputStream()
                out.write(chunk)
                out.flush()
            } catch (e: Exception) {
                abort(conn, key, "write:${e.javaClass.simpleName}")
                return
            }
        }

        var needShutdown = false
        var shutdownSocket: Socket? = null
        synchronized(conn.lock) {
            // 队列已排空：先补窗口更新，再处理客户端半关闭（shutdownOutput 只发一次）。
            if (!conn.closed && conn.zeroWinSent) {
                conn.zeroWinSent = false
                reply(
                    conn, DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked,
                    ByteArray(0), ackWindowLocked(conn)
                )
            }
            if (!conn.closed && conn.clientFin && !conn.outShutdown && conn.ready) {
                val s = conn.socket
                if (s != null) {
                    conn.outShutdown = true
                    needShutdown = true
                    shutdownSocket = s
                }
            }
        }
        if (needShutdown) {
            val s = shutdownSocket ?: return
            runCatching { s.shutdownOutput() }.onFailure { abort(conn, key, "shutdown-output") }
        }
    }

    private fun ackWindowLocked(conn: Conn): Int {
        val q = if (conn.ready) conn.outQ.size else conn.pending.size
        return ((MAX_PENDING - q).coerceAtLeast(0)) * READ_CHUNK
    }

    private fun ackWindow(conn: Conn): Int = synchronized(conn.lock) { ackWindowLocked(conn) }

    private fun reply(
        conn: Conn,
        flags: Int,
        seq: Int,
        ack: Int,
        payload: ByteArray = ByteArray(0),
        window: Int = 65535,
        mss: Int = 0
    ) {
        val seg = DnsPackets.TcpSegment(
            srcIp = conn.targetIp, dstIp = conn.clientIp,
            srcPort = conn.targetPort, dstPort = conn.clientPort,
            seq = seq, ack = ack, flags = flags, payload = payload, window = window,
            mss = mss
        )
        deliver(DnsPackets.wrapTcp(seg))
    }

    private fun blockConnection(conn: Conn, key: Long) {
        conn.closed = true
        conns.remove(key, conn)
        reply(conn, DnsPackets.TCP_RST or DnsPackets.TCP_ACK, conn.serverSeq, conn.clientNext)
        runCatching { conn.socket?.close() }
    }

    private fun abort(conn: Conn, key: Long, reason: String) {
        if (conn.closed) return
        conn.closed = true
        synchronized(conn.lock) { conn.lock.notifyAll() }
        conns.remove(key, conn)
        reply(conn, DnsPackets.TCP_RST or DnsPackets.TCP_ACK, conn.serverSeq, conn.clientAcked)
        runCatching { conn.socket?.close() }
        onRelayError?.invoke("${ip4(conn.targetIp)}:${conn.targetPort}", reason)
        log("relay abort $reason")
    }

    private fun reap(conn: Conn, key: Long, reason: String) {
        abort(conn, key, reason)
    }

    private fun close(conn: Conn, key: Long) {
        conn.closed = true
        synchronized(conn.lock) { conn.lock.notifyAll() }

        conns.remove(key, conn)
        runCatching { conn.socket?.close() }
    }

    private fun cleanup() {
        val now = System.currentTimeMillis()
        val dead = conns.entries.filter { now - it.value.lastActive > STALE_MS }
        dead.forEach { reap(it.value, it.key, "stale") }
    }

    fun clear() {
        conns.values.forEach {
            it.closed = true
            synchronized(it.lock) { it.lock.notifyAll() }
            runCatching { it.socket?.close() }
        }
        conns.clear()
    }

    fun activeCount(): Int = conns.size

    private fun keyOf(ip: ByteArray, port: Int): Long =
        ((ip[0].toLong() and 0xFF) shl 40) or
            ((ip[1].toLong() and 0xFF) shl 32) or
            ((ip[2].toLong() and 0xFF) shl 24) or
            ((ip[3].toLong() and 0xFF) shl 16) or
            (port.toLong() and 0xFFFF)
}
