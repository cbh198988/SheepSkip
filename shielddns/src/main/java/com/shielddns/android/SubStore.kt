package com.shielddns.android

import android.content.Context
import java.io.File
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import kotlin.concurrent.thread

data class SubDownload(
    val count: Int,
    val before: Int,
    val changed: Boolean,
    val duplicates: Int = 0,
    val badfiltered: Int = 0
)

data class SubUpdate(
    val sub: SubEntry,
    val ok: Boolean,
    val before: Int,
    val after: Int,
    val changed: Boolean,
    val error: String? = null,
    val duplicates: Int = 0,
    val badfiltered: Int = 0
)

class Resolver(
    private val protectUdp: (DatagramSocket) -> Unit,
    private val protectTcp: (Socket) -> Unit = {}
) {

    companion object {

        private const val STAGGER_MIN_MS = 200L

        private const val STAGGER_MAX_MS = 1000L

        private const val FAILURE_GRACE_MS = 600L

        @Volatile
        private var primaryRttMs = 0L

        private fun staggerMs(): Long =
            if (primaryRttMs <= 0L) STAGGER_MIN_MS
            else (primaryRttMs * 2).coerceIn(STAGGER_MIN_MS, STAGGER_MAX_MS)

        private const val SOCKET_TTL_MS = 30_000L
        private const val SOCKET_MAX_USES = 64
    }

    private class Pooled(val socket: DatagramSocket, val bornAt: Long, var uses: Int)

    private val sockPool = ThreadLocal<Pooled>()

    private fun borrowSocket(): Pooled {
        val now = System.currentTimeMillis()
        val cur = sockPool.get()
        if (cur != null) {
            if (now - cur.bornAt < SOCKET_TTL_MS && cur.uses < SOCKET_MAX_USES) {
                cur.uses++
                return cur
            }

            runCatching { cur.socket.close() }
            sockPool.remove()
        }
        val s = DatagramSocket()
        try {
            protectUdp(s)
        } catch (t: Throwable) {
            runCatching { s.close() }
            throw t
        }
        val fresh = Pooled(s, now, 1)
        sockPool.set(fresh)
        return fresh
    }

    private fun discardSocket(p: Pooled) {
        runCatching { p.socket.close() }
        sockPool.remove()
    }

    fun query(
        payload: ByteArray,
        servers: List<InetAddress>,
        timeoutMs: Int = 4000,
        port: Int = 53
    ): ByteArray? {
        if (servers.isEmpty()) return null
        val pooled = borrowSocket()
        val socket = pooled.socket
        try {

            val buf = ByteArray(4096)
            val startedAt = System.currentTimeMillis()
            val deadline = startedAt + timeoutMs
            var next = 0
            var sent = 0
            var lastSendAt = 0L

            var lastFailure: ByteArray? = null

            var stopAt = deadline
            while (true) {
                val now = System.currentTimeMillis()
                if (now >= stopAt) return lastFailure

                val stagger = staggerMs()

                if (next < servers.size && (next == 0 || now - lastSendAt >= stagger)) {
                    val dst = InetSocketAddress(servers[next], port)
                    next++
                    if (runCatching { socket.send(DatagramPacket(payload, payload.size, dst)) }.isSuccess) {
                        sent++
                    } else if (next >= servers.size && sent == 0) {

                        return null
                    }
                    lastSendAt = System.currentTimeMillis()
                    continue
                }

                val wait = if (next < servers.size) {
                    stagger - (now - lastSendAt)
                } else {
                    stopAt - now
                }
                socket.soTimeout = wait.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                try {
                    val resp = DatagramPacket(buf, buf.size)
                    socket.receive(resp)

                    if (resp.length >= 12 && resp.port == port &&
                        servers.any { it == resp.address }
                    ) {
                        val answer = buf.copyOf(resp.length)
                        if (!DnsPackets.answersQuery(payload, answer)) {

                            continue
                        }

                        if (DnsPackets.isUpstreamFailure(answer)) {
                            lastFailure = answer

                            if (next < servers.size) continue

                            if (servers.size <= 1) return answer

                            stopAt = minOf(deadline, System.currentTimeMillis() + FAILURE_GRACE_MS)
                            continue
                        }

                        if (next == 1) {
                            val rtt = System.currentTimeMillis() - startedAt
                            primaryRttMs = if (primaryRttMs <= 0L) rtt
                            else (primaryRttMs * 3 + rtt) / 4
                        }
                        return answer
                    }
                } catch (_: SocketTimeoutException) {

                } catch (_: Exception) {
                    return lastFailure
                }
            }
        } catch (t: Throwable) {

            discardSocket(pooled)
            throw t
        }
    }

    fun queryTcp(
        payload: ByteArray,
        servers: List<InetAddress>,
        timeoutMs: Int = 6000,
        port: Int = 53
    ): ByteArray? {
        if (servers.isEmpty()) return null
        val deadline = System.currentTimeMillis() + timeoutMs

        var lastFailure: ByteArray? = null
        for (i in servers.indices) {
            val left = (deadline - System.currentTimeMillis()).toInt()
            if (left <= 0) return lastFailure

            val budget = (left / (servers.size - i)).coerceAtLeast(300)
            val socket = Socket()
            try {
                protectTcp(socket)
                socket.connect(InetSocketAddress(servers[i], port), budget)
                socket.soTimeout = budget
                val out = socket.getOutputStream()
                val framed = ByteArray(2 + payload.size)
                framed[0] = (payload.size shr 8).toByte()
                framed[1] = payload.size.toByte()
                System.arraycopy(payload, 0, framed, 2, payload.size)
                out.write(framed)
                out.flush()

                val input = socket.getInputStream()
                val hdr = ByteArray(2)
                if (!readFully(input, hdr)) continue
                val len = ((hdr[0].toInt() and 0xFF) shl 8) or (hdr[1].toInt() and 0xFF)
                if (len < 12) continue
                val resp = ByteArray(len)
                if (!readFully(input, resp)) continue

                if (!DnsPackets.answersQuery(payload, resp)) continue

                if (DnsPackets.isUpstreamFailure(resp)) {
                    lastFailure = resp
                    continue
                }
                return resp
            } catch (_: Exception) {
            } finally {
                runCatching { socket.close() }
            }
        }
        return lastFailure
    }

    private fun readFully(input: InputStream, target: ByteArray): Boolean {
        var off = 0
        while (off < target.size) {
            val n = input.read(target, off, target.size - off)
            if (n <= 0) return false
            off += n
        }
        return true
    }
}

object SubStore {

    const val SIG_SUFFIX = ".sig"

    fun fileFor(ctx: Context, sub: SubEntry): File =
        File(File(ctx.filesDir, "filters"), "${sub.id}.txt")

    fun sigFileFor(ruleFile: File): File = File(ruleFile.parentFile, ruleFile.name + SIG_SUFFIX)

    fun fetchBytes(url: String): ByteArray {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15000
            readTimeout = 20000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SheepSkip-DNS")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) error("HTTP $code")
            return conn.inputStream.use { it.readBytes() }
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    fun loadVerified(ctx: Context, sub: SubEntry): String? {
        val f = runCatching { fileFor(ctx, sub) }.getOrNull() ?: return null
        if (!f.exists()) return null
        val raw = runCatching { f.readBytes() }.getOrNull() ?: return null
        val sig = runCatching { sigFileFor(f).readBytes() }.getOrNull() ?: return null
        if (!RuleVerify.verify(raw, sig)) {

            runCatching { sigFileFor(f).delete() }
            return null
        }
        return raw.toString(Charsets.UTF_8)
    }

    fun loadAll(ctx: Context, subs: List<SubEntry>): List<String> = loadTagged(ctx, subs).map { it.second }

    fun loadTagged(ctx: Context, subs: List<SubEntry>): List<Pair<SubEntry, String>> =
        subs.mapNotNull { s ->
            val f = fileFor(ctx, s)
            if (!f.exists()) return@mapNotNull null
            runCatching { s to f.readText() }.getOrNull()
        }

    fun download(ctx: Context, sub: SubEntry): SubDownload {
        val conn = (URL(sub.url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15000
            readTimeout = 20000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "SheepSkip-DNS")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) error("HTTP $code")
            val text = conn.inputStream.bufferedReader().use { it.readText() }

            val signed = sub.id == BuiltinRules.ID
            var sigBytes: ByteArray? = null
            if (signed) {
                val got = runCatching { fetchBytes(sub.url + SIG_SUFFIX) }.getOrNull()
                if (got == null || !RuleVerify.verify(text.toByteArray(), got)) {
                    error("签名校验失败，未采用这次下载")
                }
                sigBytes = got
            }

            val f = fileFor(ctx, sub)
            val old = if (f.exists()) runCatching { f.readText() }.getOrDefault("") else ""
            val before = if (old.isEmpty()) 0 else countRules(old)
            val stats = RuleEngine().analyze(text)
            val newCount = stats.unique

            val contentChanged = ruleSignature(old) != ruleSignature(text)
            val needSig = signed && !sigFileFor(f).exists()
            if (contentChanged || needSig) {

                 writeAtomic(f, text)
                if (sigBytes != null) writeAtomic(sigFileFor(f), sigBytes)
            }

            return SubDownload(
                newCount, before, newCount != before,
                duplicates = stats.duplicates,
                badfiltered = stats.badfiltered
            )
        } finally {
            runCatching { conn.disconnect() }
        }
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        target.parentFile?.mkdirs()

        val tmp = File(target.parentFile, target.name + ".tmp." + Thread.currentThread().id)
        val ok = runCatching {
            tmp.writeBytes(bytes)
            tmp.renameTo(target)
        }.getOrDefault(false)
        if (!ok) {
            runCatching { tmp.delete() }
            target.writeBytes(bytes)
        }
    }

    private fun writeAtomic(target: File, text: String) = writeAtomic(target, text.toByteArray())

    fun mergeInto(latest: List<SubEntry>, downloaded: List<SubEntry>): List<SubEntry> {
        if (downloaded.isEmpty()) return latest
        val byId = downloaded.associateBy { it.id }
        return latest.map { s ->
            val d = byId[s.id] ?: return@map s
            s.copy(count = d.count, updatedAt = d.updatedAt)
        }
    }

    fun ruleSignature(text: String): String =
        text.lineSequence()
            .map { it.trim().removePrefix("\uFEFF") }
            .filter { it.isNotEmpty() && !it.startsWith("!") && !it.startsWith("#") }
            .sorted()
            .joinToString("\n")

    fun countRules(text: String): Int = RuleEngine().analyze(text).unique

    fun refreshAll(
        ctx: Context,
        subs: List<SubEntry>,
        onEach: (SubUpdate) -> Unit,
        onDone: (Int, Int, Int) -> Unit
    ) {
        thread(name = "sub-refresh") {
            var changed = 0
            var unchanged = 0
            var fail = 0
            try {
                subs.forEach { s ->
                    val r = runCatching { download(ctx, s) }
                    if (r.isSuccess) {
                        val d = r.getOrThrow()
                        s.count = d.count
                        if (d.changed) {
                            s.updatedAt = System.currentTimeMillis()
                            changed++
                        } else {
                            unchanged++
                        }
                        onEach(
                            SubUpdate(
                                s, true, d.before, d.count, d.changed, null,
                                duplicates = d.duplicates,
                                badfiltered = d.badfiltered
                            )
                        )
                    } else {
                        fail++
                        onEach(
                            SubUpdate(
                                s, false, s.count, s.count, false,
                                r.exceptionOrNull()?.message ?: "失败"
                            )
                        )
                    }
                }

                if (changed + unchanged > 0) Prefs.lastUpdateAll = System.currentTimeMillis()
            } catch (_: Throwable) {

            } finally {
                onDone(changed, unchanged, fail)
            }
        }
    }
}
