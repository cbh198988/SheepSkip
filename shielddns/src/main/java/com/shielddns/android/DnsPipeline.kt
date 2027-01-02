package com.shielddns.android

import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class DnsPipeline(
    private val engine: RuleEngine,
    private val forward: (ByteArray, Boolean) -> ByteArray?,
    private val blockMode: () -> String,
    private val cacheEnabled: () -> Boolean,

    private val onQuery: (String, Boolean, Boolean, Boolean, String?, Boolean, Boolean) -> Unit,
    private val onCached: () -> Unit,

    private val onForwardFailed: () -> Unit,

    private val onQueueDrop: () -> Unit = {},
    private val deliver: (ByteArray) -> Unit,

    private val sniBlocks: (String) -> String? = { null },

    private val chainBlocks: (List<String>, Int) -> String? = { _, _ -> null },

    private val minTtl: () -> Int = { 30 },

    private val staleFallback: () -> Boolean = { true },

    private val onStale: () -> Unit = {},

    private val onMerged: () -> Unit = {},

    private val onBreaker: (Long) -> Unit = {},

    private val onBreakerBlocked: () -> Unit = {},

    private val staleMs: Long = STALE_MS,

    private val nowMs: () -> Long = { System.nanoTime() / 1_000_000L },

    private val forwardQueue: Int = FORWARD_QUEUE,

    private val cacheFile: File? = null,

    private val wallClock: () -> Long = { System.currentTimeMillis() }
) {

    companion object {

        private const val MAX_CACHE = 8000

        private const val MAX_CACHE_BYTES = 4 * 1024 * 1024

        private const val FORWARD_THREADS = 12

        private const val FORWARD_QUEUE = 256

        private const val BREAKER_FAILS = 4

        private const val BREAKER_COOLDOWN_MS = 2_000L

        private const val BREAKER_MAX_COOLDOWN_MS = 10_000L

        private const val PROBE_WINDOW_MS = 7_000L

        private const val BREAKER_PASS = 0
        private const val BREAKER_PROBE = 1
        private const val BREAKER_BLOCK = 2

        private const val NEG_TTL_S = 60

        private const val STALE_MS = 15_000L

        internal const val STALE_TTL_S = 30L

        private const val DISK_FLUSH_DELAY_MS = 60_000L

        private const val MAX_PERSISTED_TTL_MS = 3_600_000L

        internal fun cacheTtlSeconds(resp: ByteArray, minTtl: Int = 30): Int {
            if (resp.size < 12) return 0
            val flags = ((resp[2].toInt() and 0xFF) shl 8) or (resp[3].toInt() and 0xFF)
            if (flags and 0x0200 != 0) return 0
            val rcode = flags and 0x0F
            return when (rcode) {
                0 -> {
                    val an = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
                    if (an > 0) {
                        val raw = DnsPackets.minTtl(resp)
                        // TTL=0 的语义是“不要缓存”，不能被最小 TTL 设置抬成 10 秒。
                        if (raw <= 0) 0 else raw.coerceIn(minTtl.coerceIn(0, 3600), 3600)
                    } else {

                        val neg = DnsPackets.soaNegativeTtl(resp)

                        if (neg >= 0) neg else NEG_TTL_S
                    }
                }
                3 -> {

                    val neg = DnsPackets.soaNegativeTtl(resp)
                    if (neg >= 0) neg else NEG_TTL_S
                }
                else -> 0
            }
        }
    }

    private data class Entry(val payload: ByteArray, val expires: Long, val born: Long)

    private val cache = ConcurrentHashMap<String, Entry>()

    private val cacheBytes = AtomicLong(0L)

    private val cacheLock = Any()

    private val cacheStore = cacheFile?.let { DnsCacheStore(it) }

    private val diskDirty = AtomicBoolean(false)

    private val diskFlushScheduled = AtomicBoolean(false)

    private val diskGeneration = AtomicLong(0L)

    @Volatile
    private var diskClosed = false

    private val diskExec: ScheduledThreadPoolExecutor? = cacheStore?.let {
        ScheduledThreadPoolExecutor(
            1,
            ThreadFactory { r -> Thread(r, "dns-cache-disk").apply { isDaemon = true } }
        ).apply {
            executeExistingDelayedTasksAfterShutdownPolicy = false
            continueExistingPeriodicTasksAfterShutdownPolicy = false
            removeOnCancelPolicy = true
        }
    }

    private val pool: ThreadPoolExecutor = ThreadPoolExecutor(
        FORWARD_THREADS,
        FORWARD_THREADS,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue(forwardQueue),
        ThreadFactory { r -> Thread(r, "dns-forward").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy()
    ).apply { allowCoreThreadTimeOut(true) }

    private class Pending(
        val cacheKey: String,
        val query: ByteArray,
        val q: DnsPackets.Query,
        val qtype: Int,
        val viaTcp: Boolean,
        val stale: Entry?,
        val respond: (ByteArray) -> Unit
    )

    private class Flight {
        val waiters = ArrayList<Pending>(2)
        var done = false
    }

    private val flights = HashMap<String, Flight>()
    private val flightLock = Any()

    private val consecutiveFails = AtomicInteger(0)

    @Volatile
    private var breakerUntil = 0L

    @Volatile
    private var breakerCooldownMs = BREAKER_COOLDOWN_MS

    private val probeGate = AtomicLong(0L)

    init {
        diskExec?.execute { loadDiskCache(diskGeneration.get()) }
    }

    fun clearCache() {
        diskGeneration.incrementAndGet()
        synchronized(cacheLock) {
            cache.clear()
            cacheBytes.set(0L)
        }
        diskDirty.set(false)
        val exec = diskExec ?: return
        runCatching { exec.execute { cacheStore?.delete() } }
    }

    /** 立即把当前内存缓存写盘（不阻塞调用线程）。停防护/切换前调用，减少进程被杀时的缓存丢失。 */
    fun flushCacheToDisk() {
        if (diskClosed) return
        val exec = diskExec ?: return
        runCatching {
            exec.execute {
                if (diskClosed) return@execute
                diskDirty.set(false)
                runCatching { flushDiskCache() }
            }
        }
    }

    private fun loadDiskCache(gen: Long) {
        val store = cacheStore ?: return
        val records = store.load()
        if (records.isEmpty()) return
        if (diskGeneration.get() != gen || !cacheEnabled()) return
        val nowWall = wallClock()
        val now = nowMs()
        synchronized(cacheLock) {
            if (diskGeneration.get() != gen || !cacheEnabled()) return
            for (r in records) {
                val remaining = r.expiresAtWall - nowWall
                if (remaining <= 0L) continue
                val age = (nowWall - r.bornAtWall).coerceAtLeast(0L)
                val born = now - age
                val expires = now + remaining.coerceAtMost(MAX_PERSISTED_TTL_MS)
                val e = Entry(r.payload, expires, born)
                if (cache.putIfAbsent(r.key, e) == null) {
                    cacheBytes.addAndGet(r.payload.size.toLong())
                }
            }
        }
        trimCache(now)
    }

    private fun flushDiskCache() {
        val store = cacheStore ?: return
        val gen = diskGeneration.get()
        val now = nowMs()
        val nowWall = wallClock()
        val records = ArrayList<DnsCacheStore.Record>()
        for ((key, e) in cache) {
            if (records.size >= MAX_CACHE) break
            val remaining = e.expires - now
            if (remaining <= 0L) continue
            val age = (now - e.born).coerceAtLeast(0L)
            records.add(DnsCacheStore.Record(key, e.payload, nowWall + remaining, nowWall - age))
        }
        if (diskGeneration.get() != gen) return
        store.save(records)
    }

    private fun markDiskDirty() {
        if (diskClosed) return
        val exec = diskExec ?: return
        diskDirty.set(true)
        if (!diskFlushScheduled.compareAndSet(false, true)) return
        try {
            exec.schedule({
                diskFlushScheduled.set(false)
                if (diskClosed) return@schedule
                if (!diskDirty.getAndSet(false)) return@schedule
                runCatching { flushDiskCache() }
            }, DISK_FLUSH_DELAY_MS, TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) {
            diskFlushScheduled.set(false)
        }
    }

    fun resetBreakerState() {
        resetBreaker()
    }

    internal fun cacheByteSize(): Long = cacheBytes.get()

    private fun mode(): DnsPackets.BlockMode = DnsPackets.BlockMode.of(blockMode())

    private fun replay(
        query: ByteArray,
        q: DnsPackets.Query,
        e: Entry,
        viaTcp: Boolean,
        ttlCapSeconds: Long
    ): ByteArray =
        if (!viaTcp && e.payload.size > DnsPackets.udpLimit(q)) {
            DnsPackets.buildTruncated(query, 0, q.questionEnd, q.hasOpt)
        } else {
            DnsPackets.clampAnswerTtl(
                DnsPackets.adoptId(e.payload, query, 0, q.questionEnd),
                ttlCapSeconds
            )
        }

    private fun serveStale(
        query: ByteArray,
        q: DnsPackets.Query,
        qtype: Int,
        e: Entry,
        viaTcp: Boolean,
        respond: (ByteArray) -> Unit
    ) {
        val chain = chainLayer(q.name, qtype, e.payload)
        if (chain != null) {
            onCached()
            onQuery(q.name, true, viaTcp, true, chain, false, false)
            respond(DnsPackets.buildBlocked(query, 0, q.questionEnd, mode(), q.hasOpt, qtype))
            return
        }

        onStale()
        onQuery(q.name, false, viaTcp, false, null, false, true)
        respond(replay(query, q, e, viaTcp, STALE_TTL_S))
    }

    private fun chainLayer(qname: String, qtype: Int, resp: ByteArray): String? {
        val targets = DnsPackets.chainTargets(resp)
        if (targets.isEmpty()) return null

        if (engine.isAllowed(qname, qtype)) return null
        return chainBlocks(targets, qtype)
    }

    private fun cacheReplayable(payload: ByteArray, queryHasOpt: Boolean): Boolean {
        if (payload.size < 12) return false
        val ar = ((payload[10].toInt() and 0xFF) shl 8) or (payload[11].toInt() and 0xFF)
        if (ar == 0) return true
        return queryHasOpt
    }

    private fun trimCache(now: Long) {
        if (cache.size <= MAX_CACHE && cacheBytes.get() <= MAX_CACHE_BYTES) return

        cache.entries.forEach { if (it.value.expires + staleMs <= now) drop(it.key, it.value) }
        if (cache.size <= MAX_CACHE && cacheBytes.get() <= MAX_CACHE_BYTES) return
        val targetCount = MAX_CACHE * 3 / 4
              val targetBytes = MAX_CACHE_BYTES.toLong() * 3 / 4
        for (e in cache.entries.sortedBy { it.value.born }) {
            if (cache.size <= targetCount && cacheBytes.get() <= targetBytes) break
            drop(e.key, e.value)
        }
    }

    private fun putCache(key: String, e: Entry) {
        val old = cache.put(key, e)
        if (old != null) {
            cacheBytes.addAndGet((e.payload.size - old.payload.size).toLong())
        } else {
            cacheBytes.addAndGet(e.payload.size.toLong())
        }
        markDiskDirty()
    }

    private fun drop(key: String, e: Entry) {
        if (cache.remove(key, e)) cacheBytes.addAndGet(-e.payload.size.toLong())
    }

    fun shutdown() {
        pool.shutdownNow()
        val exec = diskExec ?: return
        if (diskClosed) return
        diskClosed = true
        diskFlushScheduled.set(false)
        if (diskDirty.getAndSet(false)) {
            runCatching { exec.execute { runCatching { flushDiskCache() } } }
        }
        exec.shutdown()
        runCatching {
            if (!exec.awaitTermination(1_500L, TimeUnit.MILLISECONDS)) exec.shutdownNow()
        }
    }

    fun onPacket(buf: ByteArray, len: Int) {
        if (len < 28) return
        if ((buf[0].toInt() shr 4) and 0x0F != 4) return
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8) return
        if ((buf[9].toInt() and 0xFF) != 17) return

        val ipTotal = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
        if (ipTotal < ihl + 8 || ipTotal > len) return

        val srcIp = buf.copyOfRange(12, 16)
        val dstIp = buf.copyOfRange(16, 20)
        val srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
        val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return

        val off = ihl + 8
        val payloadLen = ipTotal - off
        if (payloadLen < 12) return

        val query = buf.copyOfRange(off, off + payloadLen)
        onDnsMessage(query) { resp ->
            deliver(DnsPackets.wrapUdp(dstIp, srcIp, 53, srcPort, resp))
        }
    }

    fun onDnsMessage(query: ByteArray, viaTcp: Boolean = false, respond: (ByteArray) -> Unit) {
        val q = DnsPackets.parseQuery(query, 0, query.size) ?: run {
            // UDP 畸形包可以静默丢弃；TCP 必须给应答，否则客户端会一直等。
            if (viaTcp) respond(DnsPackets.buildFormError(query))
            return
        }
        val qtype = ((query[q.questionEnd - 4].toInt() and 0xFF) shl 8) or
            (query[q.questionEnd - 3].toInt() and 0xFF)

        if (DnsGuard.matches(q.name)) {
            onQuery(q.name, true, viaTcp, false, DnsGuard.TAG, false, false)
            respond(
                DnsPackets.buildBlocked(
                    query, 0, q.questionEnd, DnsPackets.BlockMode.NXDOMAIN, q.hasOpt, qtype
                )
            )
            return
        }

        val key = "${q.name}|$qtype|${q.qclass}|${if (q.dnssecOk) 1 else 0}"

        val layer = engine.check(q.name, qtype)
        if (layer != null) {
            onQuery(q.name, true, viaTcp, false, layer, false, false)
            respond(DnsPackets.buildBlocked(query, 0, q.questionEnd, mode(), q.hasOpt, qtype))
            return
        }

        val sniLayer = sniBlocks(q.name)
        if (sniLayer != null) {
            onQuery(q.name, true, viaTcp, false, sniLayer, false, false)
            respond(DnsPackets.buildBlocked(query, 0, q.questionEnd, mode(), q.hasOpt, qtype))
            return
        }

        val now = nowMs()
        val hit = if (cacheEnabled()) cache[key] else null

        val replayable = hit != null && cacheReplayable(hit.payload, q.hasOpt)

        if (hit != null && replayable && hit.expires > now) {

            val chain = chainLayer(q.name, qtype, hit.payload)
            if (chain != null) {
                onCached()
                onQuery(q.name, true, viaTcp, true, chain, false, false)
                respond(DnsPackets.buildBlocked(query, 0, q.questionEnd, mode(), q.hasOpt, qtype))
                return
            }

            val remaining = ((hit.expires - now + 999) / 1000).coerceAtLeast(0)
            onCached()
            onQuery(q.name, false, viaTcp, true, null, false, false)
            respond(replay(query, q, hit, viaTcp, remaining))
            return
        }

        val stale = if (staleFallback() && replayable && hit != null &&
            hit.expires + staleMs > now
        ) hit else null

        val pending = Pending(key, query, q, qtype, viaTcp, stale, respond)

        val bstate = breakerState(now)
        if (bstate == BREAKER_BLOCK) {
            onForwardFailed()
            onBreakerBlocked()
            finishFail(pending)
            return
        }
        val probe = bstate == BREAKER_PROBE

        val udpTag = if (q.hasOpt) "opt${DnsPackets.udpLimit(q)}" else "noopt"
        val mergeKey = key + "|" + udpTag + "|" + (if (viaTcp) "tcp" else "udp")
        var lead: Flight? = null
        synchronized(flightLock) {
            val cur = flights[mergeKey]
            if (cur != null && !cur.done) {
                cur.waiters.add(pending)
            } else {
                val nf = Flight()
                nf.waiters.add(pending)
                flights[mergeKey] = nf
                lead = nf
            }
        }

        val flight = lead ?: run { onMerged(); return }

        val outgoing = if (viaTcp) query else (DnsPackets.clampEdnsSize(query, q.questionEnd) ?: query)
        try {
            pool.execute { runFlight(mergeKey, flight, outgoing, viaTcp, probe) }
        } catch (_: RejectedExecutionException) {

            drainFlight(mergeKey, flight, byQueue = true)
        }
    }

    private fun drainFlight(
        mergeKey: String,
        flight: Flight,
        byBreaker: Boolean = false,
        byQueue: Boolean = false
    ) {
        val waiters = synchronized(flightLock) {
            flight.done = true
            if (flights[mergeKey] === flight) flights.remove(mergeKey)
            flight.waiters.toList()
        }
        for (w in waiters) {
            if (byQueue) onQueueDrop() else onForwardFailed()
            if (byBreaker) onBreakerBlocked()
            finishFail(w)
        }
    }

    private fun breakerState(now: Long): Int {
        val until = breakerUntil
        if (until == 0L) return BREAKER_PASS
        if (now < until) return BREAKER_BLOCK
        val gate = probeGate.get()
        if (now < gate) return BREAKER_BLOCK
        return if (probeGate.compareAndSet(gate, now + PROBE_WINDOW_MS)) {
            BREAKER_PROBE
        } else {
            BREAKER_BLOCK
        }
    }

    private fun resetBreaker() {
        consecutiveFails.set(0)
        val wasOpen = breakerUntil != 0L
        breakerUntil = 0L
        breakerCooldownMs = BREAKER_COOLDOWN_MS
        probeGate.set(0L)

        if (wasOpen) onBreaker(0L)
    }

    private fun onUpstreamOk() {
        if (consecutiveFails.get() != 0 || breakerUntil != 0L) resetBreaker()
    }

    private fun onUpstreamFail(now: Long) {
        val n = consecutiveFails.incrementAndGet()
        if (n < BREAKER_FAILS) return

        if (breakerUntil != 0L) {
            breakerCooldownMs = minOf(breakerCooldownMs * 2, BREAKER_MAX_COOLDOWN_MS)
        }
        breakerUntil = now + breakerCooldownMs

        onBreaker(breakerUntil)
    }

    private fun finishFail(w: Pending) {
        if (w.stale != null) {
            serveStale(w.query, w.q, w.qtype, w.stale, w.viaTcp, w.respond)
            return
        }

        onQuery(w.q.name, false, w.viaTcp, false, null, true, false)
        w.respond(DnsPackets.buildResponse(w.query, 0, w.q.questionEnd, 2, false))
    }

    private fun runFlight(
        mergeKey: String,
        flight: Flight,
        outgoing: ByteArray,
        viaTcp: Boolean,
        probe: Boolean
    ) {

        if (!probe && breakerState(nowMs()) == BREAKER_BLOCK) {
            drainFlight(mergeKey, flight, byBreaker = true)
            return
        }
        val resp = try {
            forward(outgoing, viaTcp)
        } catch (_: Throwable) {
            null
        }
        val now = nowMs()
        val waiters = synchronized(flightLock) {
            flight.done = true
            if (flights[mergeKey] === flight) flights.remove(mergeKey)
            flight.waiters.toList()
        }
        if (waiters.isEmpty()) return
        val leader = waiters[0]

        if (resp == null) {
            onUpstreamFail(now)
            for (w in waiters) {
                onForwardFailed()
                finishFail(w)
            }
            return
        }

        val failedResp = DnsPackets.isUpstreamFailure(resp)
        if (failedResp) onUpstreamFail(now) else onUpstreamOk()

        val leaderTruncated = !leader.viaTcp && resp.size > DnsPackets.udpLimit(leader.q)
        val ttl = cacheTtlSeconds(resp, minTtl())
        if (!leaderTruncated && ttl > 0 && cacheEnabled()) {
            val writeAt = now
            putCache(leader.cacheKey, Entry(resp, writeAt + ttl * 1000L, writeAt))
            trimCache(writeAt)
        }

        val chain = chainLayer(leader.q.name, leader.qtype, resp)

        for (w in waiters) {
            if (failedResp) {
                onForwardFailed()
                if (w.stale != null) {
                    serveStale(w.query, w.q, w.qtype, w.stale, w.viaTcp, w.respond)
                    continue
                }
            }
            if (chain != null) {
                onQuery(w.q.name, true, w.viaTcp, false, chain, false, false)
                w.respond(
                    DnsPackets.buildBlocked(w.query, 0, w.q.questionEnd, mode(), w.q.hasOpt, w.qtype)
                )
                continue
            }

            val out = if (!w.viaTcp && resp.size > DnsPackets.udpLimit(w.q)) {
                DnsPackets.buildTruncated(w.query, 0, w.q.questionEnd, w.q.hasOpt)
            } else {
                DnsPackets.adoptId(resp, w.query, 0, w.q.questionEnd)
            }

            onQuery(w.q.name, false, w.viaTcp, false, null, failedResp, false)
            w.respond(out)
        }
    }
}
