package com.shielddns.android

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class LogEntry(
    val time: Long,
    val host: String,
    val blocked: Boolean,
    val tcp: Boolean = false,
    val cached: Boolean = false,

    val failed: Boolean = false,

    val stale: Boolean = false,
)

data class SniEntry(
    val time: Long,
    val host: String,
    val ech: Boolean = false,
)

object Stats {

    const val MAX_LOG = 2000

    val total = AtomicLong(0)
    val blocked = AtomicLong(0)

    val cnameBlocked = AtomicLong(0)

    val staleServed = AtomicLong(0)

    val cached = AtomicLong(0)
    val failed = AtomicLong(0)

    val merged = AtomicLong(0)

    val breakerTrips = AtomicLong(0)

    val breakerBlocked = AtomicLong(0)

    val queueDrop = AtomicLong(0)

    val upstreamFails = AtomicLong(0)

    @Volatile
    var breakerUntil: Long = 0L

    val txDrop = AtomicLong(0)

    @Volatile
    var bypassConfigured: Int = 0

    @Volatile
    var bypassApplied: Int = 0

    @Volatile
    var takeoverRoutes: Int = 0

    @Volatile
    var takeoverMode: String = "off"

    val takeoverRst = AtomicLong(0)
    val takeoverIcmp = AtomicLong(0)

    val takeoverEcho = AtomicLong(0)

    val tcpOk = AtomicLong(0)
    val tcpFail = AtomicLong(0)

    val relayErrors = ArrayDeque<String>()

    val sniBlocked = LinkedHashMap<String, Int>()

    @Volatile
    var sniBlockedTotal: Int = 0
        private set

    @Volatile
    var logEnabled: Boolean = true

    @Volatile
    var running: Boolean = false

    @Volatile
    var vpnUp: Boolean = false

    @Volatile
    var startedAt: Long = 0L

    @Volatile
    var listenText: String = "10.111.0.1:53"

    @Volatile
    var upstreamText: String = "未获取"

    @Volatile
    var networkText: String = "—"

    @Volatile
    var lastError: String = ""

    @Volatile
    var notice: String = ""

    @Volatile
    var rules: Int = 0

    @Volatile
    var sniRules: Int = 0

    private val ruleHits = ConcurrentHashMap<String, AtomicInteger>()

    val recent = ConcurrentLinkedDeque<LogEntry>()

    val sniHits = ConcurrentLinkedDeque<SniEntry>()

    private val recentCount = AtomicInteger(0)
    private val sniCount = AtomicInteger(0)
    private val trimLock = Any()

    private const val MAX_SNI = 1500
    private const val MAX_BLOCK_HOSTS = 60

    private val timeFmt = ThreadLocal.withInitial { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    fun clearLog() {
        synchronized(trimLock) {
            recent.clear()
            recentCount.set(0)
        }
    }

    fun reset() {
        total.set(0)
        blocked.set(0)
        cached.set(0)
        failed.set(0)
        tcpOk.set(0)
        tcpFail.set(0)
        synchronized(relayErrors) { relayErrors.clear() }
        synchronized(sniBlocked) { sniBlocked.clear() }
        sniBlockedTotal = 0
        startedAt = 0L
        ruleHits.clear()
        clearLog()
        sniHits.clear()
        sniCount.set(0)

        cnameBlocked.set(0)
        staleServed.set(0)
        txDrop.set(0)
        merged.set(0)
        breakerTrips.set(0)
        breakerBlocked.set(0)
        queueDrop.set(0)
        upstreamFails.set(0)
        breakerUntil = 0L
        bypassConfigured = 0
        bypassApplied = 0
        takeoverRoutes = 0
        takeoverMode = "off"
        takeoverRst.set(0)
        takeoverIcmp.set(0)
        takeoverEcho.set(0)
        lastError = ""
        notice = ""
    }

    fun onTcpConnect(ok: Boolean) {
        if (ok) tcpOk.incrementAndGet() else tcpFail.incrementAndGet()
    }

    fun onRelayError(target: String, reason: String) {
        synchronized(relayErrors) {
            if (relayErrors.size >= 40) relayErrors.removeFirst()
            relayErrors.addLast("$target $reason")
        }
    }

    fun onSniBlock(host: String) {
        synchronized(sniBlocked) {
            sniBlockedTotal++
            if (!sniBlocked.containsKey(host) && sniBlocked.size >= MAX_BLOCK_HOSTS) {
                val itr = sniBlocked.keys.iterator()
                if (itr.hasNext()) {
                    itr.next()
                    itr.remove()
                }
            }
            sniBlocked[host] = (sniBlocked[host] ?: 0) + 1
        }
    }

    fun sniBlockedSnapshot(): List<Pair<String, Int>> =
        synchronized(sniBlocked) { sniBlocked.entries.map { it.key to it.value } }

    fun sniTop(limit: Int = 40): List<Pair<String, Int>> {
        val m = HashMap<String, Int>()
        for (e in sniHits) m[e.host] = (m[e.host] ?: 0) + 1
        return m.entries.sortedByDescending { it.value }.take(limit).map { it.key to it.value }
    }

    fun onSni(host: String, ech: Boolean = false) {
        sniHits.addFirst(SniEntry(System.currentTimeMillis(), host, ech))
        if (sniCount.incrementAndGet() > MAX_SNI) trim(sniHits, sniCount, MAX_SNI)
    }

    private fun <T> trim(q: ConcurrentLinkedDeque<T>, counter: AtomicInteger, max: Int) {
        synchronized(trimLock) {
            val target = max * 7 / 8
            while (counter.get() > target) {
                if (q.pollLast() == null) {
                    counter.set(0)
                    return
                }
                counter.decrementAndGet()
            }
        }
    }

    fun sniSnapshot(): List<SniEntry> = sniHits.toList()

    val sniLogSize: Int get() = sniCount.get()

    fun onRuleHit(tag: String) {
        ruleHits.computeIfAbsent(tag) { AtomicInteger() }.incrementAndGet()
    }

    fun ruleHitCounts(): Map<String, Int> = ruleHits.mapValues { it.value.get() }

    fun hitCount(tag: String): Int = ruleHits[tag]?.get() ?: 0

    fun onQuery(
        host: String,
        isBlocked: Boolean,
        tcp: Boolean = false,
        fromCache: Boolean = false,
        rule: String? = null,
        failed: Boolean = false,
        stale: Boolean = false
    ) {
        total.incrementAndGet()

        if (failed) this.failed.incrementAndGet()

        DailyStats.onQuery(isBlocked, failed)
        if (isBlocked) {
            blocked.incrementAndGet()

            if (rule != null) onRuleHit(rule)
        }

        if (!logEnabled) return
        recent.addFirst(LogEntry(System.currentTimeMillis(), host, isBlocked, tcp, fromCache, failed, stale))
        if (recentCount.incrementAndGet() > MAX_LOG) trim(recent, recentCount, MAX_LOG)
    }

    fun snapshot(): List<LogEntry> = recent.toList()

    fun slice(limit: Int, blockedOnly: Boolean? = null): LogSlice {
        if (limit <= 0) return LogSlice(emptyList(), 0)
        var total = 0
        val out = ArrayList<LogEntry>(limit.coerceAtMost(256))
        for (e in recent) {

            if (blockedOnly != null) {
                if (blockedOnly) {
                    if (!e.blocked) continue
                } else if (e.blocked || e.failed) {
                    continue
                }
            }
            total++
            if (out.size < limit) out.add(e)
        }
        return LogSlice(out, total)
    }

    val logSize: Int get() = recentCount.get()

    class LogSlice(val items: List<LogEntry>, val total: Int)

    fun formatTime(t: Long): String = timeFmt.get()!!.format(Date(t))

    fun uptimeText(): String {
        if (!running || startedAt == 0L) return "—"
        val sec = (System.currentTimeMillis() - startedAt) / 1000
        return when {
            sec < 60 -> "${sec} 秒"
            sec < 3600 -> "${sec / 60} 分钟"
            else -> "${sec / 3600} 小时 ${sec % 3600 / 60} 分"
        }
    }

    fun uptimeShort(): String {
        if (!running || startedAt == 0L) return "—"
        val sec = (System.currentTimeMillis() - startedAt) / 1000
        return when {
            sec < 60 -> "${sec}秒"
            sec < 3600 -> "${sec / 60}分"
            else -> "${sec / 3600}时${sec % 3600 / 60}分"
        }
    }

    fun blockRateText(): String {
        val t = total.get()
        if (t <= 0) return "—"
        return String.format(Locale.US, "%.1f%%", blocked.get() * 100.0 / t)
    }
}
