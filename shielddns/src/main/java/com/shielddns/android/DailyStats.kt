package com.shielddns.android

import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

object DailyStats {

    const val KEEP_DAYS = 14

    internal const val FLUSH_MS = 10_000L

    data class Day(

        val date: String,
        val total: Long,
        val blocked: Long,
        val failed: Long
    ) {

        val blockRate: Float get() = if (total <= 0L) 0f else blocked.toFloat() / total
    }

    private class Bucket {
        val total = AtomicLong(0)
        val blocked = AtomicLong(0)
        val failed = AtomicLong(0)
    }

    private val buckets = ConcurrentHashMap<String, Bucket>()
    private val lock = Any()

    @Volatile
    private var loaded = false

    @Volatile
    private var dirty = false

    @Volatile
    private var lastFlush = 0L

    private var read: (() -> String)? = null
    private var write: ((String) -> Unit)? = null

    internal var clock: () -> Long = { System.currentTimeMillis() }

    fun attach(read: () -> String, write: (String) -> Unit) {
        synchronized(lock) {

            if (dirty) this.write?.let { w -> runCatching { w(encode()) } }
            this.read = read
            this.write = write
            buckets.clear()
            loaded = false
            dirty = false
            lastFlush = 0L
            dayKey = ""
            dayStart = 0L
            dayEnd = 0L
        }
    }

    @Volatile
    private var dayKey: String = ""

    @Volatile
    private var dayStart: Long = 0L

    @Volatile
    private var dayEnd: Long = 0L

    private fun todayKey(): String {
        val now = clock()
        if (now >= dayStart && now < dayEnd) return dayKey
        val cal = Calendar.getInstance().apply {
            timeInMillis = now
            set(Calendar.HOUR_OF_DAY, 0)
            set(Calendar.MINUTE, 0)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }
        val start = cal.timeInMillis
        cal.add(Calendar.DAY_OF_MONTH, 1)
        val end = cal.timeInMillis
        val key = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(start))

        dayKey = key
        dayStart = start
        dayEnd = end
        return dayKey
    }

    fun onQuery(blocked: Boolean, failed: Boolean) {
        ensureLoaded()
        val b = bucketFor(todayKey())
        b.total.incrementAndGet()
        if (blocked) b.blocked.incrementAndGet()
        if (failed) b.failed.incrementAndGet()
        dirty = true

        if (clock() - lastFlush >= FLUSH_MS) flush(force = false)
    }

    private fun ensureLoaded() {
        if (loaded) return
        synchronized(lock) {
            if (loaded) return

            loaded = true
            val text = read?.invoke() ?: return
            for (d in parse(text)) {
                val b = Bucket()
                b.total.set(d.total)
                b.blocked.set(d.blocked)
                b.failed.set(d.failed)
                buckets[d.date] = b
            }
            pruneLocked()
        }
    }

    private fun bucketFor(key: String): Bucket {
        buckets[key]?.let { return it }
        synchronized(lock) {
            val existing = buckets[key]
            if (existing != null) return existing
            val b = Bucket()
            buckets[key] = b

            pruneLocked()
            return b
        }
    }

    private fun pruneLocked() {
        if (buckets.size <= KEEP_DAYS) return
        val keys = buckets.keys.sorted()
        for (i in 0 until keys.size - KEEP_DAYS) buckets.remove(keys[i])
    }

    fun flush(force: Boolean = true) {
        val w = write ?: return
        synchronized(lock) {
            if (!dirty) return
            val now = clock()
            if (!force && now - lastFlush < FLUSH_MS) return
            runCatching { w(encode()) }
            dirty = false
            lastFlush = now
        }
    }

    private fun encode(): String {
        val sb = StringBuilder()
        for (k in buckets.keys.sorted()) {
            val b = buckets[k] ?: continue
            sb.append(k).append(',')
                .append(b.total.get()).append(',')
                .append(b.blocked.get()).append(',')
                .append(b.failed.get()).append('\n')
        }
        return sb.toString()
    }

    private val DATE_RE = Regex("""\d{4}-\d{2}-\d{2}""")

    internal fun parse(text: String): List<Day> {
        if (text.isBlank()) return emptyList()
        val out = ArrayList<Day>()
        for (line in text.lineSequence()) {
            val s = line.trim()
            if (s.isEmpty()) continue
            val p = s.split(',')
            if (p.size != 4) continue
            val date = p[0].trim()
            if (!DATE_RE.matches(date)) continue
            val total = p[1].trim().toLongOrNull() ?: continue
            val blocked = p[2].trim().toLongOrNull() ?: continue
            val failed = p[3].trim().toLongOrNull() ?: continue
            if (total < 0 || blocked < 0 || failed < 0) continue
            out.add(Day(date, total, blocked, failed))
        }
        return out
    }

    fun todayKeySnapshot(): String = todayKey()

    fun snapshot(days: Int = 7): List<Day> {
        if (days <= 0) return emptyList()
        ensureLoaded()
        todayKey()
        val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        val cal = Calendar.getInstance()
        cal.timeInMillis = dayStart
        cal.add(Calendar.DAY_OF_MONTH, -(days - 1))
        val out = ArrayList<Day>(days)
        for (i in 0 until days) {
            val d = fmt.format(cal.time)
            val b = buckets[d]
            out.add(
                if (b == null) Day(d, 0L, 0L, 0L)
                else Day(d, b.total.get(), b.blocked.get(), b.failed.get())
            )
            cal.add(Calendar.DAY_OF_MONTH, 1)
        }
        return out
    }

    fun clear() {
        synchronized(lock) {
            buckets.clear()
            loaded = true
            dirty = true
        }
        flush(force = true)
    }
}
