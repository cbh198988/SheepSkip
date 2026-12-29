package com.shielddns.android

object Observe {

    const val WINDOW_MS = 10_000L

    data class Candidate(val host: String, val count: Int)

    fun spanSeconds(elapsedMs: Long): Int =
        (((elapsedMs.coerceAtLeast(0L) + 999L) / 1000L).coerceAtLeast(1L)).toInt()

    fun spanLabel(elapsedMs: Long): String {
        val sec = spanSeconds(elapsedMs)
        if (sec < 60) return "$sec 秒"
        val m = sec / 60
        val s = sec % 60
        return if (s == 0) "$m 分" else "$m 分 $s 秒"
    }

    fun candidates(entries: List<LogEntry>, since: Long, limit: Int = 30): List<Candidate> {
        if (limit <= 0) return emptyList()
        val counts = LinkedHashMap<String, Int>()
        for (e in entries) {
            if (e.time < since) continue
            if (e.blocked || e.failed) continue
            val host = RuleActions.normalize(e.host) ?: continue
            if (isNoise(host)) continue
            counts[host] = (counts[host] ?: 0) + 1
        }
        return counts.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
            .take(limit)
            .map { Candidate(it.key, it.value) }
    }

    fun isNoise(host: String): Boolean {
        if (host.endsWith(".arpa")) return true
        val parts = host.split('.')
        return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } }
    }
}
