package com.shielddns.android

import java.util.concurrent.ConcurrentHashMap

internal class IcmpLimiter(
    private val minIntervalMs: Long = 1000L,

    private val maxFlows: Int = 512
) {
    private val last = ConcurrentHashMap<Long, Long>()

    fun allow(key: Long, now: Long = System.currentTimeMillis()): Boolean {
        if (key < 0L) return false
        if (last.size > maxFlows) last.clear()
        val prev = last.putIfAbsent(key, now)
        if (prev == null) return true

        val delta = now - prev
        if (delta < 0L || delta >= minIntervalMs) {
            last[key] = now
            return true
        }
        return false
    }
}
