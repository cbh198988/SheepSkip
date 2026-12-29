package com.shielddns.android

object UpdateSchedule {

    const val DAY_MS = 24L * 3600 * 1000

    const val PROBE_MS = 5 * 60_000L

    fun isDue(now: Long, last: Long, intervalMs: Long = DAY_MS): Boolean {
        if (last <= 0L) return true
        if (now < last) return true
        return now - last >= intervalMs
    }

    fun shouldProbe(now: Long, gateUntil: Long): Boolean {

        if (now < gateUntil && gateUntil - now > PROBE_MS) return true
        return now >= gateUntil
    }
}
