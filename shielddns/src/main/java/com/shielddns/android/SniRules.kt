package com.shielddns.android

object SniRules {

    const val TAG_LIVE_CDN = "live-cdn"

    fun isLiveCdn(host: String): Boolean {
        val h = host.trim().lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        if (h.endsWith(".douyinliving.com")) return true

        if (h.contains("douyincdn.com")) return h.startsWith("pull-") || h.contains(".flive.")

        if (h.contains("ixigua.com")) return h.startsWith("pull-") || h.contains(".flive.")
        return false
    }

    fun shouldBlock(engine: RuleEngine, host: String, blockLiveCdn: Boolean = false): Boolean =
        matchTag(engine, host, blockLiveCdn) != null

    fun matchTag(engine: RuleEngine, host: String, blockLiveCdn: Boolean = false): String? {
        val h = host.trim().lowercase().trimEnd('.')
        if (h.isEmpty()) return null
        if (blockLiveCdn && isLiveCdn(h)) return TAG_LIVE_CDN
        return engine.check(h)
    }
}
