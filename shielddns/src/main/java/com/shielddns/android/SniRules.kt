package com.shielddns.android

object SniRules {

    const val TAG_LIVE_CDN = "live-cdn"

    fun isLiveCdn(host: String): Boolean {
        val h = host.trim().lowercase().trimEnd('.')
        if (h.isEmpty()) return false
        if (h.endsWith(".douyinliving.com")) return true

        if (underDomain(h, "douyincdn.com")) return h.startsWith("pull-") || h.contains(".flive.")

        if (underDomain(h, "ixigua.com")) return h.startsWith("pull-") || h.contains(".flive.")
        return false
    }

    /** 按标签边界判断 host 是否等于 suffix 或它的子域名，避免 attacker.tld 子串误命中。 */
    private fun underDomain(host: String, suffix: String): Boolean =
        host == suffix || host.endsWith(".$suffix")

    fun shouldBlock(engine: RuleEngine, host: String, blockLiveCdn: Boolean = false): Boolean =
        matchTag(engine, host, blockLiveCdn) != null

    fun matchTag(engine: RuleEngine, host: String, blockLiveCdn: Boolean = false): String? {
        val h = host.trim().lowercase().trimEnd('.')
        if (h.isEmpty()) return null
        if (blockLiveCdn && isLiveCdn(h)) return TAG_LIVE_CDN
        return engine.check(h)
    }
}
