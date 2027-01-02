package com.shielddns.android

import android.content.Context

/** 规则测试：按当前启用的自定义规则、内置规则和订阅构建临时引擎，不影响正在运行的防护。 */
object DnsRuleTest {

    data class Result(
        val host: String,
        val qtype: Int,
        val blocked: Boolean,
        val allow: Boolean,
        val source: String,
        val rule: String,
        val important: Boolean
    )

    fun test(ctx: Context, input: String, qtype: Int = 1): Result? {
        val host = normalizeHost(input) ?: return null
        if (DnsGuard.matches(host)) {
            return Result(
                host, qtype, blocked = true, allow = false,
                source = "内置 DNS 保护",
                rule = "DnsGuard（禁止浏览器的自动加密 DNS 探测）",
                important = false
            )
        }
        Prefs.ensureInit(ctx)
        val subs = Prefs.loadSubs().filter { it.enabled }
        val loaded = SubStore.loadTagged(ctx, subs)
        val sources = loaded.map { it.second }
        val sourceTags = loaded.map { it.first.id }
        val builtinDns = if (Prefs.builtinEnabled) {
            BuiltinRules.text(ctx, BuiltinRules.SCOPE_DNS, Prefs.builtinDisabled)
        } else ""
        val engine = RuleEngine()
        val shared = engine.prepare(sources, Prefs.customRules, sourceTags)
        engine.use(shared, listOf(builtinDns))
        val m = engine.explain(host, qtype) ?: return null
        val sourceName = when (m.tag) {
            RuleEngine.TAG_CUSTOM -> "自定义规则"
            RuleEngine.TAG_CRITICAL -> "关键域名保护"
            RuleEngine.TAG_BUILTIN -> Prefs.builtinName
            else -> subs.firstOrNull { it.id == m.tag }?.name ?: m.tag
        }
        return Result(host, qtype, m.blocked, m.allow, sourceName, m.rule, m.important)
    }

    /** 只做域名归一化，不判断域名是否有效；无效输入返回 null。 */
    fun normalizeHost(input: String): String? {
        var s = input.trim().lowercase()
        if (s.isEmpty()) return null
        val scheme = s.indexOf("://")
        if (scheme > 0) s = s.substring(scheme + 3)
        val slash = s.indexOf('/')
        if (slash >= 0) s = s.substring(0, slash)
        s = s.trimEnd('.')
        if (s.startsWith("www.")) s = s.removePrefix("www.")
        if (s.length < 3 || s.length > 255) return null
        if (s.any { it.isWhitespace() || it == ':' || it == '@' }) return null
        if (!s.contains('.')) return null
        if (!s[0].isLetterOrDigit()) return null
        if (!s.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) return null
        return s
    }

    fun typeName(qtype: Int): String = when (qtype) {
        1 -> "A"
        28 -> "AAAA"
        65 -> "HTTPS"
        else -> "TYPE$qtype"
    }
}
