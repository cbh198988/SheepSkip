package com.shielddns.android

class RuleEngine {

    data class Match(
        val allow: Boolean,
        val tag: String,
        val rule: String,
        val important: Boolean = false
    ) {
        val blocked: Boolean get() = !allow
    }

    data class ImportStats(
        val unique: Int,
        val blocked: Int,
        val allowed: Int,
        val duplicates: Int,
        val badfiltered: Int,
        val unsupported: Int,
        val invalid: Int,
        val ignored: Int
    )

    companion object {

        const val TAG_CUSTOM = "custom"

        const val TAG_BUILTIN = "builtin"

        const val TAG_CRITICAL = "critical"

        internal fun wildcardMatch(pattern: String, host: String): Boolean {
            var p = 0
            var h = 0
            var star = -1
            var retry = 0
            while (h < host.length) {
                if (p < pattern.length && pattern[p] == host[h]) {
                    p++
                    h++
                } else if (p < pattern.length && pattern[p] == '*') {
                    star = p++
                    retry = h
                } else if (star >= 0) {
                    p = star + 1
                    h = ++retry
                } else {
                    return false
                }
            }
            while (p < pattern.length && pattern[p] == '*') p++
            return p == pattern.length
        }
    }

    internal class WildSet {

        private val bySuffix = HashMap<String, MutableList<String>>()

        private val byTail = ArrayList<Pair<String, String>>()

        private val general = ArrayList<String>()

        private val seen = HashSet<String>()

        var size = 0
            private set

        fun add(rule: String): Boolean {
            if (!seen.add(rule)) return false
            size++
            val tail = rule.substringAfterLast('*')
            when {

                tail.isEmpty() || tail == "." -> general.add(rule)
                tail.startsWith(".") -> bySuffix.getOrPut(tail.substring(1)) { ArrayList(2) }.add(rule)
                else -> byTail.add(tail to rule)
            }
            return true
        }

        fun allRules(): List<String> {
            if (size == 0) return emptyList()
            val out = ArrayList<String>(size)
            for (list in bySuffix.values) out.addAll(list)
            for ((_, r) in byTail) out.add(r)
            out.addAll(general)
            return out
        }

        fun matches(host: String): Boolean {

            var i = 0
            while (true) {
                val list = bySuffix[host.substring(i)]
                if (list != null) {
                    for (r in list) if (wildcardMatch(r, host)) return true
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
            for ((tail, r) in byTail) if (host.endsWith(tail) && wildcardMatch(r, host)) return true
            for (r in general) if (wildcardMatch(r, host)) return true
            return false
        }
    }

    internal class DenySet {
        private val byBase = HashMap<String, MutableList<DenyRule>>()
        private val general = ArrayList<DenyRule>()
        private val seen = HashSet<String>()

        var size = 0
            private set

        var blockedCount = 0
            private set

        var allowCount = 0
            private set

        fun add(
            base: String,
            allow: Boolean,
            deny: List<String>,
            wild: Boolean,
            filter: DnsTypeFilter? = null
        ): Boolean {
            val key = (if (allow) "A" else "B") + "|" + base + "|" +
                deny.joinToString("|") + "|" + (filter?.canonical() ?: "*")
            if (!seen.add(key)) return false
            val rule = DenyRule(allow, base, deny, filter)
            if (wild) general.add(rule) else byBase.getOrPut(base) { ArrayList(2) }.add(rule)
            size++
            if (allow) allowCount++ else blockedCount++
            return true
        }

        fun allRules(): List<DenyRule> {
            if (size == 0) return emptyList()
            val out = ArrayList<DenyRule>(size)
            for (list in byBase.values) out.addAll(list)
            out.addAll(general)
            return out
        }
    }

    internal class DenyRule(
        val allow: Boolean,
        val base: String,
        val deny: List<String>,
        val filter: DnsTypeFilter? = null
    ) {

        fun exempt(host: String): Boolean {
            for (d in deny) {
                if (host == d) return true
                val n = host.length - d.length
                if (n > 0 && host[n - 1] == '.' && host.endsWith(d)) return true
            }
            return false
        }
    }

    internal class TypedSet {
        private val byBase = HashMap<String, MutableList<TypedRule>>()
        private val general = ArrayList<TypedRule>()
        private val seen = HashSet<String>()

        var size = 0
            private set

        var blockedCount = 0
            private set

        var allowCount = 0
            private set

        fun add(base: String, allow: Boolean, filter: DnsTypeFilter, wild: Boolean): Boolean {
            val key = (if (allow) "A" else "B") + "|" + base + "|" + filter.canonical() + "|" + (if (wild) "w" else "b")
            if (!seen.add(key)) return false
            val rule = TypedRule(allow, base, filter, wild)
            if (wild) general.add(rule) else byBase.getOrPut(base) { ArrayList(2) }.add(rule)
            size++
            if (allow) allowCount++ else blockedCount++
            return true
        }

        fun allRules(): List<TypedRule> {
            if (size == 0) return emptyList()
            val out = ArrayList<TypedRule>(size)
            for (list in byBase.values) out.addAll(list)
            out.addAll(general)
            return out
        }
    }

    internal class TypedRule(
        val allow: Boolean,
        val base: String,
        val filter: DnsTypeFilter,
        val wild: Boolean
    )

    internal class RuleSet {
        val blocked = HashSet<String>()
        val allowed = HashSet<String>()
        val wildBlocked = WildSet()
        val wildAllowed = WildSet()
        val deny = DenySet()
        val typed = TypedSet()

        val blockedTotal: Int
            get() = blocked.size + wildBlocked.size + deny.blockedCount + typed.blockedCount

        val allowTotal: Int
            get() = allowed.size + wildAllowed.size + deny.allowCount + typed.allowCount

        fun isEmpty(): Boolean = blocked.isEmpty() && allowed.isEmpty() &&
            wildBlocked.size == 0 && wildAllowed.size == 0 && deny.size == 0 && typed.size == 0

        fun addExact(domain: String, allow: Boolean): Boolean =
            if (allow) allowed.add(domain) else blocked.add(domain)
    }

    internal class Layer(
        val tag: String,
        val normal: RuleSet,
        val important: RuleSet
    ) {
        val blockedTotal: Int get() = normal.blockedTotal + important.blockedTotal
        val allowTotal: Int get() = normal.allowTotal + important.allowTotal
    }

    internal class SharedLayers internal constructor(
        internal val custom: Layer?,
        internal val critical: Layer,
        internal val subs: List<Layer>,
        internal val blockedTotal: Int,
        internal val allowTotal: Int
    )

    @Volatile
    private var table: Merged? = null

    internal class Merged(
        val tags: Array<String>,
        val importantTiers: Int,
        val suffix: HashMap<String, Int>,
        val wildSuffix: HashMap<String, Array<WildRule>>,
        val wildTail: Array<WildRule>,
        val wildGeneral: Array<WildRule>,
        val denySuffix: HashMap<String, Array<DenyHit>>,
        val denyGeneral: Array<DenyHit>,
        val denySuffix: HashMap<String, Array<DenyHit>>,
        val denyGeneral: Array<DenyHit>,
        val typedSuffix: HashMap<String, Array<TypedHit>>,
        val typedGeneral: Array<TypedHit>,
        val blockedTotal: Int,
        val allowTotal: Int
    )

    internal class DenyHit(
        val tier: Int,
        val allow: Boolean,
        val base: String,
        val deny: List<String>,
        val filter: DnsTypeFilter?
    ) {
        fun exempt(host: String): Boolean {
            for (d in deny) {
                if (host == d) return true
                val n = host.length - d.length
                if (n > 0 && host[n - 1] == '.' && host.endsWith(d)) return true
            }
            return false
        }
    }

    internal class TypedHit(
        val tier: Int,
        val allow: Boolean,
        val base: String,
        val filter: DnsTypeFilter
    )

    internal class WildRule(
        val tier: Int,
        val allow: Boolean,
        val rule: String,
        val tail: String
    )

    internal class SuffixView(private val host: String) : CharSequence {
        var start: Int = 0

        override val length: Int get() = host.length - start

        override fun get(index: Int): Char = host[start + index]

        override fun subSequence(startIndex: Int, endIndex: Int): CharSequence =
            host.substring(start + startIndex, start + endIndex)

        override fun hashCode(): Int {
            var h = 0
            for (i in start until host.length) h = 31 * h + host[i].code
            return h
        }

        override fun equals(other: Any?): Boolean {
            if (other !is String) return false
            val n = host.length - start
            if (other.length != n) return false
            for (i in 0 until n) if (other[i] != host[start + i]) return false
            return true
        }

        override fun toString(): String = host.substring(start)
    }

    @Volatile
    private var criticalLayer: Layer? = null

    private val maxWild = 2000

    @Volatile
    var ruleCount: Int = 0
        private set

    @Volatile
    var blockedCount: Int = 0
        private set

    @Volatile
    var allowCount: Int = 0
        private set

    internal fun prepare(
        sources: List<String>,
        custom: String = "",
        sourceTags: List<String> = emptyList()
    ): SharedLayers {
        val customLayer = if (custom.isNotBlank()) parseLayer(TAG_CUSTOM, custom) else null
        val subLayers = ArrayList<Layer>(sources.size)
        sources.forEachIndexed { i, text ->
            if (text.isNotBlank()) {
                subLayers.add(parseLayer(sourceTags.getOrNull(i) ?: "sub:$i", text))
            }
        }
        val critical = criticalLayer
            ?: parseLayerDetailed(TAG_CRITICAL, CriticalHosts.TEXT, forceImportant = true).first
                .also { criticalLayer = it }
        var b = customLayer?.blockedTotal ?: 0
        var a = customLayer?.allowTotal ?: 0
        subLayers.forEach { b += it.blockedTotal; a += it.allowTotal }
        return SharedLayers(customLayer, critical, subLayers, b, a)
    }

    internal fun use(shared: SharedLayers, fallback: List<String> = emptyList()) {
        val builtin = fallback.mapNotNull { if (it.isBlank()) null else parseLayer(TAG_BUILTIN, it) }
        val ordered = ArrayList<Layer>(shared.subs.size + builtin.size + 2)
        shared.custom?.let { ordered.add(it) }
        ordered.add(shared.critical)
        ordered.addAll(builtin)
        ordered.addAll(shared.subs)

        val tiers = ArrayList<Pair<String, RuleSet>>(ordered.size * 2)
        var importantTiers = 0
        for (layer in ordered) {
            if (!layer.important.isEmpty()) {
                tiers.add(layer.tag to layer.important)
                importantTiers++
            }
        }
        for (layer in ordered) {
            if (!layer.normal.isEmpty()) tiers.add(layer.tag to layer.normal)
        }
        val built = buildTable(tiers, importantTiers)
        table = built
        blockedCount = built.blockedTotal
        allowCount = built.allowTotal
        ruleCount = built.blockedTotal + built.allowTotal
    }

    fun rebuild(
        sources: List<String>,
        custom: String = "",
        fallback: List<String> = emptyList(),
        sourceTags: List<String> = emptyList()
    ) {
        use(prepare(sources, custom, sourceTags), fallback)
    }

    fun check(host: String, qtype: Int = 0): String? {
        if (host.isEmpty()) return null
        val t = table ?: return null
        val d = decide(t, host, qtype)
        if (d < 0) return null

        if (d and 1 == 1) return null
        return t.tags[d ushr 1]
    }

    fun isBlocked(host: String, qtype: Int = 0): Boolean = check(host, qtype) != null

    fun isAllowed(host: String, qtype: Int = 0): Boolean {
        if (host.isEmpty()) return false
        val t = table ?: return false
        val d = decide(t, host, qtype)
        return d >= 0 && (d and 1) == 1
    }

    /**
     * 规则测试：返回最终生效的放行/拦截规则；未命中返回 null。
     * 走和实际匹配相同的优先级表，只多构造一条规则文案，不在查询热路径调用。
     */
    fun explain(host: String, qtype: Int = 1): Match? {
        if (host.isEmpty()) return null
        val t = table ?: return null
        var best = -1
        var bestRule: String? = null
        var bestImportant = false

        // 精确域名
        if (t.suffix.isNotEmpty()) {
            val view = SuffixView(host)
            var i = 0
            while (true) {
                val v = lookupInt(t.suffix, view, i)
                if (v >= 0) {
                    val suffix = host.substring(i)
                    val allow = (v and 1) == 1
                    val imp = (v ushr 1) < t.importantTiers
                    val rule = (if (allow) "@@" else "") + "||" + suffix + "^" + (if (imp) "\$important" else "")
                    best = if (best < 0) v else better(best, v)
                    if (best == v) {
                        bestRule = rule
                        bestImportant = imp
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }

        // 通配符
        if (t.wildSuffix.isNotEmpty()) {
            val view = SuffixView(host)
            var i = 0
            while (true) {
                val bucket = lookupWild(t.wildSuffix, view, i)
                if (bucket != null) {
                    for (r in bucket) {
                        if (wildcardMatch(r.rule, host)) {
                            val code = encode(r.tier, r.allow)
                            val chosen = if (best < 0) code else better(best, code)
                            if (best < 0 || chosen == code) {
                                val rule = (if (r.allow) "@@" else "") + "||" + r.rule + "^" +
                                    (if (r.tier < t.importantTiers) "\$important" else "")
                                best = code
                                bestRule = rule
                                bestImportant = r.tier < t.importantTiers
                            }
                        }
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }
        for (r in t.wildTail) {
            if (host.endsWith(r.tail) && wildcardMatch(r.rule, host)) {
                val code = encode(r.tier, r.allow)
                val chosen = if (best < 0) code else better(best, code)
                if (best < 0 || chosen == code) {
                    best = code
                    bestRule = (if (r.allow) "@@" else "") + "||" + r.rule + "^" +
                        (if (r.tier < t.importantTiers) "\$important" else "")
                    bestImportant = r.tier < t.importantTiers
                }
            }
        }
        for (r in t.wildGeneral) {
            if (wildcardMatch(r.rule, host)) {
                val code = encode(r.tier, r.allow)
                val chosen = if (best < 0) code else better(best, code)
                if (best < 0 || chosen == code) {
                    best = code
                    bestRule = (if (r.allow) "@@" else "") + "||" + r.rule + "^" +
                        (if (r.tier < t.importantTiers) "\$important" else "")
                    bestImportant = r.tier < t.importantTiers
                }
            }
        }

        // denyallow
        if (t.denySuffix.isNotEmpty()) {
            val view = SuffixView(host)
            var i = 0
            while (true) {
                view.start = i
                @Suppress("UNCHECKED_CAST")
                val bucket = (t.denySuffix as Map<Any, Array<DenyHit>>)[view]
                if (bucket != null) {
                    for (r in bucket) {
                        if (r.filter?.matches(qtype) == false) continue
                        if (r.exempt(host)) continue
                        val code = encode(r.tier, r.allow)
                        val chosen = if (best < 0) code else better(best, code)
                        if (best < 0 || chosen == code) {
                            best = code
                            bestRule = denyRuleText(r, t.importantTiers)
                            bestImportant = r.tier < t.importantTiers
                        }
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }
        for (r in t.denyGeneral) {
            if (r.filter?.matches(qtype) == false) continue
            if (wildcardMatch(r.base, host) && !r.exempt(host)) {
                val code = encode(r.tier, r.allow)
                val chosen = if (best < 0) code else better(best, code)
                if (best < 0 || chosen == code) {
                    best = code
                    bestRule = denyRuleText(r, t.importantTiers)
                    bestImportant = r.tier < t.importantTiers
                }
            }
        }

        // dnstype 条件规则
        if (qtype > 0 && (t.typedSuffix.isNotEmpty() || t.typedGeneral.isNotEmpty())) {
            if (t.typedSuffix.isNotEmpty()) {
                val view = SuffixView(host)
                var i = 0
                while (true) {
                    view.start = i
                    @Suppress("UNCHECKED_CAST")
                    val bucket = (t.typedSuffix as Map<Any, Array<TypedHit>>)[view]
                    if (bucket != null) {
                        for (r in bucket) {
                            if (!r.filter.matches(qtype)) continue
                            val code = encode(r.tier, r.allow)
                            val chosen = if (best < 0) code else better(best, code)
                            if (best < 0 || chosen == code) {
                                best = code
                                bestRule = typedRuleText(r, t.importantTiers)
                                bestImportant = r.tier < t.importantTiers
                            }
                        }
                    }
                    val dot = host.indexOf('.', i)
                    if (dot < 0) break
                    i = dot + 1
                    if (i >= host.length) break
                }
            }
            for (r in t.typedGeneral) {
                if (r.filter.matches(qtype) && wildcardMatch(r.base, host)) {
                    val code = encode(r.tier, r.allow)
                    val chosen = if (best < 0) code else better(best, code)
                    if (best < 0 || chosen == code) {
                        best = code
                        bestRule = typedRuleText(r, t.importantTiers)
                        bestImportant = r.tier < t.importantTiers
                    }
                }
            }
        }

        if (best < 0) return null
        return Match(
            allow = (best and 1) == 1,
            tag = t.tags[best ushr 1],
            rule = bestRule.orEmpty(),
            important = bestImportant
        )
    }

    private fun denyRuleText(r: DenyHit, importantTiers: Int): String {
        val prefix = if (r.allow) "@@" else ""
        var text = prefix + "||" + r.base + "^" + "\$denyallow=" + r.deny.joinToString("|")
        if (r.filter != null) text += ",dnstype=" + r.filter.display()
        if (r.tier < importantTiers) text += ",important"
        return text
    }

    private fun typedRuleText(r: TypedHit, importantTiers: Int): String {
        val prefix = if (r.allow) "@@" else ""
        var text = prefix + "||" + r.base + "^" + "\$dnstype=" + r.filter.display()
        if (r.tier < importantTiers) text += ",important"
        return text
    }

    private fun parseLayer(tag: String, text: String): Layer = parseLayerDetailed(tag, text).first

    internal fun analyze(text: String): ImportStats {
        val (layer, stats) = parseLayerDetailed("analyze", text)
        val blocked = layer.blockedTotal
        val allowed = layer.allowTotal
        return ImportStats(
            unique = blocked + allowed,
            blocked = blocked,
            allowed = allowed,
            duplicates = stats.duplicates,
            badfiltered = stats.badfiltered,
            unsupported = stats.unsupported,
            invalid = stats.invalid,
            ignored = stats.ignored
        )
    }

    private fun parseLayerDetailed(
        tag: String,
        text: String,
        forceImportant: Boolean = false
    ): Pair<Layer, ParseCounter> {
        val normal = RuleSet()
        val important = RuleSet()
        val stats = ParseCounter()
        parseInto(text, normal, important, stats, forceImportant)
        return Layer(tag, normal, important) to stats
    }

    private fun encode(tier: Int, allow: Boolean): Int = (tier shl 1) or (if (allow) 1 else 0)

    private fun better(a: Int, b: Int): Int {
        if (a < 0) return b
        if (b < 0) return a
        val la = a ushr 1
        val lb = b ushr 1
        if (la != lb) return if (la < lb) a else b
        return if (a and 1 == 1) a else b
    }

    private fun lookupInt(map: HashMap<String, Int>, view: SuffixView, start: Int): Int {
        view.start = start
        @Suppress("UNCHECKED_CAST")
        return (map as Map<Any, Int>)[view] ?: -1
    }

    private fun lookupWild(
        map: HashMap<String, Array<WildRule>>,
        view: SuffixView,
        start: Int
    ): Array<WildRule>? {
        view.start = start
        @Suppress("UNCHECKED_CAST")
        return (map as Map<Any, Array<WildRule>>)[view]
    }

    private fun buildTable(tiers: List<Pair<String, RuleSet>>, importantTiers: Int): Merged {
        var total = 0
        for ((_, rs) in tiers) total += rs.blocked.size + rs.allowed.size
        val suffix = HashMap<String, Int>((total * 4 / 3) + 16)
        tiers.forEachIndexed { idx, (_, rs) ->
            for (s in rs.allowed) suffix.putIfAbsent(s, encode(idx, true))
            for (s in rs.blocked) suffix.putIfAbsent(s, encode(idx, false))
        }

        val wild = ArrayList<WildRule>(32)
        tiers.forEachIndexed { idx, (_, rs) ->
            for (r in rs.wildAllowed.allRules()) {
                wild.add(WildRule(idx, true, r, r.substringAfterLast('*')))
            }
            for (r in rs.wildBlocked.allRules()) {
                wild.add(WildRule(idx, false, r, r.substringAfterLast('*')))
            }
        }
        wild.sortWith(compareBy<WildRule> { it.tier }.thenBy { if (it.allow) 0 else 1 })

        val bySuffix = HashMap<String, MutableList<WildRule>>()
        val byTail = ArrayList<WildRule>()
        val general = ArrayList<WildRule>()
        val wildSeen = HashSet<String>()
        var wildBlocked = 0
        var wildAllowed = 0
        for (w in wild) {
            // 同一通配规则跨订阅只保留优先级最高的一条；同层内 allow 已排在 block 前。
            if (!wildSeen.add(w.rule)) continue
            if (tiers[w.tier].first != TAG_CRITICAL) {
                if (w.allow) wildAllowed++ else wildBlocked++
            }
            when {
                w.tail.isEmpty() || w.tail == "." -> general.add(w)
                w.tail.startsWith(".") ->
                    bySuffix.getOrPut(w.tail.substring(1)) { ArrayList(2) }.add(w)
                else -> byTail.add(w)
            }
        }
        val wildSuffix = HashMap<String, Array<WildRule>>(bySuffix.size * 2 + 1)
        for ((k, v) in bySuffix) wildSuffix[k] = v.toTypedArray()

        val denyAll = ArrayList<DenyHit>(16)
        tiers.forEachIndexed { idx, (_, rs) ->
            for (r in rs.deny.allRules()) denyAll.add(DenyHit(idx, r.allow, r.base, r.deny, r.filter))
        }
        denyAll.sortWith(compareBy<DenyHit> { it.tier }.thenBy { if (it.allow) 0 else 1 })
        val denyByBase = HashMap<String, MutableList<DenyHit>>()
        val denyGen = ArrayList<DenyHit>()
        val denySeen = HashSet<String>()
        var denyBlocked = 0
        var denyAllowed = 0
        for (d in denyAll) {
            val key = d.base + "|" + d.deny.joinToString("|") + "|" + (d.filter?.canonical() ?: "*")
            if (!denySeen.add(key)) continue
            if (tiers[d.tier].first != TAG_CRITICAL) {
                if (d.allow) denyAllowed++ else denyBlocked++
            }
            if (d.base.contains('*')) denyGen.add(d)
            else denyByBase.getOrPut(d.base) { ArrayList(2) }.add(d)
        }
        val denySuffix = HashMap<String, Array<DenyHit>>(denyByBase.size * 2 + 1)
        for ((k, v) in denyByBase) denySuffix[k] = v.toTypedArray()

        val typedAll = ArrayList<TypedHit>(8)
        tiers.forEachIndexed { idx, (_, rs) ->
            for (r in rs.typed.allRules()) typedAll.add(TypedHit(idx, r.allow, r.base, r.filter))
        }
        typedAll.sortWith(compareBy<TypedHit> { it.tier }.thenBy { if (it.allow) 0 else 1 })
        val typedByBase = HashMap<String, MutableList<TypedHit>>()
        val typedGen = ArrayList<TypedHit>()
        val typedSeen = HashSet<String>()
        var typedBlocked = 0
        var typedAllowed = 0
        for (r in typedAll) {
            val key = r.base + "|" + r.filter.canonical()
            if (!typedSeen.add(key)) continue
            if (tiers[r.tier].first != TAG_CRITICAL) {
                if (r.allow) typedAllowed++ else typedBlocked++
            }
            if (r.base.contains('*')) typedGen.add(r)
            else typedByBase.getOrPut(r.base) { ArrayList(2) }.add(r)
        }
        val typedSuffix = HashMap<String, Array<TypedHit>>(typedByBase.size * 2 + 1)
        for ((k, v) in typedByBase) typedSuffix[k] = v.toTypedArray()

        var exactBlocked = 0
        var exactAllowed = 0
        for (v in suffix.values) {
            if (TAG_CRITICAL == tiers[v ushr 1].first) continue
            if ((v and 1) == 1) exactAllowed++ else exactBlocked++
        }
        val blocked = exactBlocked + wildBlocked + denyBlocked + typedBlocked
        val allowed = exactAllowed + wildAllowed + denyAllowed + typedAllowed

        return Merged(
            tags = Array(tiers.size) { tiers[it].first },
            importantTiers = importantTiers,
            suffix = suffix,
            wildSuffix = wildSuffix,
            wildTail = byTail.toTypedArray(),
            wildGeneral = general.toTypedArray(),
            denySuffix = denySuffix,
            denyGeneral = denyGen.toTypedArray(),
            typedSuffix = typedSuffix,
            typedGeneral = typedGen.toTypedArray(),
            blockedTotal = blocked,
            allowTotal = allowed
        )
    }

    private fun decide(t: Merged, host: String, qtype: Int): Int {
        var d = suffixDecision(t, host)
        if (t.wildSuffix.isNotEmpty() || t.wildTail.isNotEmpty() || t.wildGeneral.isNotEmpty()) {
            d = better(d, wildDecision(t, host))
        }
        if (t.denySuffix.isNotEmpty() || t.denyGeneral.isNotEmpty()) {
            d = better(d, denyDecision(t, host, qtype))
        }
        if (qtype > 0 && (t.typedSuffix.isNotEmpty() || t.typedGeneral.isNotEmpty())) {
            d = better(d, typedDecision(t, host, qtype))
        }
        return d
    }

    private fun suffixDecision(t: Merged, host: String): Int {
        val map = t.suffix
        if (map.isEmpty()) return -1
        val view = SuffixView(host)
        var best = -1
        var i = 0
        while (true) {
            val v = lookupInt(map, view, i)
            if (v >= 0) best = better(best, v)
            val dot = host.indexOf('.', i)
            if (dot < 0) break
            i = dot + 1
            if (i >= host.length) break
        }
        return best
    }

    private fun wildDecision(t: Merged, host: String): Int {
        var best = -1
        if (t.wildSuffix.isNotEmpty()) {
            val view = SuffixView(host)
            var i = 0
            while (true) {
                val bucket = lookupWild(t.wildSuffix, view, i)
                if (bucket != null) {
                    for (r in bucket) {
                        if (wildcardMatch(r.rule, host)) {
                            best = better(best, encode(r.tier, r.allow))
                            break
                        }
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }
        for (r in t.wildTail) {
            if (host.endsWith(r.tail) && wildcardMatch(r.rule, host)) {
                best = better(best, encode(r.tier, r.allow))
                break
            }
        }
        for (r in t.wildGeneral) {
            if (wildcardMatch(r.rule, host)) {
                best = better(best, encode(r.tier, r.allow))
                break
            }
        }
        return best
    }

    private fun denyDecision(t: Merged, host: String, qtype: Int): Int {
        var best = -1
        if (t.denySuffix.isNotEmpty()) {
            val view = SuffixView(host)
            var i = 0
            while (true) {
                view.start = i
                @Suppress("UNCHECKED_CAST")
                val bucket = (t.denySuffix as Map<Any, Array<DenyHit>>)[view]
                if (bucket != null) {
                    for (r in bucket) {
                        if (r.filter?.matches(qtype) == false) continue
                        if (!r.exempt(host)) best = better(best, encode(r.tier, r.allow))
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }
        for (r in t.denyGeneral) {
            if (r.filter?.matches(qtype) == false) continue
            if (wildcardMatch(r.base, host) && !r.exempt(host)) {
                best = better(best, encode(r.tier, r.allow))
            }
        }
        return best
    }

    private fun typedDecision(t: Merged, host: String, qtype: Int): Int {
        var best = -1
        if (t.typedSuffix.isNotEmpty()) {
            val view = SuffixView(host)
            var i = 0
            while (true) {
                view.start = i
                @Suppress("UNCHECKED_CAST")
                val bucket = (t.typedSuffix as Map<Any, Array<TypedHit>>)[view]
                if (bucket != null) {
                    for (r in bucket) {
                        if (r.filter.matches(qtype)) best = better(best, encode(r.tier, r.allow))
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }
        for (r in t.typedGeneral) {
            if (r.filter.matches(qtype) && wildcardMatch(r.base, host)) {
                best = better(best, encode(r.tier, r.allow))
            }
        }
        return best
    }

    private class ParseCounter {
        var duplicates = 0
        var unsupported = 0
        var invalid = 0
        var ignored = 0
        var badfiltered = 0
        var badfilterDirectives = 0
    }

    private fun parseInto(
        text: String,
        normal: RuleSet,
        important: RuleSet,
        stats: ParseCounter,
        forceImportant: Boolean = false
    ) {
        val hasBadFilter = text.contains("badfilter", ignoreCase = true)
        val badKeys = if (hasBadFilter) {
            val keys = HashSet<String>()
            text.lineSequence().forEach { raw ->
                val line = raw.trim().removePrefix("\uFEFF").trim()
                if (isBadFilterDirective(line)) {
                    normalizedRuleKey(line)?.let { keys.add(it) }
                }
            }
            keys
        } else HashSet()

        text.lineSequence().forEach { raw ->
            val line = raw.trim().removePrefix("\uFEFF").trim()
            if (line.isEmpty()) {
                stats.ignored++
                return@forEach
            }
            if (line.startsWith("!") || line.startsWith("#")) {
                stats.ignored++
                return@forEach
            }
            if (line.contains("##") || line.contains("#@#") || line.contains("#?#")) {
                stats.ignored++
                return@forEach
            }
            if (hasBadFilter) {
                if (isBadFilterDirective(line)) {
                    stats.badfilterDirectives++
                    return@forEach
                }
                val key = normalizedRuleKey(line)
                if (key != null && key in badKeys) {
                    stats.badfiltered++
                    return@forEach
                }
            }

            var rule = line
            var exception = false
            if (rule.startsWith("@@")) {
                exception = true
                rule = rule.substring(2).trim()
            }
            if (rule.isEmpty()) {
                stats.invalid++
                return@forEach
            }

            val dollar = rule.indexOf('$')
            var denyList: List<String>? = null
            var dnsFilter: DnsTypeFilter? = null
            var isImportant = false
            if (dollar >= 0) {
                val opt = RuleOptions.parse(rule, dollar)
                if (opt.unsupported != null) {
                    stats.unsupported++
                    return@forEach
                }
                if (opt.badfilter) {
                    stats.badfilterDirectives++
                    return@forEach
                }
                denyList = opt.deny
                dnsFilter = opt.dnsType
                isImportant = opt.important
                rule = rule.substring(0, dollar)
            }
            if (rule.startsWith("@@")) return@forEach
            if (rule.startsWith("/")) {
                stats.invalid++
                return@forEach
            }
            if (rule.contains("[")) {
                stats.invalid++
                return@forEach
            }
            if (rule.startsWith("||")) rule = rule.substring(2)
            if (rule.startsWith("|")) rule = rule.substring(1)
            if (rule.endsWith("^")) rule = rule.dropLast(1)
            if (rule.endsWith("|")) rule = rule.dropLast(1)
            if (rule.isEmpty()) {
                stats.invalid++
                return@forEach
            }

            val target = if (isImportant || forceImportant) important else normal
            val hostsNames = hostLineDomains(rule)
            if (hostsNames != null) {
                if (denyList != null || dnsFilter != null) {
                    stats.unsupported++
                    return@forEach
                }
                for (name in hostsNames) {
                    val d = canonicalDomain(name)
                    if (d == null) {
                        stats.invalid++
                    } else if (!target.addExact(d, exception)) {
                        stats.duplicates++
                    }
                }
                return@forEach
            }

            if (rule.indexOf('/') >= 0 || rule.indexOf(':') >= 0) {
                stats.invalid++
                return@forEach
            }

            rule = rule.lowercase()

            if (rule.contains("*")) {
                if (rule.length > 200) {
                    stats.invalid++
                    return@forEach
                }
                val added = when {
                    denyList != null -> {
                        if (target.deny.size >= maxWild) false
                        else target.deny.add(rule, exception, denyList, wild = true, filter = dnsFilter)
                    }
                    dnsFilter != null -> {
                        if (target.typed.size >= maxWild) false
                        else target.typed.add(rule, exception, dnsFilter, wild = true)
                    }
                    else -> {
                        val ws = if (exception) target.wildAllowed else target.wildBlocked
                        if (ws.size >= maxWild) false else ws.add(rule)
                    }
                }
                if (!added) stats.duplicates++
                return@forEach
            }

            val base = canonicalDomain(rule)
            if (base == null) {
                stats.invalid++
                return@forEach
            }
            val added = when {
                denyList != null -> target.deny.add(base, exception, denyList, wild = false, filter = dnsFilter)
                dnsFilter != null -> target.typed.add(base, exception, dnsFilter, wild = false)
                else -> target.addExact(base, exception)
            }
            if (!added) stats.duplicates++
        }
    }

    private fun canonicalDomain(raw: String): String? {
        var s = raw.trim().lowercase()
        if (s.isEmpty()) return null
        val scheme = s.indexOf("://")
        if (scheme > 0) s = s.substring(scheme + 3)
        if (s.contains('/') || s.contains(':')) return null

        if (s.startsWith("www.")) s = s.removePrefix("www.")
        return if (isDomainLike(s)) s else null
    }

    private fun hostLineDomains(line: String): List<String>? {
        val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
        if (parts.size < 2) return null
        if (!looksLikeIp(parts[0])) return null
        return parts.drop(1)
    }

    private fun looksLikeIp(s: String): Boolean {
        if (s == "::") return true
        if (s.contains(':')) {

            return s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        }
        if (s.count { it == '.' } == 3) return s.all { it.isDigit() || it == '.' }
        return false
    }

    private fun isDomainLike(s: String): Boolean {
        if (s.length < 3 || s.length > 255) return false
        if (!s[0].isLetterOrDigit()) return false
        var dots = 0
        for (c in s) {
            when {
                c == '.' -> dots++
                c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' || c == ':' || c == '/' -> {
                }
                else -> return false
            }
        }
        if (dots == 0) return false
        return true
    }

    private fun isBadFilterDirective(line: String): Boolean {
        val dollar = line.indexOf('$')
        if (dollar < 0) return false
        return line.substring(dollar + 1).split(',').any { it.trim().lowercase() == "badfilter" }
    }

    private fun normalizedRuleKey(raw: String): String? {
        var s = raw.trim().removePrefix("\uFEFF").trim()
        if (s.isEmpty()) return null
        val exception = s.startsWith("@@")
        if (exception) s = s.substring(2).trim()
        val dollar = s.indexOf('$')
        val body = if (dollar >= 0) s.substring(0, dollar) else s
        val mods = if (dollar >= 0) {
            s.substring(dollar + 1).split(',')
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() && it != "badfilter" }
                .sorted()
                .joinToString(",")
        } else ""
        var p = body.trim().lowercase()
        if (p.isEmpty()) return null
        if (p.startsWith("||")) p = p.substring(2)
        else if (p.startsWith("|")) p = p.substring(1)
        if (p.endsWith("^")) p = p.dropLast(1)
        if (p.endsWith("|")) p = p.dropLast(1)
        if (p.isEmpty()) return null
        if (!p.contains('*')) p = canonicalDomain(p) ?: p
        return (if (exception) "@@" else "") + p + (if (mods.isEmpty()) "" else "\$" + mods)
    }
}

internal data class DnsTypeFilter(val types: Set<Int>, val negated: Boolean) {

    fun matches(qtype: Int): Boolean {
        if (qtype <= 0) return false
        val inside = types.contains(qtype)
        return if (negated) !inside else inside
    }

    fun canonical(): String =
        (if (negated) "~" else "") + types.sorted().joinToString("|")

    fun display(): String =
        (if (negated) "~" else "") + types.sorted().joinToString("|") { DnsTypes.name(it) }

    companion object {
        fun parse(raw: String, forceNegated: Boolean = false): DnsTypeFilter? {
            var negated = forceNegated
            val set = HashSet<Int>()
            for (part in raw.split('|')) {
                var t = part.trim().uppercase()
                if (t.isEmpty()) continue
                if (t.startsWith("~")) {
                    negated = true
                    t = t.substring(1).trim()
                    if (t.isEmpty()) return null
                }
                val code = DnsTypes.parse(t) ?: return null
                set.add(code)
            }
            if (set.isEmpty()) return null
            return DnsTypeFilter(set, negated)
        }
    }
}

internal object DnsTypes {
    private val CODES = mapOf(
        "A" to 1, "NS" to 2, "CNAME" to 5, "SOA" to 6, "PTR" to 12,
        "HINFO" to 13, "MX" to 15, "TXT" to 16, "RP" to 17, "AFSDB" to 18,
        "SIG" to 24, "KEY" to 25, "AAAA" to 28, "LOC" to 29, "SRV" to 33,
        "NAPTR" to 35, "KX" to 36, "CERT" to 37, "DNAME" to 39, "OPT" to 41,
        "APL" to 42, "DS" to 43, "SSHFP" to 44, "IPSECKEY" to 45, "RRSIG" to 46,
        "NSEC" to 47, "DNSKEY" to 48, "DHCID" to 49, "NSEC3" to 50,
        "NSEC3PARAM" to 51, "TLSA" to 52, "SMIMEA" to 53, "HIP" to 55,
        "CDS" to 59, "CDNSKEY" to 60, "OPENPGPKEY" to 61, "CSYNC" to 62,
        "ZONEMD" to 63, "SVCB" to 64, "HTTPS" to 65, "SPF" to 99, "TKEY" to 249,
        "TSIG" to 250, "IXFR" to 251, "AXFR" to 252, "MAILB" to 253,
        "MAILA" to 254, "ANY" to 255, "URI" to 256, "CAA" to 257
    )

    fun parse(raw: String): Int? {
        val t = raw.trim().uppercase()
        CODES[t]?.let { return it }
        if (t.startsWith("TYPE")) {
            val n = t.substring(4).toIntOrNull() ?: return null
            if (n in 1..65535) return n
        }
        return null
    }

    fun name(code: Int): String =
        CODES.entries.firstOrNull { it.value == code }?.key ?: "TYPE$code"
}

internal object RuleOptions {

    private val HARMLESS = setOf("all")

    internal data class Parsed(
        val unsupported: String?,
        val deny: List<String>?,
        val important: Boolean = false,
        val dnsType: DnsTypeFilter? = null,
        val badfilter: Boolean = false
    )

    fun ignorable(rule: String, dollar: Int): Boolean {
        val p = parse(rule, dollar)
        return p.unsupported == null && p.deny == null && p.dnsType == null
    }

    fun denyAllow(rule: String, dollar: Int): List<String>? = parse(rule, dollar).deny

    fun firstUnsupported(rule: String, dollar: Int): String? = parse(rule, dollar).unsupported

    internal fun parse(rule: String, dollar: Int): Parsed {

        if (dollar + 1 < rule.length && rule[dollar + 1] == '$') return Parsed("$$", null)
        var unsupported: String? = null
        var deny: MutableList<String>? = null
        var important = false
        var dnsFilter: DnsTypeFilter? = null
        var badfilter = false
        for (part in rule.substring(dollar + 1).split(',')) {
            val opt = part.trim()
            if (opt.isEmpty()) continue
            val rawName = opt.substringBefore('=').trim()
            val name = rawName.lowercase()
            if (name in HARMLESS && !rawName.startsWith("~")) continue
            if (name == "important" && !rawName.startsWith("~") && opt.indexOf('=') < 0) {
                important = true
                continue
            }
            if (name == "badfilter" && !rawName.startsWith("~") && opt.indexOf('=') < 0) {
                badfilter = true
                continue
            }
            if (name == "denyallow" && !rawName.startsWith("~")) {
                val values = denyValues(opt.substringAfter('=', ""))
                if (values == null) {
                    if (unsupported == null) unsupported = "denyallow"
                } else {
                    val list = deny
                    if (list == null) deny = ArrayList<String>(values.size + 2).apply { addAll(values) }
                    else list.addAll(values)
                }
                continue
            }
            if ((name == "dnstype" || name == "~dnstype") && opt.indexOf('=') > 0) {
                val parsed = DnsTypeFilter.parse(
                    opt.substringAfter('=', ""),
                    forceNegated = rawName.startsWith("~")
                )
                if (parsed == null) {
                    if (unsupported == null) unsupported = "dnstype"
                } else {
                    dnsFilter = if (dnsFilter == null) parsed else {
                        val merged = dnsFilter.types + parsed.types
                        DnsTypeFilter(merged, dnsFilter.negated || parsed.negated)
                    }
                }
                continue
            }
            if (unsupported == null) unsupported = rawName.removePrefix("~")
        }
        if (unsupported != null) return Parsed(unsupported, null)
        val denyFinal = deny?.map { it.trim().lowercase().trimEnd('.') }?.distinct()?.sorted()
        return Parsed(null, denyFinal?.takeIf { it.isNotEmpty() }, important, dnsFilter, badfilter)
    }

    private fun denyValues(raw: String): List<String>? {
        val out = ArrayList<String>(2)
        for (p in raw.split('|')) {
            val s = p.trim().lowercase().trimEnd('.')
            if (s.isEmpty()) continue
            if (!validDenyDomain(s)) return null
            out.add(s)
        }
        return out.takeIf { it.isNotEmpty() }
    }

    private fun validDenyDomain(s: String): Boolean {
        if (s.length !in 3..253) return false
        if (!s[0].isLetterOrDigit()) return false
        if (!s.contains('.')) return false
        if (s.contains("..")) return false
        return s.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' || it == '.' }
    }
}
