package com.shielddns.android

class RuleEngine {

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

        var size = 0
            private set

        fun add(rule: String) {
            size++
            val tail = rule.substringAfterLast('*')
            when {

                tail.isEmpty() || tail == "." -> general.add(rule)
                tail.startsWith(".") -> bySuffix.getOrPut(tail.substring(1)) { ArrayList(2) }.add(rule)
                else -> byTail.add(tail to rule)
            }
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

        var size = 0
            private set

        var blockedCount = 0
            private set

        var allowCount = 0
            private set

        fun add(base: String, allow: Boolean, deny: List<String>, wild: Boolean) {
            val rule = DenyRule(allow, base, deny)
            if (wild) general.add(rule) else byBase.getOrPut(base) { ArrayList(2) }.add(rule)
            size++
            if (allow) allowCount++ else blockedCount++
        }

        fun allRules(): List<DenyRule> {
            if (size == 0) return emptyList()
            val out = ArrayList<DenyRule>(size)
            for (list in byBase.values) out.addAll(list)
            out.addAll(general)
            return out
        }
    }

    internal class DenyRule(val allow: Boolean, val base: String, val deny: List<String>) {

        fun exempt(host: String): Boolean {
            for (d in deny) {
                if (host == d) return true
                val n = host.length - d.length
                if (n > 0 && host[n - 1] == '.' && host.endsWith(d)) return true
            }
            return false
        }
    }

    internal class Layer(

        val tag: String,
        val blocked: Set<String>,
        val allowed: Set<String>,
        val wildBlocked: WildSet,
        val wildAllowed: WildSet,
        val deny: DenySet
    ) {

        val blockedTotal: Int get() = blocked.size + wildBlocked.size + deny.blockedCount
        val allowTotal: Int get() = allowed.size + wildAllowed.size + deny.allowCount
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
        val layers: List<Layer>,
        val suffix: HashMap<String, Int>,
        val wildSuffix: HashMap<String, Array<WildRule>>,
        val wildTail: Array<WildRule>,
        val wildGeneral: Array<WildRule>,
        val denySuffix: HashMap<String, Array<DenyHit>>,
        val denyGeneral: Array<DenyHit>
    )

    internal class DenyHit(val layer: Int, val allow: Boolean, val base: String, val deny: List<String>) {
        fun exempt(host: String): Boolean {
            for (d in deny) {
                if (host == d) return true
                val n = host.length - d.length
                if (n > 0 && host[n - 1] == '.' && host.endsWith(d)) return true
            }
            return false
        }
    }

    internal class WildRule(
        val layer: Int,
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
            ?: parseLayer(TAG_CRITICAL, CriticalHosts.TEXT).also { criticalLayer = it }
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

        table = buildTable(ordered)
        var b = shared.blockedTotal
        var a = shared.allowTotal
        builtin.forEach { b += it.blockedTotal; a += it.allowTotal }
        blockedCount = b
        allowCount = a
        ruleCount = b + a
    }

    fun rebuild(
        sources: List<String>,
        custom: String = "",
        fallback: List<String> = emptyList(),
        sourceTags: List<String> = emptyList()
    ) {
        use(prepare(sources, custom, sourceTags), fallback)
    }

    fun check(host: String): String? {
        if (host.isEmpty()) return null
        val t = table ?: return null
        val d = decide(t, host)
        if (d < 0) return null

        if (d and 1 == 1) return null
        return t.layers[d ushr 1].tag
    }

    fun isBlocked(host: String): Boolean = check(host) != null

    fun isAllowed(host: String): Boolean {
        if (host.isEmpty()) return false
        val t = table ?: return false
        val d = decide(t, host)
        return d >= 0 && (d and 1) == 1
    }

    private fun parseLayer(tag: String, text: String): Layer {
        val bl = HashSet<String>()
        val al = HashSet<String>()
        val wb = WildSet()
        val wa = WildSet()
        val deny = DenySet()
        parseInto(text, bl, al, wb, wa, deny)
        return Layer(tag, bl, al, wb, wa, deny)
    }

    private fun encode(layer: Int, allow: Boolean): Int = (layer shl 1) or (if (allow) 1 else 0)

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

    private fun buildTable(layers: List<Layer>): Merged {
        var total = 0
        for (l in layers) total += l.blocked.size + l.allowed.size
        val suffix = HashMap<String, Int>((total * 4 / 3) + 16)
        layers.forEachIndexed { idx, l ->
            for (s in l.allowed) suffix.putIfAbsent(s, encode(idx, true))
            for (s in l.blocked) suffix.putIfAbsent(s, encode(idx, false))
        }

        val wild = ArrayList<WildRule>(32)
        layers.forEachIndexed { idx, l ->
            for (r in l.wildAllowed.allRules()) {
                wild.add(WildRule(idx, true, r, r.substringAfterLast('*')))
            }
            for (r in l.wildBlocked.allRules()) {
                wild.add(WildRule(idx, false, r, r.substringAfterLast('*')))
            }
        }
        wild.sortWith(compareBy<WildRule> { it.layer }.thenBy { if (it.allow) 0 else 1 })

        val bySuffix = HashMap<String, MutableList<WildRule>>()
        val byTail = ArrayList<WildRule>()
        val general = ArrayList<WildRule>()
        for (w in wild) {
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
        layers.forEachIndexed { idx, l ->
            for (r in l.deny.allRules()) denyAll.add(DenyHit(idx, r.allow, r.base, r.deny))
        }
        val denyByBase = HashMap<String, MutableList<DenyHit>>()
        val denyGen = ArrayList<DenyHit>()
        for (d in denyAll) {
            if (d.base.contains('*')) denyGen.add(d)
            else denyByBase.getOrPut(d.base) { ArrayList(2) }.add(d)
        }
        val denySuffix = HashMap<String, Array<DenyHit>>(denyByBase.size * 2 + 1)
        for ((k, v) in denyByBase) denySuffix[k] = v.toTypedArray()

        return Merged(
            layers = layers,
            suffix = suffix,
            wildSuffix = wildSuffix,
            wildTail = byTail.toTypedArray(),
            wildGeneral = general.toTypedArray(),
            denySuffix = denySuffix,
            denyGeneral = denyGen.toTypedArray()
        )
    }

    private fun decide(t: Merged, host: String): Int {
        var d = suffixDecision(t, host)
        if (t.wildSuffix.isNotEmpty() || t.wildTail.isNotEmpty() || t.wildGeneral.isNotEmpty()) {
            d = better(d, wildDecision(t, host))
        }
        if (t.denySuffix.isNotEmpty() || t.denyGeneral.isNotEmpty()) {
            d = better(d, denyDecision(t, host))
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
                            best = better(best, encode(r.layer, r.allow))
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
                best = better(best, encode(r.layer, r.allow))
                break
            }
        }
        for (r in t.wildGeneral) {
            if (wildcardMatch(r.rule, host)) {
                best = better(best, encode(r.layer, r.allow))
                break
            }
        }
        return best
    }

    private fun denyDecision(t: Merged, host: String): Int {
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
                        if (!r.exempt(host)) best = better(best, encode(r.layer, r.allow))
                    }
                }
                val dot = host.indexOf('.', i)
                if (dot < 0) break
                i = dot + 1
                if (i >= host.length) break
            }
        }
        for (r in t.denyGeneral) {
            if (wildcardMatch(r.base, host) && !r.exempt(host)) {
                best = better(best, encode(r.layer, r.allow))
            }
        }
        return best
    }

    private fun parseInto(
        text: String,
        bl: HashSet<String>,
        al: HashSet<String>,
        wildBlock: WildSet,
        wildAllow: WildSet,
        denySet: DenySet
    ) {
        text.lineSequence().forEach { raw ->
            val line = raw.trim()
            if (line.isEmpty()) return@forEach
            if (line.startsWith("!") || line.startsWith("#")) return@forEach
            if (line.contains("##") || line.contains("#@#") || line.contains("#?#")) return@forEach

            var rule = line
            var exception = false
            if (rule.startsWith("@@")) {
                exception = true
                rule = rule.substring(2).trim()
            }
            if (rule.isEmpty()) return@forEach

            val dollar = rule.indexOf('$')
            var denyList: List<String>? = null
            if (dollar >= 0) {

                val opt = RuleOptions.parse(rule, dollar)
                if (opt.unsupported != null) return@forEach
                denyList = opt.deny
                rule = rule.substring(0, dollar)
            }
            if (rule.startsWith("@@")) return@forEach
            if (rule.startsWith("/")) return@forEach
            if (rule.contains("[")) return@forEach
            if (rule.startsWith("||")) rule = rule.substring(2)
            if (rule.startsWith("|")) rule = rule.substring(1)
            if (rule.endsWith("^")) rule = rule.dropLast(1)
            if (rule.endsWith("|")) rule = rule.dropLast(1)
            if (rule.isEmpty()) return@forEach

            val hostsNames = hostLineDomains(rule)
            if (hostsNames != null) {

                if (denyList != null) return@forEach
                val target = if (exception) al else bl
                for (name in hostsNames) canonicalDomain(name)?.let { target.add(it) }
                return@forEach
            }

            if (rule.indexOf('/') >= 0 || rule.indexOf(':') >= 0) return@forEach

            rule = rule.lowercase()

            if (rule.contains("*")) {
                if (denyList != null) {

                    if (denySet.size < maxWild && rule.length <= 200) {
                        denySet.add(rule, exception, denyList, wild = true)
                    }
                } else {
                    val target = if (exception) wildAllow else wildBlock

                    if (target.size < maxWild && rule.length <= 200) target.add(rule)
                }
                return@forEach
            }

            if (denyList != null) {

                canonicalDomain(rule)?.let { denySet.add(it, exception, denyList, wild = false) }
                return@forEach
            }

            canonicalDomain(rule)?.let { if (exception) al.add(it) else bl.add(it) }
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
}

internal object RuleOptions {

    private val HARMLESS = setOf("important", "all")

    internal data class Parsed(val unsupported: String?, val deny: List<String>?)

    fun ignorable(rule: String, dollar: Int): Boolean {
        val p = parse(rule, dollar)
        return p.unsupported == null && p.deny == null
    }

    fun denyAllow(rule: String, dollar: Int): List<String>? = parse(rule, dollar).deny

    fun firstUnsupported(rule: String, dollar: Int): String? = parse(rule, dollar).unsupported

    internal fun parse(rule: String, dollar: Int): Parsed {

        if (dollar + 1 < rule.length && rule[dollar + 1] == '$') return Parsed("$$", null)
        var unsupported: String? = null
        var deny: MutableList<String>? = null
        for (part in rule.substring(dollar + 1).split(',')) {
            val opt = part.trim()
            if (opt.isEmpty()) continue
            val rawName = opt.substringBefore('=').trim()
            val name = rawName.lowercase()
            if (name in HARMLESS && !rawName.startsWith("~")) continue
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
            if (unsupported == null) unsupported = rawName.removePrefix("~")
        }
        if (unsupported != null) return Parsed(unsupported, null)
        return Parsed(null, deny?.takeIf { it.isNotEmpty() })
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
