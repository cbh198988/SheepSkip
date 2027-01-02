package com.shielddns.android

object RuleLint {

    data class Issue(

        val line: Int,
        val source: String,
        val reason: String,

        val fatal: Boolean
    )

    data class Result(val valid: Int, val ignored: Int, val issues: List<Issue>) {
        val fatalCount: Int get() = issues.count { it.fatal }
        val warnCount: Int get() = issues.count { !it.fatal }
        val total: Int get() = valid
    }

    fun check(text: String): Result {
        if (text.isBlank()) return Result(0, 0, emptyList())
        var valid = 0
        var ignored = 0
        val issues = ArrayList<Issue>()
        text.lineSequence().forEachIndexed { idx, raw ->
            val line = raw.trim()
            val no = idx + 1
            when {
                line.isEmpty() -> Unit

                line.contains("##") || line.contains("#@#") || line.contains("#?#") ->
                    issues.add(Issue(no, line, "外观样式规则，DNS/SNI 层不支持", true))
                line.startsWith("!") || line.startsWith("#") -> ignored++

                line.startsWith("[") ->
                    issues.add(Issue(no, line, "分段标记 [dns]/[sni] 只用于内置规则，自定义里无效", true))
                line.startsWith("/") ->
                    issues.add(Issue(no, line, "正则规则不支持，请改写成域名或通配", true))
                else -> {
                    val body = if (line.startsWith("@@")) line.substring(2).trim() else line
                    val dollar = body.indexOf('$')
                    val unsupported = if (dollar >= 0) RuleOptions.firstUnsupported(body, dollar) else null
                    val bad = unrepresentable(line)
                    val domain = extractDomain(line)
                    when {

                        bad != null -> issues.add(Issue(no, line, bad, true))
                        domain == null -> issues.add(Issue(no, line, reasonFor(line), true))

                        unsupported != null -> issues.add(
                            Issue(
                                no, line,
                                if (unsupported == "denyallow") {

                                    "denyallow 的值为空或含非法域名，整条不生效"
                                } else if (unsupported == "dnstype") {
                                    "dnstype 的值无效（支持 A/AAAA/HTTPS/SVCB 等记录类型），整条不生效"
                                } else {
                                    "\$ 后的 $unsupported 是条件限定，DNS 层判断不了，整条不生效"
                                },
                                true
                            )
                        )
                        else -> valid++
                    }
                }
            }
        }
        return Result(valid, ignored, issues)
    }

    private fun extractDomain(raw: String): String? {
        var line = raw
        if (line.startsWith("@@")) line = line.substring(2).trim()
        if (line.isEmpty()) return null
        val dollar = line.indexOf('$')
        if (dollar > 0) line = line.substring(0, dollar)
        if (line.startsWith("||")) line = line.substring(2)
        if (line.startsWith("|")) line = line.substring(1)
        if (line.endsWith("^")) line = line.dropLast(1)
        if (line.endsWith("|")) line = line.dropLast(1)
        if (line.isEmpty()) return null

        val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
        if (parts.size >= 2 && looksLikeIp(parts[0])) return canonical(parts[1])

        if (line.indexOf('/') >= 0 || line.indexOf(':') >= 0) return null

        if (line.contains("*")) {

            val ok = line.length in 3..200 && line.contains('.') &&
                line.count { it.isLetterOrDigit() } >= 2 &&
                line.all { it.isLetterOrDigit() || it == '.' || it == '*' || it == '-' || it == '_' }
            return if (ok) line.lowercase() else null
        }

        return canonical(line)
    }

    private fun unrepresentable(raw: String): String? {
        var line = raw.removePrefix("@@").trim()
        if (line.isEmpty()) return null
        val dollar = line.indexOf('$')
        if (dollar > 0) line = line.substring(0, dollar)
        if (line.startsWith("||")) line = line.substring(2)
        if (line.startsWith("|")) line = line.substring(1)
        if (line.endsWith("^")) line = line.dropLast(1)
        if (line.endsWith("|")) line = line.dropLast(1)
        if (line.isEmpty()) return null
        if (line.indexOf('/') >= 0) return "带路径：DNS 查询里没有路径，整条不生效（去掉 / 之后的部分即可）"
        val parts = line.split(' ', '\t').filter { it.isNotEmpty() }
        if (parts.size >= 2 && looksLikeIp(parts[0])) return null
        if (line.indexOf(':') >= 0) return "带端口：DNS 查询里没有端口，整条不生效（去掉 : 之后的部分即可）"
        return null
    }

    private fun looksLikeIp(s: String): Boolean {
        if (s == "::") return true
        if (s.indexOf(':') >= 0) {
            return s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
        }
        if (s.count { it == '.' } == 3) return s.all { it.isDigit() || it == '.' }
        return false
    }

    private fun canonical(raw: String): String? {
        var s = raw.trim().lowercase()
        if (s.indexOf('/') >= 0 || s.indexOf(':') >= 0) return null
        if (s.startsWith("www.")) s = s.removePrefix("www.")
        return if (isDomainLike(s)) s else null
    }

    private fun isDomainLike(s: String): Boolean {
        if (s.length < 3 || s.length > 255) return false
        if (!s[0].isLetterOrDigit()) return false
        var dots = 0
        for (c in s) {
            when {
                c == '.' -> dots++
                c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' -> Unit
                else -> return false
            }
        }
        return dots > 0
    }

    private fun reasonFor(line: String): String {
        val body = line.removePrefix("@@").trim()
        return when {
            body.isEmpty() -> "只有 @@，后面没跟域名"
            body.length > 255 -> "规则太长（超过 255 字符）"
            !body.contains('.') -> "缺少域名，至少要有 a.b 形式"
            body.all { it == '*' || it == '.' } -> "只有通配符，没有域名"
            body.any { it.isWhitespace() } -> "一行里出现空格，只能写一条规则"
            else -> "无法解析出域名"
        }
    }
}
