package com.shielddns.android

object MiniJson {

    fun parse(text: String): Any? {
        val p = Cursor(text)
        p.skipBlank()
        val v = p.value(0)
        p.skipBlank()
        if (!p.eof()) throw MiniJsonException("结尾有多余内容 @" + p.i)
        return v
    }

    @Suppress("UNCHECKED_CAST")
    fun parseObject(text: String): Map<String, Any?> {
        val v = parse(text)
        return v as? Map<String, Any?> ?: throw MiniJsonException("顶层不是对象")
    }

    private class Cursor(val s: String) {
        var i = 0
        fun eof() = i >= s.length
        fun peek(): Char = if (i < s.length) s[i] else '\u0000'

        fun skipBlank() {
            while (i < s.length) {
                val c = s[i]
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\uFEFF') { i++; continue }
                if (c == '/' && i + 1 < s.length) {
                    if (s[i + 1] == '/') {
                        i += 2
                        while (i < s.length && s[i] != '\n') i++
                        continue
                    }
                    if (s[i + 1] == '*') {
                        i += 2
                        while (i + 1 < s.length && !(s[i] == '*' && s[i + 1] == '/')) i++
                        i = minOf(i + 2, s.length)
                        continue
                    }
                }
                break
            }
        }

        fun value(depth: Int): Any? {
            if (depth > 40) throw MiniJsonException("嵌套过深")
            skipBlank()
            if (eof()) throw MiniJsonException("意外结尾")
            return when (val c = peek()) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"', '\'' -> str()
                't', 'f' -> bool()
                'n' -> nil()
                else -> if (c == '-' || c == '+' || c.isDigit() || c == '.') number() else
                    throw MiniJsonException("无法识别的值起始字符 '$c' @" + i)
            }
        }

        fun obj(depth: Int): Map<String, Any?> {
            val m = LinkedHashMap<String, Any?>()
            i++
            skipBlank()
            if (peek() == '}') { i++; return m }
            while (true) {
                skipBlank()
                val k = key()
                skipBlank()
                if (peek() != ':') throw MiniJsonException("缺少冒号 @" + i)
                i++
                m[k] = value(depth + 1)
                skipBlank()
                when (peek()) {
                    ',' -> { i++; skipBlank(); if (peek() == '}') { i++; return m } }
                    '}' -> { i++; return m }
                    else -> throw MiniJsonException("对象里缺少逗号 @" + i)
                }
            }
        }

        fun key(): String {
            val c = peek()
            return if (c == '"' || c == '\'') str() else {
                val st = i
                while (i < s.length && (s[i].isLetterOrDigit() || s[i] == '_' || s[i] == '$')) i++
                if (i == st) throw MiniJsonException("缺少键名 @" + i)
                s.substring(st, i)
            }
        }

        fun arr(depth: Int): List<Any?> {
            val a = ArrayList<Any?>()
            i++
            skipBlank()
            if (peek() == ']') { i++; return a }
            while (true) {
                a.add(value(depth + 1))
                skipBlank()
                when (peek()) {
                    ',' -> { i++; skipBlank(); if (peek() == ']') { i++; return a } }
                    ']' -> { i++; return a }
                    else -> throw MiniJsonException("数组里缺少逗号 @" + i)
                }
            }
        }

        fun str(): String {
            val q = s[i]
            i++
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i]
                if (c == q) { i++; return sb.toString() }
                if (c == '\\') {
                    i++
                    if (i >= s.length) break
                    when (val n = s[i]) {
                        'n' -> sb.append('\n')
                        't' -> sb.append('\t')
                        'r' -> sb.append('\r')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'u' -> {
                            if (i + 4 < s.length) {
                                val hex = s.substring(i + 1, i + 5)
                                val code = hex.toIntOrNull(16)
                                if (code != null) { sb.append(code.toChar()); i += 4 } else sb.append('u')
                            } else sb.append('u')
                        }
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        q -> sb.append(q)
                        '\n' -> {   }
                        else -> sb.append(n)
                    }
                    i++
                    continue
                }
                sb.append(c)
                i++
            }
            throw MiniJsonException("字符串未闭合")
        }

        fun number(): Any {
            val st = i
            if (peek() == '-' || peek() == '+') i++
            while (i < s.length && (s[i].isDigit() || s[i] == '.' || s[i] == 'e' || s[i] == 'E' ||
                        ((s[i] == '-' || s[i] == '+') && (s[i - 1] == 'e' || s[i - 1] == 'E')))
            ) i++
            val t = s.substring(st, i)
            val d = t.toDoubleOrNull() ?: throw MiniJsonException("数字不合法: $t")

            return if (d == Math.floor(d) && !d.isInfinite() && Math.abs(d) < 2_000_000_000) d.toInt() else d
        }

        fun bool(): Boolean = when {
            s.startsWith("true", i) -> { i += 4; true }
            s.startsWith("false", i) -> { i += 5; false }
            else -> throw MiniJsonException("非法字面量 @" + i)
        }

        fun nil(): Any? {
            if (s.startsWith("null", i)) { i += 4; return null }
            throw MiniJsonException("非法字面量 @" + i)
        }
    }
}

class MiniJsonException(msg: String) : Exception(msg)
