package com.shielddns.android

object RuleActions {

    sealed class Result {

        data class Added(val rule: String) : Result()

        data class Duplicate(val rule: String) : Result()
    }

    fun ruleFor(host: String, block: Boolean): String? {
        val h = normalize(host) ?: return null
        return if (block) "||$h^" else "@@||$h^"
    }

    fun normalize(host: String): String? {
        val h = host.trim().trimEnd('.').lowercase()
        if (h.length !in 3..253) return null
        if (!h.contains('.')) return null
        if (h.startsWith("-") || h.startsWith(".")) return null
        if (!h.all { it.isLetterOrDigit() || it == '-' || it == '_' || it == '.' }) return null
        if (h.contains("..")) return null
        return h
    }

    fun append(current: String, rule: String): Pair<String, Result> {
        val exists = current.lineSequence().any { it.trim().equals(rule, ignoreCase = true) }
        if (exists) return current to Result.Duplicate(rule)
        val body = current.trimEnd()
        val next = if (body.isEmpty()) "$rule\n" else "$body\n$rule\n"
        return next to Result.Added(rule)
    }
}
