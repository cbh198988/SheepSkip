package com.shielddns.android

import android.content.Context
import java.io.File
import kotlin.concurrent.thread

object BuiltinRules {

    const val ASSET = "default-rules.txt"
    const val SCOPE_DNS = "dns"
    const val SCOPE_SNI = "sni"

    const val ID = "builtin"

    const val URL =
        "https://cdn.jsdelivr.net/gh/sayaxia/ShieldDNS-for-Android@main/rules/default-rules.txt"

    data class Item(val scope: String, val line: String)

    @Volatile
    private var cached: String? = null

    fun entry(): SubEntry =
        SubEntry(ID, Prefs.builtinName, URL, Prefs.builtinCount, Prefs.builtinUpdatedAt, true)

    fun cacheFile(ctx: Context): File = SubStore.fileFor(ctx, entry())

    fun raw(ctx: Context): String {
        cached?.let { return it }
        val disk = runCatching { SubStore.loadVerified(ctx, entry()) }.getOrNull().orEmpty()
        val text = if (disk.isBlank()) assets(ctx) else disk
        cached = text
        return text
    }

    private fun assets(ctx: Context): String = runCatching {
        ctx.assets.open(ASSET).bufferedReader().use { it.readText() }
    }.getOrDefault("")

    fun items(ctx: Context): List<Item> = parse(raw(ctx))

    fun text(ctx: Context, scope: String, disabled: Set<String>): String =
        select(items(ctx), scope, disabled)

    fun select(items: List<Item>, scope: String, disabled: Set<String>): String {
        val sb = StringBuilder()
        items.forEach {
            if (it.scope == scope && it.line !in disabled) sb.append(it.line).append('\n')
        }
        return sb.toString()
    }

    fun parse(raw: String): List<Item> {
        var scope = SCOPE_DNS
        val out = ArrayList<Item>()
        raw.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty()) return@forEach
            if (line.startsWith("# ==") && line.contains('[')) {
                scope = if (line.contains("[$SCOPE_SNI]")) SCOPE_SNI else SCOPE_DNS
                return@forEach
            }
            if (line.startsWith("#") || line.startsWith("!")) return@forEach
            out.add(Item(scope, line))
        }
        return out
    }

    fun resetCache() {
        cached = null
    }

    fun update(ctx: Context, onResult: (ok: Boolean, count: Int, changed: Boolean, error: String?) -> Unit) {
        thread(name = "builtin-update") {
            val r = runCatching { SubStore.download(ctx, entry()) }
            resetCache()
            if (r.isSuccess) {
                val d = r.getOrThrow()
                Prefs.builtinCount = d.count
                if (d.changed || Prefs.builtinUpdatedAt == 0L) {
                    Prefs.builtinUpdatedAt = System.currentTimeMillis()
                }
                onResult(true, d.count, d.changed, null)
            } else {
                onResult(false, items(ctx).size, false, r.exceptionOrNull()?.message ?: "网络不可用")
            }
        }
    }
}
