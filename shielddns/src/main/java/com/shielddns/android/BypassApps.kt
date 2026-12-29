package com.shielddns.android

import android.net.VpnService

object BypassApps {

    fun normalize(raw: Collection<String>): List<String> =
        raw.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()

    fun parse(text: String): Set<String> =
        normalize(text.split('\n', '\r', ',', ';', ' ')).toSet()

    fun format(pkgs: Collection<String>): String = normalize(pkgs).joinToString("\n")

    fun entriesFor(
        launcher: List<Pair<String, String>>,
        current: Set<String>,
        selfPkg: String
    ): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>(launcher.size + current.size)
        val seen = HashSet<String>()
        for ((pkg, label) in launcher.sortedBy { it.second.lowercase() }) {
            if (pkg == selfPkg || !seen.add(pkg)) continue
            out.add(pkg to "$label（$pkg）")
        }
        for (pkg in current.sorted()) {
            if (pkg == selfPkg || !seen.add(pkg)) continue
            out.add(pkg to "$pkg（不在桌面应用列表）")
        }
        return out
    }

    fun applyTo(builder: VpnService.Builder, pkgs: Collection<String>): Int {
        var n = 0
        for (pkg in normalize(pkgs)) {
            if (runCatching { builder.addDisallowedApplication(pkg) }.isSuccess) n++
        }
        return n
    }
}
