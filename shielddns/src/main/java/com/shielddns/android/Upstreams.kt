package com.shielddns.android

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

object Upstreams {

    val ALI = listOf("223.5.5.5", "223.6.6.6")

    val TENCENT = listOf("119.29.29.29", "182.254.116.116")

    val ALI_TENCENT = listOf(ALI.first(), TENCENT.first())

    private val LEGACY_COMBO = ALI + TENCENT

    data class Preset(val label: String, val servers: List<String>)

    val PRESETS = listOf(
        Preset("阿里+腾讯", ALI_TENCENT),
        Preset("阿里", ALI),
        Preset("腾讯", TENCENT)
    )

    fun format(servers: List<String>): String = servers.joinToString(", ")

    fun parseCustom(text: String): List<String> =
        text.split(',', ' ', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()

    fun isCompleteList(text: String): Boolean {
        val items = parseCustom(text)
        return items.isNotEmpty() && items.all { isIpLiteral(it) }
    }

    fun usableServer(d: InetAddress): Boolean {
        if (d !is Inet4Address && d !is Inet6Address) return false
        if (d.isLoopbackAddress || d.isAnyLocalAddress || d.isMulticastAddress) return false
        if (d is Inet6Address && d.isLinkLocalAddress) return false
        val b = d.address
        if (b.size == 4 && b[0] == 10.toByte() && b[1] == 111.toByte() &&
            b[2] == 0.toByte() && (b[3] == 1.toByte() || b[3] == 2.toByte())
        ) return false
        return true
    }

    fun isIpLiteral(s: String): Boolean {
        if (s.count { it == '.' } == 3) {
            return s.split('.').let { parts ->
                parts.size == 4 && parts.all { p ->

                    p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && p.toInt() <= 255
                }
            }
        }
        return s.contains(':')
    }

    fun migrateLegacyCombo(text: String): String {

        val literal = text.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }
        return if (literal == LEGACY_COMBO) format(ALI_TENCENT) else text
    }

    fun joinKinds(kinds: List<String>): String {
        val k = kinds.distinct()
        return when {
            k.isEmpty() -> "无网络"
            k.size == 1 -> k.first()
            else -> k.joinToString("+")
        }
    }
}
