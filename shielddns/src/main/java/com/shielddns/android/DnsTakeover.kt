package com.shielddns.android

object DnsTakeover {

    val V4: List<String> = listOf(
        "223.5.5.5", "223.6.6.6",
        "119.29.29.29", "182.254.116.116",
        "114.114.114.114", "114.114.115.115",
        "180.76.76.76",
        "101.226.4.6", "218.30.118.6"
    )

    private val PACKED: Set<Int> = V4.mapNotNull { packV4(it) }.toSet()

    fun mode(enabled: Boolean, enhance: Boolean): String = when {
        enhance -> "enhance"
        enabled -> "normal"
        else -> "off"
    }

    fun packV4(ip: String): Int? {
        val parts = ip.split('.')
        if (parts.size != 4) return null
        var v = 0
        for (p in parts) {
            if (p.isEmpty() || p.length > 3) return null
            for (ch in p) {
                if (ch !in '0'..'9') return null
            }
            val n = p.toInt()
            if (n !in 0..255) return null
            v = (v shl 8) or n
        }
        return v
    }

    fun isRoutedV4(pkt: ByteArray, len: Int = pkt.size): Boolean {
        if (len < 20) return false
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return false
        return packAt(pkt) in PACKED
    }

    private fun packAt(pkt: ByteArray): Int =
        ((pkt[16].toInt() and 0xFF) shl 24) or
            ((pkt[17].toInt() and 0xFF) shl 16) or
            ((pkt[18].toInt() and 0xFF) shl 8) or
            (pkt[19].toInt() and 0xFF)

    fun isEchoTarget(pkt: ByteArray, len: Int, dnsAddr: ByteArray): Boolean {
        if (isRoutedV4(pkt, len)) return true
        if (len < 20) return false
        if ((pkt[0].toInt() shr 4) and 0x0F != 4) return false
        if (dnsAddr.size != 4) return false
        for (i in 0 until 4) {
            if (pkt[16 + i] != dnsAddr[i]) return false
        }
        return true
    }
}
