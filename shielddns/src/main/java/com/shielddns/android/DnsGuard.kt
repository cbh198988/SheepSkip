package com.shielddns.android

object DnsGuard {

    const val TAG = "guard"

    private val NAMES = arrayOf(
        "use-application-dns.net",
        "_dns.resolver.arpa"
    )

    fun matches(host: String): Boolean {
        for (n in NAMES) {
            if (host == n) return true
            if (host.length > n.length + 1 &&
                host.endsWith(n) &&
                host[host.length - n.length - 1] == '.'
            ) return true
        }
        return false
    }
}
