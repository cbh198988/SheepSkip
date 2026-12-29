package com.shielddns.android

object SubEdit {

    fun checkUrl(url: String): String? = when {
        url.isBlank() -> "地址不能为空"
        !url.startsWith("http://") && !url.startsWith("https://") -> "地址要以 http:// 或 https:// 开头"

        url.startsWith("http://") && !isLocal(url) -> "Android 默认禁止明文 HTTP，请改用 https://"
        url.length > 2048 -> "地址过长"
        else -> null
    }

    private fun isLocal(url: String): Boolean = runCatching {
        java.net.URI(url).host in setOf("localhost", "127.0.0.1", "::1")
    }.getOrDefault(false)

    fun nameFor(name: String, url: String): String =
        name.trim().ifBlank {
            runCatching { java.net.URI(url).host ?: "订阅" }.getOrDefault("订阅")
        }

    fun apply(
        list: List<SubEntry>,
        id: String,
        name: String,
        url: String
    ): Pair<List<SubEntry>, Boolean> {
        val old = list.firstOrNull { it.id == id } ?: return list to false
        val urlChanged = old.url != url
        val next = list.map {
            if (it.id != id) it
            else if (urlChanged) it.copy(name = name, url = url, count = 0, updatedAt = 0L)
            else it.copy(name = name)
        }
        return next to urlChanged
    }
}
