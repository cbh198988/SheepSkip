package com.shielddns.android

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

data class SubEntry(
    val id: String,
    val name: String,
    val url: String,
    var count: Int = 0,
    var updatedAt: Long = 0L,
    var enabled: Boolean = true
)

object Prefs {

    private const val NAME = "shielddns"
    private lateinit var sp: SharedPreferences

    fun ensureInit(ctx: Context) {
        if (!::sp.isInitialized) init(ctx)
    }

    fun init(ctx: Context) {
        sp = ctx.applicationContext.getSharedPreferences(NAME, Context.MODE_PRIVATE)

        val migrated = Upstreams.migrateLegacyCombo(customUpstream)
        if (migrated != customUpstream) customUpstream = migrated
        syncRuntime()

        DailyStats.attach(
            read = { sp.getString("dailyStats", "") ?: "" },
            write = { sp.edit().putString("dailyStats", it).apply() }
        )
    }

    fun syncRuntime() {
        Stats.logEnabled = sp.getBoolean("logEnabled", true)
    }

    var logEnabled: Boolean
        get() = sp.getBoolean("logEnabled", true)
        set(v) {
            sp.edit().putBoolean("logEnabled", v).apply()
            Stats.logEnabled = v
            if (!v) Stats.clearLog()
        }

    var hideRecents: Boolean
        get() = sp.getBoolean("hideRecents", true)
        set(v) = sp.edit().putBoolean("hideRecents", v).apply()

    var upstreamMode: String
        get() = sp.getString("upstreamMode", "system") ?: "system"
        set(v) = sp.edit().putString("upstreamMode", v).apply()

    var customUpstream: String
        get() = sp.getString("customUpstream", "") ?: ""
        set(v) = sp.edit().putString("customUpstream", v).apply()

    var blockMode: String
        get() = sp.getString("blockMode", "nxdomain") ?: "nxdomain"
        set(v) = sp.edit().putString("blockMode", v).apply()

    var bypassPackages: Set<String>
        get() = sp.getStringSet("bypassPackages", emptySet())
            ?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()
            ?: emptySet()
        set(v) = sp.edit().putStringSet(
            "bypassPackages",
            v.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        ).apply()

    var dnsTakeover: Boolean
        get() = sp.getBoolean("dnsTakeover", true)
        set(v) = sp.edit().putBoolean("dnsTakeover", v).apply()

    var cacheEnabled: Boolean
        get() = sp.getBoolean("cacheEnabled", true)
        set(v) = sp.edit().putBoolean("cacheEnabled", v).apply()

    var cnameBlock: Boolean
        get() = sp.getBoolean("cnameBlock", true)
        set(v) = sp.edit().putBoolean("cnameBlock", v).apply()

    var staleFallback: Boolean
        get() = sp.getBoolean("staleFallback", true)
        set(v) = sp.edit().putBoolean("staleFallback", v).apply()

    var dnsMinTtl: Int
        get() = sp.getInt("dnsMinTtl", 10).coerceIn(0, 3600)
        set(v) = sp.edit().putInt("dnsMinTtl", v.coerceIn(0, 3600)).apply()

    var autoUpdate: Boolean
        get() = sp.getBoolean("autoUpdate", true)
        set(v) = sp.edit().putBoolean("autoUpdate", v).apply()

    /**
     * VPN 被系统撤销后是否自动重连。
     *
     * 系统只会调用 DnsVpnService.onRevoke，不告诉原因。判定顺序：没有别的 VPN（且没有正在建立
     * 的别的 VPN）才连回去；检测到别的 VPN 占用就让位并挂轮询，等它退出再自动恢复 —— 绝不抢，
     * 抢回去会把对方那条直接顶掉；VPN 授权被收回（prepare 返回非空）时只留通知。
     *
     * 默认开：国产 ROM 的省电策略、安全中心清理、其他 VPN 抢占都会断开 VPN。
     */
    var autoReconnect: Boolean
        get() = sp.getBoolean("autoReconnect", true)
        set(v) = sp.edit().putBoolean("autoReconnect", v).apply()

    var customRules: String
        get() = sp.getString("customRules", "") ?: ""
        set(v) = sp.edit().putString("customRules", v).apply()

    var builtinName: String
        get() = sp.getString("builtinName", "内置策略") ?: "内置策略"
        set(v) = sp.edit().putString("builtinName", v).apply()

    var builtinCount: Int
        get() = sp.getInt("builtinCount", 0)
        set(v) = sp.edit().putInt("builtinCount", v).apply()

    var builtinUpdatedAt: Long
        get() = sp.getLong("builtinUpdatedAt", 0L)
        set(v) = sp.edit().putLong("builtinUpdatedAt", v).apply()

    var builtinEnabled: Boolean
        get() = sp.getBoolean("builtinEnabled", true)
        set(v) = sp.edit().putBoolean("builtinEnabled", v).apply()

    var builtinDisabled: Set<String>
        get() = sp.getStringSet("builtinDisabled", emptySet())?.toSet() ?: emptySet()
        set(v) = sp.edit().putStringSet("builtinDisabled", v).apply()

    var lastUpdateAll: Long
        get() = sp.getLong("lastUpdateAll", 0L)
        set(v) = sp.edit().putLong("lastUpdateAll", v).apply()

    var lastAutoTry: Long
        get() = sp.getLong("lastAutoTry", 0L)
        set(v) = sp.edit().putLong("lastAutoTry", v).apply()

    var enhanceEnabled: Boolean
        get() = sp.getBoolean("enhanceEnabled", false)
        set(v) = sp.edit().putBoolean("enhanceEnabled", v).apply()

    var sniBlockEnabled: Boolean
        get() = sp.getBoolean("sniBlockEnabled", true)
        set(v) = sp.edit().putBoolean("sniBlockEnabled", v).apply()

    var blockLiveCdn: Boolean
        get() = sp.getBoolean("blockLiveCdn", false)
        set(v) = sp.edit().putBoolean("blockLiveCdn", v).apply()

    var enhancePackage: String
        get() = sp.getString("enhancePackage", "com.phoenix.read") ?: "com.phoenix.read"
        set(v) = sp.edit().putString("enhancePackage", v.trim()).apply()

    private var subsCacheRaw: String? = null
    private var subsCacheList: List<SubEntry> = emptyList()

    @Synchronized
    fun loadSubs(): MutableList<SubEntry> {
        val raw = sp.getString("subs", "") ?: ""
        if (raw == subsCacheRaw) return subsCacheList.toMutableList()
        val out = mutableListOf<SubEntry>()
        if (raw.isNotBlank()) {
            runCatching {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    out.add(
                        SubEntry(
                            id = o.optString("id"),
                            name = o.optString("name"),
                            url = o.optString("url"),
                            count = o.optInt("count", 0),
                            updatedAt = o.optLong("updatedAt", 0L),
                            enabled = o.optBoolean("enabled", true)
                        )
                    )
                }
            }
        }
        subsCacheRaw = raw
        subsCacheList = out
        return out.toMutableList()
    }

    fun saveSubs(list: List<SubEntry>) {
        val arr = JSONArray()
        list.forEach {
            val o = JSONObject()
            o.put("id", it.id)
            o.put("name", it.name)
            o.put("url", it.url)
            o.put("count", it.count)
            o.put("updatedAt", it.updatedAt)
            o.put("enabled", it.enabled)
            arr.put(o)
        }
        sp.edit().putString("subs", arr.toString()).apply()
    }
}
