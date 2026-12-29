package com.shielddns.android

object CriticalHosts {

    private val LIST = listOf(

        "api.weixin.qq.com",
        "login.weixin.qq.com",
        "long.weixin.qq.com",
        "szshort.weixin.qq.com",
        "payapp.weixin.qq.com",
        "api.mch.weixin.qq.com",
        "servicewechat.com",

        "mobilegw.alipay.com",
        "mclient.alipay.com",
        "openapi.alipay.com",

        "connectivitycheck.gstatic.com",
        "connect.rom.miui.com",
        "connectivitycheck.platform.hicloud.com"
    )

    val size: Int get() = LIST.size

    val TEXT: String by lazy {
        LIST.joinToString("\n") { "@@||$it^" }
    }
}
