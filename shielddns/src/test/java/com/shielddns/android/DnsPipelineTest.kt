package com.shielddns.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsPipelineTest {

    private fun pipeline(
        forward: (ByteArray, Boolean) -> ByteArray?,
        chainBlocks: (List<String>, Int) -> String? = { _, _ -> null }
    ): DnsPipeline = DnsPipeline(
        engine = RuleEngine(),
        forward = forward,
        blockMode = { "nxdomain" },
        cacheEnabled = { true },
        onQuery = { _, _, _, _, _, _, _ -> },
        onCached = {},
        onForwardFailed = {},
        deliver = {},
        chainBlocks = chainBlocks
    )

    @Test
    fun udpClientIsTruncatedByCachedTcpAnswer() {
        val large = 900
        val p = pipeline(forward = { q, _ -> TestDns.response(q, ttl = 120, extraBytes = large) })
        try {
            val q = TestDns.query("example.com")
            val tcpLatch = CountDownLatch(1)
            val tcpResp = AtomicReference<ByteArray>()
            p.onDnsMessage(q, viaTcp = true) {
                tcpResp.set(it)
                tcpLatch.countDown()
            }
            assertTrue(tcpLatch.await(2, TimeUnit.SECONDS))
            assertEquals(large, tcpResp.get().size)

            // 无 EDNS 的 UDP 查询缓冲只有 512 字节，命中 TCP 缓存后必须回 TC，而不是直接发 900 字节。
            val udpResp = AtomicReference<ByteArray>()
            p.onDnsMessage(TestDns.query("example.com"), viaTcp = false) { udpResp.set(it) }
            assertTrue(udpResp.get().size <= 512)
            assertTrue((udpResp.get()[2].toInt() and 0x02) != 0)

            val opt800 = AtomicReference<ByteArray>()
            p.onDnsMessage(TestDns.query("example.com", edns = 800), viaTcp = false) { opt800.set(it) }
            assertTrue(opt800.get().size <= 800)
            assertTrue((opt800.get()[2].toInt() and 0x02) != 0)

            val opt1232 = AtomicReference<ByteArray>()
            p.onDnsMessage(TestDns.query("example.com", edns = 1232), viaTcp = false) { opt1232.set(it) }
            assertEquals(large, opt1232.get().size)
            assertEquals(0, opt1232.get()[2].toInt() and 0x02)
        } finally {
            p.shutdown()
        }
    }

    @Test
    fun malformedTcpQueryGetsFormErr() {
        val p = pipeline(forward = { _, _ -> null })
        try {
            val resp = AtomicReference<ByteArray>()
            p.onDnsMessage(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8), viaTcp = true) { resp.set(it) }
            assertNotNull(resp.get())
            assertEquals(12, resp.get().size)
            assertEquals(1, TestDns.formErrorRcode(resp.get()))
        } finally {
            p.shutdown()
        }
    }

    @Test
    fun cnameChainCheckReceivesOriginalQtype() {
        val q = TestDns.query("alias.example", qtype = 28)
        var seenQtype = -1
        val p = pipeline(
            forward = { query, _ -> TestDns.cnameResponse(query, "ad.example") },
            chainBlocks = { targets, qtype ->
                seenQtype = qtype
                if (qtype == 28 && targets.contains("ad.example")) "test" else null
            }
        )
        try {
            val latch = CountDownLatch(1)
            val resp = AtomicReference<ByteArray>()
            p.onDnsMessage(q, viaTcp = true) {
                resp.set(it)
                latch.countDown()
            }
            assertTrue(latch.await(2, TimeUnit.SECONDS))
            assertEquals(28, seenQtype)
            assertEquals(3, resp.get()[3].toInt() and 0x0F)
        } finally {
            p.shutdown()
        }
    }
}
