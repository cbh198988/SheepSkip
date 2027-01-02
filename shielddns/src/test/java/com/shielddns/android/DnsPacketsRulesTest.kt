package com.shielddns.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsPacketsRulesTest {

    @Test
    fun udpLimitUsesQueryEdnsSize() {
        val plain = DnsPackets.parseQuery(TestDns.query("example.com"), 0, TestDns.query("example.com").size)!!
        val opt = TestDns.query("example.com", edns = 900)
        val small = DnsPackets.parseQuery(TestDns.query("example.com", edns = 100), 0, TestDns.query("example.com", edns = 100).size)!!
        val huge = DnsPackets.parseQuery(TestDns.query("example.com", edns = 4096), 0, TestDns.query("example.com", edns = 4096).size)!!

        assertEquals(512, DnsPackets.udpLimit(plain))
        assertEquals(900, DnsPackets.udpLimit(DnsPackets.parseQuery(opt, 0, opt.size)!!))
        assertEquals(512, DnsPackets.udpLimit(small))
        assertEquals(1232, DnsPackets.udpLimit(huge))
    }

    @Test
    fun zeroAnswerTtlIsNotCached() {
        val q = TestDns.query("example.com")
        val resp = TestDns.response(q, ttl = 0)
        assertEquals(0, DnsPipeline.cacheTtlSeconds(resp, 10))
        val normal = TestDns.response(q, ttl = 3)
        assertEquals(10, DnsPipeline.cacheTtlSeconds(normal, 10))
    }

    @Test
    fun buildBlockedUsesFixedQuestionPointerAndOffsetForCopy() {
        val q = TestDns.query("example.com")
        val prefix = byteArrayOf(9, 8, 7, 6)
        val off = prefix.size
        val padded = prefix + q
        val qEnd = off + q.size
        val out = DnsPackets.buildBlocked(
            padded, off, qEnd, DnsPackets.BlockMode.ZERO, hasOpt = false, qtype = 1
        )
        assertEquals(out[0], q[0])
        assertEquals(out[1], q[1])
        // 题名必须从偏移 12 开始，答案指针必须固定为 0xC00C。
        val questionLen = q.size - 12
        assertEquals(0xC0, out[12 + questionLen].toInt() and 0xFF)
        assertEquals(0x0C, out[12 + questionLen + 1].toInt() and 0xFF)
        for (i in 0 until questionLen) {
            assertEquals(q[12 + i], out[12 + i])
        }
    }

    @Test
    fun adoptIdCopiesQuestionFromQueryOffset() {
        val q = TestDns.query("example.com")
        val padded = byteArrayOf(1, 2, 3, 4) + q
        val resp = ByteArray(q.size) { 0x55 }
        val out = DnsPackets.adoptId(resp, padded, 4, 4 + q.size)
        assertEquals(q[0], out[0])
        assertEquals(q[1], out[1])
        for (i in 12 until q.size) {
            assertEquals(q[i], out[i])
        }
    }

    @Test
    fun sniRulesMatchOnlyOnLabelBoundary() {
        assertTrue(SniRules.isLiveCdn("pull-x.douyincdn.com"))
        assertTrue(SniRules.isLiveCdn("pull-x.ixigua.com"))
        assertFalse(SniRules.isLiveCdn("pull-x.douyincdn.com.attacker.tld"))
        assertFalse(SniRules.isLiveCdn("pull-notixigua.com"))
        assertFalse(SniRules.isLiveCdn("pull-x.ixigua.com.attacker.tld"))
    }

    @Test
    fun upstreamIpLiteralIsStrictForIpv6() {
        assertTrue(Upstreams.isIpLiteral("223.5.5.5"))
        assertTrue(Upstreams.isIpLiteral("2400:3200::1"))
        assertTrue(Upstreams.isIpLiteral("2001:db8::1"))
        assertFalse(Upstreams.isIpLiteral("1:2:3"))
        assertFalse(Upstreams.isIpLiteral("foo:bar"))
        assertFalse(Upstreams.isIpLiteral("not-an-ip"))
        assertFalse(Upstreams.isIpLiteral("2400:3200::1%wlan0"))
    }

    @Test
    fun wwwPrefixIsNotStrippedFromRules() {
        val engine = RuleEngine()
        engine.rebuild(listOf("||www.a.com^"))
        assertNotNull(engine.check("www.a.com"))
        assertNotNull(engine.check("x.www.a.com"))
        assertNull(engine.check("a.com"))
        assertNull(engine.check("sub.a.com"))
    }

    @Test
    fun wrapTcpAdvertisesMssOnlyOnSyn() {
        val ip = byteArrayOf(10, 111, 0, 2)
        val seg = DnsPackets.TcpSegment(
            srcIp = ip, dstIp = ip, srcPort = 1, dstPort = 53,
            seq = 1, ack = 0, flags = DnsPackets.TCP_SYN or DnsPackets.TCP_ACK,
            payload = ByteArray(0), mss = 1460
        )
        val pkt = DnsPackets.wrapTcp(seg)
        val tcp = 20
        assertEquals(6, (pkt[tcp + 12].toInt() and 0xFF) ushr 4)
        assertEquals(2, pkt[tcp + 20].toInt() and 0xFF)
        assertEquals(4, pkt[tcp + 21].toInt() and 0xFF)
        assertEquals(1460, ((pkt[tcp + 22].toInt() and 0xFF) shl 8) or (pkt[tcp + 23].toInt() and 0xFF))
        assertNotNull(DnsPackets.parseTcp(pkt, pkt.size))
    }
}
