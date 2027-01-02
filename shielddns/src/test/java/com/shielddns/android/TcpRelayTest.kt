package com.shielddns.android

import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpRelayTest {

    @Test
    fun protectFailureClosesConnectionWithoutConnecting() {
        val clientIp = byteArrayOf(10, 111, 0, 2)
        val targetIp = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34.toByte())
        val rawSynAck = AtomicReference<ByteArray>()
        val error = AtomicReference<String>()
        val sawRst = CountDownLatch(1)
        val protectCalled = CountDownLatch(1)
        val socketRef = AtomicReference<Socket>()

        val relay = TcpRelay(
            protect = { s ->
                socketRef.set(s)
                protectCalled.countDown()
                false
            },
            deliver = { pkt ->
                val seg = DnsPackets.parseTcp(pkt, pkt.size) ?: return@TcpRelay
                if (seg.flags and DnsPackets.TCP_SYN != 0) rawSynAck.set(pkt)
                if (seg.flags and DnsPackets.TCP_RST != 0) sawRst.countDown()
            }
        )
        relay.onRelayError = { _, reason -> error.set(reason) }

        val syn = DnsPackets.TcpSegment(
            srcIp = clientIp, dstIp = targetIp,
            srcPort = 40000, dstPort = 443,
            seq = 100, ack = 0, flags = DnsPackets.TCP_SYN, payload = ByteArray(0)
        )
        val pkt = DnsPackets.wrapTcp(syn)
        relay.onPacket(pkt, pkt.size)

        assertTrue(protectCalled.await(2, TimeUnit.SECONDS))
        assertTrue(sawRst.await(2, TimeUnit.SECONDS))
        assertEquals("protect=false", error.get())

        val socket = socketRef.get()
        assertNotNull(socket)
        assertFalse(socket!!.isConnected)
        assertEquals(0, relay.activeCount())

        val synAckPkt = rawSynAck.get()
        assertNotNull(synAckPkt)
        assertEquals(6, (synAckPkt[32].toInt() and 0xFF) ushr 4)
        assertEquals(2, synAckPkt[40].toInt() and 0xFF)
        assertEquals(4, synAckPkt[41].toInt() and 0xFF)
        assertEquals(1460, ((synAckPkt[42].toInt() and 0xFF) shl 8) or (synAckPkt[43].toInt() and 0xFF))
    }
}
