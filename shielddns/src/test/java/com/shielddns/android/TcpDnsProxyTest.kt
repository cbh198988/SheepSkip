package com.shielddns.android

import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpDnsProxyTest {

    private val clientIp = byteArrayOf(10, 111, 0, 2)
    private val serverIp = byteArrayOf(10, 111, 0, 1)
    private val clientPort = 45678

    private class Harness {
        val packets = ArrayList<ByteArray>()
        val parsed = ArrayList<DnsPackets.TcpSegment>()
        val proxy = TcpDnsProxy(deliver = {
            packets.add(it)
            DnsPackets.parseTcp(it, it.size)?.let { seg -> parsed.add(seg) }
        })
        fun send(seg: DnsPackets.TcpSegment) {
            val pkt = DnsPackets.wrapTcp(seg)
            proxy.onPacket(pkt, pkt.size)
        }
    }

    private fun clientSeg(
        seq: Int,
        ack: Int,
        flags: Int,
        payload: ByteArray = ByteArray(0)
    ): DnsPackets.TcpSegment = DnsPackets.TcpSegment(
        srcIp = clientIp, dstIp = serverIp,
        srcPort = clientPort, dstPort = 53,
        seq = seq, ack = ack, flags = flags, payload = payload
    )

    private fun frame(msg: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        TestDns.writeU16(out, msg.size)
        out.write(msg)
        return out.toByteArray()
    }

    private fun handshake(h: Harness): DnsPackets.TcpSegment {
        h.send(clientSeg(1000, 0, DnsPackets.TCP_SYN))
        val synAck = h.parsed.last()
        assertTrue(synAck.flags and DnsPackets.TCP_SYN != 0)
        assertTrue(synAck.flags and DnsPackets.TCP_ACK != 0)
        assertEquals(1001, synAck.ack)

        val raw = h.packets.last()
        assertEquals(6, (raw[32].toInt() and 0xFF) ushr 4)
        assertEquals(2, raw[40].toInt() and 0xFF)
        assertEquals(4, raw[41].toInt() and 0xFF)
        assertEquals(1460, ((raw[42].toInt() and 0xFF) shl 8) or (raw[43].toInt() and 0xFF))
        return synAck
    }

    @Test
    fun finWithPayloadWaitsForAsyncResponseBeforeFin() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val query = TestDns.query("example.com")
        val wire = frame(query)
        val handlerCalls = AtomicInteger(0)
        val respondRef = AtomicReference<(ByteArray) -> Unit>()
        h.proxy.onMessage = { msg, respond ->
            handlerCalls.incrementAndGet()
            assertEquals("example.com", DnsPackets.parseQuery(msg, 0, msg.size)!!.name)
            respondRef.set(respond)
        }

        h.parsed.clear()
        h.packets.clear()
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK or DnsPackets.TCP_FIN,
                wire
            )
        )
        assertEquals(1, handlerCalls.get())
        assertTrue(h.parsed.isNotEmpty())
        assertTrue(h.parsed.none { it.flags and DnsPackets.TCP_FIN != 0 })
        assertNotNull(respondRef.get())

        val resp = TestDns.response(query)
        h.parsed.clear()
        h.packets.clear()
        respondRef.get().invoke(resp)

        val expected = frame(resp)
        val dataSeg = h.parsed.firstOrNull { it.payload.contentEquals(expected) }
        assertNotNull(dataSeg)
        assertTrue(dataSeg!!.flags and DnsPackets.TCP_PSH != 0)
        val fin = h.parsed.last()
        assertTrue(fin.flags and DnsPackets.TCP_FIN != 0)

        val expectedClientNext = 1001 + wire.size + 1
        assertEquals(expectedClientNext, dataSeg.ack)
        assertEquals(expectedClientNext, fin.ack)
        assertEquals(dataSeg.seq + expected.size, fin.seq)
    }

    @Test
    fun retransmittedQueryReplaysLastResponseInsteadOfDispatchingAgain() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val query = TestDns.query("replay.example")
        val wire = frame(query)
        val calls = AtomicInteger(0)
        val respondRef = AtomicReference<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond ->
            calls.incrementAndGet()
            respondRef.set(respond)
        }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire))
        val resp = TestDns.response(query)
        respondRef.get().invoke(resp)
        assertEquals(1, calls.get())

        h.parsed.clear()
        h.packets.clear()
        // 客户端没收到应答，重传完全相同的查询段。
        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire))
        assertEquals(1, calls.get())
        val expected = frame(resp)
        assertTrue(h.parsed.any { it.payload.contentEquals(expected) })
    }
}
