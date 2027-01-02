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

    @Test
    fun pipelinedRetransmissionsReplayAllRecentResponses() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val q1 = TestDns.query("first.replay.example", id = 0x1111)
        val q2 = TestDns.query("second.replay.example", id = 0x2222)
        val wire1 = frame(q1)
        val wire2 = frame(q2)
        val callbacks = ArrayList<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> callbacks.add(respond) }

        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire1 + wire2
            )
        )
        assertEquals(2, callbacks.size)

        val resp1 = TestDns.response(q1, id = 0x1111)
        val resp2 = TestDns.response(q2, id = 0x2222)
        // 模拟流水线下响应乱序完成：第二条先返回。
        callbacks[1].invoke(resp2)
        callbacks[0].invoke(resp1)

        h.parsed.clear()
        h.packets.clear()
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire1
            )
        )
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp1)) })

        h.parsed.clear()
        h.packets.clear()
        h.send(
            clientSeg(
                1001 + wire1.size, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire2
            )
        )
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp2)) })
        assertEquals(2, callbacks.size)
    }

    @Test
    fun partialRetransmissionReplaysCompletedQueryBySequenceRange() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val query = TestDns.query("split.replay.example", id = 0x3333)
        val wire = frame(query)
        val cut = wire.size / 2
        val respondRef = AtomicReference<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> respondRef.set(respond) }

        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire.copyOfRange(0, cut)
            )
        )
        h.send(
            clientSeg(
                1001 + cut, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire.copyOfRange(cut, wire.size)
            )
        )
        assertNotNull(respondRef.get())
        val resp = TestDns.response(query, id = 0x3333)
        respondRef.get().invoke(resp)

        h.parsed.clear()
        h.packets.clear()
        // 只重传查询帧的前半段，不能依赖整段字节相等。
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire.copyOfRange(0, cut)
            )
        )
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp)) })
    }

    @Test
    fun coalescedRetransmissionReplaysBothCompletedResponses() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val q1 = TestDns.query("first.coalesce.example", id = 0x4444)
        val q2 = TestDns.query("second.coalesce.example", id = 0x5555)
        val wire1 = frame(q1)
        val wire2 = frame(q2)
        val callbacks = ArrayList<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> callbacks.add(respond) }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire1))
        h.send(
            clientSeg(
                1001 + wire1.size, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire2
            )
        )
        assertEquals(2, callbacks.size)
        val resp1 = TestDns.response(q1, id = 0x4444)
        val resp2 = TestDns.response(q2, id = 0x5555)
        callbacks[0].invoke(resp1)
        callbacks[1].invoke(resp2)

        h.parsed.clear()
        h.packets.clear()
        // 重传时把两条已完成的查询合并成一个 TCP 段。
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire1 + wire2
            )
        )
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp1)) })
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp2)) })
    }

    @Test
    fun identicalQueriesReplayByRequestSequenceNotLastCompleted() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val query = TestDns.query("same.replay.example", id = 0x6666)
        val wire = frame(query)
        val callbacks = ArrayList<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> callbacks.add(respond) }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire))
        h.send(
            clientSeg(
                1001 + wire.size, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire
            )
        )
        assertEquals(2, callbacks.size)
        val resp1 = TestDns.response(query, ttl = 120, id = 0x6666)
        val resp2 = TestDns.response(query, ttl = 60, id = 0x6666)
        callbacks[0].invoke(resp1)
        callbacks[1].invoke(resp2)

        h.parsed.clear()
        h.packets.clear()
        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire))
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp1)) })
        assertTrue(h.parsed.none { it.payload.contentEquals(frame(resp2)) })

        h.parsed.clear()
        h.packets.clear()
        h.send(
            clientSeg(
                1001 + wire.size, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire
            )
        )
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp2)) })
        assertTrue(h.parsed.none { it.payload.contentEquals(frame(resp1)) })
    }

    @Test
    fun retransmittedPrefixPlusNewQueryReplaysOldAndDispatchesTail() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val q1 = TestDns.query("old.prefix.example", id = 0x8888)
        val q2 = TestDns.query("new.tail.example", id = 0x9999)
        val wire1 = frame(q1)
        val wire2 = frame(q2)
        val callbacks = ArrayList<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> callbacks.add(respond) }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire1))
        assertEquals(1, callbacks.size)
        val resp1 = TestDns.response(q1, id = 0x8888)
        callbacks[0].invoke(resp1)

        h.parsed.clear()
        h.packets.clear()
        // 合并重传：已确认的 q1 + 新查询 q2。
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire1 + wire2
            )
        )
        assertEquals(2, callbacks.size)
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp1)) })
        assertTrue(
            h.parsed.any {
                it.payload.isEmpty() && it.ack == 1001 + wire1.size + wire2.size
            }
        )

        val resp2 = TestDns.response(q2, id = 0x9999)
        h.parsed.clear()
        callbacks[1].invoke(resp2)
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp2)) })
    }

    @Test
    fun uncachedOldPrefixDoesNotDropNewTail() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val q1 = TestDns.query("big.prefix.example", id = 0xaaaa)
        val q2 = TestDns.query("small.tail.example", id = 0xbbbb)
        val wire1 = frame(q1)
        val wire2 = frame(q2)
        val callbacks = ArrayList<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> callbacks.add(respond) }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire1))
        val big = TestDns.response(q1, id = 0xaaaa, extraBytes = 5000)
        callbacks[0].invoke(big)

        h.parsed.clear()
        h.packets.clear()
        // q1 的响应未进入回放缓存，但 q1 前缀后的新查询 q2 仍必须被派发。
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK,
                wire1 + wire2
            )
        )
        assertEquals(2, callbacks.size)
        val resp2 = TestDns.response(q2, id = 0xbbbb)
        h.parsed.clear()
        callbacks[1].invoke(resp2)
        assertTrue(h.parsed.any { it.payload.contentEquals(frame(resp2)) })
    }

    @Test
    fun retransmittedPrefixWithNewTailAndFinWaitsForTailResponse() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val q1 = TestDns.query("old.fin.example", id = 0xcccc)
        val q2 = TestDns.query("new.fin.example", id = 0xdddd)
        val wire1 = frame(q1)
        val wire2 = frame(q2)
        val callbacks = ArrayList<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> callbacks.add(respond) }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire1))
        val resp1 = TestDns.response(q1, id = 0xcccc)
        callbacks[0].invoke(resp1)

        h.parsed.clear()
        h.packets.clear()
        h.send(
            clientSeg(
                1001, serverNext,
                DnsPackets.TCP_PSH or DnsPackets.TCP_ACK or DnsPackets.TCP_FIN,
                wire1 + wire2
            )
        )
        assertEquals(2, callbacks.size)
        val expectedClientNext = 1001 + wire1.size + wire2.size + 1
        assertTrue(h.parsed.any { it.flags and DnsPackets.TCP_ACK != 0 && it.ack == expectedClientNext })
        assertTrue(h.parsed.none { it.flags and DnsPackets.TCP_FIN != 0 })

        val resp2 = TestDns.response(q2, id = 0xdddd)
        h.parsed.clear()
        callbacks[1].invoke(resp2)
        val dataSeg = h.parsed.firstOrNull { it.payload.contentEquals(frame(resp2)) }
        assertNotNull(dataSeg)
        assertEquals(expectedClientNext, dataSeg!!.ack)
        val fin = h.parsed.last()
        assertTrue(fin.flags and DnsPackets.TCP_FIN != 0)
        assertEquals(dataSeg.seq + frame(resp2).size, fin.seq)
    }

    @Test
    fun largeResponseIsNotCachedForReplay() {
        val h = Harness()
        val synAck = handshake(h)
        val serverNext = synAck.seq + 1

        val query = TestDns.query("large.replay.example", id = 0x7777)
        val wire = frame(query)
        val respondRef = AtomicReference<(ByteArray) -> Unit>()
        h.proxy.onMessage = { _, respond -> respondRef.set(respond) }

        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire))
        val big = TestDns.response(query, id = 0x7777, extraBytes = 5000)
        assertTrue(big.size > 4096)
        respondRef.get().invoke(big)

        h.parsed.clear()
        h.packets.clear()
        h.send(clientSeg(1001, serverNext, DnsPackets.TCP_PSH or DnsPackets.TCP_ACK, wire))
        assertTrue(h.parsed.isNotEmpty())
        assertTrue(h.parsed.all { it.payload.isEmpty() })
    }
}
