package com.shielddns.android

import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SniParserTest {

    private fun ext(type: Int, data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        TestDns.writeU16(out, type)
        TestDns.writeU16(out, data.size)
        out.write(data)
        return out.toByteArray()
    }

    private fun clientHello(
        host: String,
        ech: Boolean,
        includeSni: Boolean = true,
        includeExtensions: Boolean = true
    ): ByteArray {
        val body = ByteArrayOutputStream()
        body.write(3)
        body.write(3)
        body.write(ByteArray(32))
        body.write(0)
        body.write(byteArrayOf(0, 2, 0x13, 0x01))
        body.write(byteArrayOf(1, 0))

        if (includeExtensions) {
            val exts = ByteArrayOutputStream()
            if (includeSni) {
                val name = host.toByteArray(Charsets.US_ASCII)
                val sni = ByteArrayOutputStream()
                TestDns.writeU16(sni, 1 + 2 + name.size)
                sni.write(0)
                TestDns.writeU16(sni, name.size)
                sni.write(name)
                exts.write(ext(0, sni.toByteArray()))
            }
            if (ech) exts.write(ext(0xFE0D, byteArrayOf(0, 0)))
            val extBytes = exts.toByteArray()
            TestDns.writeU16(body, extBytes.size)
            body.write(extBytes)
        }

        val bodyBytes = body.toByteArray()
        val hs = ByteArrayOutputStream()
        hs.write(1)
        hs.write((bodyBytes.size shr 16) and 0xFF)
        hs.write((bodyBytes.size shr 8) and 0xFF)
        hs.write(bodyBytes.size and 0xFF)
        hs.write(bodyBytes)
        return hs.toByteArray()
    }

    private fun record(payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x16, 3, 3))
        TestDns.writeU16(out, payload.size)
        out.write(payload)
        return out.toByteArray()
    }

    @Test
    fun parsesClientHelloSplitAcrossTlsRecords() {
        val hello = clientHello("example.com", ech = false)
        val cut = 17
        val stream = record(hello.copyOfRange(0, cut)) + record(hello.copyOfRange(cut, hello.size))
        val r = SniParser.parse(stream)
        assertNotNull(r)
        assertEquals("example.com", r!!.sni)
        assertFalse(r.ech)
    }

    @Test
    fun collectorHandlesFragmentedTcpAndMultiRecords() {
        val hello = clientHello("cdn.example.com", ech = false)
        val cut = 25
        val stream = record(hello.copyOfRange(0, cut)) + record(hello.copyOfRange(cut, hello.size))
        val c = SniParser.Collector()
        var last: SniParser.Result? = null
        var i = 0
        while (i < stream.size) {
            val n = minOf(3, stream.size - i)
            c.feed(stream.copyOfRange(i, i + n))?.let { last = it }
            i += n
        }
        assertNotNull(last)
        assertEquals("cdn.example.com", last!!.sni)
    }

    @Test
    fun detectsEchExtension() {
        val stream = record(clientHello("example.com", ech = true))
        val r = SniParser.parse(stream)
        assertNotNull(r)
        assertTrue(r!!.ech)
    }

    @Test
    fun echWithoutOuterSniStillReturnsResult() {
        val r = SniParser.parse(record(clientHello("", ech = true)))
        assertNotNull(r)
        assertEquals("", r!!.sni)
        assertTrue(r.ech)
    }

    @Test
    fun noSniClientHelloReturnsEmptyResultInsteadOfBuffering() {
        val hello = clientHello("", ech = false, includeSni = false)
        val stream = record(hello)
        val r = SniParser.parse(stream)
        assertNotNull(r)
        assertEquals("", r!!.sni)
        assertFalse(r.ech)

        val c = SniParser.Collector()
        var i = 0
        var last: SniParser.Result? = null
        while (i < stream.size) {
            val n = minOf(1, stream.size - i)
            c.feed(stream.copyOfRange(i, i + n))?.let { last = it }
            i += n
        }
        assertNotNull(last)
        assertEquals("", last!!.sni)
        assertFalse(last.ech)
        assertFalse(c.overflowed)
    }

    @Test
    fun noSniClientHelloSplitAcrossRecordsStillCompletes() {
        val hello = clientHello("", ech = false, includeSni = false)
        val cut = 9
        val stream = record(hello.copyOfRange(0, cut)) + record(hello.copyOfRange(cut, hello.size))
        val c = SniParser.Collector()
        var last: SniParser.Result? = null
        var i = 0
        while (i < stream.size) {
            val n = minOf(5, stream.size - i)
            c.feed(stream.copyOfRange(i, i + n))?.let { last = it }
            i += n
        }
        assertNotNull(last)
        assertEquals("", last!!.sni)
        assertFalse(last.ech)
        assertFalse(c.overflowed)
    }

    @Test
    fun legacyClientHelloWithoutExtensionsIsTreatedAsNoSni() {
        val hello = clientHello("", ech = false, includeSni = false, includeExtensions = false)
        val r = SniParser.parse(record(hello))
        assertNotNull(r)
        assertEquals("", r!!.sni)
        assertFalse(r.ech)
    }

    @Test
    fun collectorMarksOverflowInsteadOfSilentlyParsingNothing() {
        val c = SniParser.Collector(maxBytes = 16)
        assertNull(c.feed(ByteArray(32) { 0x16 }))
        assertTrue(c.overflowed)
        assertNull(c.feed(byteArrayOf(1)))
    }
}
