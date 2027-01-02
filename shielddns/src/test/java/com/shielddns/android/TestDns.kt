package com.shielddns.android

import java.io.ByteArrayOutputStream

object TestDns {

    fun writeName(out: ByteArrayOutputStream, name: String) {
        val clean = name.trimEnd('.')
        if (clean.isNotEmpty()) {
            for (label in clean.split('.')) {
                val b = label.toByteArray(Charsets.US_ASCII)
                out.write(b.size)
                out.write(b)
            }
        }
        out.write(0)
    }

    fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v shr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    fun query(name: String, qtype: Int = 1, edns: Int? = null, id: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream()
        writeU16(out, id)
        writeU16(out, 0x0100)
        writeU16(out, 1)
        writeU16(out, 0)
        writeU16(out, 0)
        writeU16(out, if (edns != null) 1 else 0)
        writeName(out, name)
        writeU16(out, qtype)
        writeU16(out, 1)
        if (edns != null) {
            out.write(0)
            writeU16(out, 41)
            writeU16(out, edns)
            out.write(byteArrayOf(0, 0, 0, 0))
            writeU16(out, 0)
        }
        return out.toByteArray()
    }

    fun response(query: ByteArray, ttl: Int = 120, extraBytes: Int = 0, id: Int = 0x1234): ByteArray {
        val q = DnsPackets.parseQuery(query, 0, query.size) ?: error("bad query")
        val out = ByteArrayOutputStream()
        val head = query.copyOfRange(0, q.questionEnd)
        head[0] = (id shr 8).toByte()
        head[1] = id.toByte()
        head[2] = (head[2].toInt() or 0x80).toByte()
        head[3] = (head[3].toInt() and 0xF0).toByte()
        head[6] = 0
        head[7] = 1
        out.write(head)
        out.write(0xC0)
        out.write(0x0C)
        writeU16(out, 1)
        writeU16(out, 1)
        out.write(byteArrayOf(0, 0, 0, ttl.toByte()))
        writeU16(out, 4)
        out.write(byteArrayOf(1, 2, 3, 4))
        if (extraBytes > 0) {
            out.write(ByteArray(extraBytes))
        }
        val bytes = out.toByteArray()
        return if (bytes.size >= extraBytes && extraBytes > 0) bytes.copyOf(extraBytes) else bytes
    }

    fun cnameResponse(query: ByteArray, target: String): ByteArray {
        val q = DnsPackets.parseQuery(query, 0, query.size) ?: error("bad query")
        val rdata = ByteArrayOutputStream().also { writeName(it, target) }.toByteArray()
        val out = ByteArrayOutputStream()
        val head = query.copyOfRange(0, q.questionEnd)
        head[2] = (head[2].toInt() or 0x80).toByte()
        head[3] = (head[3].toInt() and 0xF0).toByte()
        head[7] = 1
        out.write(head)
        out.write(0xC0)
        out.write(0x0C)
        writeU16(out, 5)
        writeU16(out, 1)
        out.write(byteArrayOf(0, 0, 0, 60))
        writeU16(out, rdata.size)
        out.write(rdata)
        return out.toByteArray()
    }

    fun formErrorRcode(resp: ByteArray): Int = resp[3].toInt() and 0x0F
}
