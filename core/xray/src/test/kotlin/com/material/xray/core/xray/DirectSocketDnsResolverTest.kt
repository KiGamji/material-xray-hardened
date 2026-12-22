package com.material.xray.core.xray

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Test

class DirectSocketDnsResolverTest {

    @Test
    fun `resolves A and AAAA records directly over UDP and falls back to TCP on truncation`() {
        val loopback = InetAddress.getByName("127.0.0.1")
        DatagramSocket(0, loopback).use { udpServer ->
            ServerSocket(udpServer.localPort, 4, loopback).use { tcpServer ->
                val port = udpServer.localPort
                val udpThread = thread(isDaemon = true) {
                    repeat(2) {
                        val buf = ByteArray(512)
                        val pkt = DatagramPacket(buf, buf.size)
                        udpServer.receive(pkt)
                        val query = buf.copyOf(pkt.length)
                        val qtype = extractQtype(query)
                        val reply = if (qtype == 1) {
                            // Set TC=1 on A query to verify automatic TCP retry!
                            buildTruncatedHeader(query)
                        } else {
                            buildDnsAnswer(query, qtype = 28, rdata = InetAddress.getByName("2001:db8::42").address)
                        }
                        udpServer.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                    }
                }
                val tcpThread = thread(isDaemon = true) {
                    tcpServer.accept().use { client ->
                        val input = DataInputStream(client.getInputStream())
                        val len = input.readUnsignedShort()
                        val query = ByteArray(len)
                        input.readFully(query)
                        val reply = buildDnsAnswer(query, qtype = 1, rdata = InetAddress.getByName("203.0.113.77").address)
                        val out = DataOutputStream(client.getOutputStream())
                        out.writeShort(reply.size)
                        out.write(reply)
                        out.flush()
                    }
                }

                val resolved = DirectSocketDnsResolver.lookup(
                    host = "entry.proxy.example.",
                    preferredServers = listOf("127.0.0.1"),
                    port = port,
                    includePublicFallbacks = false,
                )

                udpThread.join(2_000)
                tcpThread.join(2_000)
                assertEquals(
                    listOf("203.0.113.77", InetAddress.getByName("2001:db8::42").hostAddress),
                    resolved,
                )
            }
        }
    }

    @Test
    fun `skips AAAA when allowIpv6 is false and supports IDN and explicit port literals without netd`() {
        val loopback = InetAddress.getByName("127.0.0.1")
        val seenQtypes = mutableListOf<Int>()
        DatagramSocket(0, loopback).use { udpServer ->
            val port = udpServer.localPort
            val udpThread = thread(isDaemon = true) {
                val buf = ByteArray(512)
                val pkt = DatagramPacket(buf, buf.size)
                udpServer.receive(pkt)
                val query = buf.copyOf(pkt.length)
                val qtype = extractQtype(query)
                seenQtypes += qtype
                val reply = buildDnsAnswer(query, qtype = 1, rdata = InetAddress.getByName("198.51.100.55").address)
                udpServer.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
            }

            val resolved = DirectSocketDnsResolver.lookup(
                host = "прокси.пример.рф",
                preferredServers = listOf("not-a-numeric-host.invalid", "127.0.0.1:$port"),
                includePublicFallbacks = false,
                allowIpv6 = false,
            )

            udpThread.join(2_000)
            assertEquals(listOf("198.51.100.55"), resolved)
            assertEquals(listOf(1), seenQtypes)
        }
    }

    private fun extractQtype(query: ByteArray): Int {
        var pos = 12
        while (pos < query.size && query[pos].toInt() != 0) {
            pos += 1 + (query[pos].toInt() and 0xff)
        }
        return ((query[pos + 1].toInt() and 0xff) shl 8) or (query[pos + 2].toInt() and 0xff)
    }

    private fun buildTruncatedHeader(query: ByteArray): ByteArray = query.copyOf(12).also { hdr ->
        hdr[2] = 0x83.toByte() // QR=1, TC=1, RD=1
        hdr[3] = 0x80.toByte()
        hdr[4] = 0
        hdr[5] = 0
    }

    private fun buildDnsAnswer(query: ByteArray, qtype: Int, rdata: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        val hdr = query.copyOf(12)
        hdr[2] = 0x81.toByte()
        hdr[3] = 0x80.toByte()
        hdr[6] = 0x00
        hdr[7] = 0x01 // ANCOUNT = 1
        out.write(hdr)
        out.write(query, 12, query.size - 12)
        out.write(byteArrayOf(0xc0.toByte(), 0x0c)) // Name pointer to offset 12
        out.write((qtype ushr 8) and 0xff)
        out.write(qtype and 0xff)
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x00, 0x00, 0x3c)) // IN, TTL 60
        out.write((rdata.size ushr 8) and 0xff)
        out.write(rdata.size and 0xff)
        out.write(rdata)
        return out.toByteArray()
    }
}
