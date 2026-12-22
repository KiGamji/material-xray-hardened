package com.material.xray.core.xray

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ThreadLocalRandom

/**
 * Minimal RFC 1035 `A` / `AAAA` resolver that queries DNS servers directly from MaterialXray's own
 * process UID (`--uid-owner appUid`) instead of going through Android's `netd` (`UID 0`).
 *
 * When the persistent Root kernel barrier (`MXKS`) is holding the device in lockdown (for example
 * before connecting under "Block connections without VPN", during Direct Boot, or while recovering
 * from a core crash), `MXKS` blocks `UID 0` port 53/853 so no other app can leak DNS queries via
 * `/dev/socket/dnsproxyd` -> `netd`, while explicitly permitting `--uid-owner appUid`.
 */
object DirectSocketDnsResolver {
    private const val TYPE_A = 1
    private const val TYPE_AAAA = 28
    private const val CLASS_IN = 1
    private const val DEFAULT_DNS_PORT = 53
    private const val SOCKET_TIMEOUT_MS = 1_500
    private const val MAX_UDP_DNS_BYTES = 1_500
    private const val MAX_TCP_DNS_BYTES = 65_535
    private val FALLBACK_PUBLIC_RESOLVERS = listOf("1.1.1.1", "8.8.8.8")

    fun lookup(
        host: String,
        preferredServers: List<String>,
        port: Int = DEFAULT_DNS_PORT,
        includePublicFallbacks: Boolean = true,
    ): List<String> {
        val normalizedHost = host.trim().trimEnd('.')
        if (normalizedHost.isEmpty()) return emptyList()
        val servers = buildList {
            preferredServers.forEach { raw ->
                val trimmed = raw.trim()
                if (trimmed.isNotEmpty() && !trimmed.contains("://")) add(trimmed)
            }
            if (includePublicFallbacks) addAll(FALLBACK_PUBLIC_RESOLVERS)
        }.distinct()
        if (servers.isEmpty()) return emptyList()

        for (server in servers) {
            val serverAddr = runCatching { InetAddress.getByName(server) }.getOrNull() ?: continue
            val v4 = queryRecordType(normalizedHost, TYPE_A, serverAddr, port)
            val v6 = queryRecordType(normalizedHost, TYPE_AAAA, serverAddr, port)
            val combined = (v4 + v6).distinct()
            if (combined.isNotEmpty()) return combined
        }
        return emptyList()
    }

    private fun queryRecordType(
        host: String,
        qtype: Int,
        serverAddr: InetAddress,
        port: Int,
    ): List<String> {
        val txid = ThreadLocalRandom.current().nextInt(1, 65_536)
        val query = encodeQuery(host, qtype, txid) ?: return emptyList()
        val udpReply = exchangeUdp(query, serverAddr, port)
        if (udpReply != null) {
            val truncated = udpReply.size >= 4 && (udpReply[2].toInt() and 0x02) != 0
            if (!truncated) {
                return decodeAnswers(udpReply, txid, qtype)
            }
        }
        val tcpReply = exchangeTcp(query, serverAddr, port) ?: return emptyList()
        return decodeAnswers(tcpReply, txid, qtype)
    }

    private fun exchangeUdp(query: ByteArray, serverAddr: InetAddress, port: Int): ByteArray? = runCatching {
        DatagramSocket().use { socket ->
            socket.soTimeout = SOCKET_TIMEOUT_MS
            socket.send(DatagramPacket(query, query.size, serverAddr, port))
            val buffer = ByteArray(MAX_UDP_DNS_BYTES)
            val packet = DatagramPacket(buffer, buffer.size)
            socket.receive(packet)
            buffer.copyOf(packet.length)
        }
    }.getOrNull()

    private fun exchangeTcp(query: ByteArray, serverAddr: InetAddress, port: Int): ByteArray? = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(serverAddr, port), SOCKET_TIMEOUT_MS)
            socket.soTimeout = SOCKET_TIMEOUT_MS
            val out = DataOutputStream(socket.getOutputStream())
            out.writeShort(query.size)
            out.write(query)
            out.flush()
            val input = DataInputStream(socket.getInputStream())
            val length = input.readUnsignedShort()
            if (length < 12 || length > MAX_TCP_DNS_BYTES) return null
            val reply = ByteArray(length)
            input.readFully(reply)
            reply
        }
    }.getOrNull()

    internal fun encodeQuery(host: String, qtype: Int, txid: Int): ByteArray? {
        val labels = host.split('.')
        if (labels.isEmpty() || labels.any { it.isEmpty() || it.length > 63 }) return null
        val out = ByteArrayOutputStream(64)
        out.write((txid ushr 8) and 0xff)
        out.write(txid and 0xff)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00)
        out.write(0x01) // QDCOUNT = 1
        repeat(6) { out.write(0x00) }
        for (label in labels) {
            val bytes = label.encodeToByteArray()
            if (bytes.isEmpty() || bytes.size > 63) return null
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xff)
        out.write(qtype and 0xff)
        out.write(0x00)
        out.write(CLASS_IN)
        return out.toByteArray()
    }

    internal fun decodeAnswers(packet: ByteArray, expectedTxid: Int, expectedType: Int): List<String> {
        if (packet.size < 12) return emptyList()
        val txid = u16(packet, 0)
        val isResponse = (packet[2].toInt() and 0x80) != 0
        val rcode = packet[3].toInt() and 0x0f
        if (txid != expectedTxid || !isResponse || rcode != 0) return emptyList()
        val qdcount = u16(packet, 4)
        val ancount = u16(packet, 6)
        var offset = 12
        repeat(qdcount) {
            offset = skipName(packet, offset)
            if (offset < 0 || offset + 4 > packet.size) return emptyList()
            offset += 4
        }
        val addresses = mutableListOf<String>()
        repeat(ancount) {
            offset = skipName(packet, offset)
            if (offset < 0 || offset + 10 > packet.size) return addresses
            val rtype = u16(packet, offset)
            val rclass = u16(packet, offset + 2)
            val rdlen = u16(packet, offset + 8)
            offset += 10
            if (offset + rdlen > packet.size) return addresses
            val expectedLen = if (expectedType == TYPE_A) 4 else 16
            if (rclass == CLASS_IN && rtype == expectedType && rdlen == expectedLen) {
                val raw = packet.copyOfRange(offset, offset + rdlen)
                runCatching { InetAddress.getByAddress(raw).hostAddress }
                    .getOrNull()
                    ?.let(addresses::add)
            }
            offset += rdlen
        }
        return addresses
    }

    private fun skipName(packet: ByteArray, start: Int): Int {
        var pos = start
        var steps = 0
        while (pos < packet.size && steps++ < 128) {
            val len = packet[pos].toInt() and 0xff
            if (len == 0) return pos + 1
            if ((len and 0xc0) == 0xc0) {
                return if (pos + 1 < packet.size) pos + 2 else -1
            }
            if ((len and 0xc0) != 0 || pos + 1 + len > packet.size) return -1
            pos += 1 + len
        }
        return -1
    }

    private fun u16(bytes: ByteArray, index: Int): Int = ((bytes[index].toInt() and 0xff) shl 8) or (bytes[index + 1].toInt() and 0xff)
}
