package com.material.xray.core.xray

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.IDN
import java.net.Inet6Address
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
    private val FALLBACK_IPV4_RESOLVERS = listOf("1.1.1.1", "8.8.8.8")
    private val FALLBACK_IPV6_RESOLVERS = listOf("2606:4700:4700::1111", "2001:4860:4860::8888")

    internal data class DnsEndpoint(
        val address: InetAddress,
        val port: Int,
    )

    private sealed interface UdpLookupOutcome {
        data class Complete(val addresses: List<String>) : UdpLookupOutcome
        data object Truncated : UdpLookupOutcome
        data object Failed : UdpLookupOutcome
    }

    fun lookup(
        host: String,
        preferredServers: List<String>,
        port: Int = DEFAULT_DNS_PORT,
        includePublicFallbacks: Boolean = true,
        allowIpv6: Boolean = true,
    ): List<String> {
        val asciiHost = normalizeAsciiHostname(host) ?: return emptyList()
        val servers = buildList {
            preferredServers.forEach { raw ->
                val trimmed = raw.trim()
                if (trimmed.isNotEmpty() && !trimmed.contains("://")) add(trimmed)
            }
            if (includePublicFallbacks) {
                addAll(FALLBACK_IPV4_RESOLVERS)
                addAll(FALLBACK_IPV6_RESOLVERS)
            }
        }.distinct()
        if (servers.isEmpty()) return emptyList()

        for (server in servers) {
            val endpoint = parseNumericEndpoint(server, port) ?: continue
            val v4 = queryRecordType(asciiHost, TYPE_A, endpoint)
            val v6 = if (allowIpv6) queryRecordType(asciiHost, TYPE_AAAA, endpoint) else emptyList()
            val combined = (v4 + v6).distinct()
            if (combined.isNotEmpty()) return combined
        }
        return emptyList()
    }

    private fun normalizeAsciiHostname(host: String): String? {
        val candidate = host.trim().trimEnd('.')
        if (candidate.isEmpty()) return null
        return runCatching { IDN.toASCII(candidate, IDN.USE_STD3_ASCII_RULES) }
            .getOrNull()
            ?.takeIf { it.isNotEmpty() && it.length <= 253 }
    }

    private fun queryRecordType(
        host: String,
        qtype: Int,
        endpoint: DnsEndpoint,
    ): List<String> {
        val txid = ThreadLocalRandom.current().nextInt(1, 65_536)
        val query = encodeQuery(host, qtype, txid) ?: return emptyList()
        return when (val udp = exchangeUdp(query, txid, qtype, endpoint)) {
            is UdpLookupOutcome.Complete -> udp.addresses

            UdpLookupOutcome.Failed -> emptyList()

            UdpLookupOutcome.Truncated -> {
                val tcpReply = exchangeTcp(query, endpoint) ?: return emptyList()
                decodeAnswers(tcpReply, txid, qtype)
            }
        }
    }

    private fun exchangeUdp(
        query: ByteArray,
        expectedTxid: Int,
        expectedType: Int,
        endpoint: DnsEndpoint,
    ): UdpLookupOutcome = runCatching {
        DatagramSocket().use { socket ->
            socket.connect(endpoint.address, endpoint.port)
            val deadlineNanos = System.nanoTime() + SOCKET_TIMEOUT_MS * 1_000_000L
            socket.send(DatagramPacket(query, query.size))
            val buffer = ByteArray(MAX_UDP_DNS_BYTES)
            var outcome: UdpLookupOutcome? = null
            while (outcome == null) {
                val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L).toInt()
                if (remainingMs <= 0) {
                    outcome = UdpLookupOutcome.Failed
                } else {
                    socket.soTimeout = remainingMs
                    val packet = DatagramPacket(buffer, buffer.size)
                    socket.receive(packet)
                    if (packet.length >= 12) {
                        val reply = buffer.copyOf(packet.length)
                        val matchingResponse = u16(reply, 0) == expectedTxid && (reply[2].toInt() and 0x80) != 0
                        if (matchingResponse) {
                            val truncated = (reply[2].toInt() and 0x02) != 0
                            outcome = if (truncated) {
                                UdpLookupOutcome.Truncated
                            } else {
                                UdpLookupOutcome.Complete(decodeAnswers(reply, expectedTxid, expectedType))
                            }
                        }
                    }
                }
            }
            outcome
        }
    }.getOrDefault(UdpLookupOutcome.Failed)

    private fun exchangeTcp(query: ByteArray, endpoint: DnsEndpoint): ByteArray? = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(endpoint.address, endpoint.port), SOCKET_TIMEOUT_MS)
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

    /**
     * Parses numeric IPv4 (`1.1.1.1`, `1.1.1.1:5353`) and IPv6 (`2606:4700:4700::1111`,
     * `[2606:4700:4700::1111]:5353`, `fe80::1%wlan0`) endpoints without invoking DNS lookups on
     * hostnames (which would call `netd` while `MXKS` holds `UID 0` locked down).
     */
    internal fun parseNumericEndpoint(raw: String, defaultPort: Int): DnsEndpoint? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val hostPart: String
        val resolvedPort: Int
        when {
            trimmed.startsWith('[') -> {
                val closeIdx = trimmed.indexOf(']')
                if (closeIdx <= 1) return null
                hostPart = trimmed.substring(1, closeIdx)
                val rest = trimmed.substring(closeIdx + 1)
                resolvedPort = when {
                    rest.isEmpty() -> defaultPort
                    rest.startsWith(':') -> rest.substring(1).toIntOrNull()?.takeIf { it in 1..65_535 } ?: return null
                    else -> return null
                }
            }

            trimmed.count { it == ':' } == 1 -> {
                val candidateHost = trimmed.substringBefore(':')
                val candidatePort = trimmed.substringAfter(':').toIntOrNull()
                if (parseIpv4Bytes(candidateHost) != null && candidatePort != null && candidatePort in 1..65_535) {
                    hostPart = candidateHost
                    resolvedPort = candidatePort
                } else {
                    return null
                }
            }

            else -> {
                hostPart = trimmed
                resolvedPort = defaultPort
            }
        }
        val v4Bytes = parseIpv4Bytes(hostPart)
        if (v4Bytes != null) {
            return DnsEndpoint(InetAddress.getByAddress(v4Bytes), resolvedPort)
        }
        if (':' !in hostPart) return null
        val bareV6 = hostPart.substringBefore('%')
        if (!IPV6_HEX_CHARS.matches(bareV6)) return null
        val address = runCatching { InetAddress.getByName(hostPart) }.getOrNull() as? Inet6Address ?: return null
        return DnsEndpoint(address, resolvedPort)
    }

    private fun parseIpv4Bytes(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0..3) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' }) return null
            val n = part.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            out[i] = n.toByte()
        }
        return out
    }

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

    private val IPV6_HEX_CHARS = Regex("[0-9A-Fa-f:.]+")
}
