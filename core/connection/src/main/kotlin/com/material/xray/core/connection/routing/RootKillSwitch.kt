package com.material.xray.core.connection.routing

import com.material.xray.core.model.appUidRangeForProfile
import com.material.xray.core.model.isExplicitlyRoutableUid
import com.material.xray.core.root.RootShell
import com.material.xray.core.xray.FirewallCommands
import com.material.xray.core.xray.FirewallCommands.IPV4
import com.material.xray.core.xray.FirewallCommands.IPV6
import com.material.xray.core.xray.FirewallRestoreBatch
import com.material.xray.core.xray.shellAnd

data class RootKillSwitchPolicy(
    val appUid: Int,
    val bypassUids: Set<Int> = emptySet(),
    val blockedUids: Set<Int> = emptySet(),
    val forcedProxyUids: Set<Int> = emptySet(),
    val routeProfileIds: Set<Int> = setOf(0),
    val bypassLan: Boolean = true,
    val allowIpv6: Boolean = false,
    val fakeDnsIpv4Pool: String? = null,
    val fakeDnsIpv6Pool: String? = null,
    val activeTunName: String? = null,
    val activeTproxyMarkPrefix: Int? = null,
    val activeTproxyMarkMask: Int? = null,
    val activeFwmark: Int? = null,
    val dnsProxyActive: Boolean = false,
    val rejectSystemIpv6Dns: Boolean = true,
    val tunnelTetheredClients: Boolean = false,
    val tetherUpstreamInterface: String? = null,
    val otherVpnRoutes: List<String> = emptyList(),
    val otherVpnUidRanges: List<String>? = null,
    val trackedTproxyConnmarkPrefix: Int? = null,
    val trackedTproxyConnmarkMask: Int? = null,
) {
    val isTunnelActive: Boolean
        get() = !activeTunName.isNullOrBlank() || hasActiveTproxyMark

    val hasActiveTproxyMark: Boolean
        get() = activeTproxyMarkPrefix != null && activeTproxyMarkMask != null

    fun allowsIpv6SystemDnsFallback(isIpv6: Boolean): Boolean = isTunnelActive && isIpv6 && (!allowIpv6 && !rejectSystemIpv6Dns)
}

interface RootKillSwitchGateway {
    suspend fun apply(policy: RootKillSwitchPolicy): TunManager.RoutingResult
    suspend fun remove(): Boolean
    suspend fun isInstalled(): Boolean = false
}

object NoOpRootKillSwitchGateway : RootKillSwitchGateway {
    override suspend fun apply(policy: RootKillSwitchPolicy): TunManager.RoutingResult = TunManager.RoutingResult(success = true)
    override suspend fun remove(): Boolean = true
}

/**
 * Persistent Netfilter `filter` barrier (`MXKS` on `OUTPUT 1` and `MXKSF` on `FORWARD 1`) that
 * enforces fail-closed packet rejection across Root TUN, Root TPROXY, seamless restarts,
 * `WaitingForNetwork` pauses, failed reconnects, Direct Boot, and 24/7 "Block connections without VPN".
 */
class RootKillSwitch(
    private val executeCommand: suspend (String) -> RootShell.Result,
) : RootKillSwitchGateway {
    constructor(shell: RootShell) : this(executeCommand = { command -> shell.execute(command) })

    override suspend fun apply(policy: RootKillSwitchPolicy): TunManager.RoutingResult {
        val result = executeCommand(applyCommand(policy))
        return if (result.isSuccess) {
            TunManager.RoutingResult(success = true)
        } else {
            val detail = listOf(result.output.trim(), result.error.trim()).filter { it.isNotEmpty() }.joinToString(" | ")
            TunManager.RoutingResult(
                success = false,
                error = if (detail.isEmpty()) "MXKS setup failed (exit=${result.exitCode})" else "MXKS setup failed: $detail",
            )
        }
    }

    override suspend fun remove(): Boolean = executeCommand(cleanupCommand()).isSuccess

    override suspend fun isInstalled(): Boolean = executeCommand(installedCheckCommand()).isSuccess

    companion object {
        const val OUTPUT_CHAIN = "MXKS"
        const val FORWARD_CHAIN = "MXKSF"
        private const val ANY_SOCKET_UID_RANGE = "0-2147483647"
        private val IPV4_LAN_CIDRS = listOf("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16")
        private val IPV6_LAN_CIDRS = listOf("fc00::/7")
        private val INTERFACE_PATTERN = Regex("[A-Za-z0-9_.:+-]{1,15}")
        private val CIDR_PATTERN = Regex("[0-9A-Fa-f:.]+/[0-9]{1,3}")
        private val UID_RANGE_PATTERN = Regex("[0-9]+(-[0-9]+)?")

        fun installedCheckCommand(): String = listOf(
            "$IPV4 -t filter -C OUTPUT -j $OUTPUT_CHAIN 2>/dev/null",
            "$IPV6 -t filter -C OUTPUT -j $OUTPUT_CHAIN 2>/dev/null",
        ).shellAnd()

        fun applyCommand(policy: RootKillSwitchPolicy): String {
            val restoreSetup = listOf(
                restoreToolCommand(IPV4, policy),
                restoreToolCommand(IPV6, policy),
            ).shellAnd()
            val standaloneSetup = listOf(
                standaloneToolCommand(IPV4, policy),
                standaloneToolCommand(IPV6, policy),
            ).shellAnd()
            val setup = "if ${FirewallCommands.restoreAvailable()}; then $restoreSetup || { $standaloneSetup; }; else $standaloneSetup; fi"
            return "mxks_was_installed=0; if ${installedCheckCommand()}; then mxks_was_installed=1; fi; " +
                "if ( $setup ); then true; else " +
                "if [ \"\$mxks_was_installed\" -eq 0 ]; then ${cleanupCommand()} >/dev/null 2>&1 || true; fi; " +
                "false; fi"
        }

        fun cleanupCommand(): String = buildList {
            for (tool in listOf(IPV4, IPV6)) {
                val saveTool = tool.substringBefore(' ') + "-save"
                val cleanup = listOf(
                    "while $tool -t filter -D OUTPUT -j $OUTPUT_CHAIN 2>/dev/null; do :; done",
                    "while $tool -t filter -D FORWARD -j $FORWARD_CHAIN 2>/dev/null; do :; done",
                    "$tool -t filter -F $OUTPUT_CHAIN 2>/dev/null || true",
                    "$tool -t filter -X $OUTPUT_CHAIN 2>/dev/null || true",
                    "$tool -t filter -F $FORWARD_CHAIN 2>/dev/null || true",
                    "$tool -t filter -X $FORWARD_CHAIN 2>/dev/null || true",
                    FirewallCommands.absentChains(
                        chains = listOf(OUTPUT_CHAIN, FORWARD_CHAIN),
                        tables = listOf("filter"),
                        tools = listOf(tool),
                    ),
                ).joinToString("; ")
                add(
                    "if rules=\$($saveTool 2>/dev/null); then " +
                        "case \"\$rules\" in *$OUTPUT_CHAIN*|*$FORWARD_CHAIN*) $cleanup;; esac; " +
                        "else $cleanup; fi",
                )
            }
        }.shellAnd()

        private fun restoreToolCommand(tool: String, policy: RootKillSwitchPolicy): String {
            val freshBatch = FirewallRestoreBatch(
                tool = tool,
                table = "filter",
                commands = buildList {
                    add("$tool -t filter -N $OUTPUT_CHAIN")
                    addAll(outputRules(tool, policy))
                    add("$tool -t filter -I OUTPUT 1 -j $OUTPUT_CHAIN")
                    add("$tool -t filter -N $FORWARD_CHAIN")
                    addAll(forwardRules(tool, policy))
                    add("$tool -t filter -I FORWARD 1 -j $FORWARD_CHAIN")
                },
            )
            val refreshBatch = FirewallRestoreBatch(
                tool = tool,
                table = "filter",
                commands = buildList {
                    add("$tool -t filter -F $OUTPUT_CHAIN")
                    addAll(outputRules(tool, policy))
                    add("$tool -t filter -F $FORWARD_CHAIN")
                    addAll(forwardRules(tool, policy))
                },
            )
            val ensureHooksAtTop = listOf(
                "while $tool -t filter -D OUTPUT -j $OUTPUT_CHAIN 2>/dev/null; do :; done",
                "$tool -t filter -I OUTPUT 1 -j $OUTPUT_CHAIN",
                "while $tool -t filter -D FORWARD -j $FORWARD_CHAIN 2>/dev/null; do :; done",
                "$tool -t filter -I FORWARD 1 -j $FORWARD_CHAIN",
            ).shellAnd()
            return "if $tool -t filter -S $OUTPUT_CHAIN >/dev/null 2>&1 && " +
                "$tool -t filter -S $FORWARD_CHAIN >/dev/null 2>&1; then " +
                "${refreshBatch.command()} && $ensureHooksAtTop; else " +
                "while $tool -t filter -D OUTPUT -j $OUTPUT_CHAIN 2>/dev/null; do :; done; " +
                "while $tool -t filter -D FORWARD -j $FORWARD_CHAIN 2>/dev/null; do :; done; " +
                "$tool -t filter -F $OUTPUT_CHAIN 2>/dev/null || true; $tool -t filter -X $OUTPUT_CHAIN 2>/dev/null || true; " +
                "$tool -t filter -F $FORWARD_CHAIN 2>/dev/null || true; $tool -t filter -X $FORWARD_CHAIN 2>/dev/null || true; " +
                "${freshBatch.command()}; fi"
        }

        private fun standaloneToolCommand(tool: String, policy: RootKillSwitchPolicy): String = buildList {
            add("$tool -t filter -N $OUTPUT_CHAIN 2>/dev/null || $tool -t filter -F $OUTPUT_CHAIN")
            addAll(outputRules(tool, policy))
            add("while $tool -t filter -D OUTPUT -j $OUTPUT_CHAIN 2>/dev/null; do :; done")
            add("$tool -t filter -I OUTPUT 1 -j $OUTPUT_CHAIN")
            add("$tool -t filter -N $FORWARD_CHAIN 2>/dev/null || $tool -t filter -F $FORWARD_CHAIN")
            addAll(forwardRules(tool, policy))
            add("while $tool -t filter -D FORWARD -j $FORWARD_CHAIN 2>/dev/null; do :; done")
            add("$tool -t filter -I FORWARD 1 -j $FORWARD_CHAIN")
        }.shellAnd()

        private fun outputRules(tool: String, policy: RootKillSwitchPolicy): List<String> = buildList {
            val isIpv6 = tool == IPV6
            val pfx = "$tool -t filter -A $OUTPUT_CHAIN"
            val fallbackReject = if (isIpv6) "REJECT --reject-with icmp6-no-route" else "REJECT --reject-with icmp-net-unreachable"
            val dnsUdpReject = if (isIpv6) "REJECT --reject-with icmp6-no-route" else "REJECT --reject-with icmp-port-unreachable"

            // 1. Loopback & Xray core / MaterialXray bootstrap exemptions.
            add("$pfx -o lo -j RETURN")
            add("$pfx -d ${if (isIpv6) "::1/128" else "127.0.0.0/8"} -j RETURN")
            if (policy.appUid > 0) {
                add("$pfx -m owner --gid-owner ${policy.appUid} -j RETURN")
                add("$pfx -m owner --uid-owner ${policy.appUid} -j RETURN")
            }
            if (policy.isTunnelActive && policy.activeFwmark != null && policy.activeFwmark > 0) {
                add("$pfx -m mark --mark ${policy.activeFwmark} -j RETURN")
            }

            // 2. Link-layer provisioning minimum (DHCPv4/v6, IGMP, IPv6 NDP/SLAAC/MLD).
            addAll(linkLayerExemptions(pfx, isIpv6))

            // 3. Per-app Block UIDs must drop before active tunnel, Direct/Bypass, other VPNs, and LAN.
            val blockedUids = policy.blockedUids - policy.appUid
            uidRanges(blockedUids).forEach { range ->
                add("$pfx -m owner --uid-owner $range -p tcp -j REJECT --reject-with tcp-reset")
                add("$pfx -m owner --uid-owner $range -j $fallbackReject")
            }

            // 4. Active tunnel exemptions (active Root TUN interface or active Root TPROXY mark).
            addAll(activeTunnelExemptions(pfx, isIpv6, policy))

            // 5. User-configured Direct/Bypass UIDs & coexisting VPN routes.
            uidRanges(policy.bypassUids - blockedUids - policy.appUid).forEach { range ->
                add("$pfx -m owner --uid-owner $range -j RETURN")
            }
            addAll(otherVpnExemptions(pfx, isIpv6, policy))

            // 6. Block DNS & Private DNS (ports 53 & 853) across ALL remaining UIDs (including UID 0 netd)
            //    BEFORE Bypass LAN rules so router DNS (e.g. 192.168.1.1:53) never leaks while locked down.
            for (port in listOf(53, 853)) {
                add("$pfx -p tcp --dport $port -j REJECT --reject-with tcp-reset")
                add("$pfx -p udp --dport $port -j $dnsUdpReject")
            }

            // 7. Explicitly forced-proxy UIDs ("Always Proxied" / forced system UIDs) must never
            //    bypass the tunnel onto local LAN subnets during lockdown.
            val forcedUids = policy.forcedProxyUids - policy.bypassUids - blockedUids - policy.appUid
            uidRanges(forcedUids).forEach { range ->
                add("$pfx -m owner --uid-owner $range -p tcp -j REJECT --reject-with tcp-reset")
                add("$pfx -m owner --uid-owner $range -j $fallbackReject")
            }

            // 7. Configured Bypass LAN (non-DNS private subnets minus active FakeDNS pools).
            if (policy.bypassLan) {
                addAll(lanBypassExemptions(pfx, isIpv6, policy))
            }

            // 8. Reject ownerless TCP TIME_WAIT packets from a torn-down TPROXY connection.
            val connmarkPfx = policy.trackedTproxyConnmarkPrefix
            val connmarkMsk = policy.trackedTproxyConnmarkMask
            if (!policy.isTunnelActive && connmarkPfx != null && connmarkMsk != null) {
                add(
                    "$pfx -p tcp -m owner ! --uid-owner $ANY_SOCKET_UID_RANGE " +
                        "-m connmark --mark ${hex(connmarkPfx)}/${hex(connmarkMsk)} " +
                        "-j REJECT --reject-with tcp-reset",
                )
            }

            // 9. Reject all remaining traffic from managed Android profiles (apps, SDK Sandboxes,
            //    isolated renderers).
            val profiles = policy.routeProfileIds.ifEmpty { setOf(0) }.toSortedSet()
            profiles.forEach { profileId ->
                val range = appUidRangeForProfile(profileId)
                add("$pfx -m owner --uid-owner ${range.first}-${range.last} -p tcp -j REJECT --reject-with tcp-reset")
                add("$pfx -m owner --uid-owner ${range.first}-${range.last} -j $fallbackReject")
            }
        }

        private fun forwardRules(tool: String, policy: RootKillSwitchPolicy): List<String> = buildList {
            // When the tunnel is up and the user disabled "Tunnel tethered clients", leave
            // Android's native Wi-Fi Hotspot / USB Tethering FORWARD chain untouched.
            if (policy.isTunnelActive && !policy.tunnelTetheredClients) return@buildList
            val isIpv6 = tool == IPV6
            val pfx = "$tool -t filter -A $FORWARD_CHAIN"
            val fallbackReject = if (isIpv6) "REJECT --reject-with icmp6-no-route" else "REJECT --reject-with icmp-net-unreachable"
            val familyAllowed = !isIpv6 || policy.allowIpv6
            val tunName = policy.activeTunName?.takeIf { it.isNotBlank() }?.let(::validatedInterface)
            if (policy.tunnelTetheredClients && familyAllowed && tunName != null) {
                add("$pfx -i $tunName -j RETURN")
                add("$pfx -o $tunName -j RETURN")
            }
            if (policy.tunnelTetheredClients && familyAllowed && policy.hasActiveTproxyMark) {
                add("$pfx -m mark --mark ${hex(requireNotNull(policy.activeTproxyMarkPrefix))}/${hex(requireNotNull(policy.activeTproxyMarkMask))} -j RETURN")
            }
            add("$pfx -p tcp --dport 53 -j REJECT --reject-with tcp-reset")
            add("$pfx -p udp --dport 53 -j $fallbackReject")
            add("$pfx -p tcp --dport 853 -j REJECT --reject-with tcp-reset")
            add("$pfx -p udp --dport 853 -j $fallbackReject")
            if (policy.bypassLan && policy.tunnelTetheredClients) {
                addAll(lanBypassExemptions(pfx, isIpv6, policy))
            }
            add("$pfx -p tcp -j REJECT --reject-with tcp-reset")
            add("$pfx -j $fallbackReject")
        }

        // Use numeric IANA protocol numbers (2 = IGMP, 58 = ICMPv6) rather than symbolic names:
        // Android's Bionic libc ships without /etc/protocols, so iptables-restore rejects `-p igmp`.
        private fun linkLayerExemptions(pfx: String, isIpv6: Boolean): List<String> = if (!isIpv6) {
            listOf(
                "$pfx -p udp --sport 68 --dport 67 -j RETURN",
                "$pfx -p 2 -j RETURN",
            )
        } else {
            listOf(
                "$pfx -p udp -s fe80::/10 --sport 546 --dport 547 -j RETURN",
                "$pfx -p 58 -s fe80::/10 -j RETURN",
                "$pfx -p 58 -s ::/128 -j RETURN",
                "$pfx -p 58 -d ff02::/16 -j RETURN",
            )
        }

        private fun activeTunnelExemptions(
            pfx: String,
            isIpv6: Boolean,
            policy: RootKillSwitchPolicy,
        ): List<String> = buildList {
            val familyAllowed = !isIpv6 || policy.allowIpv6
            val tunName = policy.activeTunName?.takeIf { it.isNotBlank() }?.let(::validatedInterface)
            if (tunName != null && familyAllowed) {
                add("$pfx -o $tunName -j RETURN")
                if (!policy.dnsProxyActive) {
                    add("$pfx -m mark --mark ${TunFirewallRules.SYSTEM_DNS_MARK_HEX}/${TunFirewallRules.SYSTEM_DNS_MARK_MASK_HEX} -j RETURN")
                }
            }
            val markPrefix = policy.activeTproxyMarkPrefix
            val markMask = policy.activeTproxyMarkMask
            if (markPrefix != null && markMask != null && familyAllowed) {
                add("$pfx -m mark --mark ${hex(markPrefix)}/${hex(markMask)} -j RETURN")
            }
            if (policy.isTunnelActive && policy.dnsProxyActive) {
                // Root dnsproxyd intercepts proxied UIDs at /dev/socket/dnsproxyd, so real netd
                // (UID 0) only serves bypassed apps and system link daemons on both IPv4 and IPv6.
                for (port in listOf(53, 853)) {
                    add("$pfx -m owner --uid-owner 0 -p udp --dport $port -j RETURN")
                    add("$pfx -m owner --uid-owner 0 -p tcp --dport $port -j RETURN")
                }
            } else if (policy.allowsIpv6SystemDnsFallback(isIpv6)) {
                add("$pfx -m owner --uid-owner 0 -p udp --dport 53 -j RETURN")
                add("$pfx -m owner --uid-owner 0 -p tcp --dport 53 -j RETURN")
            }
        }

        private fun otherVpnExemptions(
            pfx: String,
            isIpv6: Boolean,
            policy: RootKillSwitchPolicy,
        ): List<String> = buildList {
            val familyRoutes = policy.otherVpnRoutes.filter { (':' in it) == isIpv6 }.map(::validatedCidr)
            if (familyRoutes.isEmpty()) return@buildList
            val ranges = policy.otherVpnUidRanges?.map(::validatedUidRange)
            if (ranges == null) {
                familyRoutes.forEach { cidr -> add("$pfx -d $cidr -j RETURN") }
            } else {
                ranges.forEach { range ->
                    familyRoutes.forEach { cidr ->
                        add("$pfx -m owner --uid-owner $range -d $cidr -j RETURN")
                    }
                }
            }
        }

        private fun lanBypassExemptions(
            pfx: String,
            isIpv6: Boolean,
            policy: RootKillSwitchPolicy,
        ): List<String> = if (!isIpv6) {
            val lan = subtractCidrs(IPV4_LAN_CIDRS, listOfNotNull(policy.fakeDnsIpv4Pool))
            (listOf("169.254.0.0/16", "224.0.0.0/4") + lan).map { cidr -> "$pfx -d $cidr -j RETURN" }
        } else {
            val lan = subtractCidrs(IPV6_LAN_CIDRS, listOfNotNull(policy.fakeDnsIpv6Pool))
            (listOf("fe80::/10", "ff00::/8") + lan).map { cidr -> "$pfx -d $cidr -j RETURN" }
        }

        private fun uidRanges(uids: Set<Int>): List<String> {
            val sorted = uids.filter(::isExplicitlyRoutableUid).toSortedSet()
            if (sorted.isEmpty()) return emptyList()
            val ranges = mutableListOf<String>()
            var start = sorted.first()
            var prev = start
            sorted.drop(1).forEach { uid ->
                if (uid == prev + 1) {
                    prev = uid
                } else {
                    ranges += if (start == prev) "$start" else "$start-$prev"
                    start = uid
                    prev = uid
                }
            }
            ranges += if (start == prev) "$start" else "$start-$prev"
            return ranges
        }

        // iptables-restore does not strip single quotes around arguments (`-o 'wlan1'` matches a
        // literal 7-byte interface name), so rule tokens must be validated and emitted unquoted.
        private fun validatedInterface(value: String): String {
            require(INTERFACE_PATTERN.matches(value)) { "Invalid interface name: $value" }
            return value
        }

        private fun validatedCidr(value: String): String {
            require(CIDR_PATTERN.matches(value)) { "Invalid CIDR: $value" }
            return value
        }

        private fun validatedUidRange(value: String): String {
            require(UID_RANGE_PATTERN.matches(value)) { "Invalid UID range: $value" }
            return value
        }

        private fun hex(value: Int): String = "0x${value.toUInt().toString(16)}"
    }
}
