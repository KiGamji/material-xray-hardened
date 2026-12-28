package com.material.xray.core.connection.routing

import com.material.xray.core.root.shellQuote
import com.material.xray.core.xray.FirewallCommands
import com.material.xray.core.xray.FirewallCommands.IPV4
import com.material.xray.core.xray.FirewallCommands.IPV6
import com.material.xray.core.xray.FirewallRestoreBatch
import com.material.xray.core.xray.appTunAddressCidr
import com.material.xray.core.xray.appTunIpv6AddressCidr
import com.material.xray.core.xray.shellAnd

internal object TunFirewallRules {
    const val SYSTEM_DNS_MARK_HEX = "0x20000000"
    const val SYSTEM_DNS_MARK_MASK_HEX = "0x30000000"
    const val SYSTEM_DNS_MANGLE_CHAIN = "MXTDNS"
    const val SYSTEM_DNS_FILTER_CHAIN = "MXTDF"
    private const val APP_SOURCE_NAT_CHAIN = "MXTSNAT"

    fun systemDnsFirewallSetupCommand(
        tunName: String?,
        fwmark: Int,
        appUid: Int,
        bypassedRanges: List<IntRange>,
        allowIpv6: Boolean,
        dnsProxyActive: Boolean,
        rejectSystemIpv6Dns: Boolean,
        blockQuic: Boolean = false,
        forcedProxyRanges: List<IntRange> = emptyList(),
        quicExemptIpv4Cidrs: List<String> = emptyList(),
        quicExemptIpv6Cidrs: List<String> = emptyList(),
    ): String {
        val tun = tunName?.takeIf { it.isNotBlank() }?.let(::shellQuote)
        val blockTunQuic = blockQuic && tun != null
        return buildList {
            if (tunName != null && tunName.isNotBlank()) {
                val rpFilterPath = shellQuote("/proc/sys/net/ipv4/conf/$tunName/rp_filter")
                // Linux evaluates max(conf.all.rp_filter, conf.<dev>.rp_filter), so 2 (loose) overrides a strict all=1.
                add("{ [ ! -e $rpFilterPath ] || echo 2 > $rpFilterPath; } 2>/dev/null || true")
            }
            if (!dnsProxyActive) {
                addAll(systemDnsMangleSetup(IPV4, tun, fwmark, appUid, bypassedRanges))
                if (allowIpv6) {
                    addAll(systemDnsMangleSetup(IPV6, tun, fwmark, appUid, bypassedRanges))
                }
                addAll(
                    systemDnsFilterSetup(
                        tool = IPV4,
                        tunName = tun,
                        fwmark = fwmark,
                        appUid = appUid,
                        bypassedRanges = bypassedRanges,
                        blockPhysicalDns = true,
                        rejectPort53 = false,
                        blockQuic = blockTunQuic,
                        forcedProxyRanges = forcedProxyRanges,
                        quicExemptCidrs = quicExemptIpv4Cidrs,
                    ),
                )
                addAll(
                    systemDnsFilterSetup(
                        tool = IPV6,
                        tunName = tun,
                        fwmark = fwmark,
                        appUid = appUid,
                        bypassedRanges = bypassedRanges,
                        blockPhysicalDns = true,
                        rejectPort53 = !allowIpv6 && rejectSystemIpv6Dns,
                        blockQuic = blockTunQuic && allowIpv6,
                        forcedProxyRanges = forcedProxyRanges,
                        quicExemptCidrs = quicExemptIpv6Cidrs,
                    ),
                )
            } else if (blockTunQuic) {
                addAll(
                    systemDnsFilterSetup(
                        tool = IPV4,
                        tunName = tun,
                        fwmark = fwmark,
                        appUid = appUid,
                        bypassedRanges = bypassedRanges,
                        blockPhysicalDns = false,
                        rejectPort53 = false,
                        blockQuic = true,
                        forcedProxyRanges = forcedProxyRanges,
                        quicExemptCidrs = quicExemptIpv4Cidrs,
                    ),
                )
                if (allowIpv6) {
                    addAll(
                        systemDnsFilterSetup(
                            tool = IPV6,
                            tunName = tun,
                            fwmark = fwmark,
                            appUid = appUid,
                            bypassedRanges = bypassedRanges,
                            blockPhysicalDns = false,
                            rejectPort53 = false,
                            blockQuic = true,
                            forcedProxyRanges = forcedProxyRanges,
                            quicExemptCidrs = quicExemptIpv6Cidrs,
                        ),
                    )
                }
            }
        }.ifEmpty { listOf("true") }.shellAnd()
    }

    fun systemDnsCleanupCommand(): String = buildList {
        for (tool in listOf(IPV4, IPV6)) {
            val cleanup = listOf(
                "while $tool -t mangle -D OUTPUT -j $SYSTEM_DNS_MANGLE_CHAIN 2>/dev/null; do :; done",
                "$tool -t mangle -F $SYSTEM_DNS_MANGLE_CHAIN 2>/dev/null || true",
                "$tool -t mangle -X $SYSTEM_DNS_MANGLE_CHAIN 2>/dev/null || true",
                "while $tool -t filter -D OUTPUT -j $SYSTEM_DNS_FILTER_CHAIN 2>/dev/null; do :; done",
                "$tool -t filter -F $SYSTEM_DNS_FILTER_CHAIN 2>/dev/null || true",
                "$tool -t filter -X $SYSTEM_DNS_FILTER_CHAIN 2>/dev/null || true",
                FirewallCommands.absentChains(
                    chains = listOf(SYSTEM_DNS_MANGLE_CHAIN, SYSTEM_DNS_FILTER_CHAIN),
                    tables = listOf("mangle", "filter"),
                    tools = listOf(tool),
                ),
            ).joinToString("; ")
            val saveTool = tool.substringBefore(' ') + "-save"
            add(
                "if rules=\$($saveTool 2>/dev/null); then " +
                    "case \"\$rules\" in *$SYSTEM_DNS_MANGLE_CHAIN*|*$SYSTEM_DNS_FILTER_CHAIN*) $cleanup;; esac; " +
                    "else $cleanup; fi",
            )
        }
    }.shellAnd()

    fun tetherTransitionGuardCommand(
        physicalRoute: TunManager.PhysicalRoute,
        tetherForwardChain: String,
    ): String {
        val ipv4Upstream = shellQuote(physicalRoute.dev)
        val ipv6Upstream = shellQuote(physicalRoute.ipv6Dev)
        return buildList {
            for ((tool, upstream) in listOf(IPV4 to ipv4Upstream, IPV6 to ipv6Upstream)) {
                val reject = if (tool == IPV6) "REJECT --reject-with icmp6-no-route" else "REJECT --reject-with icmp-net-unreachable"
                add("$tool -t filter -N $tetherForwardChain 2>/dev/null || $tool -t filter -F $tetherForwardChain")
                add("$tool -t filter -A $tetherForwardChain -i $upstream -j RETURN")
                add("$tool -t filter -A $tetherForwardChain -j $reject")
                add("$tool -t filter -C FORWARD -j $tetherForwardChain 2>/dev/null || $tool -t filter -I FORWARD 1 -j $tetherForwardChain")
            }
        }.shellAnd()
    }

    fun tetherCleanupCommand(
        preroutingChain: String,
        preroutingStagingChain: String,
        dnsChain: String,
        dnsStagingChain: String,
        addrtypeProbeChain: String,
        inputChain: String,
        forwardChain: String,
        preserveForwardGuard: Boolean = false,
    ): String = buildList {
        for (tool in listOf(IPV4, IPV6)) {
            val saveTool = tool.substringBefore(' ') + "-save"
            val forwardCleanup = if (preserveForwardGuard) {
                emptyList()
            } else {
                listOf(
                    "while $tool -t filter -D INPUT -j $forwardChain 2>/dev/null; do :; done",
                    "while $tool -t filter -D FORWARD -j $forwardChain 2>/dev/null; do :; done",
                    "$tool -t filter -F $forwardChain 2>/dev/null || true",
                    "$tool -t filter -X $forwardChain 2>/dev/null || true",
                )
            }
            val absentFilterChains = if (preserveForwardGuard) listOf(inputChain) else listOf(inputChain, forwardChain)
            val verifyNoForwardHooks = if (preserveForwardGuard) {
                ""
            } else {
                " && ! $tool -t filter -C INPUT -j $forwardChain 2>/dev/null && " +
                    "! $tool -t filter -C FORWARD -j $forwardChain 2>/dev/null"
            }
            val cleanup = (
                listOf(
                    "while $tool -t mangle -D PREROUTING -j $preroutingChain 2>/dev/null; do :; done",
                    "while $tool -t mangle -D PREROUTING -j $preroutingStagingChain 2>/dev/null; do :; done",
                    "$tool -t mangle -F $preroutingChain 2>/dev/null || true",
                    "$tool -t mangle -X $preroutingChain 2>/dev/null || true",
                    "$tool -t mangle -F $preroutingStagingChain 2>/dev/null || true",
                    "$tool -t mangle -X $preroutingStagingChain 2>/dev/null || true",
                    "$tool -t mangle -F $addrtypeProbeChain 2>/dev/null || true",
                    "$tool -t mangle -X $addrtypeProbeChain 2>/dev/null || true",
                    "while $tool -t nat -D PREROUTING -j $dnsChain 2>/dev/null; do :; done",
                    "while $tool -t nat -D PREROUTING -j $dnsStagingChain 2>/dev/null; do :; done",
                    "$tool -t nat -F $dnsChain 2>/dev/null || true",
                    "$tool -t nat -X $dnsChain 2>/dev/null || true",
                    "$tool -t nat -F $dnsStagingChain 2>/dev/null || true",
                    "$tool -t nat -X $dnsStagingChain 2>/dev/null || true",
                    "$tool -t nat -F $addrtypeProbeChain 2>/dev/null || true",
                    "$tool -t nat -X $addrtypeProbeChain 2>/dev/null || true",
                    "while $tool -t filter -D INPUT -j $inputChain 2>/dev/null; do :; done",
                    "$tool -t filter -F $inputChain 2>/dev/null || true",
                    "$tool -t filter -X $inputChain 2>/dev/null || true",
                ) + forwardCleanup + listOf(
                    FirewallCommands.absentChains(absentFilterChains, tables = listOf("filter"), tools = listOf(tool)),
                    "! $tool -t filter -C INPUT -j $inputChain 2>/dev/null && " +
                        "! $tool -t mangle -C PREROUTING -j $preroutingChain 2>/dev/null && " +
                        "! $tool -t mangle -C PREROUTING -j $preroutingStagingChain 2>/dev/null && " +
                        "! $tool -t nat -C PREROUTING -j $dnsChain 2>/dev/null && " +
                        "! $tool -t nat -C PREROUTING -j $dnsStagingChain 2>/dev/null$verifyNoForwardHooks",
                )
                ).joinToString("; ")
            add(
                "if rules=\$($saveTool 2>/dev/null); then " +
                    "case \"\$rules\" in *$preroutingChain*|*$preroutingStagingChain*|" +
                    "*$dnsChain*|*$dnsStagingChain*|*$addrtypeProbeChain*|" +
                    "*$forwardChain*|*$inputChain*) $cleanup;; esac; else $cleanup; fi",
            )
        }
    }.shellAnd()

    fun ipv6BypassSetupCommand(
        tunName: String,
        fwmark: Int,
        bypassTable: Int,
        physicalRoute: TunManager.PhysicalRoute,
    ): String {
        val preferredDev = shellQuote(physicalRoute.ipv6Dev)
        val excludedTun = shellQuote(tunName)
        return "{ v6_line=\$(ip -6 route show table all default dev $preferredDev 2>/dev/null | head -n 1); " +
            "if [ -z \"\$v6_line\" ]; then " +
            "v6_line=\$(ip -6 route show table all 2>/dev/null | while IFS= read -r rline; do " +
            "case \"\$rline\" in 'default '*) " +
            "case \" \$rline \" in *\" dev \"${excludedTun}\" \"*|*' dev tun'*|*' dev xray'*|*' dev v4-'*|*' dev dummy0 '*|*' dev lo '*) continue;; esac; " +
            "printf '%s\\n' \"\$rline\"; break;; esac; done); fi; " +
            "if [ -n \"\$v6_line\" ]; then " +
            "v6_via=; v6_dev=; set -f; set -- \$v6_line; set +f; " +
            "while [ \$# -gt 0 ]; do case \"\$1\" in via) v6_via=\$2; shift 2;; dev) v6_dev=\$2; shift 2;; *) shift;; esac; done; " +
            "if [ -n \"\$v6_dev\" ]; then " +
            "if [ -n \"\$v6_via\" ]; then ip -6 route replace default via \"\$v6_via\" dev \"\$v6_dev\" table $bypassTable; " +
            "else ip -6 route replace default dev \"\$v6_dev\" table $bypassTable; fi && " +
            "ip -6 rule add fwmark $fwmark table $bypassTable prio 10; fi; fi; }"
    }

    fun appSourceNatSetupCommand(
        tunName: String,
        appRoutesWithRanges: List<Pair<Int, List<IntRange>>>,
        allowIpv6: Boolean,
    ): String {
        val tun = shellQuote(tunName)
        val ipv4Rules = buildList {
            add("$IPV4 -t nat -N $APP_SOURCE_NAT_CHAIN")
            appRoutesWithRanges.forEach { (routeIndex, ranges) ->
                val tunIp = appTunAddressCidr(routeIndex).substringBefore('/')
                ranges.forEach { range ->
                    val arg = rangeArgument(range)
                    add(
                        "$IPV4 -t nat -A $APP_SOURCE_NAT_CHAIN -o $tun -m owner --uid-owner $arg " +
                            "! -s $tunIp/32 -j SNAT --to-source $tunIp",
                    )
                }
            }
            add("$IPV4 -t nat -I POSTROUTING 1 -j $APP_SOURCE_NAT_CHAIN")
        }
        val ipv4Restore = FirewallRestoreBatch(IPV4, "nat", ipv4Rules).command()
        val ipv4Standalone = ipv4Rules.shellAnd()
        val ipv4Command = "if ${FirewallCommands.restoreAvailable()}; then $ipv4Restore || { $ipv4Standalone; }; else $ipv4Standalone; fi"

        val ipv6Commands = if (allowIpv6) {
            val v6BatchRules = buildList {
                add("$IPV6 -t nat -N $APP_SOURCE_NAT_CHAIN")
                appRoutesWithRanges.forEach { (routeIndex, ranges) ->
                    val tunIpv6 = appTunIpv6AddressCidr(routeIndex).substringBefore('/')
                    ranges.forEach { range ->
                        val arg = rangeArgument(range)
                        add(
                            "$IPV6 -t nat -A $APP_SOURCE_NAT_CHAIN -o $tun -m owner --uid-owner $arg " +
                                "! -s $tunIpv6/128 -j SNAT --to-source $tunIpv6",
                        )
                    }
                }
                add("$IPV6 -t nat -I POSTROUTING 1 -j $APP_SOURCE_NAT_CHAIN")
            }
            val v6Restore = FirewallRestoreBatch(IPV6, "nat", v6BatchRules).command()
            val v6Standalone = v6BatchRules.drop(1).shellAnd()
            listOf(
                "if ${FirewallCommands.restoreAvailable()} && $v6Restore 2>/dev/null; then true; " +
                    "elif $IPV6 -t nat -N $APP_SOURCE_NAT_CHAIN 2>/dev/null; then " +
                    "if $v6Standalone 2>/dev/null; then true; else " +
                    "while $IPV6 -t nat -D POSTROUTING -j $APP_SOURCE_NAT_CHAIN 2>/dev/null; do :; done; " +
                    "$IPV6 -t nat -F $APP_SOURCE_NAT_CHAIN 2>/dev/null || true; " +
                    "$IPV6 -t nat -X $APP_SOURCE_NAT_CHAIN 2>/dev/null || true; fi; fi",
            )
        } else {
            emptyList()
        }
        return (listOf(ipv4Command) + ipv6Commands).shellAnd()
    }

    fun appSourceNatCleanupCommand(): String = buildList {
        for (tool in listOf(IPV4, IPV6)) {
            val cleanup = listOf(
                "while $tool -t nat -D POSTROUTING -j $APP_SOURCE_NAT_CHAIN 2>/dev/null; do :; done",
                "$tool -t nat -F $APP_SOURCE_NAT_CHAIN 2>/dev/null || true",
                "$tool -t nat -X $APP_SOURCE_NAT_CHAIN 2>/dev/null || true",
            ).joinToString("; ")
            val saveTool = tool.substringBefore(' ') + "-save"
            add(
                "if rules=\$($saveTool 2>/dev/null); then " +
                    "case \"\$rules\" in *$APP_SOURCE_NAT_CHAIN*) $cleanup;; esac; " +
                    "else $cleanup; fi",
            )
        }
    }.shellAnd()

    private fun systemDnsMangleSetup(
        tool: String,
        tunName: String?,
        fwmark: Int,
        appUid: Int,
        bypassedRanges: List<IntRange>,
    ): List<String> = buildList {
        add("$tool -t mangle -N $SYSTEM_DNS_MANGLE_CHAIN 2>/dev/null || $tool -t mangle -F $SYSTEM_DNS_MANGLE_CHAIN")
        addAll(systemDnsExemptions(tool, "mangle", SYSTEM_DNS_MANGLE_CHAIN, tunName, fwmark, appUid, bypassedRanges))
        for (protocol in listOf("udp", "tcp")) {
            add(
                "$tool -t mangle -A $SYSTEM_DNS_MANGLE_CHAIN -p $protocol --dport 53 " +
                    "-j MARK --set-xmark $SYSTEM_DNS_MARK_HEX/$SYSTEM_DNS_MARK_MASK_HEX",
            )
        }
        add("$tool -t mangle -C OUTPUT -j $SYSTEM_DNS_MANGLE_CHAIN 2>/dev/null || $tool -t mangle -I OUTPUT 1 -j $SYSTEM_DNS_MANGLE_CHAIN")
    }

    private fun systemDnsFilterSetup(
        tool: String,
        tunName: String?,
        fwmark: Int,
        appUid: Int,
        bypassedRanges: List<IntRange>,
        blockPhysicalDns: Boolean,
        rejectPort53: Boolean,
        blockQuic: Boolean = false,
        forcedProxyRanges: List<IntRange> = emptyList(),
        quicExemptCidrs: List<String> = emptyList(),
    ): List<String> = buildList {
        val udpReject = if (tool == IPV6) "REJECT --reject-with icmp6-no-route" else "REJECT --reject-with icmp-port-unreachable"
        add("$tool -t filter -N $SYSTEM_DNS_FILTER_CHAIN 2>/dev/null || $tool -t filter -F $SYSTEM_DNS_FILTER_CHAIN")
        if (blockQuic && tunName != null) {
            if (appUid > 0) {
                add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -m owner --gid-owner $appUid -j RETURN")
                add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -m owner --uid-owner $appUid -j RETURN")
            }
            if (fwmark > 0) {
                add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -m mark --mark $fwmark -j RETURN")
            }
            (bypassedRanges + forcedProxyRanges).distinct().forEach { range ->
                add(
                    "$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -o $tunName " +
                        "-m owner --uid-owner ${rangeArgument(range)} -p udp --dport 443 -j RETURN",
                )
            }
            quicExemptCidrs.forEach { cidr ->
                add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -o $tunName -d $cidr -p udp --dport 443 -j RETURN")
            }
            add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -o $tunName -p udp --dport 443 -j $udpReject")
        }
        if (blockPhysicalDns) {
            addAll(systemDnsExemptions(tool, "filter", SYSTEM_DNS_FILTER_CHAIN, tunName, fwmark, appUid, bypassedRanges))
            add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -p tcp --dport 853 -j REJECT --reject-with tcp-reset")
            add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -p udp --dport 853 -j $udpReject")
            if (rejectPort53) {
                add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -p tcp --dport 53 -j REJECT --reject-with tcp-reset")
                add("$tool -t filter -A $SYSTEM_DNS_FILTER_CHAIN -p udp --dport 53 -j $udpReject")
            }
        }
        add("$tool -t filter -C OUTPUT -j $SYSTEM_DNS_FILTER_CHAIN 2>/dev/null || $tool -t filter -I OUTPUT 1 -j $SYSTEM_DNS_FILTER_CHAIN")
    }

    private fun systemDnsExemptions(
        tool: String,
        table: String,
        chain: String,
        tunName: String?,
        fwmark: Int,
        appUid: Int,
        bypassedRanges: List<IntRange>,
    ): List<String> = buildList {
        if (appUid > 0) {
            add("$tool -t $table -A $chain -m owner --gid-owner $appUid -j RETURN")
            add("$tool -t $table -A $chain -m owner --uid-owner $appUid -j RETURN")
        }
        if (fwmark > 0) {
            add("$tool -t $table -A $chain -m mark --mark $fwmark -j RETURN")
        }
        add("$tool -t $table -A $chain -o lo -j RETURN")
        if (tunName != null) {
            add("$tool -t $table -A $chain -o $tunName -j RETURN")
        }
        val loopback = if (tool == IPV6) "::1/128" else "127.0.0.0/8"
        add("$tool -t $table -A $chain -d $loopback -j RETURN")
        bypassedRanges.forEach { range ->
            add("$tool -t $table -A $chain -m owner --uid-owner ${rangeArgument(range)} -j RETURN")
        }
    }

    private fun rangeArgument(range: IntRange): String = if (range.first == range.last) "${range.first}" else "${range.first}-${range.last}"
}
