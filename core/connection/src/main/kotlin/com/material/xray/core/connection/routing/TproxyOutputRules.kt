package com.material.xray.core.connection.routing

import com.material.xray.core.model.appUidRangeForProfile
import com.material.xray.core.model.isExplicitlyRoutableUid
import com.material.xray.core.xray.FirewallCommands.IPV4
import com.material.xray.core.xray.FirewallCommands.IPV6
import com.material.xray.core.xray.TproxyRuntimeState

internal const val ANY_SOCKET_UID_RANGE = "0-2147483647"

/**
 * Marks IPv6 UDP/53 packets for the `ip -6 rule fwmark ... unreachable` rule so Android's
 * `netd` gets `ENETUNREACH` instead of `EPERM` from `ip6tables -t filter REJECT`. `netd`
 * treats `EPERM` as a network-restricted drop and refuses to record failure stats for that
 * server, which can deadlock DNS when the IPv4 server briefly trips `BROKEN`.
 */
internal fun tproxyIpv6DnsMangleRules(
    chain: String,
    plan: TproxyTrafficPlan,
    appUid: Int,
): List<String> = buildList {
    val state = plan.runtimeState
    val prefix = tproxyHex(state.markPrefix)
    val mask = tproxyHex(state.markMask)
    val baseMark = tproxyHex(plan.groups.single { it.isBase }.state.mark)
    val groupMask = tproxyHex(TproxyCompatibilityDetector.GROUP_MARK_MASK)
    add(
        "$IPV6 -t mangle -A $chain -m owner --gid-owner $appUid " +
            "-m mark --mark $prefix/$mask -j MARK --set-xmark 0x0/$groupMask",
    )
    add("$IPV6 -t mangle -A $chain -m owner --gid-owner $appUid -j RETURN")
    if (!state.rejectSystemIpv6Dns) return@buildList
    add("$IPV6 -t mangle -A $chain -m owner --uid-owner $appUid -j RETURN")
    tproxyLoopbackCidrs(IPV6).forEach { cidr ->
        add("$IPV6 -t mangle -A $chain -d $cidr -j RETURN")
    }
    tproxyUidRanges(plan.blockedUids - appUid).forEach { range ->
        add("$IPV6 -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j DROP")
    }
    tproxyMulticastBroadcastCidrs(IPV6).forEach { cidr ->
        add("$IPV6 -t mangle -A $chain -d $cidr -j RETURN")
    }
    state.standDownRoutes.filter { ':' in it }.forEach { cidr ->
        addOtherVpnReturnRules(IPV6, "mangle", chain, cidr, state.otherVpnUidRanges)
    }
    tproxyUidRanges(plan.bypassUids - appUid).forEach { range ->
        add("$IPV6 -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j RETURN")
    }
    add("$IPV6 -t mangle -A $chain -p udp --dport 53 -j MARK --set-xmark $baseMark/$groupMask")
}

internal fun tproxyIpv6RejectRules(
    chain: String,
    plan: TproxyTrafficPlan,
    appUid: Int,
): List<String> = buildList {
    val reject = "REJECT --reject-with icmp6-no-route"
    add("$IPV6 -t filter -A $chain -m owner --gid-owner $appUid -j RETURN")
    add("$IPV6 -t filter -A $chain -m owner --uid-owner $appUid -j RETURN")
    tproxyLoopbackCidrs(IPV6).forEach { cidr ->
        add("$IPV6 -t filter -A $chain -d $cidr -j RETURN")
    }
    tproxyUidRanges(plan.blockedUids - appUid).forEach { range ->
        add("$IPV6 -t filter -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j $reject")
    }
    tproxyMulticastBroadcastCidrs(IPV6).forEach { cidr ->
        add("$IPV6 -t filter -A $chain -d $cidr -j RETURN")
    }
    // With IPv6 off for the core, what Stand down hands over goes to the other VPN instead of being refused.
    plan.runtimeState.standDownRoutes.filter { ':' in it }.forEach { cidr ->
        addOtherVpnReturnRules(IPV6, "filter", chain, cidr, plan.runtimeState.otherVpnUidRanges)
    }
    tproxyUidRanges(plan.bypassUids - appUid).forEach { range ->
        add("$IPV6 -t filter -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j RETURN")
    }
    // Android's system resolver (netd) runs outside managed app UIDs. Blocking its IPv6
    // DNS/DoT forces fallback to IPv4 (which TPROXY captures), except on IPv6-only-DNS
    // networks (e.g. 464XLAT) where no IPv4 resolver exists.
    // TCP uses tcp-reset so connect() gets immediate ECONNREFUSED instead of SYN-timeout
    // hangs or EPERM; UDP/53 uses fwmark policy routing (ENETUNREACH) when available so
    // netd records failures instead of treating EPERM as network-restricted.
    if (plan.runtimeState.rejectSystemIpv6Dns) {
        add("$IPV6 -t filter -A $chain -p tcp --dport 53 -j REJECT --reject-with tcp-reset")
        if (!plan.runtimeState.usesIpv6DnsUnreachableRouting) {
            add("$IPV6 -t filter -A $chain -p udp --dport 53 -j $reject")
        }
        add("$IPV6 -t filter -A $chain -p tcp --dport 853 -j REJECT --reject-with tcp-reset")
        add("$IPV6 -t filter -A $chain -p udp --dport 853 -j $reject")
    }
    if (plan.runtimeState.bypassLan) {
        if (!plan.runtimeState.rejectSystemIpv6Dns) {
            plan.routeProfileIds.toSortedSet().forEach { profileId ->
                val profile = appUidRangeForProfile(profileId).tproxyArgument()
                for (port in listOf(53, 853)) {
                    for (protocol in listOf("tcp", "udp")) {
                        add("$IPV6 -t filter -A $chain -m owner --uid-owner $profile -p $protocol --dport $port -j $reject")
                    }
                }
            }
        }
        plan.groups.filter { it.isForced }.forEach { group ->
            tproxyUidRanges(group.uids).forEach { range ->
                add("$IPV6 -t filter -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j $reject")
            }
        }
        tproxyLocalLanCidrs(IPV6).forEach { cidr ->
            add("$IPV6 -t filter -A $chain -d $cidr -j RETURN")
        }
    }
    plan.routeProfileIds.toSortedSet().forEach { profileId ->
        add(
            "$IPV6 -t filter -A $chain -m owner --uid-owner ${appUidRangeForProfile(profileId).tproxyArgument()} " +
                "-j $reject",
        )
    }
}

internal fun tproxyIpv6TetherRejectRules(chain: String, plan: TproxyTrafficPlan): List<String> = buildList {
    val upstream = requireNotNull(plan.runtimeState.tetherUpstreamInterface)
    add("$IPV6 -t filter -A $chain -i $upstream -j RETURN")
    for (protocol in listOf("tcp", "udp")) {
        add("$IPV6 -t filter -A $chain -p $protocol --dport 53 -j REJECT --reject-with icmp6-no-route")
    }

    tproxyTetherBypassCidrs(IPV6, plan.runtimeState.bypassLan, plan.runtimeState).forEach { cidr ->
        add("$IPV6 -t filter -A $chain -d $cidr -j RETURN")
    }
    add("$IPV6 -t filter -A $chain -j REJECT --reject-with icmp6-no-route")
}

internal fun tproxyOutputRules(
    tool: String,
    chain: String,
    plan: TproxyTrafficPlan,
    appUid: Int,
): List<String> = buildList {
    val state = plan.runtimeState
    val prefix = tproxyHex(state.markPrefix)
    val mask = tproxyHex(state.markMask)
    val base = plan.groups.single { it.isBase }
    val baseMark = tproxyHex(base.state.mark)
    val groupMask = tproxyHex(TproxyCompatibilityDetector.GROUP_MARK_MASK)
    add(
        "$tool -t mangle -A $chain -m owner --gid-owner $appUid " +
            "-m mark --mark $prefix/$mask -j MARK --set-xmark 0x0/$groupMask",
    )
    add("$tool -t mangle -A $chain -m owner --gid-owner $appUid -j RETURN")
    add("$tool -t mangle -A $chain -m owner --uid-owner $appUid -j RETURN")
    state.groups.forEach { group ->
        for (protocol in listOf("tcp", "udp")) {
            add(
                "$tool -t mangle -A $chain ${tproxyLocalDestinationMatch(state)} -p $protocol " +
                    "--dport ${group.port} -j DROP",
            )
        }
    }
    tproxyLoopbackCidrs(tool).forEach { cidr ->
        add("$tool -t mangle -A $chain -d $cidr -j RETURN")
    }
    tproxyUidRanges(plan.blockedUids - appUid).forEach { range ->
        add("$tool -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j DROP")
    }
    tproxyMulticastBroadcastCidrs(tool).forEach { cidr ->
        add("$tool -t mangle -A $chain -d $cidr -j RETURN")
    }
    // Stand down hands everything the other VPN routes, DNS included, to it for the UIDs it covers.
    state.standDownRoutes.filter { (':' in it) == (tool == IPV6) }.forEach { cidr ->
        addOtherVpnReturnRules(tool, "mangle", chain, cidr, state.otherVpnUidRanges)
    }
    // Kernel TCP TIME_WAIT / RST packets use per-CPU ctl_sk (sk_socket == NULL), so positive
    // --uid-owner rules fail to match them. Restoring their saved connmark keeps final ACKs
    // routed to the local TPROXY socket instead of leaking the remote IP/port out the WAN.
    if (state.connmarkTracking) {
        add(
            "$tool -t mangle -A $chain -p tcp -m owner ! --uid-owner $ANY_SOCKET_UID_RANGE " +
                "-m connmark --mark $prefix/$mask " +
                "-j CONNMARK --restore-mark --nfmask $groupMask --ctmask $groupMask",
        )
        add(
            "$tool -t mangle -A $chain -p tcp -m owner ! --uid-owner $ANY_SOCKET_UID_RANGE " +
                "-m mark --mark $prefix/$mask -j RETURN",
        )
    }
    tproxyUidRanges(plan.bypassUids - appUid).forEach { range ->
        add("$tool -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j RETURN")
    }
    val (forcedGroups, ruleGroups) = plan.groups.filterNot { it.isBase }.partition { it.isForced }
    forcedGroups.forEach { group ->
        tproxyUidRanges(group.uids).forEach { range ->
            for (protocol in listOf("tcp", "udp")) {
                val match = "-m owner --uid-owner ${range.tproxyArgument()} -p $protocol --dport 53"
                add("$tool -t mangle -A $chain $match -j MARK --set-xmark ${tproxyHex(group.state.mark)}/$groupMask")
                if (state.connmarkTracking && protocol == "tcp") {
                    add(
                        "$tool -t mangle -A $chain $match " +
                            "-j CONNMARK --save-mark --nfmask $groupMask --ctmask $groupMask",
                    )
                }
                add("$tool -t mangle -A $chain $match -j RETURN")
            }
        }
    }
    addDnsPort53OutputRules(tool, chain, plan, baseMark, groupMask)
    // Forced groups ignore routing rules, LAN bypass included, so they are marked before it.
    // DNS is already marked by now and keeps going to the core; non-TCP/UDP (e.g. unprivileged ICMP)
    // is dropped so forced apps cannot ping local LAN hosts directly.
    forcedGroups.forEach { group ->
        tproxyUidRanges(group.uids).forEach { range ->
            addMarkRules(tool, chain, range, group.state.mark, groupMask)
            add("$tool -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -m mark ! --mark $prefix/$mask -j DROP")
        }
    }
    if (state.bypassLan) {
        tproxyLocalLanCidrs(tool, state).forEach { cidr ->
            add("$tool -t mangle -A $chain -d $cidr -m mark ! --mark $prefix/$mask -j RETURN")
        }
    }
    // Auto-routing leaves another VPN's own networks to it, scoped to the UIDs that VPN covers.
    subtractCidrs(
        state.otherVpnRoutes.filter { (':' in it) == (tool == IPV6) },
        tproxyActiveFakeDnsCidrs(state, tool),
    ).forEach { cidr ->
        addOtherVpnReturnRules(
            tool = tool,
            table = "mangle",
            chain = chain,
            cidr = cidr,
            uidRanges = state.otherVpnUidRanges,
            extraMatch = " -m mark ! --mark $prefix/$mask",
        )
    }
    ruleGroups.forEach { group ->
        tproxyUidRanges(group.uids).forEach { range ->
            if (state.blockQuic) {
                add("$tool -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -p udp --dport 443 -j DROP")
            }
            addMarkRules(tool, chain, range, group.state.mark, groupMask)
        }
    }
    if (state.connmarkTracking) {
        add(
            "$tool -t mangle -A $chain -p tcp -m mark --mark $prefix/$mask " +
                "-j CONNMARK --save-mark --nfmask $groupMask --ctmask $groupMask",
        )
    }
    add("$tool -t mangle -A $chain -m mark --mark $prefix/$mask -j RETURN")
    plan.routeProfileIds.toSortedSet().forEach { profileId ->
        val profileRange = appUidRangeForProfile(profileId)
        if (state.blockQuic) {
            add("$tool -t mangle -A $chain -m owner --uid-owner ${profileRange.tproxyArgument()} -p udp --dport 443 -j DROP")
        }
        addMarkRules(tool, chain, profileRange, base.state.mark, groupMask)
    }
    if (!state.connmarkTracking) {
        add(
            "$tool -t mangle -A $chain -p tcp -m owner ! --uid-owner $ANY_SOCKET_UID_RANGE " +
                "-j MARK --set-xmark $baseMark/$groupMask",
        )
    } else {
        add(
            "$tool -t mangle -A $chain -p tcp -m mark --mark $prefix/$mask " +
                "-j CONNMARK --save-mark --nfmask $groupMask --ctmask $groupMask",
        )
    }
    add("$tool -t mangle -A $chain -m mark --mark $prefix/$mask -j RETURN")
    plan.routeProfileIds.toSortedSet().forEach { profileId ->
        val range = appUidRangeForProfile(profileId)
        add("$tool -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -j DROP")
    }
}

private fun MutableList<String>.addOtherVpnReturnRules(
    tool: String,
    table: String,
    chain: String,
    cidr: String,
    uidRanges: List<String>?,
    extraMatch: String = "",
) {
    if (uidRanges == null) {
        add("$tool -t $table -A $chain -d $cidr$extraMatch -j RETURN")
    } else {
        uidRanges.forEach { range ->
            add("$tool -t $table -A $chain -m owner --uid-owner $range -d $cidr$extraMatch -j RETURN")
        }
    }
}

private fun MutableList<String>.addDnsPort53OutputRules(
    tool: String,
    chain: String,
    plan: TproxyTrafficPlan,
    baseMark: String,
    groupMask: String,
) {
    if (plan.runtimeState.dnsProxyActive) {
        // The root dnsproxyd proxy intercepts Android's system resolver per-UID, so leave
        // netd (UID 0) unmarked for bypassed apps while still capturing direct port-53
        // sockets from managed app ranges ahead of LAN bypass.
        plan.routeProfileIds.toSortedSet().forEach { profileId ->
            val range = appUidRangeForProfile(profileId).tproxyArgument()
            for (protocol in listOf("tcp", "udp")) {
                add(
                    "$tool -t mangle -A $chain -m owner --uid-owner $range " +
                        "-p $protocol --dport 53 -j MARK --set-xmark $baseMark/$groupMask",
                )
            }
        }
    } else {
        // Android sends application DNS and Private DNS (DoT/DoQ 853) through a system resolver UID
        // outside the managed app ranges; intercept both 53 and 853 so Private DNS never leaks direct.
        for (port in listOf(53, 853)) {
            for (protocol in listOf("tcp", "udp")) {
                add("$tool -t mangle -A $chain -p $protocol --dport $port -j MARK --set-xmark $baseMark/$groupMask")
            }
        }
    }
}

private fun MutableList<String>.addMarkRules(
    tool: String,
    chain: String,
    range: IntRange,
    mark: Int,
    markMask: String,
) {
    val markHex = tproxyHex(mark)
    for (protocol in listOf("tcp", "udp")) {
        add(
            "$tool -t mangle -A $chain -m owner --uid-owner ${range.tproxyArgument()} -p $protocol " +
                "-j MARK --set-xmark $markHex/$markMask",
        )
    }
}

internal fun tproxyOwnerlessTcpVerifyRules(
    slotChain: String,
    state: TproxyRuntimeState,
    prefix: String,
    mask: String,
    baseMark: String,
    groupMask: String,
    checkFn: (String) -> String,
): List<String> = if (state.connmarkTracking) {
    listOf(
        checkFn(
            "$slotChain -p tcp -m owner ! --uid-owner $ANY_SOCKET_UID_RANGE " +
                "-m connmark --mark $prefix/$mask " +
                "-j CONNMARK --restore-mark --nfmask $groupMask --ctmask $groupMask",
        ),
        checkFn(
            "$slotChain -p tcp -m mark --mark $prefix/$mask " +
                "-j CONNMARK --save-mark --nfmask $groupMask --ctmask $groupMask",
        ),
    )
} else {
    listOf(
        checkFn(
            "$slotChain -p tcp -m owner ! --uid-owner $ANY_SOCKET_UID_RANGE " +
                "-j MARK --set-xmark $baseMark/$groupMask",
        ),
    )
}

internal val tproxyAlwaysReturnedCidrs: List<String>
    get() = tproxyOutputReturnedCidrs(IPV4) + tproxyOutputReturnedCidrs(IPV6)

internal val tproxyLanReturnedCidrs: List<String>
    get() = tproxyLocalLanCidrs(IPV4) + tproxyLocalLanCidrs(IPV6)

private fun tproxyLocalDestinationMatch(state: TproxyRuntimeState): String = if (state.ipv6Enabled || state.tetherUpstreamInterface != null) "-o lo" else "-d 127.0.0.0/8"

internal fun tproxyCanonicalLocalDestinationMatch(state: TproxyRuntimeState, protocol: String): String = "${tproxyLocalDestinationMatch(state)} -p $protocol"

internal fun tproxyListenerDestinationMatch(state: TproxyRuntimeState): String = if (state.ipv6Enabled || state.tetherUpstreamInterface != null) "" else "-d 127.0.0.0/8 "

internal fun tproxyOnIp(tool: String, ipv6Enabled: Boolean, acceptNonLoopback: Boolean = false): String = when {
    tool == IPV6 -> "::"
    ipv6Enabled || acceptNonLoopback -> "0.0.0.0"
    else -> "127.0.0.1"
}

private fun tproxyActiveFakeDnsCidrs(state: TproxyRuntimeState?, tool: String): List<String> {
    if (state == null) return emptyList()
    return if (tool == IPV6) {
        listOfNotNull(state.fakeDnsIpv6Pool.takeIf { state.ipv6Enabled })
    } else {
        listOfNotNull(state.fakeDnsIpv4Pool)
    }
}

internal fun tproxyTetherBypassCidrs(
    tool: String,
    bypassLan: Boolean,
    state: TproxyRuntimeState? = null,
): List<String> {
    val excluded = tproxyActiveFakeDnsCidrs(state, tool)
    return if (tool == IPV6) {
        IPV6_ALWAYS_BYPASS_CIDRS + subtractCidrs(IPV6_LAN_CIDRS.takeIf { bypassLan }.orEmpty(), excluded)
    } else {
        IPV4_ALWAYS_BYPASS_CIDRS + subtractCidrs(IPV4_LAN_CIDRS.takeIf { bypassLan }.orEmpty(), excluded)
    }
}

private fun tproxyLoopbackCidrs(tool: String): List<String> = if (tool == IPV6) {
    listOf("::1/128")
} else {
    listOf("127.0.0.0/8")
}

private fun tproxyMulticastBroadcastCidrs(tool: String): List<String> = if (tool == IPV6) {
    listOf("ff00::/8")
} else {
    listOf("224.0.0.0/4", "255.255.255.255/32")
}

private fun tproxyOutputReturnedCidrs(tool: String): List<String> = tproxyLoopbackCidrs(tool) + tproxyMulticastBroadcastCidrs(tool)

private fun tproxyLocalLanCidrs(tool: String, state: TproxyRuntimeState? = null): List<String> {
    val base = if (tool == IPV6) {
        IPV6_LAN_CIDRS + "fe80::/10"
    } else {
        IPV4_LAN_CIDRS + "169.254.0.0/16"
    }
    return subtractCidrs(base, tproxyActiveFakeDnsCidrs(state, tool))
}

// Groups that skip routing rules: always-proxied apps and apps forced through a server.
private val TproxyTrafficGroup.isForced: Boolean
    get() = !isBase && state.routeKey < 0 && state.routeKey != Long.MIN_VALUE

internal fun tproxyUidRangeArguments(uids: Set<Int>): List<String> = tproxyUidRanges(uids).map { it.tproxyArgument() }

private fun tproxyUidRanges(uids: Set<Int>): List<IntRange> {
    val sorted = uids.filter(::isExplicitlyRoutableUid).toSortedSet()
    if (sorted.isEmpty()) return emptyList()
    val ranges = mutableListOf<IntRange>()
    var start = sorted.first()
    var previous = start
    sorted.drop(1).forEach { uid ->
        if (uid == previous + 1) {
            previous = uid
        } else {
            ranges += start..previous
            start = uid
            previous = uid
        }
    }
    ranges += start..previous
    return ranges
}

private fun IntRange.tproxyArgument(): String = if (first == last) first.toString() else "$first-$last"

private fun tproxyHex(value: Int): String = "0x${value.toUInt().toString(16)}"

private val IPV4_ALWAYS_BYPASS_CIDRS = listOf(
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
private val IPV4_LAN_CIDRS = listOf("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16")
private val IPV6_ALWAYS_BYPASS_CIDRS = listOf("::/128", "::1/128", "fe80::/10", "ff00::/8")
private val IPV6_LAN_CIDRS = listOf("fc00::/7")
