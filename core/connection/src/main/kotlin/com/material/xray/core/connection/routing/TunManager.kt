package com.material.xray.core.connection.routing

import com.material.xray.core.model.appUidRangeForProfile
import com.material.xray.core.model.isExplicitlyRoutableUid
import com.material.xray.core.model.profileIdForUid
import com.material.xray.core.root.RootShell
import com.material.xray.core.root.shellQuote
import com.material.xray.core.xray.FirewallCommands
import com.material.xray.core.xray.FirewallCommands.IPV4
import com.material.xray.core.xray.FirewallCommands.IPV6
import com.material.xray.core.xray.LocalAddressChangeTracker
import com.material.xray.core.xray.LocalAddresses
import com.material.xray.core.xray.PROTECTED_FROM_VPN_MARK
import com.material.xray.core.xray.appTunAddressCidr
import com.material.xray.core.xray.appTunIpv6AddressCidr
import com.material.xray.core.xray.shellAnd

class TunManager internal constructor(
    private val executeCommand: suspend (String) -> RootShell.Result,
) {
    constructor(shell: RootShell) : this(executeCommand = { command -> shell.execute(command) })

    private val localAddressTracker = LocalAddressChangeTracker()

    @Volatile private var activeTetherConfig: TetherConfig? = null

    @Volatile private var restoredDynamicLocalAddresses: Boolean = false
    private var installedLocalAddresses: List<String> = emptyList()

    fun usesDynamicLocalAddresses(): Boolean = activeTetherConfig?.dynamicLocalAddresses ?: restoredDynamicLocalAddresses

    fun restoreTetherDynamicLocalAddresses(dynamicLocalAddresses: Boolean) {
        restoredDynamicLocalAddresses = dynamicLocalAddresses
    }

    suspend fun supportsDynamicLocalAddresses(includeIpv6: Boolean): Boolean {
        val tools = if (includeIpv6) FirewallCommands.tools else listOf(IPV4)
        val tables = listOf("mangle", "nat")
        return tools.all { tool ->
            tables.all { table ->
                executeCommand(
                    FirewallCommands.localAddressMatchProbeCommand(
                        tool = tool,
                        table = table,
                        chain = TETHER_ADDRTYPE_PROBE_CHAIN,
                    ),
                ).isSuccess
            }
        }
    }

    suspend fun localAddressesChanged(): Boolean {
        if (usesDynamicLocalAddresses()) return false
        return localAddressTracker.hasStableChange(
            LocalAddresses.read(localAddressTracker.includeIpv6, executeCommand),
        )
    }

    suspend fun refreshTetherAddresses(): TetherAddressRefreshResult {
        val config = activeTetherConfig
            ?: return TetherAddressRefreshResult(success = false, error = "TUN tether configuration is not active")
        if (config.dynamicLocalAddresses) {
            return TetherAddressRefreshResult(success = true)
        }
        val newAddresses = LocalAddresses.read(config.allowIpv6, executeCommand)
        val previous = installedLocalAddresses
        val added = newAddresses - previous.toSet()
        val removed = previous - newAddresses.toSet()
        val command = tetherAddressRefreshCommand(config, newAddresses)
        val result = executeCommand(command)
        if (!result.isSuccess) {
            return TetherAddressRefreshResult(
                success = false,
                added = added,
                removed = removed,
                error = result.toRoutingError("tether address refresh").error,
            )
        }
        installedLocalAddresses = newAddresses
        localAddressTracker.markInstalled(newAddresses, config.allowIpv6)
        return TetherAddressRefreshResult(success = true, added = added, removed = removed)
    }

    private data class TetherConfig(
        val tunName: String,
        val upstreamInterface: String,
        val allowIpv6: Boolean,
        val bypassLan: Boolean,
        val dynamicLocalAddresses: Boolean,
        val fakeDnsIpv4Pool: String?,
        val fakeDnsIpv6Pool: String?,
    )

    data class TetherAddressRefreshResult(
        val success: Boolean,
        val added: List<String> = emptyList(),
        val removed: List<String> = emptyList(),
        val error: String? = null,
    )

    data class PhysicalRoute(
        val dev: String,
        val gateway: String?,
        val table: String?,
    ) {
        /** Physical interface suitable for dual-stack `SO_BINDTODEVICE`; null on IPv4-only 464XLAT CLAT links. */
        val socketInterface: String?
            get() = dev.takeUnless { it.startsWith(CLAT_INTERFACE_PREFIX) }

        /** Underlying physical interface for IPv6 when [dev] is a 464XLAT `v4-<phys>` CLAT tunnel. */
        val ipv6Dev: String
            get() = dev.removePrefix(CLAT_INTERFACE_PREFIX)
    }

    data class RoutingResult(
        val success: Boolean,
        val error: String? = null,
        val tetherDynamicLocalAddresses: Boolean? = null,
        val tetherLocalAddressCount: Int = 0,
    )

    data class TunSetupResult(
        val success: Boolean,
        val processExited: Boolean = false,
        val error: String? = null,
    )

    /**
     * An app group sharing the one TUN interface. Its table routes into that interface with the
     * group's own source address, which is how Xray tells the groups apart.
     */
    data class AppTunRoute(
        val index: Int,
        val routeTable: Int,
        val uids: Set<Int>,
    )

    suspend fun findAvailableWlanName(): String? {
        val result = executeCommand("ip -o link show 2>/dev/null")
        if (!result.isSuccess) return null

        val interfaceNames = result.output.lineSequence().mapNotNull(::parseLinkInterfaceName)
        return nextAvailableWlanName(interfaceNames)
    }

    /**
     * Waits for the core's TUN interface and gives it one address per family for the main route
     * plus one for each of [appRouteCount] app groups.
     */
    suspend fun configureTun(
        tunName: String,
        appRouteCount: Int = 0,
        allowIpv6: Boolean = false,
        processId: Int? = null,
        isProcessAlive: suspend () -> Boolean = { true },
    ): TunSetupResult {
        val quotedTunName = shellQuote(tunName)
        val addressCidrs = tunAddressCidrs(appRouteCount)
        val ipv6AddressCidrs = if (allowIpv6) tunIpv6AddressCidrs(appRouteCount) else emptyList()
        val upCommand = buildList {
            if (ipv6AddressCidrs.isNotEmpty()) {
                val disableIpv6Path = shellQuote("/proc/sys/net/ipv6/conf/$tunName/disable_ipv6")
                add("{ [ ! -e $disableIpv6Path ] || echo 0 > $disableIpv6Path; } 2>/dev/null || true")
            }
            addressCidrs.forEach { add("ip addr replace ${shellQuote(it)} dev $quotedTunName") }
            // Without nodad an address stays tentative for a while, and a route cannot use a
            // tentative address as its source.
            ipv6AddressCidrs.forEach { add("ip -6 addr replace ${shellQuote(it)} dev $quotedTunName nodad") }
            add("ip link set $quotedTunName up")
        }.shellAnd()
        if (processId != null) {
            val setupCommand = "i=0; while [ \$i -lt $TUN_WAIT_ATTEMPTS ]; do " +
                "kill -0 $processId 2>/dev/null || exit $TUN_PROCESS_EXIT_CODE; " +
                "if ip link show $quotedTunName >/dev/null 2>&1; then $upCommand; exit \$?; fi; " +
                "sleep ${TUN_WAIT_POLL_INTERVAL_MS / 1_000.0}; i=\$((i + 1)); done; " +
                "exit $TUN_WAIT_TIMEOUT_EXIT_CODE"
            val result = executeCommand(setupCommand)
            when {
                result.isSuccess -> Unit

                result.exitCode == TUN_PROCESS_EXIT_CODE -> return TunSetupResult(success = false, processExited = true)

                result.exitCode == TUN_WAIT_TIMEOUT_EXIT_CODE -> {
                    return if (isProcessAlive()) {
                        TunSetupResult(success = false, error = "TUN interface $tunName did not come up within timeout")
                    } else {
                        TunSetupResult(success = false, processExited = true)
                    }
                }

                else -> return TunSetupResult(success = false, error = result.toCommandError(upCommand))
            }
        } else {
            val waitResult = waitForTunInChunks(quotedTunName, upCommand, isProcessAlive)
            if (waitResult != null) return waitResult
        }

        if (ipv6AddressCidrs.isNotEmpty()) {
            val inspectCommand = "ip -6 addr show dev $quotedTunName"
            val inspectResult = executeCommand(inspectCommand)
            val missing = ipv6AddressCidrs.firstOrNull { cidr ->
                inspectResult.output.lineSequence().none { line ->
                    val normalized = line.trim()
                    normalized.startsWith("inet6 $cidr ") &&
                        "tentative" !in normalized &&
                        "dadfailed" !in normalized
                }
            }
            if (!inspectResult.isSuccess || missing != null) {
                val detail = inspectResult.toCommandError(inspectCommand)
                return TunSetupResult(
                    success = false,
                    error = "IPv6 address ${missing ?: ipv6AddressCidrs.first()} was not configured on $tunName: $detail",
                )
            }
        }

        return TunSetupResult(success = true)
    }

    private suspend fun waitForTunInChunks(
        quotedTunName: String,
        upCommand: String,
        isProcessAlive: suspend () -> Boolean,
    ): TunSetupResult? {
        var configured = false
        repeat(TUN_WAIT_ATTEMPTS / TUN_WAIT_CHUNK_ATTEMPTS) {
            if (configured) return@repeat
            val setupCommand = "i=0; while [ \$i -lt $TUN_WAIT_CHUNK_ATTEMPTS ]; do " +
                "if ip link show $quotedTunName >/dev/null 2>&1; then $upCommand; exit \$?; fi; " +
                "sleep ${TUN_WAIT_POLL_INTERVAL_MS / 1_000.0}; i=\$((i + 1)); done; " +
                "exit $TUN_WAIT_TIMEOUT_EXIT_CODE"
            val upResult = executeCommand(setupCommand)
            if (upResult.isSuccess) {
                configured = true
                return@repeat
            }
            if (upResult.exitCode != TUN_WAIT_TIMEOUT_EXIT_CODE) {
                return TunSetupResult(success = false, error = upResult.toCommandError(upCommand))
            }
            if (!isProcessAlive()) return TunSetupResult(success = false, processExited = true)
        }
        if (!configured) {
            return TunSetupResult(success = false, error = "TUN interface $quotedTunName did not come up within timeout")
        }
        return null
    }

    suspend fun detectPhysicalRoute(tunName: String): PhysicalRoute? {
        detectPhysicalRouteFromRouteGet(tunName)?.let { return it }

        val result = executeCommand("ip route show table all 2>/dev/null | grep '^default '")
        val candidates = result.output
            .lineSequence()
            .mapNotNull { parseDefaultRoute(it) }
            .filterNot { route -> isManagedOrLoopbackInterface(route.dev, tunName) }
            .sortedWith(
                compareBy<PhysicalRoute> { it.dev.startsWith(CLAT_INTERFACE_PREFIX) }
                    .thenByDescending { it.gateway != null }
                    .thenBy { it.dev },
            )
            .toList()
        candidates.firstOrNull()?.let { return it }

        val ipv6Result = executeCommand("ip -6 route show table all 2>/dev/null | grep '^default '")
        return ipv6Result.output
            .lineSequence()
            .mapNotNull { parseDefaultRoute(it) }
            .filterNot { route -> isManagedOrLoopbackInterface(route.dev, tunName) || route.dev.startsWith(CLAT_INTERFACE_PREFIX) }
            .sortedWith(compareByDescending<PhysicalRoute> { it.gateway != null }.thenBy { it.dev })
            .firstOrNull()
    }

    private suspend fun detectPhysicalRouteFromRouteGet(tunName: String): PhysicalRoute? {
        val result = executeCommand("ip route get 1.1.1.1 2>/dev/null")
        if (!result.isSuccess) return null

        val route = result.output
            .lineSequence()
            .mapNotNull { parseDefaultRoute(it) }
            .firstOrNull { candidate -> !isManagedOrLoopbackInterface(candidate.dev, tunName) }
            ?: return null
        if (!route.dev.startsWith(CLAT_INTERFACE_PREFIX)) return route
        return route
    }

    private fun isManagedOrLoopbackInterface(dev: String, tunName: String): Boolean = dev == tunName ||
        dev.startsWith("tun") ||
        dev.startsWith("xray") ||
        dev == "dummy0" ||
        dev == "lo"

    suspend fun applyRouting(
        tunName: String,
        fwmark: Int,
        routeTable: Int,
        bypassTable: Int,
        physicalRoute: PhysicalRoute,
        allowIpv6: Boolean,
        bypassUids: Set<Int>,
        appTunRoutes: List<AppTunRoute> = emptyList(),
        managedAppRouteCount: Int = appTunRoutes.size,
        routeProfileIds: Set<Int> = setOf(0),
        tunnelTetheredClients: Boolean = false,
        bypassLan: Boolean = true,
        cleanExistingState: Boolean = true,
        fakeDnsIpv4Pool: String? = null,
        fakeDnsIpv6Pool: String? = null,
        blockedUids: Set<Int> = emptySet(),
        appUid: Int = 0,
        dnsProxyActive: Boolean = false,
        rejectSystemIpv6Dns: Boolean = true,
        blockQuic: Boolean = false,
        forcedProxyUids: Set<Int> = emptySet(),
    ): RoutingResult {
        val managedAppTables = appRouteTables(routeTable, managedAppRouteCount)
            .plus(appTunRoutes.map { it.routeTable })
            .distinct()
        val appUids = appTunRoutes.flatMap { it.uids }.toSet()
        // Block wins over Direct/Bypass on shared Android UIDs (matching TPROXY and RootKillSwitch),
        // while keeping the app's own control UID exempt.
        val effectiveBlockedUids = if (appUid > 0) blockedUids - appUid else blockedUids
        val effectiveBypassUids = bypassUids - effectiveBlockedUids
        val routedProfileIds = (routeProfileIds + (effectiveBypassUids + effectiveBlockedUids + appUids).map(::profileIdForUid))
            .filter { it >= 0 }
            .toSet()
            .ifEmpty { setOf(0) }
        val updateGuardTable = routeTable + UPDATE_GUARD_ROUTE_TABLE_OFFSET
        val blockTable = routeTable + BLOCK_ROUTE_TABLE_OFFSET

        val guardResult = installRoutingUpdateGuard(
            updateGuardTable,
            routedProfileIds,
            effectiveBypassUids,
            appUids + effectiveBlockedUids,
        )
        if (!guardResult.success) return guardResult

        val uidRoutingCommands = buildFamilyUidRoutingCommands(
            routeTable = routeTable,
            blockTable = blockTable,
            bypassUids = effectiveBypassUids,
            blockedUids = effectiveBlockedUids,
            appUids = appUids,
            appTunRoutes = appTunRoutes,
            routedProfileIds = routedProfileIds,
            tunnelTetheredClients = tunnelTetheredClients,
            includeSystemDns = !dnsProxyActive,
            ruleCommand = "ip rule",
        )
        val ipv6UidRoutingCommands = buildFamilyUidRoutingCommands(
            routeTable = routeTable,
            blockTable = blockTable,
            bypassUids = effectiveBypassUids,
            blockedUids = effectiveBlockedUids,
            appUids = appUids,
            appTunRoutes = appTunRoutes,
            routedProfileIds = routedProfileIds,
            tunnelTetheredClients = tunnelTetheredClients,
            includeSystemDns = !dnsProxyActive && allowIpv6,
            ruleCommand = "ip -6 rule",
        )

        val bypassRoute = physicalBypassRouteCommand(bypassTable, physicalRoute)
        val effectiveFwmark = effectiveBypassFwmark(fwmark)
        val routeTables = listOf(bypassTable, routeTable, blockTable) + managedAppTables
        if (cleanExistingState) {
            val setupCommands = buildList {
                add(tetherCleanupCommand())
                if (tunnelTetheredClients) {
                    add(TunFirewallRules.tetherTransitionGuardCommand(physicalRoute, TETHER_FORWARD_CHAIN))
                }
                if (dnsProxyActive) {
                    add(TunFirewallRules.systemDnsCleanupCommand())
                }
                add(TunFirewallRules.appSourceNatCleanupCommand())
                add("ip rule del fwmark $effectiveFwmark table $bypassTable prio 10 2>/dev/null || true")
                add("ip -6 rule del fwmark $effectiveFwmark table $bypassTable prio 10 2>/dev/null || true")
                if (effectiveFwmark != fwmark) {
                    add("ip rule del fwmark $fwmark table $bypassTable prio 10 2>/dev/null || true")
                    add("ip -6 rule del fwmark $fwmark table $bypassTable prio 10 2>/dev/null || true")
                }
                add(removeManagedRoutingTablesCommand(routeTables, "ip rule"))
                add(removeManagedRoutingTablesCommand(routeTables, "ip -6 rule"))
                add(flushRouteTablesCommand(routeTables, "ip route"))
                add(flushRouteTablesCommand(routeTables, "ip -6 route"))
            }.shellAnd()
            val cleanupResult = executeCommand(setupCommands)
            if (!cleanupResult.isSuccess) return cleanupResult.toRoutingError("stale IP routing cleanup")
        }
        val ipv4Setup = buildList {
            add(bypassRoute.removePrefix("ip "))
            add("rule add fwmark $effectiveFwmark table $bypassTable prio 10")
            add("route replace default dev $tunName src ${DEFAULT_TUN_ADDRESS_CIDR.address()} table $routeTable")
            add("route replace unreachable default metric $FALLBACK_UNREACHABLE_METRIC table $routeTable")
            if (effectiveBlockedUids.isNotEmpty()) {
                add("route replace unreachable default table $blockTable")
            }
            appTunRoutes.forEach { route ->
                add("route replace default dev $tunName src ${appTunAddressCidr(route.index).address()} table ${route.routeTable}")
                add("route replace unreachable default metric $FALLBACK_UNREACHABLE_METRIC table ${route.routeTable}")
            }
            addAll(uidRoutingCommands.map { it.removePrefix("ip ") })
        }
        val ipv6Setup = buildIpv6RoutingSetup(
            tunName = tunName,
            routeTable = routeTable,
            blockTable = blockTable,
            hasBlockedUids = effectiveBlockedUids.isNotEmpty(),
            allowIpv6 = allowIpv6,
            appTunRoutes = appTunRoutes,
            ipv6UidRoutingCommands = ipv6UidRoutingCommands,
        )
        val systemDnsCommand = buildSystemDnsFirewallSetupCommand(
            tunName = tunName,
            fwmark = effectiveFwmark,
            appUid = appUid,
            effectiveBypassUids = effectiveBypassUids,
            effectiveBlockedUids = effectiveBlockedUids,
            forcedProxyUids = forcedProxyUids,
            allowIpv6 = allowIpv6,
            dnsProxyActive = dnsProxyActive,
            rejectSystemIpv6Dns = rejectSystemIpv6Dns,
            blockQuic = blockQuic,
            bypassLan = bypassLan,
            fakeDnsIpv4Pool = fakeDnsIpv4Pool,
            fakeDnsIpv6Pool = fakeDnsIpv6Pool,
        )
        val extraSetup = buildList {
            add(ipBatchCommand(ipv4Setup, ipv6 = false))
            add(ipBatchCommand(ipv6Setup, ipv6 = true))
            if (allowIpv6) {
                add(TunFirewallRules.ipv6BypassSetupCommand(tunName, effectiveFwmark, bypassTable, physicalRoute))
            }
            add(systemDnsCommand)
            if (appTunRoutes.isNotEmpty()) {
                val routesWithRanges = appTunRoutes.map { route -> route.index to includedUidRanges(route.uids) }
                add(TunFirewallRules.appSourceNatSetupCommand(tunName, routesWithRanges, allowIpv6))
            }
        }.joinToString(" && ")
        val setupResult = executeCommand(extraSetup)
        if (!setupResult.isSuccess) return setupResult.toRoutingError("IP routing setup")

        var tetherDynamicLocalAddresses: Boolean? = null
        var tetherLocalAddressCount = 0
        if (tunnelTetheredClients) {
            val dynamicLocalAddresses = supportsDynamicLocalAddresses(allowIpv6)
            val addresses = if (dynamicLocalAddresses) emptyList() else LocalAddresses.read(allowIpv6, executeCommand)
            val tetherCommand = tetherSetupCommand(
                tunName = tunName,
                upstreamInterface = physicalRoute.dev,
                allowIpv6 = allowIpv6,
                bypassLan = bypassLan,
                localAddresses = addresses,
                dynamicLocalAddresses = dynamicLocalAddresses,
                fakeDnsIpv4Pool = fakeDnsIpv4Pool,
                fakeDnsIpv6Pool = fakeDnsIpv6Pool,
            )
            val tetherResult = executeCommand(tetherCommand)
            if (!tetherResult.isSuccess) return tetherResult.toRoutingError("tether routing setup")
            activeTetherConfig = TetherConfig(
                tunName = tunName,
                upstreamInterface = physicalRoute.dev,
                allowIpv6 = allowIpv6,
                bypassLan = bypassLan,
                dynamicLocalAddresses = dynamicLocalAddresses,
                fakeDnsIpv4Pool = fakeDnsIpv4Pool,
                fakeDnsIpv6Pool = fakeDnsIpv6Pool,
            )
            restoredDynamicLocalAddresses = dynamicLocalAddresses
            installedLocalAddresses = addresses
            if (!dynamicLocalAddresses) {
                localAddressTracker.markInstalled(addresses, allowIpv6)
            }
            tetherDynamicLocalAddresses = dynamicLocalAddresses
            tetherLocalAddressCount = addresses.size
        } else {
            activeTetherConfig = null
            restoredDynamicLocalAddresses = false
            installedLocalAddresses = emptyList()
        }

        val guardRemoval = removeRoutingUpdateGuard(
            updateGuardTable,
            routedProfileIds,
            effectiveBypassUids,
            appUids + effectiveBlockedUids,
        )
        return if (guardRemoval.success) {
            guardRemoval.copy(
                tetherDynamicLocalAddresses = tetherDynamicLocalAddresses,
                tetherLocalAddressCount = tetherLocalAddressCount,
            )
        } else {
            guardRemoval
        }
    }

    private fun buildSystemDnsFirewallSetupCommand(
        tunName: String,
        fwmark: Int,
        appUid: Int,
        effectiveBypassUids: Set<Int>,
        effectiveBlockedUids: Set<Int>,
        forcedProxyUids: Set<Int>,
        allowIpv6: Boolean,
        dnsProxyActive: Boolean,
        rejectSystemIpv6Dns: Boolean,
        blockQuic: Boolean,
        bypassLan: Boolean,
        fakeDnsIpv4Pool: String?,
        fakeDnsIpv6Pool: String?,
    ): String = TunFirewallRules.systemDnsFirewallSetupCommand(
        tunName = tunName,
        fwmark = fwmark,
        appUid = appUid,
        bypassedRanges = includedUidRanges(effectiveBypassUids - appUid),
        allowIpv6 = allowIpv6,
        dnsProxyActive = dnsProxyActive,
        rejectSystemIpv6Dns = rejectSystemIpv6Dns,
        blockQuic = blockQuic,
        forcedProxyRanges = includedUidRanges(forcedProxyUids - effectiveBlockedUids - appUid),
        quicExemptIpv4Cidrs = quicExemptLanCidrs(
            enabled = bypassLan && blockQuic,
            alwaysBypassCidrs = IPV4_ALWAYS_BYPASS_CIDRS,
            lanCidrs = IPV4_LAN_CIDRS,
            activeFakeDnsPool = fakeDnsIpv4Pool.takeIf { dnsProxyActive },
        ),
        quicExemptIpv6Cidrs = quicExemptLanCidrs(
            enabled = bypassLan && blockQuic && allowIpv6,
            alwaysBypassCidrs = IPV6_ALWAYS_BYPASS_CIDRS,
            lanCidrs = IPV6_LAN_CIDRS,
            activeFakeDnsPool = fakeDnsIpv6Pool.takeIf { dnsProxyActive },
        ),
    )

    private fun quicExemptLanCidrs(
        enabled: Boolean,
        alwaysBypassCidrs: List<String>,
        lanCidrs: List<String>,
        activeFakeDnsPool: String?,
    ): List<String> = if (enabled) {
        alwaysBypassCidrs + subtractCidrs(lanCidrs, listOfNotNull(activeFakeDnsPool))
    } else {
        emptyList()
    }

    private fun buildFamilyUidRoutingCommands(
        routeTable: Int,
        blockTable: Int,
        bypassUids: Set<Int>,
        blockedUids: Set<Int>,
        appUids: Set<Int>,
        appTunRoutes: List<AppTunRoute>,
        routedProfileIds: Set<Int>,
        tunnelTetheredClients: Boolean,
        includeSystemDns: Boolean,
        ruleCommand: String,
    ): List<String> = buildList {
        addAll(
            defaultUidRoutingRuleCommands(
                routeTable = routeTable,
                bypassUids = bypassUids + blockedUids + appUids,
                profileIds = routedProfileIds,
                ruleCommand = ruleCommand,
            ),
        )
        if (blockedUids.isNotEmpty()) {
            addAll(
                includedUidRoutingRuleCommands(
                    routeTable = blockTable,
                    uids = blockedUids,
                    priority = BLOCK_UID_RULE_PRIORITY,
                    ruleCommand = ruleCommand,
                ),
            )
        }
        appTunRoutes.forEach { route ->
            addAll(
                includedUidRoutingRuleCommands(
                    routeTable = route.routeTable,
                    uids = route.uids,
                    priority = APP_UID_RULE_PRIORITY,
                    ruleCommand = ruleCommand,
                ),
            )
        }
        if (tunnelTetheredClients) {
            add(tetherRoutingRuleCommand(routeTable, ruleCommand = ruleCommand))
        }
        if (includeSystemDns) {
            add(systemDnsRoutingRuleCommand(routeTable, ruleCommand = ruleCommand))
        }
    }

    private fun buildIpv6RoutingSetup(
        tunName: String,
        routeTable: Int,
        blockTable: Int,
        hasBlockedUids: Boolean,
        allowIpv6: Boolean,
        appTunRoutes: List<AppTunRoute>,
        ipv6UidRoutingCommands: List<String>,
    ): List<String> = buildList {
        add(ipv6TunRouteCommand(tunName, DEFAULT_TUN_IPV6_ADDRESS_CIDR, routeTable, allowIpv6).removePrefix("ip -6 "))
        if (allowIpv6) {
            add("route replace unreachable default metric $FALLBACK_UNREACHABLE_METRIC table $routeTable")
        }
        if (hasBlockedUids) {
            add("route replace unreachable default table $blockTable")
        }
        appTunRoutes.forEach { route ->
            add(
                ipv6TunRouteCommand(tunName, appTunIpv6AddressCidr(route.index), route.routeTable, allowIpv6)
                    .removePrefix("ip -6 "),
            )
            if (allowIpv6) {
                add("route replace unreachable default metric $FALLBACK_UNREACHABLE_METRIC table ${route.routeTable}")
            }
        }
        addAll(ipv6UidRoutingCommands.map { it.removePrefix("ip -6 ") })
    }

    suspend fun replacePhysicalBypassRoute(
        bypassTable: Int,
        physicalRoute: PhysicalRoute,
        allowIpv6: Boolean = false,
    ): RoutingResult {
        val ipv4Command = physicalBypassRouteCommand(bypassTable, physicalRoute)
        val command = if (allowIpv6 || (physicalRoute.gateway != null && ':' in physicalRoute.gateway)) {
            val ipv6Route = ipv6PhysicalBypassRouteCommand(bypassTable, physicalRoute)
            "$ipv4Command && { $ipv6Route 2>/dev/null || true; }"
        } else {
            ipv4Command
        }
        val result = executeCommand(command)
        return if (result.isSuccess) RoutingResult(success = true) else result.toRoutingError(command)
    }

    suspend fun installTransitionGuard(
        routeTable: Int,
        fwmark: Int,
        appUid: Int,
        bypassUids: Set<Int>,
        forcedProxyUids: Set<Int>,
        routeProfileIds: Set<Int>,
        physicalInterface: String?,
        dnsProxyActive: Boolean,
    ): RoutingResult {
        val guardTable = routeTable + UPDATE_GUARD_ROUTE_TABLE_OFFSET
        val routedProfileIds = (routeProfileIds + (bypassUids + forcedProxyUids).map(::profileIdForUid))
            .filter { it >= 0 }
            .toSet()
            .ifEmpty { setOf(0) }
        val cleanupStaleGuard = listOf(
            removeManagedRoutingTablesCommand(listOf(guardTable), "ip rule"),
            removeManagedRoutingTablesCommand(listOf(guardTable), "ip -6 rule"),
        ).shellAnd()
        val staleGuardCleanup = executeCommand(cleanupStaleGuard)
        if (!staleGuardCleanup.isSuccess) return staleGuardCleanup.toRoutingError("stale TUN transition guard cleanup")
        val guardResult = installRoutingUpdateGuard(guardTable, routedProfileIds, bypassUids, forcedProxyUids)
        if (!guardResult.success) return guardResult
        val effectiveFwmark = effectiveBypassFwmark(fwmark)
        val firewallCommand = buildList {
            add(
                TunFirewallRules.systemDnsFirewallSetupCommand(
                    tunName = null,
                    fwmark = effectiveFwmark,
                    appUid = appUid,
                    bypassedRanges = includedUidRanges(bypassUids - appUid),
                    allowIpv6 = false,
                    dnsProxyActive = dnsProxyActive,
                    rejectSystemIpv6Dns = true,
                ),
            )
            if (!physicalInterface.isNullOrBlank()) {
                add(tetherCleanupCommand(preserveForwardGuard = true))
                add(
                    TunFirewallRules.tetherTransitionGuardCommand(
                        PhysicalRoute(dev = physicalInterface, gateway = null, table = null),
                        TETHER_FORWARD_CHAIN,
                    ),
                )
            }
        }.shellAnd()
        val fwResult = executeCommand(firewallCommand)
        return if (fwResult.isSuccess) RoutingResult(success = true) else fwResult.toRoutingError("TUN transition guard setup")
    }

    suspend fun removeTransitionGuard(
        routeTable: Int,
        removeFirewallGuards: Boolean = false,
    ): Boolean {
        val guardTable = routeTable + UPDATE_GUARD_ROUTE_TABLE_OFFSET
        val flushCommand = buildList {
            add(flushRouteTablesCommand(listOf(guardTable), "ip route"))
            add(flushRouteTablesCommand(listOf(guardTable), "ip -6 route"))
            if (removeFirewallGuards) {
                add(TunFirewallRules.systemDnsCleanupCommand())
                add(tetherCleanupCommand())
            }
        }.shellAnd()
        val command = buildString {
            append(removeGuardRulesByPriorityCommand("ip rule"))
            append(" && ")
            append(removeGuardRulesByPriorityCommand("ip -6 rule"))
            append(" && v4_remaining=\$(ip rule show) ")
            append("&& v6_remaining=\$(ip -6 rule show) ")
            append("&& remaining=\"\$v4_remaining\n\$v6_remaining\" ")
            append("&& case \"\$remaining\" in *'$GUARD_FWMARK_PRIORITY:'*|*'$UPDATE_GUARD_PRIORITY:'*) false;; *) true;; esac && ")
            append(flushCommand)
        }
        return executeCommand(command).isSuccess
    }

    private fun removeGuardRulesByPriorityCommand(ruleCommand: String): String {
        val ipCommand = if (ruleCommand == "ip -6 rule") "ip -6" else "ip"
        return "rules=\$($ruleCommand show 2>/dev/null) || exit 1; " +
            "batch=\$(printf '%s\\n' \"\$rules\" | while IFS= read -r line; do " +
            "pref=\${line%%:*}; case \"\$pref\" in '$UPDATE_GUARD_PRIORITY'|'$GUARD_FWMARK_PRIORITY') " +
            "printf 'rule del %s\\n' \"\${line#*:}\";; esac; done); " +
            "[ -z \"\$batch\" ] || printf '%s\\n' \"\$batch\" | $ipCommand -force -batch - >/dev/null 2>&1"
    }

    fun routingRemovalCommand(
        fwmark: Int,
        routeMark: Int,
        routeTable: Int,
        tunName: String,
        managedAppRouteCount: Int,
        preserveTransitionGuard: Boolean = false,
    ): String {
        val bypassTable = routeTable + 1
        val updateGuardTable = routeTable + UPDATE_GUARD_ROUTE_TABLE_OFFSET
        val blockTable = routeTable + BLOCK_ROUTE_TABLE_OFFSET
        val appTables = appRouteTables(routeTable, managedAppRouteCount)
        val routeTables = if (preserveTransitionGuard) {
            listOf(bypassTable, routeTable, blockTable) + appTables
        } else {
            listOf(bypassTable, routeTable, updateGuardTable, blockTable) + appTables
        }
        val effectiveFwmark = effectiveBypassFwmark(fwmark)
        val commands = buildList {
            add(tetherCleanupCommand(preserveForwardGuard = preserveTransitionGuard))
            if (!preserveTransitionGuard) {
                add(TunFirewallRules.systemDnsCleanupCommand())
            }
            add(TunFirewallRules.appSourceNatCleanupCommand())
            add("ip rule del fwmark $effectiveFwmark table main prio 10 2>/dev/null || true")
            add("ip rule del fwmark $effectiveFwmark table $bypassTable prio 10 2>/dev/null || true")
            add("ip -6 rule del fwmark $effectiveFwmark table $bypassTable prio 10 2>/dev/null || true")
            if (effectiveFwmark != fwmark) {
                add("ip rule del fwmark $fwmark table main prio 10 2>/dev/null || true")
                add("ip rule del fwmark $fwmark table $bypassTable prio 10 2>/dev/null || true")
                add("ip -6 rule del fwmark $fwmark table $bypassTable prio 10 2>/dev/null || true")
            }
            add("ip rule del fwmark $routeMark table $routeTable prio 20 2>/dev/null || true")
            add(removeManagedRoutingTablesCommand(routeTables, "ip rule"))
            add(removeManagedRoutingTablesCommand(routeTables, "ip -6 rule"))
            add(flushRouteTablesCommand(routeTables, "ip route"))
            add(flushRouteTablesCommand(routeTables, "ip -6 route"))
            add(managedLinkRemovalCommand(listOf(tunName)))
        }
        return "status=0; " +
            commands.joinToString("; ") { command -> "( $command ) || status=1" } +
            "; exit \$status"
    }

    private fun defaultUidRoutingRuleCommands(
        routeTable: Int,
        bypassUids: Set<Int>,
        profileIds: Set<Int>,
        ruleCommand: String = "ip rule",
        priority: Int = DEFAULT_UID_RULE_PRIORITY,
    ): List<String> = routedUidRanges(bypassUids, profileIds).map { range ->
        uidRoutingRuleCommand(
            start = range.first,
            end = range.last,
            routeTable = routeTable,
            priority = priority,
            ruleCommand = ruleCommand,
        )
    }

    private fun routedUidRanges(
        bypassUids: Set<Int>,
        profileIds: Set<Int>,
    ): List<IntRange> {
        val ranges = mutableListOf<IntRange>()
        profileIds.toSortedSet().forEach { profileId ->
            val profileRange = appUidRangeForProfile(profileId)
            val excluded = bypassUids
                .filter { it in profileRange }
                .toSortedSet()
            var start = profileRange.first
            for (uid in excluded) {
                if (start < uid) {
                    ranges += start..(uid - 1)
                }
                start = uid + 1
            }
            if (start <= profileRange.last) {
                ranges += start..profileRange.last
            }
        }
        return ranges
    }

    private fun includedUidRoutingRuleCommands(
        routeTable: Int,
        uids: Set<Int>,
        priority: Int,
        ruleCommand: String = "ip rule",
    ): List<String> = includedUidRanges(uids).map { range ->
        uidRoutingRuleCommand(range.first, range.last, routeTable, priority, ruleCommand)
    }

    private fun includedUidRanges(uids: Set<Int>): List<IntRange> {
        val included = uids.filter(::isExplicitlyRoutableUid).toSortedSet()
        if (included.isEmpty()) return emptyList()

        val ranges = mutableListOf<IntRange>()
        var start = included.first()
        var previous = start
        included.drop(1).forEach { uid ->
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

    private fun uidRoutingRuleCommand(
        start: Int,
        end: Int,
        routeTable: Int,
        priority: Int = DEFAULT_UID_RULE_PRIORITY,
        ruleCommand: String = "ip rule",
    ): String = "$ruleCommand add iif lo uidrange $start-$end table $routeTable prio $priority"

    private fun tetherRoutingRuleCommand(routeTable: Int, ruleCommand: String = "ip rule"): String = "$ruleCommand add fwmark $TETHER_MARK_HEX/$TETHER_MARK_HEX table $routeTable prio $TETHER_RULE_PRIORITY"

    private fun systemDnsRoutingRuleCommand(routeTable: Int, ruleCommand: String = "ip rule"): String = "$ruleCommand add fwmark ${TunFirewallRules.SYSTEM_DNS_MARK_HEX}/${TunFirewallRules.SYSTEM_DNS_MARK_MASK_HEX} table $routeTable prio $SYSTEM_DNS_RULE_PRIORITY"

    private fun tetherSetupCommand(
        tunName: String,
        upstreamInterface: String,
        allowIpv6: Boolean,
        bypassLan: Boolean,
        localAddresses: List<String>,
        dynamicLocalAddresses: Boolean = false,
        fakeDnsIpv4Pool: String? = null,
        fakeDnsIpv6Pool: String? = null,
    ): String {
        val tun = shellQuote(tunName)
        val ipv4Upstream = shellQuote(upstreamInterface)
        val ipv6Upstream = shellQuote(upstreamInterface.removePrefix(CLAT_INTERFACE_PREFIX))
        val ipv4Lan = subtractCidrs(IPV4_LAN_CIDRS.takeIf { bypassLan }.orEmpty(), listOfNotNull(fakeDnsIpv4Pool))
        val ipv6Lan = subtractCidrs(IPV6_LAN_CIDRS.takeIf { bypassLan }.orEmpty(), listOfNotNull(fakeDnsIpv6Pool.takeIf { allowIpv6 }))
        val ipv4BypassCidrs = IPV4_ALWAYS_BYPASS_CIDRS + ipv4Lan
        val ipv6BypassCidrs = IPV6_ALWAYS_BYPASS_CIDRS + ipv6Lan
        return buildList {
            add(tetherCleanupCommand())
            add("echo 2 > ${shellQuote("/proc/sys/net/ipv4/conf/$tunName/rp_filter")} 2>/dev/null || true")
            addAll(tetherMangleSetup(IPV4, tun, ipv4Upstream, ipv4BypassCidrs, localAddresses, dynamicLocalAddresses))
            addAll(tetherDnsSetup(IPV4, TETHER_DNS_IPV4, localAddresses, dynamicLocalAddresses))
            addAll(
                tetherForwardSetup(
                    tool = IPV4,
                    tunName = tun,
                    upstreamInterface = ipv4Upstream,
                    allowTraffic = true,
                    bypassCidrs = ipv4BypassCidrs,
                    guardUndnatedDnsInput = !dynamicLocalAddresses,
                ),
            )
            if (allowIpv6) {
                addAll(tetherMangleSetup(IPV6, tun, ipv6Upstream, ipv6BypassCidrs, localAddresses, dynamicLocalAddresses))
                addAll(tetherDnsSetup(IPV6, TETHER_DNS_IPV6, localAddresses, dynamicLocalAddresses))
            }
            addAll(
                tetherForwardSetup(
                    tool = IPV6,
                    tunName = tun,
                    upstreamInterface = ipv6Upstream,
                    allowTraffic = allowIpv6,
                    bypassCidrs = ipv6BypassCidrs,
                    guardUndnatedDnsInput = allowIpv6 && !dynamicLocalAddresses,
                ),
            )
        }.shellAnd()
    }

    private fun tetherAddressRefreshCommand(config: TetherConfig, localAddresses: List<String>): String {
        val tun = shellQuote(config.tunName)
        val upstream = shellQuote(config.upstreamInterface)
        val ipv4Lan = subtractCidrs(IPV4_LAN_CIDRS.takeIf { config.bypassLan }.orEmpty(), listOfNotNull(config.fakeDnsIpv4Pool))
        val ipv6Lan = subtractCidrs(IPV6_LAN_CIDRS.takeIf { config.bypassLan }.orEmpty(), listOfNotNull(config.fakeDnsIpv6Pool.takeIf { config.allowIpv6 }))
        val ipv4BypassCidrs = IPV4_ALWAYS_BYPASS_CIDRS + ipv4Lan
        val ipv6BypassCidrs = IPV6_ALWAYS_BYPASS_CIDRS + ipv6Lan
        return buildList {
            addAll(
                tetherChainSwap(
                    tool = IPV4,
                    table = "mangle",
                    liveChain = TETHER_PREROUTING_CHAIN,
                    stagingChain = TETHER_PREROUTING_STAGING_CHAIN,
                    rules = tetherMangleRules(IPV4, TETHER_PREROUTING_STAGING_CHAIN, tun, upstream, ipv4BypassCidrs, localAddresses, dynamicLocalAddresses = false),
                ),
            )
            addAll(
                tetherChainSwap(
                    tool = IPV4,
                    table = "nat",
                    liveChain = TETHER_DNS_CHAIN,
                    stagingChain = TETHER_DNS_STAGING_CHAIN,
                    rules = tetherDnsRules(IPV4, TETHER_DNS_STAGING_CHAIN, TETHER_DNS_IPV4, localAddresses, dynamicLocalAddresses = false),
                ),
            )
            if (config.allowIpv6) {
                addAll(
                    tetherChainSwap(
                        tool = IPV6,
                        table = "mangle",
                        liveChain = TETHER_PREROUTING_CHAIN,
                        stagingChain = TETHER_PREROUTING_STAGING_CHAIN,
                        rules = tetherMangleRules(IPV6, TETHER_PREROUTING_STAGING_CHAIN, tun, upstream, ipv6BypassCidrs, localAddresses, dynamicLocalAddresses = false),
                    ),
                )
                addAll(
                    tetherChainSwap(
                        tool = IPV6,
                        table = "nat",
                        liveChain = TETHER_DNS_CHAIN,
                        stagingChain = TETHER_DNS_STAGING_CHAIN,
                        rules = tetherDnsRules(IPV6, TETHER_DNS_STAGING_CHAIN, TETHER_DNS_IPV6, localAddresses, dynamicLocalAddresses = false),
                    ),
                )
            }
        }.shellAnd()
    }

    private fun tetherChainSwap(
        tool: String,
        table: String,
        liveChain: String,
        stagingChain: String,
        rules: List<String>,
    ): List<String> = buildList {
        add("while $tool -t $table -D PREROUTING -j $stagingChain 2>/dev/null; do :; done")
        add("$tool -t $table -F $stagingChain 2>/dev/null || true")
        add("$tool -t $table -X $stagingChain 2>/dev/null || true")
        add("$tool -t $table -N $stagingChain")
        addAll(rules)
        add("$tool -t $table -I PREROUTING 1 -j $stagingChain")
        add("while $tool -t $table -D PREROUTING -j $liveChain 2>/dev/null; do :; done")
        add("$tool -t $table -F $liveChain 2>/dev/null || true")
        add("$tool -t $table -X $liveChain 2>/dev/null || true")
        add("$tool -t $table -E $stagingChain $liveChain")
    }

    private fun tetherMangleSetup(
        tool: String,
        tunName: String,
        upstreamInterface: String,
        bypassCidrs: List<String>,
        localAddresses: List<String>,
        dynamicLocalAddresses: Boolean,
    ): List<String> = buildList {
        add("$tool -t mangle -N $TETHER_PREROUTING_CHAIN")
        addAll(
            tetherMangleRules(
                tool = tool,
                chain = TETHER_PREROUTING_CHAIN,
                tunName = tunName,
                upstreamInterface = upstreamInterface,
                bypassCidrs = bypassCidrs,
                localAddresses = localAddresses,
                dynamicLocalAddresses = dynamicLocalAddresses,
            ),
        )
        add("$tool -t mangle -I PREROUTING 1 -j $TETHER_PREROUTING_CHAIN")
    }

    private fun tetherMangleRules(
        tool: String,
        chain: String,
        tunName: String,
        upstreamInterface: String,
        bypassCidrs: List<String>,
        localAddresses: List<String>,
        dynamicLocalAddresses: Boolean,
    ): List<String> = buildList {
        add("$tool -t mangle -A $chain -i $tunName -j RETURN")
        add("$tool -t mangle -A $chain -i $upstreamInterface -j RETURN")
        for (protocol in listOf("tcp", "udp")) {
            add(
                "$tool -t mangle -A $chain -p $protocol --dport 53 " +
                    "-j MARK --set-xmark $TETHER_MARK_HEX/$TETHER_MARK_HEX",
            )
        }
        if (dynamicLocalAddresses) {
            add("$tool -t mangle -A $chain -m addrtype --dst-type LOCAL -j RETURN")
        } else {
            LocalAddresses.forTool(localAddresses, tool).forEach { address ->
                add("$tool -t mangle -A $chain -d $address -j RETURN")
            }
        }
        bypassCidrs.forEach { cidr ->
            add("$tool -t mangle -A $chain -d $cidr -j RETURN")
        }
        add(
            "$tool -t mangle -A $chain " +
                "-j MARK --set-xmark $TETHER_MARK_HEX/$TETHER_MARK_HEX",
        )
    }

    private fun tetherDnsSetup(
        tool: String,
        destination: String,
        localAddresses: List<String>,
        dynamicLocalAddresses: Boolean,
    ): List<String> = buildList {
        add("$tool -t nat -N $TETHER_DNS_CHAIN")
        addAll(tetherDnsRules(tool, TETHER_DNS_CHAIN, destination, localAddresses, dynamicLocalAddresses))
        add("$tool -t nat -I PREROUTING 1 -j $TETHER_DNS_CHAIN")
    }

    private fun tetherDnsRules(
        tool: String,
        chain: String,
        destination: String,
        localAddresses: List<String>,
        dynamicLocalAddresses: Boolean,
    ): List<String> = buildList {
        if (dynamicLocalAddresses) {
            for (protocol in listOf("tcp", "udp")) {
                add(
                    "$tool -t nat -A $chain -m mark --mark $TETHER_MARK_HEX/$TETHER_MARK_HEX " +
                        "-m addrtype --dst-type LOCAL -p $protocol --dport 53 -j DNAT --to-destination $destination",
                )
            }
        } else {
            LocalAddresses.forTool(localAddresses, tool).forEach { address ->
                for (protocol in listOf("tcp", "udp")) {
                    add(
                        "$tool -t nat -A $chain -m mark --mark $TETHER_MARK_HEX/$TETHER_MARK_HEX " +
                            "-d $address -p $protocol --dport 53 -j DNAT --to-destination $destination",
                    )
                }
            }
        }
    }

    private fun tetherForwardSetup(
        tool: String,
        tunName: String,
        upstreamInterface: String,
        allowTraffic: Boolean,
        bypassCidrs: List<String>,
        guardUndnatedDnsInput: Boolean = false,
    ): List<String> = buildList {
        val reject = if (tool.startsWith("ip6tables")) {
            "REJECT --reject-with icmp6-no-route"
        } else {
            "REJECT --reject-with icmp-net-unreachable"
        }
        add("$tool -t filter -N $TETHER_FORWARD_CHAIN")
        add("$tool -t filter -A $TETHER_FORWARD_CHAIN -i $upstreamInterface -j RETURN")
        add("$tool -t filter -A $TETHER_FORWARD_CHAIN -i $tunName -j ACCEPT")
        if (allowTraffic) {
            add("$tool -t filter -A $TETHER_FORWARD_CHAIN -o $tunName -j ACCEPT")
            bypassCidrs.forEach { cidr ->
                add("$tool -t filter -A $TETHER_FORWARD_CHAIN -d $cidr -j RETURN")
            }
            add("$tool -t filter -A $TETHER_FORWARD_CHAIN -j $reject")
        } else {
            for (protocol in listOf("tcp", "udp")) {
                add(
                    "$tool -t filter -A $TETHER_FORWARD_CHAIN -p $protocol --dport 53 " +
                        "-j REJECT --reject-with icmp6-no-route",
                )
            }

            bypassCidrs.forEach { cidr ->
                add("$tool -t filter -A $TETHER_FORWARD_CHAIN -d $cidr -j RETURN")
            }
            add("$tool -t filter -A $TETHER_FORWARD_CHAIN -j REJECT --reject-with icmp6-no-route")
        }
        add("$tool -t filter -I FORWARD 1 -j $TETHER_FORWARD_CHAIN")
        if (!allowTraffic) {
            add("$tool -t filter -N $TETHER_INPUT_CHAIN")
            add("$tool -t filter -A $TETHER_INPUT_CHAIN -i $upstreamInterface -j RETURN")
            add("$tool -t filter -A $TETHER_INPUT_CHAIN -i $tunName -j RETURN")
            for (protocol in listOf("tcp", "udp")) {
                add("$tool -t filter -A $TETHER_INPUT_CHAIN -p $protocol --dport 53 -j REJECT --reject-with icmp6-no-route")
            }
            add("$tool -t filter -I INPUT 1 -j $TETHER_INPUT_CHAIN")
        } else if (guardUndnatedDnsInput) {
            add("$tool -t filter -N $TETHER_INPUT_CHAIN")
            add("$tool -t filter -A $TETHER_INPUT_CHAIN -i lo -j RETURN")
            add("$tool -t filter -A $TETHER_INPUT_CHAIN -i $upstreamInterface -j RETURN")
            add("$tool -t filter -A $TETHER_INPUT_CHAIN -i $tunName -j RETURN")
            for (protocol in listOf("tcp", "udp")) {
                add(
                    "$tool -t filter -A $TETHER_INPUT_CHAIN -m mark --mark $TETHER_MARK_HEX/$TETHER_MARK_HEX " +
                        "-p $protocol --dport 53 -j $reject",
                )
            }
            add("$tool -t filter -I INPUT 1 -j $TETHER_INPUT_CHAIN")
        }
    }

    private fun tetherCleanupCommand(preserveForwardGuard: Boolean = false): String = TunFirewallRules.tetherCleanupCommand(
        preroutingChain = TETHER_PREROUTING_CHAIN,
        preroutingStagingChain = TETHER_PREROUTING_STAGING_CHAIN,
        dnsChain = TETHER_DNS_CHAIN,
        dnsStagingChain = TETHER_DNS_STAGING_CHAIN,
        addrtypeProbeChain = TETHER_ADDRTYPE_PROBE_CHAIN,
        inputChain = TETHER_INPUT_CHAIN,
        forwardChain = TETHER_FORWARD_CHAIN,
        preserveForwardGuard = preserveForwardGuard,
    )

    private fun physicalBypassRouteCommand(
        bypassTable: Int,
        physicalRoute: PhysicalRoute,
    ): String {
        val ipv4Gateway = physicalRoute.gateway?.takeIf { ':' !in it }
        return if (ipv4Gateway != null) {
            "ip route replace default via $ipv4Gateway dev ${physicalRoute.dev} table $bypassTable"
        } else {
            "ip route replace default dev ${physicalRoute.dev} table $bypassTable"
        }
    }

    private fun ipv6PhysicalBypassRouteCommand(
        bypassTable: Int,
        physicalRoute: PhysicalRoute,
    ): String {
        val ipv6Gateway = physicalRoute.gateway?.takeIf { ':' in it }
        return if (ipv6Gateway != null) {
            "ip -6 route replace default via $ipv6Gateway dev ${physicalRoute.ipv6Dev} table $bypassTable"
        } else {
            "ip -6 route replace default dev ${physicalRoute.ipv6Dev} table $bypassTable"
        }
    }

    private fun flushRouteTablesCommand(routeTables: List<Int>, routeCommand: String): String = routeTables.distinct()
        .map { table ->
            "{ flush_err=\$($routeCommand flush table $table 2>&1 >/dev/null) || " +
                "case \"\$flush_err\" in *'FIB table does not exist'*) true;; *) false;; esac; }"
        }.shellAnd()

    private fun removeManagedRoutingTablesCommand(routeTables: List<Int>, ruleCommand: String): String {
        val tables = routeTables.distinct().joinToString(" ")
        if (tables.isBlank()) return "true"
        val ipCommand = if (ruleCommand == "ip -6 rule") "ip -6" else "ip"
        return "tables='$tables'; rules=\$($ruleCommand show 2>/dev/null) || exit 1; " +
            "batch=\$(printf '%s\\n' \"\$rules\" | while IFS= read -r line; do " +
            "pref=\${line%%:*}; case \"\$pref\" in ''|*[!0-9]*) continue;; esac; " +
            "for table in \$tables; do " +
            "case \" \$line \" in *\" lookup \$table \"*) " +
            "printf 'rule del %s\\n' \"\${line#*:}\"; break;; " +
            "esac; " +
            "done; " +
            "done); [ -z \"\$batch\" ] || printf '%s\\n' \"\$batch\" | " +
            "$ipCommand -force -batch - >/dev/null 2>&1"
    }

    private suspend fun installRoutingUpdateGuard(
        guardTable: Int,
        profileIds: Set<Int>,
        bypassUids: Set<Int>,
        forcedProxyUids: Set<Int> = emptySet(),
    ): RoutingResult {
        // Root mode requires both families so a policy update can never leak over IPv6.
        val ipv4 = listOf("route replace unreachable default table $guardTable") +
            updateGuardRuleCommands(guardTable, profileIds, bypassUids, forcedProxyUids, "ip rule", operation = "add")
                .map { it.removePrefix("ip ") }
        val ipv6 = listOf("route replace unreachable default table $guardTable") +
            updateGuardRuleCommands(guardTable, profileIds, bypassUids, forcedProxyUids, "ip -6 rule", operation = "add")
                .map { it.removePrefix("ip -6 ") }
        val command = ipBatchCommand(ipv4, ipv6 = false) + " && " + ipBatchCommand(ipv6, ipv6 = true)
        val result = executeCommand(command)
        return if (result.isSuccess) RoutingResult(success = true) else result.toRoutingError("routing update guard setup")
    }

    private suspend fun removeRoutingUpdateGuard(
        guardTable: Int,
        profileIds: Set<Int>,
        bypassUids: Set<Int>,
        forcedProxyUids: Set<Int> = emptySet(),
    ): RoutingResult {
        val flushCommand = listOf(
            flushRouteTablesCommand(listOf(guardTable), "ip route"),
            flushRouteTablesCommand(listOf(guardTable), "ip -6 route"),
        ).shellAnd()
        val ipv4Deletion = updateGuardRuleCommands(guardTable, profileIds, bypassUids, forcedProxyUids, "ip rule", operation = "del")
            .map { it.removePrefix("ip ") }
        val ipv6Deletion = updateGuardRuleCommands(guardTable, profileIds, bypassUids, forcedProxyUids, "ip -6 rule", operation = "del")
            .map { it.removePrefix("ip -6 ") }
        val command = buildString {
            append(ipBatchCommand(ipv4Deletion, ipv6 = false, force = true))
            append(" && ")
            append(ipBatchCommand(ipv6Deletion, ipv6 = true, force = true))
            append(" && ")
            append(removeGuardRulesByPriorityCommand("ip rule"))
            append(" && ")
            append(removeGuardRulesByPriorityCommand("ip -6 rule"))
            append(" && v4_remaining=\$(ip rule show) ")
            append("&& v6_remaining=\$(ip -6 rule show) ")
            append("&& remaining=\"\$v4_remaining\n\$v6_remaining\" ")
            append("&& case \"\$remaining\" in *'$GUARD_FWMARK_PRIORITY:'*|*'$UPDATE_GUARD_PRIORITY:'*) false;; *) true;; esac && ")
            append(flushCommand)
        }
        val result = executeCommand(command)
        return if (result.isSuccess) RoutingResult(success = true) else result.toRoutingError("routing update guard removal")
    }

    private fun updateGuardRuleCommands(
        guardTable: Int,
        profileIds: Set<Int>,
        bypassUids: Set<Int>,
        forcedProxyUids: Set<Int>,
        ruleCommand: String,
        operation: String,
    ): List<String> = buildList {
        routedUidRanges(bypassUids, profileIds).forEach { range ->
            add("$ruleCommand $operation iif lo uidrange ${range.first}-${range.last} table $guardTable prio $UPDATE_GUARD_PRIORITY")
        }
        val extraSystemUids = (forcedProxyUids - bypassUids).filterNot { uid ->
            profileIdForUid(uid) in profileIds && uid in appUidRangeForProfile(profileIdForUid(uid))
        }.toSet()
        includedUidRanges(extraSystemUids).forEach { range ->
            add("$ruleCommand $operation iif lo uidrange ${range.first}-${range.last} table $guardTable prio $UPDATE_GUARD_PRIORITY")
        }
        add("$ruleCommand $operation fwmark ${TunFirewallRules.SYSTEM_DNS_MARK_HEX}/${TunFirewallRules.SYSTEM_DNS_MARK_MASK_HEX} table $guardTable prio $GUARD_FWMARK_PRIORITY")
        add("$ruleCommand $operation fwmark $TETHER_MARK_HEX/$TETHER_MARK_HEX table $guardTable prio $GUARD_FWMARK_PRIORITY")
    }

    private fun ipBatchCommand(commands: List<String>, ipv6: Boolean, force: Boolean = false): String {
        val arguments = commands.joinToString(" ") { line -> shellQuote(line) }
        val ipCommand = if (ipv6) "ip -6" else "ip"
        val forceOption = if (force) " -force" else ""
        return "printf '%s\\n' $arguments | $ipCommand$forceOption -batch -"
    }

    private fun parseDefaultRoute(line: String): PhysicalRoute? {
        val fields = line.trim().split(Regex("\\s+"))
        val devIndex = fields.indexOf("dev")
        if (devIndex == -1 || devIndex + 1 >= fields.size) return null

        val viaIndex = fields.indexOf("via")
        val tableIndex = fields.indexOf("table")
        return PhysicalRoute(
            dev = fields[devIndex + 1],
            gateway = if (viaIndex != -1 && viaIndex + 1 < fields.size) fields[viaIndex + 1] else null,
            table = if (tableIndex != -1 && tableIndex + 1 < fields.size) fields[tableIndex + 1] else null,
        )
    }

    private fun RootShell.Result.toRoutingError(command: String): RoutingResult {
        val details = listOf(output.trim(), error.trim()).filter { it.isNotEmpty() }.joinToString(" | ")
        return RoutingResult(
            success = false,
            error = if (details.isEmpty()) {
                "$command (exit=$exitCode)"
            } else {
                "$command (exit=$exitCode): $details"
            },
        )
    }

    private fun RootShell.Result.toCommandError(command: String): String {
        val details = listOf(output.trim(), error.trim()).filter { it.isNotEmpty() }.joinToString(" | ")
        return if (details.isEmpty()) {
            "$command (exit=$exitCode)"
        } else {
            "$command (exit=$exitCode): $details"
        }
    }

    companion object {
        private const val CLAT_INTERFACE_PREFIX = "v4-"
        private const val APP_ROUTE_TABLE_OFFSET = 10
        private const val UPDATE_GUARD_ROUTE_TABLE_OFFSET = 2
        private const val BLOCK_ROUTE_TABLE_OFFSET = 3
        private const val MAX_APP_TUN_ROUTES = 64
        internal const val DEFAULT_UID_RULE_PRIORITY = 9990
        internal const val APP_UID_RULE_PRIORITY = 9985
        internal const val UPDATE_GUARD_PRIORITY = 9984
        internal const val TETHER_RULE_PRIORITY = 9983
        internal const val SYSTEM_DNS_RULE_PRIORITY = 9982
        internal const val GUARD_FWMARK_PRIORITY = 9981
        internal const val BLOCK_UID_RULE_PRIORITY = 9980
        private const val FALLBACK_UNREACHABLE_METRIC = 1_000_000
        private const val TETHER_MARK_HEX = "0x10000000"
        internal const val TETHER_PREROUTING_CHAIN = "MXTP"
        private const val TETHER_PREROUTING_STAGING_CHAIN = "MXTPN"
        private const val TETHER_DNS_CHAIN = "MXTD"
        private const val TETHER_DNS_STAGING_CHAIN = "MXTDN"
        private const val TETHER_ADDRTYPE_PROBE_CHAIN = "MXTPD"
        private const val TETHER_FORWARD_CHAIN = "MXTF"
        private const val TETHER_INPUT_CHAIN = "MXTI"
        private const val TETHER_DNS_IPV4 = "198.51.100.1"
        private const val TETHER_DNS_IPV6 = "2001:db8::1"
        private const val TUN_WAIT_TIMEOUT_EXIT_CODE = 124
        private const val TUN_PROCESS_EXIT_CODE = 125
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
        const val DEFAULT_TUN_ADDRESS_CIDR = "10.0.0.1/30"
        const val DEFAULT_TUN_IPV6_ADDRESS_CIDR = "fd10:10:14::1/64"
        private const val TUN_WAIT_ATTEMPTS = 120
        private const val TUN_WAIT_CHUNK_ATTEMPTS = 5
        private const val TUN_WAIT_POLL_INTERVAL_MS = 50L
        private const val HIGH_ISOLATION_FWMARK_BIT = 0x4000_0000

        /**
         * Combines the user's low-bit [fwmark] with Android's [PROTECTED_FROM_VPN_MARK] (`0x20000`)
         * and bit 30 (`0x40000000`, outside Android `Fwmark`'s 21-bit layout and outside our
         * `0x30000000` policy-routing bits) so Android `fwmarkd` `netId` sockets (`0..65535`) and
         * `netd` (`0x000fxxxx`) can never collide with Xray's bypass mark at `ip rule prio 10`.
         */
        fun effectiveBypassFwmark(fwmark: Int): Int = if (fwmark <= 0) {
            0
        } else {
            HIGH_ISOLATION_FWMARK_BIT or PROTECTED_FROM_VPN_MARK or (fwmark and 0xffff)
        }

        fun appRouteTable(baseRouteTable: Int, index: Int): Int = baseRouteTable + APP_ROUTE_TABLE_OFFSET + index - 1

        internal fun tunAddressCidrs(appRouteCount: Int): List<String> = listOf(DEFAULT_TUN_ADDRESS_CIDR) +
            (1..appRouteCount.coerceIn(0, MAX_APP_TUN_ROUTES)).map(::appTunAddressCidr)

        internal fun tunIpv6AddressCidrs(appRouteCount: Int): List<String> = listOf(DEFAULT_TUN_IPV6_ADDRESS_CIDR) +
            (1..appRouteCount.coerceIn(0, MAX_APP_TUN_ROUTES)).map(::appTunIpv6AddressCidr)

        private fun String.address(): String = substringBefore('/')

        internal fun nextAvailableWlanName(interfaceNames: Sequence<String>): String {
            val occupiedNames = interfaceNames.toSet()
            return (0..occupiedNames.size)
                .asSequence()
                .map { index -> "wlan$index" }
                .first { candidate -> candidate !in occupiedNames }
        }

        internal fun parseLinkInterfaceName(line: String): String? = line
            .substringAfter(": ", missingDelimiterValue = "")
            .substringBefore(':')
            .substringBefore('@')
            .trim()
            .takeIf { it.isNotEmpty() }

        internal fun ipv6TunRouteCommand(
            tunName: String,
            sourceAddressCidr: String,
            routeTable: Int,
            allowIpv6: Boolean,
        ): String = if (allowIpv6) {
            "ip -6 route replace default dev $tunName src ${sourceAddressCidr.address()} table $routeTable"
        } else {
            "ip -6 route replace unreachable default table $routeTable"
        }

        private fun appRouteTables(baseRouteTable: Int, count: Int): List<Int> = (1..count.coerceIn(0, MAX_APP_TUN_ROUTES)).map { appRouteTable(baseRouteTable, it) }
    }
}

internal fun managedLinkRemovalCommand(interfaceNames: List<String>): String {
    val interfaces = interfaceNames.joinToString(" ") { value -> "'${value.replace("'", "'\\''")}'" }
    return "for interface in $interfaces; do " +
        "if ip link show \"\$interface\" >/dev/null 2>&1; then " +
        "ip link del \"\$interface\" || " +
        "{ if ip link show \"\$interface\" >/dev/null 2>&1; then exit 1; fi; }; fi; done"
}
