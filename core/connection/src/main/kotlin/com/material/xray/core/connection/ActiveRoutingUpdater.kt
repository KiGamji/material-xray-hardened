package com.material.xray.core.connection

import com.material.xray.core.common.log.LogBuffer
import com.material.xray.core.common.log.LogSource
import com.material.xray.core.connection.routing.TunManager
import com.material.xray.core.model.ConnectionProgress
import com.material.xray.core.model.ConnectionState
import com.material.xray.core.xray.StateFile
import com.material.xray.core.xray.XrayState
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed interface PhysicalRouteUpdateResult {
    data class Applied(val route: TunManager.PhysicalRoute) : PhysicalRouteUpdateResult
    data object RequiresReconnect : PhysicalRouteUpdateResult
}

interface ActiveRoutingStateStore {
    suspend fun read(): XrayState?
    suspend fun write(state: XrayState)
}

interface ConnectionStateStore : ActiveRoutingStateStore {
    suspend fun delete()
}

interface ActiveRoutingController {
    suspend fun applyAppRoutingChanges(
        connectedState: ConnectionState.Connected,
        tunName: String,
        fwmark: Int,
        routeTable: Int,
        allowIpv6: Boolean,
        tunnelTetheredClients: Boolean,
        bypassLan: Boolean,
        blockQuic: Boolean = false,
        fakeDnsIpv4Pool: String? = null,
        fakeDnsIpv6Pool: String? = null,
    ): Boolean

    suspend fun updatePhysicalBypassRoute(
        connectedState: ConnectionState.Connected,
        physicalRoute: TunManager.PhysicalRoute,
        tunName: String,
        fwmark: Int,
        routeTable: Int,
    ): PhysicalRouteUpdateResult
}

interface TunRoutingGateway {
    fun usesDynamicLocalAddresses(): Boolean = false

    fun restoreTetherDynamicLocalAddresses(dynamicLocalAddresses: Boolean) = Unit

    suspend fun localAddressesChanged(): Boolean = false

    suspend fun refreshTetherAddresses(): TunManager.TetherAddressRefreshResult = TunManager.TetherAddressRefreshResult(
        success = false,
        error = "TUN tether address refresh is unavailable",
    )

    suspend fun findAvailableWlanName(): String?

    suspend fun detectPhysicalRoute(tunName: String): TunManager.PhysicalRoute?

    suspend fun configureTun(
        tunName: String,
        appRouteCount: Int,
        allowIpv6: Boolean,
        processId: Int? = null,
        isProcessAlive: suspend () -> Boolean,
    ): TunManager.TunSetupResult

    suspend fun applyRouting(
        tunName: String,
        fwmark: Int,
        routeTable: Int,
        bypassTable: Int,
        physicalRoute: TunManager.PhysicalRoute,
        allowIpv6: Boolean,
        bypassUids: Set<Int>,
        appTunRoutes: List<TunManager.AppTunRoute>,
        managedAppRouteCount: Int,
        routeProfileIds: Set<Int>,
        tunnelTetheredClients: Boolean,
        bypassLan: Boolean,
        cleanExistingState: Boolean = true,
        fakeDnsIpv4Pool: String? = null,
        fakeDnsIpv6Pool: String? = null,
        blockedUids: Set<Int> = emptySet(),
        appUid: Int = 0,
        dnsProxyActive: Boolean = false,
        rejectSystemIpv6Dns: Boolean = true,
        blockQuic: Boolean = false,
        forcedProxyUids: Set<Int> = emptySet(),
    ): TunManager.RoutingResult

    suspend fun replacePhysicalBypassRoute(
        bypassTable: Int,
        physicalRoute: TunManager.PhysicalRoute,
        allowIpv6: Boolean = false,
    ): TunManager.RoutingResult

    suspend fun installTransitionGuard(
        routeTable: Int,
        fwmark: Int,
        appUid: Int,
        bypassUids: Set<Int>,
        forcedProxyUids: Set<Int>,
        routeProfileIds: Set<Int>,
        physicalInterface: String?,
        dnsProxyActive: Boolean,
    ): TunManager.RoutingResult = TunManager.RoutingResult(success = true)

    suspend fun removeTransitionGuard(routeTable: Int, removeFirewallGuards: Boolean = false): Boolean = true
}

class StateFileRoutingStateStore(
    private val stateFile: StateFile,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ConnectionStateStore {
    override suspend fun read(): XrayState? = withContext(ioDispatcher) { stateFile.read() }

    override suspend fun write(state: XrayState) {
        withContext(ioDispatcher) { stateFile.write(state) }
    }

    override suspend fun delete() {
        withContext(ioDispatcher) { stateFile.delete() }
    }
}

class TunManagerRoutingGateway(
    private val tunManager: TunManager,
) : TunRoutingGateway {
    override fun usesDynamicLocalAddresses(): Boolean = tunManager.usesDynamicLocalAddresses()

    override fun restoreTetherDynamicLocalAddresses(dynamicLocalAddresses: Boolean) = tunManager.restoreTetherDynamicLocalAddresses(dynamicLocalAddresses)

    override suspend fun localAddressesChanged(): Boolean = tunManager.localAddressesChanged()

    override suspend fun refreshTetherAddresses(): TunManager.TetherAddressRefreshResult = tunManager.refreshTetherAddresses()

    override suspend fun findAvailableWlanName(): String? = tunManager.findAvailableWlanName()

    override suspend fun detectPhysicalRoute(tunName: String): TunManager.PhysicalRoute? = tunManager.detectPhysicalRoute(tunName)

    override suspend fun configureTun(
        tunName: String,
        appRouteCount: Int,
        allowIpv6: Boolean,
        processId: Int?,
        isProcessAlive: suspend () -> Boolean,
    ): TunManager.TunSetupResult = tunManager.configureTun(
        tunName = tunName,
        appRouteCount = appRouteCount,
        allowIpv6 = allowIpv6,
        processId = processId,
        isProcessAlive = isProcessAlive,
    )

    override suspend fun applyRouting(
        tunName: String,
        fwmark: Int,
        routeTable: Int,
        bypassTable: Int,
        physicalRoute: TunManager.PhysicalRoute,
        allowIpv6: Boolean,
        bypassUids: Set<Int>,
        appTunRoutes: List<TunManager.AppTunRoute>,
        managedAppRouteCount: Int,
        routeProfileIds: Set<Int>,
        tunnelTetheredClients: Boolean,
        bypassLan: Boolean,
        cleanExistingState: Boolean,
        fakeDnsIpv4Pool: String?,
        fakeDnsIpv6Pool: String?,
        blockedUids: Set<Int>,
        appUid: Int,
        dnsProxyActive: Boolean,
        rejectSystemIpv6Dns: Boolean,
        blockQuic: Boolean,
        forcedProxyUids: Set<Int>,
    ): TunManager.RoutingResult = tunManager.applyRouting(
        tunName = tunName,
        fwmark = fwmark,
        routeTable = routeTable,
        bypassTable = bypassTable,
        physicalRoute = physicalRoute,
        allowIpv6 = allowIpv6,
        bypassUids = bypassUids,
        appTunRoutes = appTunRoutes,
        managedAppRouteCount = managedAppRouteCount,
        routeProfileIds = routeProfileIds,
        tunnelTetheredClients = tunnelTetheredClients,
        bypassLan = bypassLan,
        cleanExistingState = cleanExistingState,
        fakeDnsIpv4Pool = fakeDnsIpv4Pool,
        fakeDnsIpv6Pool = fakeDnsIpv6Pool,
        blockedUids = blockedUids,
        appUid = appUid,
        dnsProxyActive = dnsProxyActive,
        rejectSystemIpv6Dns = rejectSystemIpv6Dns,
        blockQuic = blockQuic,
        forcedProxyUids = forcedProxyUids,
    )

    override suspend fun replacePhysicalBypassRoute(
        bypassTable: Int,
        physicalRoute: TunManager.PhysicalRoute,
        allowIpv6: Boolean,
    ): TunManager.RoutingResult = tunManager.replacePhysicalBypassRoute(bypassTable, physicalRoute, allowIpv6)

    override suspend fun installTransitionGuard(
        routeTable: Int,
        fwmark: Int,
        appUid: Int,
        bypassUids: Set<Int>,
        forcedProxyUids: Set<Int>,
        routeProfileIds: Set<Int>,
        physicalInterface: String?,
        dnsProxyActive: Boolean,
    ): TunManager.RoutingResult = tunManager.installTransitionGuard(
        routeTable = routeTable,
        fwmark = fwmark,
        appUid = appUid,
        bypassUids = bypassUids,
        forcedProxyUids = forcedProxyUids,
        routeProfileIds = routeProfileIds,
        physicalInterface = physicalInterface,
        dnsProxyActive = dnsProxyActive,
    )

    override suspend fun removeTransitionGuard(
        routeTable: Int,
        removeFirewallGuards: Boolean,
    ): Boolean = tunManager.removeTransitionGuard(routeTable, removeFirewallGuards)
}

class ActiveRoutingUpdater(
    private val appUidProvider: () -> Int,
    private val tunGateway: TunRoutingGateway,
    private val stateStore: ActiveRoutingStateStore,
    private val routingPlanBuilder: RoutingPlanBuilder,
    private val processProbe: XrayProcessProbe,
    private val log: LogBuffer,
    private val elapsedRealtime: () -> Long,
    onProgressStarted: (ConnectionProgress) -> Long = { 0L },
    onProgressFinished: (Long) -> Unit = {},
    private val rootDnsProxy: RootDnsProxyController = NoOpRootDnsProxyController,
    private val hasIpv6OnlyNetworkDns: () -> Boolean = { false },
    private val otherVpnNetId: () -> Int = { 0 },
) : ActiveRoutingController {
    private val stepExecutor = ConnectionStepExecutor(
        elapsedRealtime = elapsedRealtime,
        log = { message -> log.append(LogSource.APP, message) },
        onProgressStarted = onProgressStarted,
        onProgressFinished = onProgressFinished,
    )

    override suspend fun applyAppRoutingChanges(
        connectedState: ConnectionState.Connected,
        tunName: String,
        fwmark: Int,
        routeTable: Int,
        allowIpv6: Boolean,
        tunnelTetheredClients: Boolean,
        bypassLan: Boolean,
        blockQuic: Boolean,
        fakeDnsIpv4Pool: String?,
        fakeDnsIpv6Pool: String?,
    ): Boolean {
        val startedAt = elapsedRealtime()
        val persistedState = stateStore.read()
        if (persistedState == null) {
            log.append(LogSource.APP, "Fast app routing update skipped: active state file is missing")
            return false
        }
        if (persistedState.tunName != tunName || persistedState.routeTable != routeTable || persistedState.fwmark != fwmark) {
            log.append(LogSource.APP, "Fast app routing update skipped: active routing settings changed")
            return false
        }
        if (!processProbe.isAlive(connectedState.corePid)) {
            log.append(LogSource.APP, "Fast app routing update skipped: xray process is not running")
            return false
        }

        val appRoutingPlan = buildAppRoutingPlan(
            routeTable = routeTable,
            failurePrefix = "Fast app routing update skipped",
        ) ?: return false

        if (appRoutingPlan.proxyServerIds != persistedState.appProxyServerIds) {
            log.append(
                LogSource.APP,
                "Fast app routing update skipped: app proxy routes changed " +
                    "(${persistedState.appProxyServerIds.size} -> ${appRoutingPlan.proxyServerIds.size})",
            )
            return false
        }

        val physicalRoute = stepExecutor.execute(
            ConnectionStep(
                "Fast physical route detection",
                progress = null,
                isSuccessful = { it != null },
                reported = false,
                action = { tunGateway.detectPhysicalRoute(tunName) },
            ),
        )
        if (physicalRoute == null) {
            log.append(LogSource.APP, "Fast app routing update skipped: could not detect physical network route")
            return false
        }

        val tunSetup = stepExecutor.execute(
            ConnectionStep(
                "TUN check",
                ConnectionProgress.ConfiguringTunnel,
                isSuccessful = { it.success },
                action = {
                    tunGateway.configureTun(
                        tunName = tunName,
                        appRouteCount = appRoutingPlan.tunRoutes.size,
                        allowIpv6 = allowIpv6,
                        processId = connectedState.corePid,
                    ) { processProbe.isAlive(connectedState.corePid) }
                },
            ),
        )
        if (!tunSetup.success) {
            log.append(LogSource.APP, "Fast app routing update skipped: ${tunSetup.error ?: "TUN $tunName is unavailable"}")
            return false
        }

        val bypassTable = routeTable + 1
        val dnsProxyActive = persistedState.dnsProxyPid != null && persistedState.dnsProxyPort != null
        val routingResult = stepExecutor.execute(
            ConnectionStep(
                "IP routing update",
                ConnectionProgress.UpdatingAppRouting,
                isSuccessful = { it.success },
                action = {
                    tunGateway.applyRouting(
                        tunName = tunName,
                        fwmark = fwmark,
                        routeTable = routeTable,
                        bypassTable = bypassTable,
                        physicalRoute = physicalRoute,
                        allowIpv6 = allowIpv6,
                        bypassUids = runtimeBypassUids(appRoutingPlan.directUids),
                        appTunRoutes = appRoutingPlan.tunRoutes,
                        managedAppRouteCount = persistedState.appProxyServerIds.size,
                        routeProfileIds = appRoutingPlan.routeProfileIds,
                        tunnelTetheredClients = tunnelTetheredClients,
                        bypassLan = bypassLan,
                        fakeDnsIpv4Pool = fakeDnsIpv4Pool,
                        fakeDnsIpv6Pool = fakeDnsIpv6Pool,
                        blockedUids = appRoutingPlan.blockedUids - appUidProvider(),
                        appUid = appUidProvider(),
                        dnsProxyActive = dnsProxyActive,
                        rejectSystemIpv6Dns = !dnsProxyActive && !hasIpv6OnlyNetworkDns(),
                        blockQuic = blockQuic,
                        forcedProxyUids = appRoutingPlan.ruleIgnoringProxyUids(),
                    )
                },
            ),
        )
        if (!routingResult.success) {
            log.append(LogSource.APP, "Fast app routing update skipped: ${routingResult.error ?: "unknown routing error"}")
            return false
        }

        val dnsProxyPid = persistedState.dnsProxyPid
        val dnsProxyPort = persistedState.dnsProxyPort
        if (dnsProxyPid != null && dnsProxyPort != null) {
            val updatedDns = rootDnsProxy.updatePolicy(
                pid = dnsProxyPid,
                policy = RootDnsProxyPolicy(
                    active = true,
                    port = dnsProxyPort,
                    ipv6 = allowIpv6,
                    appUid = appUidProvider(),
                    otherVpnNetId = otherVpnNetId(),
                    profileIds = appRoutingPlan.routeProfileIds,
                    bypassUids = runtimeBypassUids(appRoutingPlan.directUids),
                    blockedUids = appRoutingPlan.blockedUids - appUidProvider(),
                    forceUids = appRoutingPlan.explicitSystemProxyUids(),
                    bypassLan = bypassLan,
                    blockWhileInactive = true,
                ),
            )
            if (!updatedDns) {
                log.append(LogSource.APP, "Fast app routing update skipped: could not update root dnsproxyd policy")
                return false
            }
        }

        stateStore.write(
            persistedState.copy(
                ipRulesApplied = true,
                appProxyServerIds = appRoutingPlan.proxyServerIds,
                physicalInterface = physicalRoute.dev,
                physicalGateway = physicalRoute.gateway,
                physicalTable = physicalRoute.table,
                tunTetherDynamicLocalAddresses = routingResult.tetherDynamicLocalAddresses,
            ),
        )
        log.append(LogSource.APP, "App routing changes applied in ${elapsedRealtime() - startedAt} ms")
        return true
    }

    override suspend fun updatePhysicalBypassRoute(
        connectedState: ConnectionState.Connected,
        physicalRoute: TunManager.PhysicalRoute,
        tunName: String,
        fwmark: Int,
        routeTable: Int,
    ): PhysicalRouteUpdateResult {
        val startedAt = elapsedRealtime()
        val persistedState = stateStore.read() ?: return PhysicalRouteUpdateResult.RequiresReconnect
        val routingIdentityChanged = persistedState.tunName != tunName ||
            persistedState.routeTable != routeTable ||
            persistedState.fwmark != fwmark
        if (!persistedState.ipRulesApplied || routingIdentityChanged) {
            return PhysicalRouteUpdateResult.RequiresReconnect
        }
        if (physicalRoute.dev != connectedState.physicalInterface) {
            return PhysicalRouteUpdateResult.RequiresReconnect
        }
        if (!processProbe.isAlive(connectedState.corePid)) {
            return PhysicalRouteUpdateResult.RequiresReconnect
        }

        val routingResult = stepExecutor.execute(
            ConnectionStep(
                "Physical bypass route update",
                ConnectionProgress.UpdatingNetworkRoute,
                isSuccessful = { it.success },
                action = {
                    tunGateway.replacePhysicalBypassRoute(
                        bypassTable = routeTable + 1,
                        physicalRoute = physicalRoute,
                        allowIpv6 = persistedState.ipv6Enabled,
                    )
                },
            ),
        )
        if (!routingResult.success) {
            log.append(
                LogSource.APP,
                "Physical bypass route update requires reconnect: ${routingResult.error ?: "unknown routing error"}",
            )
            return PhysicalRouteUpdateResult.RequiresReconnect
        }

        stateStore.write(
            persistedState.copy(
                physicalInterface = physicalRoute.dev,
                physicalGateway = physicalRoute.gateway,
                physicalTable = physicalRoute.table,
            ),
        )
        log.append(LogSource.APP, "Physical bypass route updated in ${elapsedRealtime() - startedAt} ms")
        return PhysicalRouteUpdateResult.Applied(physicalRoute)
    }

    private fun runtimeBypassUids(directUids: Set<Int>): Set<Int> {
        val appUid = appUidProvider()
        return if (appUid > 0) directUids + appUid else directUids
    }

    private suspend fun buildAppRoutingPlan(
        routeTable: Int,
        failurePrefix: String,
    ): AppRoutingPlan? = try {
        routingPlanBuilder.build(routeTable, includeProxyRoutes = false)
    } catch (error: IllegalArgumentException) {
        logRoutingPlanFailure(failurePrefix, error)
        null
    } catch (error: IllegalStateException) {
        logRoutingPlanFailure(failurePrefix, error)
        null
    }

    private fun logRoutingPlanFailure(prefix: String, error: Throwable) {
        log.append(LogSource.APP, "$prefix: ${error.message ?: "could not build app routing plan"}")
    }
}
