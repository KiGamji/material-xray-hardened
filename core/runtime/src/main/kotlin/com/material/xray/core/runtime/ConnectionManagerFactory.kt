package com.material.xray.core.runtime

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.os.Build
import android.os.SystemClock
import androidx.annotation.StringRes
import com.material.xray.core.android.app.AppInventory
import com.material.xray.core.android.locale.localizedString
import com.material.xray.core.android.platform.LogcatAppLogger
import com.material.xray.core.android.platform.deviceProtectedContext
import com.material.xray.core.android.platform.isUserUnlocked
import com.material.xray.core.android.xray.AndroidLocalSockets
import com.material.xray.core.android.xray.AndroidPlatformDns
import com.material.xray.core.common.connection.ConnectionStateCoordinator
import com.material.xray.core.common.log.LogBuffer
import com.material.xray.core.common.log.LogSource
import com.material.xray.core.connection.ActiveRoutingUpdater
import com.material.xray.core.connection.AndroidRootCertificateBundle
import com.material.xray.core.connection.AppRoutingPlan
import com.material.xray.core.connection.AppRoutingPlanner
import com.material.xray.core.connection.ConnectionCleanup
import com.material.xray.core.connection.ConnectionDiagnostics
import com.material.xray.core.connection.ConnectionEnvironment
import com.material.xray.core.connection.ConnectionError
import com.material.xray.core.connection.ConnectionManager
import com.material.xray.core.connection.ConnectionManagerDependencies
import com.material.xray.core.connection.ConnectionRoutingData
import com.material.xray.core.connection.RootShellConnectionRuntime
import com.material.xray.core.connection.RootShellDiagnosticCommandRunner
import com.material.xray.core.connection.RoutingPlanBuilder
import com.material.xray.core.connection.ServerAddressConnectionResolver
import com.material.xray.core.connection.StateFileRoutingStateStore
import com.material.xray.core.connection.TproxyManagerRoutingGateway
import com.material.xray.core.connection.TunManagerRoutingGateway
import com.material.xray.core.connection.XrayBinaryConnectionAdapter
import com.material.xray.core.connection.XrayCliRoutingUpdater
import com.material.xray.core.connection.XrayConnectionApiClientFactory
import com.material.xray.core.connection.routing.RootKillSwitch
import com.material.xray.core.connection.routing.TproxyManager
import com.material.xray.core.connection.routing.TunManager
import com.material.xray.core.data.repository.ProviderGeoDataManager
import com.material.xray.core.data.repository.ServerRepository
import com.material.xray.core.data.repository.SettingsRepository
import com.material.xray.core.database.dao.AppBypassDao
import com.material.xray.core.model.RoutingGeoData
import com.material.xray.core.model.RoutingRule
import com.material.xray.core.model.ServerConfig
import com.material.xray.core.network.loadX509Certificates
import com.material.xray.core.root.RootShell
import com.material.xray.core.telemetry.TelemetryReporter
import com.material.xray.core.ui.R
import com.material.xray.core.xray.CombinedGeoDataResolution
import com.material.xray.core.xray.ConfigGenerator
import com.material.xray.core.xray.GEOIP_FILE_NAME
import com.material.xray.core.xray.GEOSITE_FILE_NAME
import com.material.xray.core.xray.GeoDataDefaults
import com.material.xray.core.xray.GeoDataStatus
import com.material.xray.core.xray.OtherVpnDns
import com.material.xray.core.xray.ProviderGeoDataResolution
import com.material.xray.core.xray.ServerAddressResolver
import com.material.xray.core.xray.TproxyPortAllocator
import com.material.xray.core.xray.readGeoDataCodes
import com.material.xray.core.xray.resolveProviderGeoData
import com.material.xray.core.xray.resolveRawConfigGeoData
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import org.koin.core.annotation.Factory

internal class AndroidConnectionEnvironment(
    private val context: Context,
) : ConnectionEnvironment {
    override val binDir: String
        get() = context.filesDir.resolve("bin").absolutePath
    override val appUid: Int
        get() = context.applicationInfo.uid
    override val processId: Int
        get() = android.os.Process.myPid()
    override val appInstallTime: Long
        get() = context.packageManager.getPackageInfo(context.packageName, 0).lastUpdateTime

    override fun elapsedRealtime(): Long = SystemClock.elapsedRealtime()

    override fun describe(error: ConnectionError): String = when (error) {
        ConnectionError.Unknown -> localized(R.string.error_unknown)

        ConnectionError.VpnPermissionRequired -> localized(R.string.connection_error_vpn_permission_required)

        ConnectionError.NothingToStart -> localized(R.string.connection_error_nothing_to_start)

        ConnectionError.MissingProcessId -> localized(R.string.connection_error_missing_process_id)

        ConnectionError.CleanupFailed -> localized(R.string.connection_error_cleanup_failed)

        ConnectionError.TunNameDetection -> localized(R.string.connection_error_tun_name_detection)

        ConnectionError.RootAccessDenied -> localized(R.string.connection_error_root_access_denied)

        ConnectionError.XrayBinaryNotFound -> localized(R.string.connection_error_xray_binary_not_found)

        ConnectionError.PhysicalRouteNotFound -> localized(R.string.connection_error_physical_route_not_found)

        is ConnectionError.ServerAddressUnresolved -> localized(R.string.connection_error_server_address_unresolved, error.host)

        ConnectionError.TproxyHealthCheck -> localized(R.string.connection_error_tproxy_health_check)

        is ConnectionError.ApplyIpRouting -> localized(
            R.string.connection_error_apply_ip_routing,
            error.detail ?: localized(R.string.error_unknown),
        )

        is ConnectionError.XrayCrashed -> localized(R.string.connection_error_xray_crashed, error.reason)

        is ConnectionError.TunTimeout -> localized(R.string.connection_error_tun_timeout, error.tunName)

        ConnectionError.XrayApiNotReady -> localized(R.string.connection_error_xray_api_not_ready)

        ConnectionError.CoreSocketBlocked -> localized(R.string.connection_error_core_socket_blocked)
    }

    private fun localized(@StringRes resourceId: Int, vararg arguments: Any): String = context.localizedString(resourceId, *arguments)

    override fun otherVpnDns(): OtherVpnDns? {
        val (netId, linkProperties) = newestVpn() ?: return null
        return OtherVpnDns.of(
            netId = netId,
            servers = linkProperties.dnsServers.mapNotNull { it.hostAddress },
            searchDomains = linkProperties.domains,
        )
    }

    override fun otherVpnRoutes(): List<String> = newestVpn()?.second?.routes.orEmpty()
        // Before Android 13 the route type is hidden, and a VPN cannot exclude routes anyway.
        .filter { Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || it.type == RouteInfo.RTN_UNICAST }
        .mapNotNull { route -> route.destination.address.hostAddress?.let { "$it/${route.destination.prefixLength}" } }

    // Another app's VPN can be the active network in root mode, so it is skipped for the physical
    // network underneath. Link-local resolvers need a scope Xray cannot express.
    override fun networkDnsServers(): List<String> = physicalNetworkDnsAddresses()
        .filterNot { it.isLinkLocalAddress }
        .mapNotNull { it.hostAddress }

    // DirectSocketDnsResolver binds link-local IPv6 DNS servers through their %iface scope id.
    fun directResolverDnsServers(): List<String> = physicalNetworkDnsAddresses()
        .mapNotNull { it.hostAddress }

    override fun hasIpv6OnlyNetworkDns(): Boolean = physicalNetworkDnsAddresses().let { servers ->
        servers.isNotEmpty() && servers.none { it is Inet4Address }
    }

    @Suppress("DEPRECATION") // allNetworks is the only listing of every network, VPNs included.
    private fun physicalNetworkDnsAddresses(): List<InetAddress> {
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        fun Network.capabilities() = connectivityManager.getNetworkCapabilities(this)
        fun Network.isPhysical() = capabilities()?.let {
            it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } == true
        val network = connectivityManager.activeNetwork?.takeIf { it.isPhysical() }
            ?: connectivityManager.allNetworks.filter { it.isPhysical() }
                .maxByOrNull { it.capabilities()?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true }
            ?: return emptyList()
        return connectivityManager.getLinkProperties(network)?.dnsServers.orEmpty()
    }

    @Suppress("DEPRECATION") // allNetworks is the only listing of every network, VPNs included.
    override fun hasPhysicalNetwork(): Boolean {
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java) ?: return false
        fun Network.isPhysical() = connectivityManager.getNetworkCapabilities(this)?.let {
            it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } == true
        return connectivityManager.activeNetwork?.isPhysical() == true ||
            connectivityManager.allNetworks.any { it.isPhysical() }
    }

    // Android runs one VPN per user. While it is being re-established the old network can linger
    // briefly, so the newest netId wins.
    @Suppress("DEPRECATION") // allNetworks is the only listing of every network, VPNs included.
    private fun newestVpn(): Pair<Int, LinkProperties>? {
        val connectivityManager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        return connectivityManager.allNetworks.mapNotNull { network ->
            val capabilities = connectivityManager.getNetworkCapabilities(network)
            val linkProperties = connectivityManager.getLinkProperties(network)
            if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true || linkProperties == null) {
                return@mapNotNull null
            }
            // Network's string form is its netId, which Android's socket marks carry.
            val netId = network.toString().toIntOrNull() ?: return@mapNotNull null
            netId to linkProperties
        }.maxByOrNull { it.first }
    }
}

internal class CleanupManagerConnectionAdapter(
    private val cleanupManager: CleanupManager,
) : ConnectionCleanup {
    override suspend fun ensureCleanState(
        fallbackTunName: String,
        preserveTproxyGuard: Boolean,
        preserveKillSwitch: Boolean,
    ): Boolean = cleanupManager.ensureCleanState(fallbackTunName, preserveTproxyGuard, preserveKillSwitch)

    override suspend fun ensureKnownStateStopped(
        fallbackTunName: String,
        preserveTproxyGuard: Boolean,
        preserveKillSwitch: Boolean,
    ): Boolean = cleanupManager.ensureKnownStateStopped(fallbackTunName, preserveTproxyGuard, preserveKillSwitch)

    override fun recordKnownCleanState(): Boolean = cleanupManager.recordKnownCleanState()

    override fun consumeKnownCleanState(): Boolean = cleanupManager.consumeKnownCleanState()
}

internal class GeoDataConnectionRoutingData(
    private val geoDataManager: GeoDataManager,
    private val providerGeoDataManager: ProviderGeoDataManager,
) : ConnectionRoutingData {
    override suspend fun needsRefresh(): Boolean = geoDataManager.needsRefresh()
    override suspend fun ensureReady(): GeoDataStatus = geoDataManager.ensureReady()
    override suspend fun resolveGeoData(
        rules: List<RoutingRule>,
        rawConfigJson: String?,
        rawConfigGeoData: RoutingGeoData?,
        includeRawDns: Boolean,
    ): CombinedGeoDataResolution = providerGeoDataManager.resolve(
        rules = rules,
        rawConfigJson = rawConfigJson,
        rawConfigGeoData = rawConfigGeoData,
        includeRawDns = includeRawDns,
    )
}

internal class DirectBootConnectionRoutingData(
    private val deContext: Context,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ConnectionRoutingData {
    private val binaryDir: File
        get() = File(deContext.filesDir, "bin")

    override suspend fun needsRefresh(): Boolean = false

    override suspend fun ensureReady(): GeoDataStatus = withContext(ioDispatcher) {
        binaryDir.mkdirs()
        seedBundledGeoData(
            configuredUrl = GeoDataDefaults.GEOIP_URL,
            defaultUrl = GeoDataDefaults.GEOIP_URL,
            targetFile = File(binaryDir, GEOIP_FILE_NAME),
            sourceFile = File(binaryDir, "geoip-source"),
        ) { deContext.assets.open(GEOIP_FILE_NAME) }
        seedBundledGeoData(
            configuredUrl = GeoDataDefaults.GEOSITE_URL,
            defaultUrl = GeoDataDefaults.GEOSITE_URL,
            targetFile = File(binaryDir, GEOSITE_FILE_NAME),
            sourceFile = File(binaryDir, "geosite-source"),
        ) { deContext.assets.open(GEOSITE_FILE_NAME) }
        GeoDataStatus(
            geoipUrl = GeoDataDefaults.GEOIP_URL,
            geositeUrl = GeoDataDefaults.GEOSITE_URL,
            downloaded = false,
        )
    }

    override suspend fun resolveGeoData(
        rules: List<RoutingRule>,
        rawConfigJson: String?,
        rawConfigGeoData: RoutingGeoData?,
        includeRawDns: Boolean,
    ): CombinedGeoDataResolution = withContext(ioDispatcher) {
        ensureReady()
        val geoipCodes = runCatching { readGeoDataCodes(File(binaryDir, GEOIP_FILE_NAME)) }.getOrNull()
        val geositeCodes = runCatching { readGeoDataCodes(File(binaryDir, GEOSITE_FILE_NAME)) }.getOrNull()
        val resolvedRules = if (geoipCodes != null && geositeCodes != null) {
            resolveProviderGeoData(
                rules = rules,
                defaultGeoipCodes = geoipCodes,
                defaultGeositeCodes = geositeCodes,
                providerCodes = { null },
            )
        } else {
            ProviderGeoDataResolution(rules = rules)
        }
        val resolvedRaw = rawConfigJson?.let { raw ->
            resolveRawConfigGeoData(
                rawJson = raw,
                geoData = rawConfigGeoData,
                defaultGeoipCodes = geoipCodes,
                defaultGeositeCodes = geositeCodes,
                providerCodes = { null },
                includeDns = includeRawDns,
            )
        }
        CombinedGeoDataResolution(rules = resolvedRules, rawConfig = resolvedRaw)
    }
}

internal class StaticRoutingPlanBuilder(
    private val planProvider: () -> AppRoutingPlan,
) : RoutingPlanBuilder {
    override suspend fun build(
        baseRouteTable: Int,
        includeProxyRoutes: Boolean,
        includeTunRoutes: Boolean,
        includeDefaultSelectedRoute: Boolean,
        defaultProxyServer: ServerConfig?,
        allowIpv6: Boolean,
    ): AppRoutingPlan {
        val snapshotPlan = planProvider()
        if (!includeTunRoutes) {
            return snapshotPlan.copy(
                proxyRoutes = emptyList(),
                tunRoutes = emptyList(),
                proxyServerIds = emptyList(),
            )
        }
        val tunRoutes = snapshotPlan.tunRoutes.map { route ->
            route.copy(routeTable = TunManager.appRouteTable(baseRouteTable, route.index))
        }
        return snapshotPlan.copy(
            proxyRoutes = if (includeProxyRoutes) snapshotPlan.proxyRoutes else emptyList(),
            tunRoutes = tunRoutes,
        )
    }
}

@Factory
class ConnectionManagerFactory(
    private val context: Context,
    private val shell: RootShell,
    private val geoDataManager: GeoDataManager,
    private val providerGeoDataManager: ProviderGeoDataManager,
    private val appBypassDao: AppBypassDao,
    private val serverRepository: ServerRepository,
    private val settingsRepository: SettingsRepository,
    private val appInventory: AppInventory,
    private val stateCoordinator: ConnectionStateCoordinator,
    private val log: LogBuffer,
    private val coreSocketAccess: CoreSocketAccessState,
    private val telemetryReporter: TelemetryReporter,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val serverAddressResolver by lazy {
        val deContext = context.deviceProtectedContext()
        val deAddressesFile = File(deContext.noBackupFilesDir, SERVER_ADDRESSES_FILE)
        if (deContext !== context && context.isUserUnlocked() && !deAddressesFile.exists()) {
            try {
                val legacyFile = File(context.noBackupFilesDir, SERVER_ADDRESSES_FILE)
                if (legacyFile.isFile) {
                    deAddressesFile.parentFile?.mkdirs()
                    legacyFile.copyTo(deAddressesFile, overwrite = true)
                    legacyFile.delete()
                }
            } catch (_: java.io.IOException) {
            } catch (_: SecurityException) {
            } catch (_: IllegalStateException) {
            }
        }
        val env = AndroidConnectionEnvironment(deContext)
        ServerAddressResolver(
            platformDns = AndroidPlatformDns(deContext),
            lastKnownFile = deAddressesFile,
            directDnsServers = env::directResolverDnsServers,
        )
    }
    private val rootCertificateBundle by lazy {
        AndroidRootCertificateBundle(
            refreshScope = CoroutineScope(SupervisorJob() + ioDispatcher),
            loadBundledCertificates = {
                // Android 7 lacks root CAs that current certificate chains depend on; later versions
                // keep their own store current, so the core trusts exactly what the system trusts.
                if (Build.VERSION.SDK_INT in Build.VERSION_CODES.N..Build.VERSION_CODES.N_MR1) {
                    context.resources.openRawResource(R.raw.mozilla_ca_bundle).use { input ->
                        loadX509Certificates(input).map { certificate -> certificate.encoded }
                    }
                } else {
                    emptyList()
                }
            },
        )
    }

    internal fun create(
        withLogDrain: suspend (suspend () -> Unit) -> Unit = { it() },
    ): ConnectionManager = buildConnectionManager(
        storageContext = context,
        routingData = GeoDataConnectionRoutingData(geoDataManager, providerGeoDataManager),
        routingPlanBuilder = AppRoutingPlanner(
            appBypassDao = appBypassDao,
            serverRepository = serverRepository,
            appInventory = appInventory,
            serverAddressResolver = serverAddressResolver,
            log = log,
            bypassCaptivePortal = { settingsRepository.bypassCaptivePortal.first() },
            discoverAllProfiles = { settingsRepository.useRootService.first() },
        ),
        withLogDrain = withLogDrain,
    )

    internal fun createForDirectBoot(
        snapshotProvider: () -> DirectBootSnapshot,
        withLogDrain: suspend (suspend () -> Unit) -> Unit = { it() },
    ): ConnectionManager {
        val deContext = context.deviceProtectedContext()
        return buildConnectionManager(
            storageContext = deContext,
            routingData = DirectBootConnectionRoutingData(deContext, ioDispatcher),
            routingPlanBuilder = StaticRoutingPlanBuilder { snapshotProvider().toAppRoutingPlan() },
            withLogDrain = withLogDrain,
        )
    }

    private fun buildConnectionManager(
        storageContext: Context,
        routingData: ConnectionRoutingData,
        routingPlanBuilder: RoutingPlanBuilder,
        withLogDrain: suspend (suspend () -> Unit) -> Unit,
    ): ConnectionManager {
        val environment = AndroidConnectionEnvironment(storageContext)
        val xrayBinary = XrayBinaryConnectionAdapter(appXrayBinary(storageContext))
        val runtimeEnvironment = AndroidXrayRuntimeEnvironment(storageContext)
        val tunGateway = TunManagerRoutingGateway(TunManager(shell))
        val tproxyGateway = TproxyManagerRoutingGateway(
            manager = TproxyManager(shell, environment.appUid),
            portAllocator = TproxyPortAllocator(),
            appUid = environment.appUid,
        )
        val stateStore = StateFileRoutingStateStore(appStateFile(storageContext))
        val rootProcess = XrayProcessSupervisor(
            environment = runtimeEnvironment,
            commandRunner = RootShellCommandRunner(shell),
            xrayBinary = xrayBinary,
            log = log,
            coreSocketAccess = coreSocketAccess,
            withLogDrain = withLogDrain,
        )
        val rootDnsProxy = RootDnsProxySupervisor(
            context = storageContext,
            shell = shell,
            xrayBinary = xrayBinary,
            log = log,
            ioDispatcher = ioDispatcher,
        )
        val userProcess = UserXrayProcessSupervisor(
            environment = runtimeEnvironment,
            xrayBinary = xrayBinary,
            withLogDrain = withLogDrain,
        )
        val dependencies = ConnectionManagerDependencies(
            environment = environment,
            rootRuntime = RootShellConnectionRuntime(shell),
            xrayBinary = xrayBinary,
            routingData = routingData,
            serverResolver = ServerAddressConnectionResolver(serverAddressResolver),
            tunGateway = tunGateway,
            tproxyGateway = tproxyGateway,
            cleanup = CleanupManagerConnectionAdapter(
                CleanupManager(storageContext, shell) { message -> log.append(LogSource.APP, message) },
            ),
            stateStore = stateStore,
            rootProcess = rootProcess,
            userProcess = userProcess,
            diagnostics = ConnectionDiagnostics(RootShellDiagnosticCommandRunner(shell), log, environment.appUid),
            routingPlanBuilder = routingPlanBuilder,
            activeRouting = ActiveRoutingUpdater(
                appUidProvider = { environment.appUid },
                tunGateway = tunGateway,
                stateStore = stateStore,
                routingPlanBuilder = routingPlanBuilder,
                processProbe = rootProcess,
                log = log,
                elapsedRealtime = environment::elapsedRealtime,
                onProgressStarted = stateCoordinator::beginConnectionProgress,
                onProgressFinished = stateCoordinator::endConnectionProgress,
                rootDnsProxy = rootDnsProxy,
                hasIpv6OnlyNetworkDns = environment::hasIpv6OnlyNetworkDns,
                otherVpnNetId = { environment.otherVpnDns()?.netId ?: 0 },
            ),
            apiClientFactory = XrayConnectionApiClientFactory(AndroidLocalSockets(), LogcatAppLogger()),
            xrayRoutingUpdater = XrayCliRoutingUpdater(
                userCommand = { xrayBinary.userCommand },
                binDir = environment.binDir,
            ),
            prepareCertificateBundle = {
                rootCertificateBundle.prepare(File(environment.binDir, XRAY_CERTIFICATE_BUNDLE_FILE))
            },
            rootDnsProxy = rootDnsProxy,
            killSwitch = RootKillSwitch(shell),
            startTelemetrySpan = telemetryReporter::startConnectionStep,
            recordTelemetryStepFailure = telemetryReporter::recordConnectionStepFailure,
        )
        return ConnectionManager(
            configGenerator = ConfigGenerator(),
            stateCoordinator = stateCoordinator,
            log = log,
            dependencies = dependencies,
        )
    }

    private companion object {
        const val SERVER_ADDRESSES_FILE = "server_addresses.json"
    }
}
