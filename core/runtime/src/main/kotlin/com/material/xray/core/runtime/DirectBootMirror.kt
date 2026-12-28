package com.material.xray.core.runtime

import android.content.Context
import com.material.xray.core.android.app.AppInventory
import com.material.xray.core.android.platform.deviceProtectedContext
import com.material.xray.core.android.platform.isUserUnlocked
import com.material.xray.core.android.xray.AndroidPlatformDns
import com.material.xray.core.common.io.AtomicFile
import com.material.xray.core.common.log.LogBuffer
import com.material.xray.core.connection.AppRoutingPlan
import com.material.xray.core.connection.AppRoutingPlanner
import com.material.xray.core.connection.routing.TunManager
import com.material.xray.core.data.repository.ServerRepository
import com.material.xray.core.data.repository.SettingsRepository
import com.material.xray.core.data.repository.SubscriptionRepository
import com.material.xray.core.database.DatabaseOpenChecker
import com.material.xray.core.database.dao.AppBypassDao
import com.material.xray.core.model.FakeDnsSettings
import com.material.xray.core.model.LocalProxySettings
import com.material.xray.core.model.OtherVpnMode
import com.material.xray.core.model.RootConnectionBackend
import com.material.xray.core.model.RoutingRule
import com.material.xray.core.model.ServerConfig
import com.material.xray.core.model.SniffingMode
import com.material.xray.core.model.SubscriptionRouting
import com.material.xray.core.model.XrayLogLevel
import com.material.xray.core.model.XrayOutbound
import com.material.xray.core.model.XrayRuntimeSettings
import com.material.xray.core.model.withProfileDnsOverride
import com.material.xray.core.xray.AppProxyRoute
import com.material.xray.core.xray.ConfigGenerator
import com.material.xray.core.xray.ServerAddressResolver
import java.io.File
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.koin.core.annotation.Singleton

@Serializable
internal data class DirectBootTunRouteSnapshot(
    val index: Int,
    val routeTable: Int,
    val uids: Set<Int>,
)

@Serializable
internal data class DirectBootProxyRouteSnapshot(
    val inboundTag: String,
    val routeIndex: Int,
    val outboundTag: String,
    val server: ServerConfig,
    val applyRoutingRules: Boolean = false,
    val inheritDefaultFallback: Boolean = false,
)

@Serializable
internal data class DirectBootLocalProxySnapshot(
    val port: Int,
    val allowLan: Boolean,
    val username: String,
    val password: String,
)

@Serializable
internal data class DirectBootRuntimeSettingsSnapshot(
    val tunName: String = "",
    val fwmark: Int = 255,
    val routeTable: Int = 100,
    val useRootService: Boolean = false,
    val rootConnectionBackend: String = RootConnectionBackend.default.persistedValue,
    val dnsServers: String = "",
    val domesticDnsServers: String = "",
    val preferProfileDns: Boolean = false,
    val sniffingMode: String = SniffingMode.default.persistedValue,
    val fakeDnsIpv4Pool: String = FakeDnsSettings.DEFAULT_IPV4_POOL,
    val fakeDnsIpv6Pool: String = FakeDnsSettings.DEFAULT_IPV6_POOL,
    val logLevel: String = XrayLogLevel.Warning.value,
    val defaultOutbound: String = XrayOutbound.Proxy.tag,
    val bypassLan: Boolean = true,
    val blockQuic: Boolean = true,
    val bypassCaptivePortal: Boolean = true,
    val tunnelTetheredClients: Boolean = false,
    val otherVpnMode: String = OtherVpnMode.default.persistedValue,
    val allowIpv6: Boolean = false,
    val routingRules: List<RoutingRule> = emptyList(),
    val profileRoutingInsertIndex: Int? = null,
    val xrayBufferSizeKiB: Int = XrayRuntimeSettings.DEFAULT_XRAY_BUFFER_SIZE_KIB,
    val xrayGoMaxProcs: Int = XrayRuntimeSettings.DEFAULT_XRAY_GOMAXPROCS,
    val tunMtu: Int = XrayRuntimeSettings.DEFAULT_TUN_MTU,
    val routingDomainStrategy: String = SubscriptionRouting.DEFAULT_DOMAIN_STRATEGY,
    val routingDomainMatcher: String? = null,
    val routingFallbackOutbound: String? = null,
    val routeMxrayTrafficThroughXray: Boolean = true,
    val deviceTunnel: Boolean = true,
    val localProxy: DirectBootLocalProxySnapshot? = null,
) {
    fun toRuntimeSettings(): XrayRuntimeSettings = XrayRuntimeSettings(
        tunName = tunName,
        fwmark = fwmark,
        routeTable = routeTable,
        useRootService = useRootService,
        rootConnectionBackend = RootConnectionBackend.fromValue(rootConnectionBackend),
        dnsServers = dnsServers,
        domesticDnsServers = domesticDnsServers,
        preferProfileDns = preferProfileDns,
        sniffingMode = SniffingMode.fromValue(sniffingMode),
        fakeDnsIpv4Pool = FakeDnsSettings.normalizeIpv4Pool(fakeDnsIpv4Pool),
        fakeDnsIpv6Pool = FakeDnsSettings.normalizeIpv6Pool(fakeDnsIpv6Pool),
        logLevel = XrayLogLevel.fromValue(logLevel),
        defaultOutbound = XrayOutbound.fromTag(defaultOutbound),
        bypassLan = bypassLan,
        blockQuic = blockQuic,
        bypassCaptivePortal = bypassCaptivePortal,
        tunnelTetheredClients = tunnelTetheredClients,
        otherVpnMode = OtherVpnMode.fromValue(otherVpnMode),
        allowIpv6 = allowIpv6,
        routingRules = routingRules,
        profileRoutingInsertIndex = profileRoutingInsertIndex,
        xrayBufferSizeKiB = xrayBufferSizeKiB,
        xrayGoMaxProcs = xrayGoMaxProcs,
        tunMtu = tunMtu,
        routingDomainStrategy = routingDomainStrategy,
        routingDomainMatcher = routingDomainMatcher,
        routingFallbackOutbound = routingFallbackOutbound?.let(XrayOutbound::fromTag),
        routeMxrayTrafficThroughXray = routeMxrayTrafficThroughXray,
        deviceTunnel = deviceTunnel,
        localProxy = localProxy?.let { proxy ->
            LocalProxySettings(
                port = proxy.port,
                allowLan = proxy.allowLan,
                username = proxy.username,
                password = proxy.password,
            )
        },
    )

    companion object {
        fun from(settings: XrayRuntimeSettings): DirectBootRuntimeSettingsSnapshot = DirectBootRuntimeSettingsSnapshot(
            tunName = settings.tunName,
            fwmark = settings.fwmark,
            routeTable = settings.routeTable,
            useRootService = settings.useRootService,
            rootConnectionBackend = settings.rootConnectionBackend.persistedValue,
            dnsServers = settings.dnsServers,
            domesticDnsServers = settings.domesticDnsServers,
            preferProfileDns = settings.preferProfileDns,
            sniffingMode = settings.sniffingMode.persistedValue,
            fakeDnsIpv4Pool = settings.fakeDnsIpv4Pool,
            fakeDnsIpv6Pool = settings.fakeDnsIpv6Pool,
            logLevel = settings.logLevel.value,
            defaultOutbound = settings.defaultOutbound.tag,
            bypassLan = settings.bypassLan,
            blockQuic = settings.blockQuic,
            bypassCaptivePortal = settings.bypassCaptivePortal,
            tunnelTetheredClients = settings.tunnelTetheredClients,
            otherVpnMode = settings.otherVpnMode.persistedValue,
            allowIpv6 = settings.allowIpv6,
            routingRules = settings.routingRules,
            profileRoutingInsertIndex = settings.profileRoutingInsertIndex,
            xrayBufferSizeKiB = settings.xrayBufferSizeKiB,
            xrayGoMaxProcs = settings.xrayGoMaxProcs,
            tunMtu = settings.tunMtu,
            routingDomainStrategy = settings.routingDomainStrategy,
            routingDomainMatcher = settings.routingDomainMatcher,
            routingFallbackOutbound = settings.routingFallbackOutbound?.tag,
            routeMxrayTrafficThroughXray = settings.routeMxrayTrafficThroughXray,
            deviceTunnel = settings.deviceTunnel,
            localProxy = settings.localProxy?.let { proxy ->
                DirectBootLocalProxySnapshot(
                    port = proxy.port,
                    allowLan = proxy.allowLan,
                    username = proxy.username,
                    password = proxy.password,
                )
            },
        )
    }
}

@Serializable
internal data class DirectBootSnapshot(
    val useRootService: Boolean = false,
    val deviceTunnel: Boolean = true,
    val autoConnect: Boolean = false,
    val blockConnectionsWithoutVpn: Boolean = false,
    val bypassLan: Boolean = true,
    val directUids: Set<Int> = emptySet(),
    val blockedUids: Set<Int> = emptySet(),
    val tunRoutes: List<DirectBootTunRouteSnapshot> = emptyList(),
    val proxyRoutes: List<DirectBootProxyRouteSnapshot> = emptyList(),
    val proxyServerIds: List<Long> = emptyList(),
    val routeProfileIds: Set<Int> = setOf(0),
    val runtimeSettings: DirectBootRuntimeSettingsSnapshot? = null,
    val selectedServer: ServerConfig? = null,
) {
    val requiresDirectBootAction: Boolean
        get() = useRootService && deviceTunnel && (autoConnect || blockConnectionsWithoutVpn)

    val canAutoConnectTunnel: Boolean
        get() = useRootService && deviceTunnel && autoConnect && selectedServer != null && runtimeSettings != null

    fun toAppRoutingPlan(): AppRoutingPlan = AppRoutingPlan(
        directUids = directUids,
        blockedUids = blockedUids,
        proxyRoutes = proxyRoutes.map { route ->
            AppProxyRoute(
                inboundTag = route.inboundTag,
                routeIndex = route.routeIndex,
                outboundTag = route.outboundTag,
                server = route.server,
                applyRoutingRules = route.applyRoutingRules,
                inheritDefaultFallback = route.inheritDefaultFallback,
            )
        },
        tunRoutes = tunRoutes.map { route ->
            TunManager.AppTunRoute(
                index = route.index,
                routeTable = route.routeTable,
                uids = route.uids,
            )
        },
        proxyServerIds = proxyServerIds,
        routeProfileIds = routeProfileIds.ifEmpty { setOf(0) },
    )
}

/**
 * Device-protected mirror (`direct_boot_snapshot.json` under `/data/user_de/.../no_backup`) so
 * `BootReceiver` and `XrayService` can enforce `MXKS` lockdown and bring up the Root Xray tunnel on
 * `LOCKED_BOOT_COMPLETED` before the user's first unlock, without `/data/adb` scripts.
 */
class DirectBootMirror internal constructor(
    private val fileProducer: () -> File,
) {
    constructor(context: Context) : this(
        fileProducer = { context.deviceProtectedContext().noBackupFilesDir.resolve(FILE_NAME) },
    )

    private val json = Json { ignoreUnknownKeys = true }

    internal fun read(): DirectBootSnapshot? = runCatching {
        val atomic = AtomicFile(fileProducer())
        if (!atomic.exists()) return null
        val raw = atomic.openRead().bufferedReader().use { it.readText() }
        json.decodeFromString<DirectBootSnapshot>(raw)
    }.getOrNull()

    internal fun write(snapshot: DirectBootSnapshot): Boolean = runCatching {
        val target = fileProducer()
        target.parentFile?.mkdirs()
        AtomicFile(target).writeBytes(json.encodeToString(snapshot).encodeToByteArray())
        true
    }.getOrDefault(false)

    fun clear(): Boolean = runCatching {
        AtomicFile(fileProducer()).delete()
        true
    }.getOrDefault(false)

    companion object {
        internal const val FILE_NAME = "direct_boot_snapshot.json"
    }
}

@Singleton
class DirectBootMirrorUpdater(
    private val context: Context,
    private val mirror: DirectBootMirror,
    private val settingsRepository: SettingsRepository,
    private val serverRepository: ServerRepository,
    private val subscriptionRepository: SubscriptionRepository,
    private val appBypassDao: AppBypassDao,
    private val appInventory: AppInventory,
    private val databaseOpenChecker: DatabaseOpenChecker,
    private val log: LogBuffer,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) {
    private val resolver by lazy {
        val deContext = context.deviceProtectedContext()
        val env = AndroidConnectionEnvironment(deContext)
        ServerAddressResolver(
            platformDns = AndroidPlatformDns(deContext),
            lastKnownFile = File(deContext.noBackupFilesDir, "server_addresses.json"),
            directDnsServers = env::directResolverDnsServers,
        )
    }

    fun start(scope: CoroutineScope) {
        scope.launch(ioDispatcher) {
            databaseOpenChecker.awaitReadable()
            combine(
                settingsRepository.preferencesChanged,
                appBypassDao.observeAll(),
                serverRepository.observeAll(),
                subscriptionRepository.observeAll(),
            ) { _, _, _, _ -> Unit }.collectLatest {
                refreshNow()
            }
        }
    }

    suspend fun refreshNow(): Boolean = withContext(ioDispatcher) {
        if (!context.isUserUnlocked() || !databaseOpenChecker.canRead()) return@withContext false
        runCatching {
            val useRootService = settingsRepository.useRootService.first()
            val deviceTunnel = settingsRepository.deviceTunnel.first()
            val autoConnect = settingsRepository.autoConnect.first()
            val blockWithoutVpn = settingsRepository.blockConnectionsWithoutVpn.first()
            val bypassLan = settingsRepository.bypassLan.first()
            if (!useRootService || (!autoConnect && !blockWithoutVpn)) {
                return@runCatching mirror.write(
                    DirectBootSnapshot(
                        useRootService = useRootService,
                        deviceTunnel = deviceTunnel,
                        autoConnect = autoConnect,
                        blockConnectionsWithoutVpn = blockWithoutVpn,
                        bypassLan = bypassLan,
                    ),
                )
            }
            val runtimeSettings = settingsRepository.runtimeSettingsSnapshot()
            val serverId = settingsRepository.lastServerId.first()
            val selectedServer = if (serverId >= 0) {
                serverRepository.getById(serverId)?.let { entity ->
                    runCatching { serverRepository.parseConfig(entity) }.getOrNull()
                        ?.withProfileDnsOverride(subscriptionRepository.observeUseProfileDnsOverrideForServer(serverId).first())
                }
            } else {
                null
            }
            val planner = AppRoutingPlanner(
                appBypassDao = appBypassDao,
                serverRepository = serverRepository,
                appInventory = appInventory,
                serverAddressResolver = resolver,
                log = log,
                bypassCaptivePortal = { runtimeSettings.bypassCaptivePortal },
                discoverAllProfiles = { true },
            )
            val usesProxyDefault = ConfigGenerator().effectiveDefaultOutbound(
                server = selectedServer,
                defaultOutbound = runtimeSettings.defaultOutbound,
                routingFallbackOutbound = runtimeSettings.routingFallbackOutbound,
            ) == XrayOutbound.Proxy
            val plan = planner.build(
                baseRouteTable = runtimeSettings.routeTable,
                includeProxyRoutes = true,
                includeTunRoutes = true,
                includeDefaultSelectedRoute = runtimeSettings.rootConnectionBackend != RootConnectionBackend.Tproxy ||
                    !usesProxyDefault,
                defaultProxyServer = selectedServer,
                allowIpv6 = runtimeSettings.allowIpv6,
            )
            mirror.write(
                DirectBootSnapshot(
                    useRootService = useRootService,
                    deviceTunnel = deviceTunnel,
                    autoConnect = autoConnect,
                    blockConnectionsWithoutVpn = blockWithoutVpn,
                    bypassLan = bypassLan,
                    directUids = plan.directUids,
                    blockedUids = plan.blockedUids,
                    tunRoutes = plan.tunRoutes.map { route ->
                        DirectBootTunRouteSnapshot(route.index, route.routeTable, route.uids)
                    },
                    proxyRoutes = plan.proxyRoutes.map { route ->
                        DirectBootProxyRouteSnapshot(
                            inboundTag = route.inboundTag,
                            routeIndex = route.routeIndex,
                            outboundTag = route.outboundTag,
                            server = route.server,
                            applyRoutingRules = route.applyRoutingRules,
                            inheritDefaultFallback = route.inheritDefaultFallback,
                        )
                    },
                    proxyServerIds = plan.proxyServerIds,
                    routeProfileIds = plan.routeProfileIds,
                    runtimeSettings = DirectBootRuntimeSettingsSnapshot.from(runtimeSettings),
                    selectedServer = selectedServer,
                ),
            )
        }.getOrDefault(false)
    }
}
