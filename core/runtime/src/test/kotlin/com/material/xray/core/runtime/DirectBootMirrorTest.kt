package com.material.xray.core.runtime

import android.content.Intent
import com.material.xray.core.common.connection.PendingRoutingChange
import com.material.xray.core.connection.routing.TunManager
import com.material.xray.core.model.ConnectionState
import com.material.xray.core.model.LocalProxySettings
import com.material.xray.core.model.OtherVpnMode
import com.material.xray.core.model.Protocol
import com.material.xray.core.model.RootConnectionBackend
import com.material.xray.core.model.RoutingRule
import com.material.xray.core.model.ServerConfig
import com.material.xray.core.model.SniffingMode
import com.material.xray.core.model.XrayLogLevel
import com.material.xray.core.model.XrayOutbound
import com.material.xray.core.model.XrayRuntimeSettings
import com.material.xray.core.xray.AppProxyRoute
import com.material.xray.service.isHandledBootAction
import com.material.xray.service.shouldStartDirectBootService
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DirectBootMirrorTest {

    @Test
    fun `round-trips DirectBootSnapshot runtime settings and routing plan atomically`() {
        val tempDir = Files.createTempDirectory("direct-boot-mirror").toFile()
        try {
            val mirror = DirectBootMirror { tempDir.resolve(DirectBootMirror.FILE_NAME) }
            assertNull(mirror.read())

            val server = ServerConfig(
                name = "Edge-1",
                protocol = Protocol.VLESS,
                address = "198.51.100.10",
                port = 443,
                password = "00000000-0000-0000-0000-000000000001",
            )
            val runtimeSettings = XrayRuntimeSettings(
                tunName = "xray9",
                fwmark = 300,
                routeTable = 140,
                useRootService = true,
                rootConnectionBackend = RootConnectionBackend.Tun,
                dnsServers = "https://dns.quad9.net/dns-query",
                domesticDnsServers = "system",
                preferProfileDns = true,
                sniffingMode = SniffingMode.FakeDns,
                fakeDnsIpv4Pool = "198.18.0.0/15",
                fakeDnsIpv6Pool = "fc00::/18",
                logLevel = XrayLogLevel.Info,
                defaultOutbound = XrayOutbound.Direct,
                bypassLan = false,
                bypassCaptivePortal = false,
                tunnelTetheredClients = true,
                otherVpnMode = OtherVpnMode.StandDown,
                allowIpv6 = true,
                routingRules = listOf(
                    RoutingRule(
                        id = "rule-1",
                        name = "Example",
                        domains = listOf("domain:example.com"),
                        outboundTag = XrayOutbound.Proxy.tag,
                    ),
                ),
                profileRoutingInsertIndex = 1,
                xrayBufferSizeKiB = 64,
                xrayGoMaxProcs = 2,
                tunMtu = 1420,
                routingDomainStrategy = "IPIfNonMatch",
                routingDomainMatcher = "hybrid",
                routingFallbackOutbound = XrayOutbound.Block,
                routeMxrayTrafficThroughXray = false,
                deviceTunnel = true,
                localProxy = LocalProxySettings(
                    port = 10808,
                    allowLan = true,
                    username = "u",
                    password = "p",
                ),
            )
            val snapshot = DirectBootSnapshot(
                useRootService = true,
                deviceTunnel = true,
                autoConnect = true,
                blockConnectionsWithoutVpn = true,
                bypassLan = false,
                directUids = setOf(10150, 10_10150),
                blockedUids = setOf(10160, 20160),
                tunRoutes = listOf(
                    DirectBootTunRouteSnapshot(index = 1, routeTable = 142, uids = setOf(10200, 99200)),
                ),
                proxyRoutes = listOf(
                    DirectBootProxyRouteSnapshot(
                        inboundTag = "app-in-default-7",
                        routeIndex = 1,
                        outboundTag = "app-proxy-default-7",
                        server = server,
                        applyRoutingRules = true,
                        inheritDefaultFallback = true,
                    ),
                ),
                proxyServerIds = listOf(Long.MIN_VALUE),
                routeProfileIds = setOf(0, 10),
                runtimeSettings = DirectBootRuntimeSettingsSnapshot.from(runtimeSettings),
                selectedServer = server,
            )

            assertTrue(mirror.write(snapshot))
            val loaded = mirror.read()
            assertNotNull(loaded)
            assertEquals(snapshot, loaded)
            assertTrue(loaded!!.requiresDirectBootAction)
            assertTrue(loaded.canAutoConnectTunnel)
            assertEquals(runtimeSettings, loaded.runtimeSettings!!.toRuntimeSettings())
            assertEquals(
                listOf(TunManager.AppTunRoute(index = 1, routeTable = 142, uids = setOf(10200, 99200))),
                loaded.toAppRoutingPlan().tunRoutes,
            )
            assertEquals(setOf(10160, 20160), loaded.toAppRoutingPlan().blockedUids)
            assertEquals(
                listOf(
                    AppProxyRoute(
                        inboundTag = "app-in-default-7",
                        routeIndex = 1,
                        outboundTag = "app-proxy-default-7",
                        server = server,
                        applyRoutingRules = true,
                        inheritDefaultFallback = true,
                    ),
                ),
                loaded.toAppRoutingPlan().proxyRoutes,
            )
            assertEquals(setOf(0, 10), loaded.toAppRoutingPlan().routeProfileIds)

            assertTrue(mirror.clear())
            assertNull(mirror.read())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun `BootReceiver decisions start Direct Boot service only while locked with root tunnel action`() {
        assertTrue(isHandledBootAction(Intent.ACTION_LOCKED_BOOT_COMPLETED))
        assertTrue(isHandledBootAction(Intent.ACTION_BOOT_COMPLETED))
        assertTrue(isHandledBootAction(Intent.ACTION_MY_PACKAGE_REPLACED))
        assertFalse(isHandledBootAction(Intent.ACTION_TIME_CHANGED))

        val lockdownOnly = DirectBootSnapshot(
            useRootService = true,
            deviceTunnel = true,
            autoConnect = false,
            blockConnectionsWithoutVpn = true,
        )
        assertTrue(lockdownOnly.requiresDirectBootAction)
        assertFalse(lockdownOnly.canAutoConnectTunnel)
        assertTrue(
            shouldStartDirectBootService(
                action = Intent.ACTION_LOCKED_BOOT_COMPLETED,
                userUnlocked = false,
                snapshot = lockdownOnly,
            ),
        )
        assertFalse(
            shouldStartDirectBootService(
                action = Intent.ACTION_LOCKED_BOOT_COMPLETED,
                userUnlocked = true,
                snapshot = lockdownOnly,
            ),
        )

        val rootlessAutoConnect = DirectBootSnapshot(
            useRootService = false,
            deviceTunnel = true,
            autoConnect = true,
            blockConnectionsWithoutVpn = true,
        )
        assertFalse(rootlessAutoConnect.requiresDirectBootAction)
        assertFalse(
            shouldStartDirectBootService(
                action = Intent.ACTION_LOCKED_BOOT_COMPLETED,
                userUnlocked = false,
                snapshot = rootlessAutoConnect,
            ),
        )
    }

    @Test
    fun `fail-closed Error requires runtime disconnect and syncs app routing changes into MXKS`() {
        val failClosedError = ConnectionState.Error("Root access denied", retryable = true, failClosedLockdown = true)
        val plainError = ConnectionState.Error("Invalid server", retryable = false, failClosedLockdown = false)
        assertTrue(failClosedError.requiresRuntimeDisconnect())
        assertFalse(plainError.requiresRuntimeDisconnect())

        assertTrue(
            shouldSyncInactiveRootLockdown(
                change = PendingRoutingChange.APP_ROUTING,
                state = failClosedError,
                rootShellOpen = false,
            ),
        )
        assertTrue(
            shouldSyncInactiveRootLockdown(
                change = PendingRoutingChange.APP_ROUTING,
                state = ConnectionState.Disconnected,
                rootShellOpen = true,
            ),
        )
        assertFalse(
            shouldSyncInactiveRootLockdown(
                change = PendingRoutingChange.XRAY_ROUTING,
                state = ConnectionState.Disconnected,
                rootShellOpen = true,
            ),
        )
        assertFalse(
            shouldSyncInactiveRootLockdown(
                change = PendingRoutingChange.APP_ROUTING,
                state = ConnectionState.Disconnected,
                rootShellOpen = false,
            ),
        )
    }
}
