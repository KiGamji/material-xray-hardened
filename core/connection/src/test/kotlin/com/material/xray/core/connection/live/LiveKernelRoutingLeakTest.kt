package com.material.xray.core.connection.live

import com.material.xray.core.connection.routing.RootKillSwitch
import com.material.xray.core.connection.routing.RootKillSwitchPolicy
import com.material.xray.core.connection.routing.TproxyManager
import com.material.xray.core.connection.routing.TproxyTrafficGroup
import com.material.xray.core.connection.routing.TproxyTrafficPlan
import com.material.xray.core.connection.routing.TunManager
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test

/**
 * End-to-end live Linux kernel (`netns` + `veth` + `/dev/net/tun` + `iptables` + `ip rule`)
 * verification suite. Executes real `TunManager` and `TproxyManager` shell commands and blasts real
 * multi-UID sockets while sniffing the simulated ISP peer interface.
 */
class LiveKernelRoutingLeakTest {
    @Before
    fun requireLiveKernel() {
        assumeTrue("Live kernel test requires -Dmxray.liveKernel=true and root/WSL2", LiveNetnsEnvironment.isAvailable())
    }

    @Test
    fun `live netns testbed captures baseline direct traffic and routes Root TUN traffic into tun`() = runBlocking {
        LiveNetnsEnvironment.create().use { env ->
            // 1) Baseline before tunnel: app packet reaches ISP directly.
            assertEquals(
                "ok",
                env.sendPacket(
                    uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                    protocol = "udp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                    dstPort = 443,
                    tag = "BASELINE_DIRECT",
                ),
            )
            assertTrue(env.ispPackets().any { it.tag == "BASELINE_DIRECT" })
            env.clearCapturedPackets()

            // 2) Bring up real TUN + TunManager routing.
            val tunManager = TunManager(env::executeInDevice)
            val tunPid = env.startMockTunDaemon("wlan1")
            try {
                val tunSetup = tunManager.configureTun(
                    tunName = "wlan1",
                    appRouteCount = 1,
                    allowIpv6 = false,
                    processId = tunPid,
                )
                assertTrue("configureTun failed: ${tunSetup.error}", tunSetup.success)
                val physicalRoute = requireNotNull(tunManager.detectPhysicalRoute("wlan1"))
                assertEquals("wlan0", physicalRoute.dev)

                val forcedAppUid = 10_333
                val routing = tunManager.applyRouting(
                    tunName = "wlan1",
                    fwmark = 255,
                    routeTable = 100,
                    bypassTable = 101,
                    physicalRoute = physicalRoute,
                    allowIpv6 = false,
                    bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                    appTunRoutes = listOf(TunManager.AppTunRoute(index = 1, routeTable = 110, uids = setOf(forcedAppUid))),
                    routeProfileIds = setOf(0),
                    appUid = LiveNetnsEnvironment.APP_UID,
                    dnsProxyActive = false,
                )
                assertTrue("applyRouting failed: ${routing.error}", routing.success)

                // WebRTC socket explicitly bound to physical wlan0 IP (192.168.100.2) has its source IP rewritten to 10.0.1.1 so Xray's per-app source matcher works!
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = forcedAppUid,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TUN_WEBRTC_BOUND_SRC",
                        bindSrcIp = LiveNetnsEnvironment.WLAN_IPV4,
                    ),
                )

                // Normal app IPv4 AND system netd (UID 0) UDP/TCP 53 go into wlan1 TUN; DoT 853 & IPv6 are rejected (0 leak at ISP!).
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TUN_APP_V4",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = 0,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 53,
                        tag = "TUN_NETD_DNS53_V4",
                    ),
                )
                val netdDot853Outcome = env.sendPacket(
                    uid = 0,
                    protocol = "tcp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                    dstPort = 853,
                    tag = "TUN_NETD_DOT853_V4",
                )
                assertTrue("Expected netd DoT 853 ECONNREFUSED, got $netdDot853Outcome", netdDot853Outcome != "ok")
                val netdIpv6DnsOutcome = env.sendPacket(
                    uid = 0,
                    protocol = "udp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV6,
                    dstPort = 53,
                    tag = "TUN_NETD_DNS53_V6",
                )
                assertTrue("Expected netd IPv6 DNS 53 rejection, got $netdIpv6DnsOutcome", netdIpv6DnsOutcome != "ok")
                val ipv6Outcome = env.sendPacket(
                    uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                    protocol = "udp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV6,
                    dstPort = 443,
                    tag = "TUN_APP_V6_BLOCKED",
                )
                assertTrue("Expected IPv6 ENETUNREACH/EACCES, got $ipv6Outcome", ipv6Outcome != "ok")

                // Unprivileged app socket marked with Android fwmarkd netId=255 (colliding with low-bit fwmark=255!)
                // MUST still be captured into wlan1 TUN rather than bypassing prio 10 to the ISP!
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TUN_APP_NETID255_COLLISION",
                        fwmark = 255,
                    ),
                )

                // Bypassed app and Xray's own isolated effectiveBypassFwmark(255) socket DO reach ISP as configured.
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.BYPASS_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TUN_BYPASS_APP",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.ROOT_CORE_UID,
                        gid = LiveNetnsEnvironment.APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "XRAY_MARKED_EGRESS",
                        fwmark = TunManager.effectiveBypassFwmark(255),
                    ),
                )

                val tunCaptured = env.tunPackets()
                val tunTags = tunCaptured.map { it.tag }.toSet()
                val ispTags = env.ispPackets().map { it.tag }.toSet()
                assertTrue(
                    "Expected TUN to capture TUN_APP_V4, TUN_APP_NETID255_COLLISION, TUN_NETD_DNS53_V4, and TUN_WEBRTC_BOUND_SRC, got $tunTags",
                    setOf("TUN_APP_V4", "TUN_APP_NETID255_COLLISION", "TUN_NETD_DNS53_V4", "TUN_WEBRTC_BOUND_SRC").all { it in tunTags },
                )
                val webrtcPkt = tunCaptured.first { it.tag == "TUN_WEBRTC_BOUND_SRC" }
                assertEquals("Expected WebRTC bound socket source IP rewritten to 10.0.1.1", "10.0.1.1", webrtcPkt.srcIp)
                assertEquals(setOf("TUN_BYPASS_APP", "XRAY_MARKED_EGRESS"), ispTags)
            } finally {
                env.killDaemon(tunPid)
            }
        }
    }

    @Test
    fun `live netns testbed verifies real xt_TPROXY interception with IP_TRANSPARENT socket`() = runBlocking {
        LiveNetnsEnvironment.create().use { env ->
            val tproxyPort = 15432
            val tproxyManager = TproxyManager(LiveNetnsEnvironment.APP_UID, env::executeInDevice)
            val daemonPid = env.startMockTproxyDaemon(port = tproxyPort, ipv6 = false)
            try {
                val connmarkSupported = tproxyManager.supportsConnmarkTracking()
                assertTrue("Expected kernel CONNMARK support in live netns", connmarkSupported)
                val runtimeState = TproxyManager.createRuntimeState(
                    routeTable = 300,
                    groups = listOf(Long.MAX_VALUE to "tproxy-in-default"),
                    ports = listOf(tproxyPort),
                    allowIpv6 = false,
                    tetherUpstreamInterface = null,
                    bypassLan = false,
                    localAddresses = emptyList(),
                    dynamicLocalAddresses = true,
                    rejectSystemIpv6Dns = true,
                    connmarkTracking = connmarkSupported,
                )
                val plan = TproxyTrafficPlan(
                    runtimeState = runtimeState,
                    groups = listOf(TproxyTrafficGroup(runtimeState.groups.single(), emptySet(), isBase = true)),
                    bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                    routeProfileIds = setOf(0, 10, 95),
                )

                val guardInstalled = tproxyManager.installGuard(plan)
                assertTrue("TproxyManager.installGuard failed: ${guardInstalled.error}", guardInstalled.success)
                val activated = tproxyManager.activate(plan)
                assertTrue("TproxyManager.activate failed: ${activated.error}", activated.success)
                val verified = tproxyManager.verify(runtimeState)
                assertTrue("TproxyManager.verify failed: ${verified.error}", verified.success)
                assertTrue("TproxyManager.removeGuard failed", tproxyManager.removeGuard())

                // Personal profile, Work Profile (10), Private Space (95), SDK Sandbox (20150), and netd DNS are ALL intercepted; 0 leak to ISP!
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TPROXY_APP_TCP",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.WORK_PROFILE_APP_UID,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TPROXY_WORK_PROFILE_TCP",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.PRIVATE_SPACE_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TPROXY_PRIVATE_SPACE_UDP",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.SDK_SANDBOX_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TPROXY_SDK_SANDBOX_UDP",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = 0,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 53,
                        tag = "TPROXY_NETD_DNS53",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = 0,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 853,
                        tag = "TPROXY_NETD_DOT853",
                    ),
                )

                val interceptedTags = env.tproxyPackets().map { it.tag }.toSet()
                val leakedToIsp = env.ispPackets()
                assertEquals(
                    setOf(
                        "TPROXY_APP_TCP",
                        "TPROXY_WORK_PROFILE_TCP",
                        "TPROXY_PRIVATE_SPACE_UDP",
                        "TPROXY_SDK_SANDBOX_UDP",
                        "TPROXY_NETD_DNS53",
                        "TPROXY_NETD_DOT853",
                    ),
                    interceptedTags,
                )
                assertTrue("Expected zero leaked packets at ISP (including TCP TIME_WAIT), got $leakedToIsp", leakedToIsp.isEmpty())

                // Meanwhile, explicitly bypassed UIDs still establish and close direct TCP cleanly.
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.BYPASS_APP_UID,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "TPROXY_BYPASS_TCP",
                    ),
                )
                assertTrue(env.ispPackets().any { it.tag == "TPROXY_BYPASS_TCP" })
            } finally {
                env.killDaemon(daemonPid)
            }
        }
    }

    @Test
    fun `root TUN core crash and seamless restart guard leak zero packets while bypass app keeps working`() = runBlocking {
        assumeTrue("Live Linux netns root environment unavailable", LiveNetnsEnvironment.isAvailable())

        LiveNetnsEnvironment.create().use { env ->
            val tunManager = TunManager { cmd -> env.executeInDevice(cmd) }
            val forcedSystemUid = 1_001
            val firstDaemonPid = env.startMockTunDaemon("wlan1")
            try {
                assertTrue(
                    tunManager.configureTun(
                        tunName = "wlan1",
                        appRouteCount = 1,
                        allowIpv6 = true,
                        processId = firstDaemonPid,
                    ).success,
                )
                val physicalRoute = requireNotNull(tunManager.detectPhysicalRoute("wlan1"))
                assertTrue(
                    tunManager.applyRouting(
                        tunName = "wlan1",
                        fwmark = 255,
                        routeTable = 100,
                        bypassTable = 101,
                        physicalRoute = physicalRoute,
                        allowIpv6 = true,
                        bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                        appTunRoutes = listOf(TunManager.AppTunRoute(index = 1, routeTable = 110, uids = setOf(forcedSystemUid))),
                        managedAppRouteCount = 1,
                        routeProfileIds = setOf(0, 10),
                        appUid = LiveNetnsEnvironment.APP_UID,
                        dnsProxyActive = false,
                        rejectSystemIpv6Dns = true,
                    ).success,
                )
                env.clearCapturedPackets()

                // 1. Sudden SIGKILL crash of libxray.so destroys wlan1 and flushes every `dev wlan1` route immediately.
                env.killDaemon(firstDaemonPid, signal = 9)
                val linkGone = env.executeInDevice("! ip link show wlan1 >/dev/null 2>&1")
                assertTrue("Expected wlan1 TUN device to be destroyed after core SIGKILL", linkGone.isSuccess)

                // Every proxied UID + Work Profile + SDK Sandbox + forced system UID + netd DNS/DoT MUST fail closed!
                assertTrue(
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "CRASH_APP_V4_TCP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV6,
                        dstPort = 443,
                        tag = "CRASH_APP_V6_UDP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.WORK_PROFILE_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "CRASH_WORK_UDP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.SDK_SANDBOX_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "CRASH_SANDBOX_UDP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = forcedSystemUid,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "CRASH_FORCED_SYS_UDP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = 0,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 53,
                        tag = "CRASH_NETD_DNS53",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = 0,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 853,
                        tag = "CRASH_NETD_DOT853",
                    ) != "ok",
                )
                val leakedAfterCrash = env.ispPackets()
                assertTrue("Expected zero ISP leaks after Root TUN SIGKILL crash, got $leakedAfterCrash", leakedAfterCrash.isEmpty())

                // 2. Seamless restart window: install transition guard and tear down old TUN routing (preserveTransitionGuard = true).
                val guardResult = tunManager.installTransitionGuard(
                    routeTable = 100,
                    fwmark = 255,
                    appUid = LiveNetnsEnvironment.APP_UID,
                    bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                    forcedProxyUids = setOf(forcedSystemUid),
                    routeProfileIds = setOf(0, 10),
                    physicalInterface = physicalRoute.dev,
                    dnsProxyActive = false,
                )
                assertTrue("installTransitionGuard failed: ${guardResult.error}", guardResult.success)
                val guardedCleanup = env.executeInDevice(
                    tunManager.routingRemovalCommand(
                        fwmark = 255,
                        routeMark = 100,
                        routeTable = 100,
                        tunName = "wlan1",
                        managedAppRouteCount = 1,
                        preserveTransitionGuard = true,
                    ),
                )
                assertTrue("Guarded routingRemovalCommand failed: ${guardedCleanup.error} ${guardedCleanup.output}", guardedCleanup.isSuccess)

                // During the restart window (table 100 & 110 flushed!), proxied apps and netd DNS STILL leak zero packets!
                assertTrue(
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "RESTART_GUARD_APP_UDP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = forcedSystemUid,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "RESTART_GUARD_SYS_UDP",
                    ) != "ok",
                )
                assertTrue(
                    env.sendPacket(
                        uid = 0,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 53,
                        tag = "RESTART_GUARD_DNS53",
                    ) != "ok",
                )
                val leakedDuringRestart = env.ispPackets()
                assertTrue("Expected zero ISP leaks during guarded Root TUN restart, got $leakedDuringRestart", leakedDuringRestart.isEmpty())

                // Meanwhile Direct/Bypass app UID and MaterialXray's own APP_UID (server DNS bootstrap) STILL work!
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.BYPASS_APP_UID,
                        protocol = "tcp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                        dstPort = 443,
                        tag = "RESTART_BYPASS_OK",
                    ),
                )
                assertEquals(
                    "ok",
                    env.sendPacket(
                        uid = LiveNetnsEnvironment.APP_UID,
                        protocol = "udp",
                        dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                        dstPort = 53,
                        tag = "RESTART_BOOTSTRAP_DNS_OK",
                    ),
                )
                assertEquals(
                    setOf("RESTART_BYPASS_OK", "RESTART_BOOTSTRAP_DNS_OK"),
                    env.ispPackets().mapNotNull { it.tag.takeIf(String::isNotEmpty) }.toSet(),
                )
            } finally {
                env.killDaemon(firstDaemonPid)
            }
        }
    }

    @Test
    fun `persistent MXKS kernel barrier enforces fail-closed lockdown while preserving bypass UIDs, LAN non-DNS, and OS link daemons`() = runBlocking {
        LiveNetnsEnvironment.create().use { env ->
            val killSwitch = RootKillSwitch { cmd -> env.executeInDevice(cmd) }
            val forcedSystemUid = 1_001
            val clatSystemUid = 1_029

            val lockdownPolicy = RootKillSwitchPolicy(
                appUid = LiveNetnsEnvironment.APP_UID,
                bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                forcedProxyUids = setOf(forcedSystemUid),
                routeProfileIds = setOf(0, 10, 95),
                bypassLan = true,
                allowIpv6 = false,
                fakeDnsIpv4Pool = "198.18.0.0/15",
                fakeDnsIpv6Pool = "fc00::/18",
            )
            val applied = killSwitch.apply(lockdownPolicy)
            assertTrue("RootKillSwitch.apply failed: ${applied.error}", applied.success)
            assertTrue("Expected MXKS installed", killSwitch.isInstalled())
            env.clearCapturedPackets()

            // 1. All app UIDs (personal, Work Profile, Private Space, SDK Sandbox), forced system UID,
            //    and netd DNS (including router LAN DNS 192.168.100.1:53 & DoT 853!) MUST be rejected!
            for ((uid, dstIp, dstPort) in listOf(
                Triple(LiveNetnsEnvironment.NORMAL_APP_UID, LiveNetnsEnvironment.PUBLIC_WEB_IPV4, 443),
                Triple(LiveNetnsEnvironment.NORMAL_APP_UID, LiveNetnsEnvironment.PUBLIC_DNS_IPV6, 443),
                Triple(LiveNetnsEnvironment.WORK_PROFILE_APP_UID, LiveNetnsEnvironment.PUBLIC_WEB_IPV4, 443),
                Triple(LiveNetnsEnvironment.PRIVATE_SPACE_APP_UID, LiveNetnsEnvironment.PUBLIC_WEB_IPV4, 443),
                Triple(LiveNetnsEnvironment.SDK_SANDBOX_UID, LiveNetnsEnvironment.PUBLIC_WEB_IPV4, 443),
                Triple(forcedSystemUid, LiveNetnsEnvironment.PUBLIC_WEB_IPV4, 443),
                Triple(0, LiveNetnsEnvironment.PUBLIC_DNS_IPV4, 53),
                Triple(0, LiveNetnsEnvironment.ISP_GW_IPV4, 53), // Router LAN DNS 192.168.100.1:53!
                Triple(0, LiveNetnsEnvironment.PUBLIC_DNS_IPV4, 853),
                Triple(LiveNetnsEnvironment.NORMAL_APP_UID, "198.18.0.42", 443), // FakeDNS carved out of LAN!
            )) {
                val res = env.sendPacket(
                    uid = uid,
                    protocol = if (dstPort == 53) "udp" else "tcp",
                    dstIp = dstIp,
                    dstPort = dstPort,
                    tag = "MXKS_BLOCK_${uid}_$dstPort",
                )
                assertTrue("Expected MXKS to reject uid=$uid dst=$dstIp:$dstPort, got $res", res != "ok")
            }
            assertTrue("Expected zero ISP leaks under MXKS lockdown, got ${env.ispPackets()}", env.ispPackets().isEmpty())

            // 2. Direct/Bypass app UID, MaterialXray bootstrap APP_UID (direct UDP DNS), Bypass LAN non-DNS
            //    (192.168.100.1:443), and un-routed Android OS link daemon (AID_CLAT 1029) MUST work!
            assertEquals(
                "ok",
                env.sendPacket(
                    uid = LiveNetnsEnvironment.BYPASS_APP_UID,
                    protocol = "tcp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                    dstPort = 443,
                    tag = "MXKS_BYPASS_OK",
                ),
            )
            assertEquals(
                "ok",
                env.sendPacket(
                    uid = LiveNetnsEnvironment.APP_UID,
                    protocol = "udp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_DNS_IPV4,
                    dstPort = 53,
                    tag = "MXKS_BOOTSTRAP_DNS_OK",
                ),
            )
            assertEquals(
                "ok",
                env.sendPacket(
                    uid = LiveNetnsEnvironment.NORMAL_APP_UID,
                    protocol = "tcp",
                    dstIp = LiveNetnsEnvironment.ISP_GW_IPV4, // 192.168.100.1:443 (LAN non-DNS!)
                    dstPort = 443,
                    tag = "MXKS_LAN_HTTP_OK",
                ),
            )
            assertEquals(
                "ok",
                env.sendPacket(
                    uid = clatSystemUid,
                    protocol = "udp",
                    dstIp = LiveNetnsEnvironment.PUBLIC_WEB_IPV4,
                    dstPort = 443,
                    tag = "MXKS_CLAT_OS_OK",
                ),
            )
            assertEquals(
                setOf("MXKS_BYPASS_OK", "MXKS_BOOTSTRAP_DNS_OK", "MXKS_LAN_HTTP_OK", "MXKS_CLAT_OS_OK"),
                env.ispPackets().mapNotNull { it.tag.takeIf(String::isNotEmpty) }.toSet(),
            )

            // 3. Clean teardown removes MXKS and MXKSF completely.
            assertTrue("Expected MXKS removal to succeed", killSwitch.remove())
            assertTrue("Expected MXKS uninstalled", !killSwitch.isInstalled())
        }
    }
}
