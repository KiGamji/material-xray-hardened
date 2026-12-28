package com.material.xray.core.connection.routing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RootKillSwitchTest {

    @Test
    fun `lockdown policy rejects DNS before LAN bypass, carves out FakeDNS pools, and has valid shell syntax`() {
        val policy = RootKillSwitchPolicy(
            appUid = 10_100,
            bypassUids = setOf(10_100, 10_250),
            forcedProxyUids = setOf(1_001),
            routeProfileIds = setOf(0, 10, 95),
            bypassLan = true,
            fakeDnsIpv4Pool = "198.18.0.0/15",
            fakeDnsIpv6Pool = "fc00::/18",
            trackedTproxyConnmarkPrefix = 0x2000_0000,
            trackedTproxyConnmarkMask = 0x6000_0000,
        )

        val apply = RootKillSwitch.applyCommand(policy)
        val cleanup = RootKillSwitch.cleanupCommand()

        val dnsRejectIdx = apply.indexOf("--dport 53 -j REJECT")
        val lanReturnIdx = apply.indexOf("-d 192.168.0.0/16 -j RETURN")
        assertTrue("DNS port 53 must be rejected before RFC1918 LAN bypass", dnsRejectIdx in 0..<lanReturnIdx)
        assertFalse("FakeDNS IPv6 pool must be carved out of fc00::/7 LAN bypass", apply.contains("-d fc00::/7 -j RETURN"))
        assertTrue(apply.contains("-d fc00:4000::/18 -j RETURN"))
        assertTrue(apply.contains("--uid-owner 10000-99999"))
        assertTrue(apply.contains("--uid-owner 1010000-1099999"))
        assertTrue(apply.contains("--uid-owner 9510000-9599999"))
        assertTrue(apply.contains("--uid-owner 1001 -p tcp -j REJECT"))
        assertTrue(apply.contains("-m connmark --mark 0x20000000/0x60000000"))
        assertTrue("Expected numeric IGMP protocol 2 for Android Bionic compatibility", apply.contains("-p 2 -j RETURN"))
        assertTrue("Expected numeric ICMPv6 protocol 58 for Android Bionic compatibility", apply.contains("-p 58 -s fe80::/10 -j RETURN"))
        assertFalse(apply.contains("-p igmp"))
        assertFalse(apply.contains("-p ipv6-icmp"))
        assertFalse(apply.contains("-m icmp6"))
        assertFalse(apply.contains("-m conntrack"))

        assertEquals(0, shSyntaxCheck(apply))
        assertEquals(0, shSyntaxCheck(cleanup))
        assertEquals(0, shSyntaxCheck(RootKillSwitch.installedCheckCommand()))
    }

    @Test
    fun `active TUN and TPROXY policies permit tunnel traffic while keeping valid shell syntax`() {
        val tunPolicy = RootKillSwitchPolicy(
            appUid = 10_100,
            bypassUids = setOf(10_100),
            blockedUids = setOf(10_333, 1_002),
            routeProfileIds = setOf(0),
            activeTunName = "wlan1",
            activeFwmark = 255,
            allowIpv6 = true,
            tunnelTetheredClients = true,
        )
        val tunApply = RootKillSwitch.applyCommand(tunPolicy)
        val blockAppIdx = tunApply.indexOf("--uid-owner 10333 -p tcp -j REJECT")
        val blockSysIdx = tunApply.indexOf("--uid-owner 1002 -p tcp -j REJECT")
        val tunReturnIdx = tunApply.indexOf("-o wlan1 -j RETURN")
        val lanReturnIdx = tunApply.indexOf("-d 192.168.0.0/16 -j RETURN")
        assertFalse("iptables-restore must not receive single-quoted interface names", tunApply.contains("'wlan1'"))
        assertTrue("Blocked app UIDs must drop before active TUN and LAN exemptions", blockAppIdx in 0..<tunReturnIdx && tunReturnIdx < lanReturnIdx)
        assertTrue("Blocked routable system UIDs must drop before active TUN", blockSysIdx in 0..<tunReturnIdx)
        assertTrue(tunApply.contains("-m mark --mark 0x20000000/0x30000000 -j RETURN"))
        assertEquals(0, shSyntaxCheck(tunApply))

        val tproxyPolicy = RootKillSwitchPolicy(
            appUid = 10_100,
            bypassUids = setOf(10_100),
            routeProfileIds = setOf(0),
            activeTproxyMarkPrefix = 0x2000_0000,
            activeTproxyMarkMask = 0x6000_0000,
            activeFwmark = 255,
            dnsProxyActive = true,
            tunnelTetheredClients = true,
            tetherUpstreamInterface = "v4-rmnet_data0",
        )
        val tproxyApply = RootKillSwitch.applyCommand(tproxyPolicy)
        assertTrue(tproxyApply.contains("-m mark --mark 0x20000000/0x60000000 -j RETURN"))
        assertTrue(tproxyApply.contains("-m owner --uid-owner 0 -p udp --dport 53 -j RETURN"))
        assertTrue(tproxyApply.contains("ip6tables -w 2 -t filter -A MXKS -m owner --uid-owner 0 -p tcp --dport 853 -j RETURN") || tproxyApply.contains("-A MXKS -m owner --uid-owner 0 -p tcp --dport 853 -j RETURN"))
        assertEquals(0, shSyntaxCheck(tproxyApply))

        // When tunnel is active and tunnelTetheredClients == false, MXKSF must NOT reject native Wi-Fi Hotspot / USB Tethering FORWARD!
        val untetheredActive = RootKillSwitch.applyCommand(tunPolicy.copy(tunnelTetheredClients = false))
        assertFalse(untetheredActive.contains("-A MXKSF"))
        assertEquals(0, shSyntaxCheck(untetheredActive))
    }

    private fun shSyntaxCheck(command: String): Int = ProcessBuilder("sh", "-c", "set -f; IFS=; exec sh -n -c \$MXRAY_TEST_CMD")
        .apply { environment()["MXRAY_TEST_CMD"] = command }
        .start()
        .waitFor()
}
