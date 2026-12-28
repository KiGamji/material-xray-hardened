package com.material.xray.core.connection.routing

import com.material.xray.core.root.RootShell
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TproxyManagerHardeningTest {
    @Test
    fun `connmark tracking saves and restores TPROXY marks for ownerless TCP TIME_WAIT packets`() = runTest {
        val probeCommands = mutableListOf<String>()
        val manager = TproxyManager(APP_UID) { command ->
            probeCommands += command
            RootShell.Result(0, "", "")
        }
        assertTrue(manager.supportsConnmarkTracking())
        assertTrue(manager.supportsConnmarkTracking())
        assertEquals(2, probeCommands.size)
        assertTrue(probeCommands.all { it.contains("-j CONNMARK --restore-mark") && it.contains("-X MXC278b") })

        val trackedPlan = plan(allowIpv6 = true, connmarkTracking = true)
        val activation = TproxyManager.activationCommand(trackedPlan, APP_UID)
        val guard = TproxyManager.guardInstallCommand(trackedPlan, APP_UID)
        val verify = TproxyManager.verifyCommand(trackedPlan.runtimeState, APP_UID)

        assertTrue(
            activation.contains(
                "-A MXOA278b -p tcp -m owner ! --uid-owner 0-2147483647 " +
                    "-m connmark --mark 0x10000000/0x10000000 " +
                    "-j CONNMARK --restore-mark --nfmask 0x1fe00000 --ctmask 0x1fe00000",
            ),
        )
        assertTrue(
            activation.contains(
                "-A MXOA278b -p tcp -m mark --mark 0x10000000/0x10000000 " +
                    "-j CONNMARK --save-mark --nfmask 0x1fe00000 --ctmask 0x1fe00000",
            ),
        )
        assertTrue(
            guard.contains(
                "-A MXG278b -p tcp -m owner ! --uid-owner 0-2147483647 " +
                    "-m connmark --mark 0x10000000/0x10000000 -j DROP",
            ),
        )
        assertTrue(verify.contains("CONNMARK --restore-mark"))
        assertTrue(verify.contains("CONNMARK --save-mark"))

        val fallbackPlan = plan(allowIpv6 = false, connmarkTracking = false)
        val fallbackActivation = TproxyManager.activationCommand(fallbackPlan, APP_UID)
        val fallbackVerify = TproxyManager.verifyCommand(fallbackPlan.runtimeState, APP_UID)
        assertFalse(fallbackActivation.contains("CONNMARK"))
        assertTrue(
            fallbackActivation.contains(
                "-A MXOA278b -p tcp -m owner ! --uid-owner 0-2147483647 " +
                    "-j MARK --set-xmark 0x10200000/0x1fe00000",
            ),
        )
        assertTrue(fallbackVerify.contains("-p tcp -m owner ! --uid-owner 0-2147483647 -j MARK --set-xmark 0x10200000/0x1fe00000"))
    }

    @Test
    fun `activation inspection and cleanup tolerate unallocated FIB tables on Linux 6 kernels`() = runTest {
        val commands = mutableListOf<String>()
        val manager = TproxyManager(APP_UID) { command ->
            commands += command
            if (command.startsWith("ip rule show")) {
                RootShell.Result(0, "\n__MXRAY_TPROXY_ROUTES__\n", "")
            } else {
                RootShell.Result(0, "", "")
            }
        }
        val trafficPlan = plan(allowIpv6 = true)
        assertTrue(manager.activate(trafficPlan).success)
        val inspectionCommand = commands.first()
        val cleanupCommand = TproxyManager.cleanupCommand(trafficPlan.runtimeState, APP_UID)
        val unallocatedTableIp = """
            ip() {
                case "${'$'}*" in
                    *"route show table"*)
                        echo "Error: ipv4: FIB table does not exist." >&2
                        return 2
                        ;;
                    *"rule show"*)
                        echo "0: from all lookup local"
                        return 0
                        ;;
                esac
                return 0
            }
        """.trimIndent()
        val permissionDeniedIp = """
            ip() {
                case "${'$'}*" in
                    *"route show table"*)
                        echo "RTNETLINK answers: Operation not permitted" >&2
                        return 2
                        ;;
                    *"rule show"*)
                        echo "0: from all lookup local"
                        return 0
                        ;;
                esac
                return 0
            }
        """.trimIndent()

        val okProc = shProcess("$unallocatedTableIp\n$inspectionCommand").redirectErrorStream(true).start()
        okProc.outputStream.close()
        val okOut = okProc.inputStream.bufferedReader().readText()
        assertTrue("Timed out running inspectionCommand", okProc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS))
        assertEquals("Unexpected exit for inspectionCommand:\n$okOut", 0, okProc.exitValue())

        val errProc = shProcess("$permissionDeniedIp\n$inspectionCommand").redirectErrorStream(true).start()
        errProc.outputStream.close()
        val errOut = errProc.inputStream.bufferedReader().readText()
        assertTrue("Timed out running permissionDeniedIp: $errOut", errProc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS))
        assertTrue(errProc.exitValue() != 0)

        assertTrue(cleanupCommand.contains("FIB table does not exist"))
        val syntaxProc = shProcess(cleanupCommand, syntaxOnly = true).redirectErrorStream(true).start()
        syntaxProc.outputStream.close()
        val syntaxOut = syntaxProc.inputStream.bufferedReader().readText()
        assertTrue("Timed out syntax check: $syntaxOut", syntaxProc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS))
        assertEquals(syntaxOut, 0, syntaxProc.exitValue())
    }

    @Test
    fun `blockQuic drops UDP 443 for routed groups and profiles while exempting appUid, bypassUids, and forced groups`() {
        val state = TproxyManager.createRuntimeState(
            routeTable = 300,
            groups = listOf(Long.MAX_VALUE to "tproxy-in-default", -5L to "app-in-forced-5", 7L to "app-in-7"),
            ports = listOf(48_321, 48_322, 48_323),
            allowIpv6 = false,
            bypassLan = true,
            blockQuic = true,
        )
        val plan = TproxyTrafficPlan(
            runtimeState = state,
            groups = listOf(
                TproxyTrafficGroup(state.groups[0], emptySet(), isBase = true),
                TproxyTrafficGroup(state.groups[1], setOf(10_040)),
                TproxyTrafficGroup(state.groups[2], setOf(10_030)),
            ),
            bypassUids = setOf(APP_UID, 10_020),
            routeProfileIds = setOf(0),
        )

        val command = TproxyManager.activationCommand(plan, APP_UID)
        val forcedIndex = command.indexOf("--uid-owner 10040 -p udp -j MARK")
        val bypassIndex = command.indexOf("--uid-owner 10020 -j RETURN")
        val ruleGroupQuicDropIndex = command.indexOf("--uid-owner 10030 -p udp --dport 443 -j DROP")
        val profileQuicDropIndex = command.indexOf("--uid-owner 10000-99999 -p udp --dport 443 -j DROP")

        assertTrue(bypassIndex in 0..<forcedIndex)
        assertTrue(forcedIndex < ruleGroupQuicDropIndex)
        assertTrue(ruleGroupQuicDropIndex < profileQuicDropIndex)
        assertFalse(command.contains("--uid-owner 10040 -p udp --dport 443 -j DROP"))
    }

    private fun plan(
        allowIpv6: Boolean = false,
        tetherUpstreamInterface: String? = null,
        bypassLan: Boolean = true,
        connmarkTracking: Boolean = false,
    ): TproxyTrafficPlan {
        val state = TproxyManager.createRuntimeState(
            routeTable = 300,
            groups = listOf(Long.MAX_VALUE to "tproxy-in-default", 7L to "app-in-7"),
            ports = listOf(48_321, 48_322),
            allowIpv6 = allowIpv6,
            tetherUpstreamInterface = tetherUpstreamInterface,
            bypassLan = bypassLan,
            localAddresses = listOf("127.0.0.1/32", "192.168.43.1/32", "2001:db8::1/128"),
            connmarkTracking = connmarkTracking,
        )
        return TproxyTrafficPlan(
            runtimeState = state,
            groups = listOf(
                TproxyTrafficGroup(state.groups[0], emptySet(), isBase = true),
                TproxyTrafficGroup(state.groups[1], setOf(10_030)),
            ),
            bypassUids = setOf(APP_UID, 10_020),
            routeProfileIds = setOf(0),
        )
    }

    private fun shProcess(command: String, syntaxOnly: Boolean = false): ProcessBuilder {
        val flag = if (syntaxOnly) "-n -c" else "-c"
        return ProcessBuilder("sh", "-c", "set -f; IFS=; exec sh $flag \$MXRAY_TEST_CMD").apply {
            environment()["MXRAY_TEST_CMD"] = command
        }
    }

    private companion object {
        const val APP_UID = 10_123
    }
}
