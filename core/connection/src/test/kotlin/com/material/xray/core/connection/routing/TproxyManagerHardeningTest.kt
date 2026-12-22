package com.material.xray.core.connection.routing

import com.material.xray.core.root.RootShell
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TproxyManagerHardeningTest {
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

    private fun plan(
        allowIpv6: Boolean = false,
        tetherUpstreamInterface: String? = null,
        bypassLan: Boolean = true,
    ): TproxyTrafficPlan {
        val state = TproxyManager.createRuntimeState(
            routeTable = 300,
            groups = listOf(Long.MAX_VALUE to "tproxy-in-default", 7L to "app-in-7"),
            ports = listOf(48_321, 48_322),
            allowIpv6 = allowIpv6,
            tetherUpstreamInterface = tetherUpstreamInterface,
            bypassLan = bypassLan,
            localAddresses = listOf("127.0.0.1/32", "192.168.43.1/32", "2001:db8::1/128"),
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
