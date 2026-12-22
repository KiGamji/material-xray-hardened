package com.material.xray.core.connection.live

import com.material.xray.core.connection.RootDnsProxyPolicy
import com.material.xray.core.root.shellQuote
import java.io.File
import java.util.Base64
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

/**
 * Compiles `core/runtime/src/main/cpp/mxray_dnsproxyd.c` with `gcc -Wall -Wextra -Werror` inside
 * the live Linux testbed and exercises real `AF_UNIX` `SO_PEERCRED` requests against a mock Xray
 * FakeDNS server and a mock `netd` socket to verify zero fail-open leaks.
 */
class LiveDnsProxydTest {

    @Test
    fun `mxray_dnsproxyd fails closed on unknown commands, reverse DNS, AI_PASSIVE domain, and filters HTTPS records`() = runTest {
        assumeTrue("Live Linux root environment unavailable", LiveNetnsEnvironment.isAvailable())
        val cSource = locateDnsProxydSource()
        assumeTrue("mxray_dnsproxyd.c not found at ${cSource.absolutePath}", cSource.isFile)

        LiveNetnsEnvironment.create().use { env ->
            val gccCheck = env.executeInDevice("command -v gcc >/dev/null")
            assumeTrue("gcc unavailable in live Linux environment", gccCheck.isSuccess)

            val workDir = "/tmp/mxray_dns_test_${env.devNs}"
            val cSourceB64 = Base64.getEncoder().encodeToString(cSource.readBytes())
            val harnessB64 = Base64.getEncoder().encodeToString(C_HARNESS_MAIN.toByteArray(Charsets.UTF_8))
            val verifierB64 = Base64.getEncoder().encodeToString(PYTHON_DNS_VERIFIER.toByteArray(Charsets.UTF_8))

            val blockPolicy = RootDnsProxyPolicy(
                active = false,
                port = 0,
                ipv6 = false,
                appUid = LiveNetnsEnvironment.APP_UID,
                otherVpnNetId = 0,
                profileIds = setOf(0, 10),
                bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                forceUids = setOf(1_001),
                bypassLan = false,
                fakeDns = true,
                blockWhileInactive = true,
            ).encode()
            val activePolicy = RootDnsProxyPolicy(
                active = true,
                port = 53_531,
                ipv6 = false,
                appUid = LiveNetnsEnvironment.APP_UID,
                otherVpnNetId = 0,
                profileIds = setOf(0, 10),
                bypassUids = setOf(LiveNetnsEnvironment.APP_UID, LiveNetnsEnvironment.BYPASS_APP_UID),
                forceUids = setOf(1_001),
                bypassLan = false,
                fakeDns = true,
                blockWhileInactive = false,
            ).encode()

            val blockPolicyB64 = Base64.getEncoder().encodeToString(blockPolicy.toByteArray(Charsets.UTF_8))
            val activePolicyB64 = Base64.getEncoder().encodeToString(activePolicy.toByteArray(Charsets.UTF_8))

            val runResult = env.executeInDevice(
                """
                set -e
                mkdir -p ${shellQuote(workDir)}
                chmod 755 ${shellQuote(workDir)}
                printf '%s' '$cSourceB64' | base64 -d > ${shellQuote("$workDir/mxray_dnsproxyd.c")}
                printf '%s' '$harnessB64' | base64 -d > ${shellQuote("$workDir/harness.c")}
                printf '%s' '$verifierB64' | base64 -d > ${shellQuote("$workDir/verify.py")}
                printf '%s' '$blockPolicyB64' | base64 -d > ${shellQuote("$workDir/policy.block")}
                printf '%s' '$activePolicyB64' | base64 -d > ${shellQuote("$workDir/policy.active")}
                cp ${shellQuote("$workDir/policy.block")} ${shellQuote("$workDir/policy.conf")}

                gcc -O2 -Wall -Wextra -Werror -Wno-unused-function -pthread \
                    -DMXRAY_DNSPROXYD_TEST_HARNESS \
                    -DREAL_DNSPROXYD="\"$workDir/real_netd.sock\"" \
                    -DPROXY_DNSPROXYD="\"$workDir/proxy_netd.sock\"" \
                    -DLEGACY_SAVED_REAL_DNSPROXYD="\"$workDir/legacy_netd.sock\"" \
                    ${shellQuote("$workDir/harness.c")} -o ${shellQuote("$workDir/test_dnsproxyd")}

                python3 ${shellQuote("$workDir/verify.py")} ${shellQuote(workDir)}
                rm -rf ${shellQuote(workDir)}
                """.trimIndent(),
            )

            assertTrue(
                "Live mxray_dnsproxyd verification failed:\nstdout=${runResult.output}\nstderr=${runResult.error}",
                runResult.isSuccess,
            )
            assertEquals("ALL_DNSPROXYD_CHECKS_PASSED", runResult.output.trim().lineSequence().last())
        }
    }

    private fun locateDnsProxydSource(): File {
        val candidates = listOf(
            File("core/runtime/src/main/cpp/mxray_dnsproxyd.c"),
            File("../runtime/src/main/cpp/mxray_dnsproxyd.c"),
            File("../../core/runtime/src/main/cpp/mxray_dnsproxyd.c"),
        )
        return candidates.firstOrNull { it.isFile } ?: candidates.first()
    }

    private companion object {
        val C_HARNESS_MAIN = """
            #include "mxray_dnsproxyd.c"

            int main(int argc, char **argv) {
                if (argc < 3) return 2;
                g_policy_path = argv[1];
                const char *ready_path = argv[2];
                if (install_signal_handlers() < 0) return 1;
                if (load_policy_from_file(g_policy_path) < 0) return 1;
                int listen_fd = setup_proxy_socket();
                if (listen_fd < 0) return 1;
                chmod(PROXY_DNSPROXYD, 0666);
                write_ready_marker(ready_path);
                return run_worker_loop(listen_fd);
            }
        """.trimIndent()

        val PYTHON_DNS_VERIFIER = """
            import base64, os, signal, socket, struct, subprocess, sys, threading, time

            workdir = sys.argv[1]
            real_sock = os.path.join(workdir, "real_netd.sock")
            proxy_sock = os.path.join(workdir, "proxy_netd.sock")
            policy_conf = os.path.join(workdir, "policy.conf")
            policy_active = os.path.join(workdir, "policy.active")
            ready_file = os.path.join(workdir, "dnsproxy.ready")
            binary = os.path.join(workdir, "test_dnsproxyd")

            netd_leaks = []
            xray_queries = []
            stop_flag = False

            def mock_real_netd():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.bind(real_sock)
                os.chmod(real_sock, 0o666)
                s.listen(32)
                s.settimeout(0.1)
                while not stop_flag:
                    try:
                        conn, _ = s.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    ucred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    _, uid, _ = struct.unpack("3i", ucred)
                    conn.settimeout(0.5)
                    buf = b""
                    while not stop_flag:
                        try:
                            chunk = conn.recv(4096)
                        except socket.timeout:
                            break
                        if not chunk:
                            break
                        buf += chunk
                        while b"\x00" in buf:
                            frame, buf = buf.split(b"\x00", 1)
                            netd_leaks.append((uid, frame + b"\x00"))
                            conn.sendall(b"401\x00\x00\x00\x00\x04\x04\x00\x00\x00")
                    conn.close()
                s.close()

            def build_a_response(query, ip_str):
                txid = query[:2]
                # Find end of question
                pos = 12
                while pos < len(query) and query[pos] != 0:
                    pos += 1 + query[pos]
                qend = pos + 5
                qtype = struct.unpack("!H", query[pos + 1:pos + 3])[0]
                xray_queries.append(qtype)
                hdr = txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
                question = query[12:qend]
                ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(ip_str)
                return hdr + question + ans

            def mock_xray_dns():
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.bind(("127.0.0.1", 53531))
                u.settimeout(0.1)
                while not stop_flag:
                    try:
                        pkt, addr = u.recvfrom(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    resp = build_a_response(pkt, "198.18.0.42")
                    u.sendto(resp, addr)
                u.close()

            t_netd = threading.Thread(target=mock_real_netd, daemon=True)
            t_xray = threading.Thread(target=mock_xray_dns, daemon=True)
            t_netd.start()
            t_xray.start()
            for _ in range(100):
                if os.path.exists(real_sock):
                    break
                time.sleep(0.01)
            assert os.path.exists(real_sock), "mock real_netd socket did not bind"

            proc = subprocess.Popen([binary, policy_conf, ready_file])
            try:
                for _ in range(100):
                    if os.path.exists(ready_file):
                        break
                    time.sleep(0.01)
                assert os.path.exists(ready_file), "dnsproxyd did not become ready"

                def query_as_uid(uid, payload_bytes):
                    r, w = os.pipe()
                    pid = os.fork()
                    if pid == 0:
                        os.close(r)
                        os.setgroups([3003])
                        os.setresgid(uid, uid, uid)
                        os.setresuid(uid, uid, uid)
                        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        c.settimeout(2.0)
                        c.connect(proxy_sock)
                        c.sendall(payload_bytes)
                        if not payload_bytes.endswith(b"\x00"):
                            c.shutdown(socket.SHUT_WR)
                        chunks = []
                        while True:
                            try:
                                d = c.recv(4096)
                            except socket.timeout:
                                break
                            if not d:
                                break
                            chunks.append(d)
                        c.close()
                        os.write(w, b"".join(chunks))
                        os.close(w)
                        os._exit(0)
                    os.close(w)
                    out = b""
                    while True:
                        chunk = os.read(r, 4096)
                        if not chunk:
                            break
                        out += chunk
                    os.close(r)
                    os.waitpid(pid, 0)
                    return out

                # 1. While inactive with block_while_inactive=1 (reconnect guard), proxied app must NOT leak to real netd!
                resp = query_as_uid(10150, b"getaddrinfo leak-during-reconnect.example ^ 0 2 1 6 100\x00")
                assert resp.startswith(b"401\x00"), f"expected 401 in block mode, got {resp!r}"
                assert len(netd_leaks) == 0, f"leaked during block_while_inactive: {netd_leaks}"

                # 2. Atomically replace policy.conf -> active=1 WITHOUT sending SIGHUP (tests stat-based synchronous reload!).
                tmp_active = policy_conf + ".swap"
                with open(policy_active, "rb") as src, open(tmp_active, "wb") as dst:
                    dst.write(src.read())
                os.replace(tmp_active, policy_conf)

                # 3. Normal proxied app (10150), Work Profile app (1010150), SDK Sandbox (20150), and forced system UID (1001)
                #    must all resolve via FakeDNS (198.18.0.42) with quoted argument support!
                for uid in (10150, 1010150, 20150, 1001):
                    resp = query_as_uid(uid, b'getaddrinfo "example.com" "443" 0 2 1 6 100\x00')
                    assert resp.startswith(b"222\x00"), f"uid {uid} failed FakeDNS getaddrinfo: {resp!r}"
                    assert socket.inet_aton("198.18.0.42") in resp, f"uid {uid} missing FakeDNS IP"

                # 4. Attack vectors that previously spliced to real netd MUST fail closed (0 netd leaks!):
                # 4a. AI_PASSIVE (1) with non-null external hostname -> resolved via FakeDNS, NEVER real netd!
                resp = query_as_uid(10150, b"getaddrinfo passive-leak.example 80 1 2 1 6 100\x00")
                assert resp.startswith(b"222\x00") and socket.inet_aton("198.18.0.42") in resp
                # 4b. AI_NUMERICHOST (4) with non-IP domain -> 401 EAI_NONAME, NEVER real netd!
                resp = query_as_uid(10150, b"getaddrinfo numeric-leak.example ^ 4 2 1 6 100\x00")
                assert resp.startswith(b"401\x00")
                # 4c. Unknown command (e.g. getdnsnetcontext / OEM extension) -> closed, NEVER real netd!
                resp = query_as_uid(10150, b"getdnsnetcontext 100 10150\x00")
                assert resp == b""
                # 4d. gethostbyaddr on external/FakeDNS IP -> 401, NEVER real netd PTR leak!
                resp = query_as_uid(10150, b"gethostbyaddr 198.18.0.42 4 2 100\x00")
                assert resp.startswith(b"401\x00")
                # 4e. Single-label hostname when bypass_lan=0 -> resolved via Xray, NEVER real netd search-domain leak!
                resp = query_as_uid(10150, b"getaddrinfo intranetbox ^ 0 2 1 6 100\x00")
                assert resp.startswith(b"222\x00")
                # 4f. Truncated / non-NUL frame -> closed, NEVER real netd!
                resp = query_as_uid(10150, b"getaddrinfo no-nul.example ^ 0 2 1 6 100")
                assert resp == b""
                # 4g. Pipelined second command smuggled after allowed 127.0.0.1 / localhost command -> closed, 0 netd leaks!
                resp = query_as_uid(
                    10150,
                    b"getaddrinfo 127.0.0.1 ^ 0 2 1 6 0\x00getaddrinfo pipelined-leak.attacker.com ^ 0 2 1 6 0\x00",
                )
                assert resp == b"", f"pipelined command must be rejected, got {resp!r}"
                # 4h. localhost & *.localhost must be answered locally (127.0.0.1) without touching real netd!
                resp = query_as_uid(10150, b"getaddrinfo sub.localhost 80 0 2 1 6 100\x00")
                assert resp.startswith(b"222\x00") and socket.inet_aton("127.0.0.1") in resp
                # 4i. gethostbyaddr on 127.0.0.2 (misses /etc/hosts in Android) must fail closed (401), 0 netd leaks!
                resp = query_as_uid(10150, b"gethostbyaddr 127.0.0.2 4 2 100\x00")
                assert resp.startswith(b"401\x00")
                # 4j. resnsend with embedded NUL in DNS label (\x01\x00...), embedded dot in label, qdcount=2, or IP literal QNAME -> -EINVAL / Xray, NEVER real netd!
                bad_nul_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01\x00\x08attacker\x03com\x00\x00\x01\x00\x01"
                resp = query_as_uid(10150, b"resnsend 100 0 " + base64.b64encode(bad_nul_q) + b"\x00")
                assert struct.unpack("!i", resp[:4])[0] < 0
                bad_dot_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0eattacker.local\x00\x00\x01\x00\x01"
                resp = query_as_uid(10150, b"resnsend 100 0 " + base64.b64encode(bad_dot_q) + b"\x00")
                assert struct.unpack("!i", resp[:4])[0] < 0
                two_q = (
                    b"\x12\x34\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00"
                    b"\x09localhost\x00\x00\x01\x00\x01"
                    b"\x08attacker\x03com\x00\x00\x01\x00\x01"
                )
                resp = query_as_uid(10150, b"resnsend 100 0 " + base64.b64encode(two_q) + b"\x00")
                assert struct.unpack("!i", resp[:4])[0] < 0
                ip_lit_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x011\x012\x013\x014\x00\x00\x01\x00\x01"
                resp = query_as_uid(10150, b"resnsend 100 0 " + base64.b64encode(ip_lit_q) + b"\x00")
                assert len(netd_leaks) == 0, f"IP literal QNAME leaked to real netd: {netd_leaks}"

                # 5. resnsend with HTTPS (65), SVCB (64), PTR (12), and ANY (255) must synthesize instant NOERROR NODATA
                #    without hitting Xray upstream or real netd!
                xray_before = len(xray_queries)
                for qtype in (65, 64, 12, 255):
                    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00" + struct.pack("!HH", qtype, 1)
                    b64 = base64.b64encode(q)
                    resp = query_as_uid(10150, b"resnsend 100 0 " + b64 + b"\x00")
                    rcode, ans_len = struct.unpack("!II", resp[:8])
                    ans = resp[8:8 + ans_len]
                    ancount = struct.unpack("!H", ans[6:8])[0]
                    assert rcode == 0 and ancount == 0 and ans[:2] == b"\x12\x34", f"bad NODATA for {qtype}: rcode={rcode} ancount={ancount}"
                assert len(xray_queries) == xray_before, "HTTPS/SVCB/PTR/ANY query must not be forwarded upstream under FakeDNS"

                # Verify ZERO leaks reached mock real netd from any proxied UID!
                assert len(netd_leaks) == 0, f"Unexpected leaks to real netd: {netd_leaks}"

                # 6. Verify explicit Direct/Bypass app UID (10250) DOES splice to real netd as intended!
                query_as_uid(10250, b"getaddrinfo direct-allowed.example ^ 0 2 1 6 100\x00")
                assert len(netd_leaks) == 1 and netd_leaks[0][0] == 10250, f"Bypass UID did not reach real netd as peer: {netd_leaks}"

                print("ALL_DNSPROXYD_CHECKS_PASSED")
            finally:
                stop_flag = True
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=3)
        """.trimIndent()
    }
}
