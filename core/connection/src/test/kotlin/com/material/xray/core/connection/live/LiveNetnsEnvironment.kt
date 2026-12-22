package com.material.xray.core.connection.live

import com.material.xray.core.root.RootShell
import com.material.xray.core.root.shellQuote
import java.io.Closeable
import java.io.File
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
internal data class CapturedPacket(
    val family: Int,
    val proto: Int,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int = 0,
    val dstPort: Int = 0,
    val tag: String = "",
)

/**
 * Isolated two-namespace Linux kernel testbed (`device` <-> `isp` over `veth`) backed by either
 * native Linux root or WSL2 root on Windows through a single persistent [RootShell].
 *
 * `device` reproduces Android `netd`'s policy-routing layout (`table 1000` at priorities `13000`,
 * `14000`, `22000`), while `isp` runs a raw `AF_PACKET` sniffer + TCP/UDP sinks on `veth_isp` so
 * tests can assert with packet-level ground truth whether a single byte leaked outside the tunnel.
 */
internal class LiveNetnsEnvironment private constructor(
    private val id: String,
    private val shell: RootShell,
) : Closeable {
    val devNs: String = "mxdev_$id"
    val ispNs: String = "mxisp_$id"
    private val ispLogPath = "/tmp/mxray_${id}_isp.jsonl"
    private val tunLogPath = "/tmp/mxray_${id}_tun.jsonl"
    private val tproxyLogPath = "/tmp/mxray_${id}_tproxy.jsonl"
    private val helperScriptPath = "/tmp/mxray_${id}_helper.py"
    private val pidsPath = "/tmp/mxray_${id}_pids"
    private val readyPath = "/tmp/mxray_${id}_ready"
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun executeInDevice(command: String): RootShell.Result = executeOnHost(
        "ip netns exec $devNs sh -c ${shellQuote("PATH=$SBIN_PATH; export PATH; $command")}",
    )

    private suspend fun executeOnHost(command: String): RootShell.Result = shell.execute(
        command = "PATH=$SBIN_PATH; export PATH; $command",
        namespace = RootShell.NetworkNamespace.CURRENT,
    )

    suspend fun startMockTunDaemon(
        tunName: String,
        uid: Int = ROOT_CORE_UID,
        gid: Int = APP_UID,
    ): Int {
        val result = executeInDevice(
            "python3 ${shellQuote(helperScriptPath)} tun " +
                "${shellQuote(tunName)} $uid $gid ${shellQuote(tunLogPath)}",
        )
        check(result.isSuccess) { "Failed to start mock TUN daemon: ${result.error} ${result.output}" }
        val pid = result.output.trim().lineSequence().last().toInt()
        executeOnHost("echo $pid >> ${shellQuote(pidsPath)}")
        return pid
    }

    suspend fun startMockTproxyDaemon(
        port: Int,
        ipv6: Boolean = false,
        uid: Int = ROOT_CORE_UID,
        gid: Int = APP_UID,
    ): Int {
        val familyFlag = if (ipv6) "dual" else "v4"
        val result = executeInDevice(
            "python3 ${shellQuote(helperScriptPath)} tproxy " +
                "$port $familyFlag $uid $gid ${shellQuote(tproxyLogPath)}",
        )
        check(result.isSuccess) { "Failed to start mock TPROXY daemon: ${result.error} ${result.output}" }
        val pid = result.output.trim().lineSequence().last().toInt()
        executeOnHost("echo $pid >> ${shellQuote(pidsPath)}")
        return pid
    }

    suspend fun killDaemon(pid: Int, signal: Int = 9) {
        executeOnHost("kill -$signal $pid 2>/dev/null || true; sleep 0.03")
    }

    /** Sends a real packet from [uid]:[gid] inside `device` and returns the socket outcome (`ok` or errno name). */
    suspend fun sendPacket(
        uid: Int,
        gid: Int = uid,
        protocol: String,
        dstIp: String,
        dstPort: Int,
        tag: String,
        bindSrcIp: String? = null,
        fwmark: Int? = null,
    ): String {
        val bindArg = bindSrcIp ?: "-"
        val markArg = fwmark?.toString() ?: "-"
        val result = executeInDevice(
            "python3 ${shellQuote(helperScriptPath)} send " +
                "$uid $gid ${shellQuote(protocol)} ${shellQuote(dstIp)} $dstPort " +
                "${shellQuote(tag)} ${shellQuote(bindArg)} ${shellQuote(markArg)}",
        )
        check(result.isSuccess) { "Packet sender crashed: ${result.error} ${result.output}" }
        return result.output.trim()
    }

    suspend fun clearCapturedPackets() {
        executeOnHost(": > ${shellQuote(ispLogPath)}; : > ${shellQuote(tunLogPath)}; : > ${shellQuote(tproxyLogPath)}")
    }

    suspend fun ispPackets(): List<CapturedPacket> {
        val raw = executeOnHost("sleep 0.03; cat ${shellQuote(ispLogPath)} 2>/dev/null || true").output
        return parsePackets(raw)
    }

    suspend fun tunPackets(): List<CapturedPacket> {
        val raw = executeOnHost("sleep 0.02; cat ${shellQuote(tunLogPath)} 2>/dev/null || true").output
        return parsePackets(raw)
    }

    suspend fun tproxyPackets(): List<CapturedPacket> {
        val raw = executeOnHost("sleep 0.02; cat ${shellQuote(tproxyLogPath)} 2>/dev/null || true").output
        return parsePackets(raw)
    }

    private fun parsePackets(raw: String): List<CapturedPacket> = raw.lineSequence()
        .map(String::trim)
        .filter(String::isNotEmpty)
        .mapNotNull { line -> runCatching { json.decodeFromString<CapturedPacket>(line) }.getOrNull() }
        .toList()

    override fun close() {
        ignoreFailure {
            kotlinx.coroutines.runBlocking {
                executeOnHost(cleanupScript(id, devNs, ispNs, ispLogPath, tunLogPath, tproxyLogPath, helperScriptPath, pidsPath, readyPath))
            }
        }
        ignoreFailure { shell.close() }
    }

    companion object {
        const val APP_UID = 10199
        const val ROOT_CORE_UID = 9990
        const val NORMAL_APP_UID = 10150
        const val BYPASS_APP_UID = 10250
        const val WORK_PROFILE_APP_UID = 1_010_150
        const val PRIVATE_SPACE_APP_UID = 9_510_150
        const val SDK_SANDBOX_UID = 20150

        const val WLAN_IPV4 = "192.168.100.2"
        const val ISP_GW_IPV4 = "192.168.100.1"
        const val WLAN_IPV6 = "2001:db8:100::2"
        const val ISP_GW_IPV6 = "2001:db8:100::1"
        const val PUBLIC_DNS_IPV4 = "198.51.100.53"
        const val PUBLIC_WEB_IPV4 = "203.0.113.80"
        const val PUBLIC_DNS_IPV6 = "2001:4860:4860::8888"

        private const val SBIN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        private val counter = AtomicInteger()

        fun isAvailable(): Boolean {
            if (!java.lang.Boolean.getBoolean("mxray.liveKernel")) return false
            return runCatching {
                val checkScript = "PATH=$SBIN_PATH; export PATH; id -u && ip -V >/dev/null && iptables --version >/dev/null && python3 --version >/dev/null"
                val proc = ProcessBuilder(rootShellCommand(checkScript)).redirectErrorStream(true).start()
                val finished = proc.waitFor(5, TimeUnit.SECONDS)
                val out = proc.inputStream.bufferedReader().readText()
                finished && proc.exitValue() == 0 && out.lineSequence().firstOrNull()?.trim() == "0"
            }.getOrDefault(false)
        }

        suspend fun create(): LiveNetnsEnvironment {
            val id = "${UUID.randomUUID().toString().replace("-", "").take(8)}_${counter.incrementAndGet()}"
            val shell = RootShell(
                appProcessId = 1,
                startProcess = { ProcessBuilder(interactiveRootCommand("sh")).redirectErrorStream(false).start() },
            )
            check(shell.open(RootShell.NetworkNamespace.CURRENT)) { "Could not open live root shell" }
            val env = LiveNetnsEnvironment(id, shell)
            try {
                val helperB64 = Base64.getEncoder().encodeToString(PYTHON_HELPER.toByteArray(Charsets.UTF_8))
                val setup = """
                    set -e
                    printf '%s' '$helperB64' | base64 -d > ${shellQuote(env.helperScriptPath)}
                    : > ${shellQuote(env.ispLogPath)}
                    : > ${shellQuote(env.tunLogPath)}
                    : > ${shellQuote(env.tproxyLogPath)}

                    ip netns add ${env.devNs}
                    ip netns add ${env.ispNs}
                    ip link add wlan0 netns ${env.devNs} type veth peer name veth_isp netns ${env.ispNs}

                    ip -n ${env.ispNs} link set lo up
                    ip -n ${env.ispNs} addr add $ISP_GW_IPV4/24 dev veth_isp
                    ip -n ${env.ispNs} -6 addr add $ISP_GW_IPV6/64 dev veth_isp nodad
                    ip -n ${env.ispNs} addr add $PUBLIC_DNS_IPV4/32 dev lo
                    ip -n ${env.ispNs} addr add $PUBLIC_WEB_IPV4/32 dev lo
                    ip -n ${env.ispNs} -6 addr add $PUBLIC_DNS_IPV6/128 dev lo nodad
                    ip -n ${env.ispNs} link set veth_isp up
                    ip netns exec ${env.ispNs} sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

                    ip -n ${env.devNs} link set lo up
                    ip -n ${env.devNs} addr add $WLAN_IPV4/24 dev wlan0
                    ip -n ${env.devNs} -6 addr add $WLAN_IPV6/64 dev wlan0 nodad
                    ip -n ${env.devNs} link set wlan0 up
                    ip netns exec ${env.devNs} sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0

                    ip -n ${env.devNs} route replace 192.168.100.0/24 dev wlan0 table 1000
                    ip -n ${env.devNs} route replace default via $ISP_GW_IPV4 dev wlan0 table 1000
                    ip -n ${env.devNs} -6 route replace 2001:db8:100::/64 dev wlan0 table 1000
                    ip -n ${env.devNs} -6 route replace default via $ISP_GW_IPV6 dev wlan0 table 1000
                    ip -n ${env.devNs} rule add prio 13000 fwmark 0x10064/0x1ffff iif lo lookup 1000
                    ip -n ${env.devNs} rule add prio 14000 iif lo oif wlan0 lookup 1000
                    ip -n ${env.devNs} rule add prio 22000 fwmark 0x0/0xffff iif lo lookup 1000
                    ip -n ${env.devNs} -6 rule add prio 13000 fwmark 0x10064/0x1ffff iif lo lookup 1000
                    ip -n ${env.devNs} -6 rule add prio 14000 iif lo oif wlan0 lookup 1000
                    ip -n ${env.devNs} -6 rule add prio 22000 fwmark 0x0/0xffff iif lo lookup 1000

                    ip netns exec ${env.ispNs} python3 ${shellQuote(env.helperScriptPath)} isp veth_isp ${shellQuote(env.ispLogPath)} ${shellQuote(env.readyPath)} >/dev/null 2>&1 &
                    echo ${'$'}! >> ${shellQuote(env.pidsPath)}
                    i=0
                    while [ ! -f ${shellQuote(env.readyPath)} ] && [ ${'$'}i -lt 100 ]; do
                        sleep 0.02
                        i=${'$'}((i + 1))
                    done
                    [ -f ${shellQuote(env.readyPath)} ]
                    sleep 0.05
                    : > ${shellQuote(env.ispLogPath)}
                """.trimIndent()
                val result = env.executeOnHost(setup)
                check(result.isSuccess) { "Failed to setup live netns: ${result.error} ${result.output}" }
                return env
            } catch (error: Throwable) {
                env.close()
                throw error
            }
        }

        private fun cleanupScript(
            id: String,
            devNs: String,
            ispNs: String,
            ispLogPath: String,
            tunLogPath: String,
            tproxyLogPath: String,
            helperScriptPath: String,
            pidsPath: String,
            readyPath: String,
        ): String = """
            if [ -f ${shellQuote(pidsPath)} ]; then
                kill -9 ${'$'}(cat ${shellQuote(pidsPath)} 2>/dev/null) 2>/dev/null || true
            fi
            ip netns pids $devNs 2>/dev/null | xargs -r kill -9 2>/dev/null || true
            ip netns pids $ispNs 2>/dev/null | xargs -r kill -9 2>/dev/null || true
            ip netns del $devNs 2>/dev/null || true
            ip netns del $ispNs 2>/dev/null || true
            rm -f ${shellQuote(ispLogPath)} ${shellQuote(tunLogPath)} ${shellQuote(tproxyLogPath)} ${shellQuote(helperScriptPath)} ${shellQuote(pidsPath)} ${shellQuote(readyPath)} "/tmp/mxray_$id"* 2>/dev/null || true
        """.trimIndent()

        private inline fun ignoreFailure(block: () -> Unit) {
            try {
                block()
            } catch (_: Exception) {
                // Best-effort teardown.
            }
        }

        private fun isWindows(): Boolean = System.getProperty("os.name").orEmpty().lowercase().contains("win")

        private fun rootShellCommand(script: String): List<String> {
            val encoded = Base64.getEncoder().encodeToString(script.toByteArray(Charsets.UTF_8))
            return interactiveRootCommand("sh", "-c", "printf '%s' '$encoded' | base64 -d | sh")
        }

        private fun interactiveRootCommand(vararg command: String): List<String> = if (isWindows()) {
            listOf("wsl", "-d", "Debian", "-u", "root", "--") + command
        } else if (File("/usr/bin/sudo").canExecute() && System.getProperty("user.name") != "root") {
            listOf("sudo", "-n", "--") + command
        } else {
            command.toList()
        }

        private val PYTHON_HELPER = """
import errno, fcntl, json, os, select, socket, struct, sys

SO_MARK = 36
IP_TRANSPARENT = 19
IPV6_TRANSPARENT = 75
TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

def extract_tag(payload):
    idx = payload.find(b"MXTAG:")
    if idx < 0:
        return ""
    raw = payload[idx + 6:idx + 70]
    end = raw.find(b"\n")
    if end >= 0:
        raw = raw[:end]
    return raw.decode("utf-8", errors="ignore").strip()

def parse_l3_packet(pkt):
    if len(pkt) < 20:
        return None
    ver = pkt[0] >> 4
    if ver == 4:
        ihl = (pkt[0] & 0x0f) * 4
        if len(pkt) < ihl:
            return None
        proto = pkt[9]
        src_ip = socket.inet_ntop(socket.AF_INET, pkt[12:16])
        dst_ip = socket.inet_ntop(socket.AF_INET, pkt[16:20])
        if proto == 2 or dst_ip.startswith("224.0.0."):
            return None
        l4 = pkt[ihl:]
        family = 4
    elif ver == 6 and len(pkt) >= 40:
        proto = pkt[6]
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[24:40])
        if dst_ip.startswith("ff02:") or src_ip == "::":
            return None
        l4 = pkt[40:]
        family = 6
        if proto == 58 and len(l4) >= 1 and l4[0] in (130, 131, 132, 133, 134, 135, 136, 137, 143):
            return None
    else:
        return None
    sport, dport = 0, 0
    if proto in (6, 17) and len(l4) >= 4:
        sport, dport = struct.unpack("!HH", l4[:4])
    return {
        "family": family,
        "proto": proto,
        "srcIp": src_ip,
        "dstIp": dst_ip,
        "srcPort": sport,
        "dstPort": dport,
        "tag": extract_tag(l4),
    }

def run_isp(iface, log_path, ready_path):
    raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    raw_sock.bind((iface, 0))
    sinks = []
    for fam, bind_addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        for port in (53, 853, 443):
            u = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            u.bind((bind_addr, port))
            sinks.append((u, "udp"))
            t = socket.socket(fam, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if fam == socket.AF_INET6:
                t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            t.bind((bind_addr, port))
            t.listen(32)
            sinks.append((t, "tcp"))

    log_file = open(log_path, "a", buffering=1)
    with open(ready_path, "w") as rf:
        rf.write("ok\n")

    isp_ips = {"192.168.100.1", "2001:db8:100::1"}
    while True:
        rlist = [raw_sock] + [s for s, _ in sinks]
        ready, _, _ = select.select(rlist, [], [], 1.0)
        for s in ready:
            if s is raw_sock:
                frame, addr = raw_sock.recvfrom(65535)
                if len(addr) >= 3 and addr[2] == 4:
                    continue
                if len(frame) < 14:
                    continue
                eth_proto = struct.unpack("!H", frame[12:14])[0]
                if eth_proto not in (0x0800, 0x86dd):
                    continue
                parsed = parse_l3_packet(frame[14:])
                if parsed and parsed["srcIp"] not in isp_ips:
                    log_file.write(json.dumps(parsed) + "\n")
            else:
                kind = dict(sinks)[s]
                if kind == "udp":
                    try:
                        s.recvfrom(4096)
                    except OSError:
                        pass
                else:
                    try:
                        conn, _ = s.accept()
                        conn.settimeout(0.2)
                        try:
                            conn.recv(4096)
                            conn.sendall(b"ACK")
                        except OSError:
                            pass
                        conn.close()
                    except OSError:
                        pass

def run_tun(tun_name, uid, gid, log_path):
    tun_fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", tun_name.encode("utf-8"), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(tun_fd, TUNSETIFF, ifr)
    pid = os.fork()
    if pid > 0:
        os.close(tun_fd)
        print(pid)
        return
    os.setsid()
    devnull = os.open("/dev/null", os.O_RDWR)
    os.dup2(devnull, 0)
    os.dup2(devnull, 1)
    os.dup2(devnull, 2)
    os.close(devnull)
    log_file = open(log_path, "a", buffering=1)
    os.setgroups([3003])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    while True:
        pkt = os.read(tun_fd, 65535)
        parsed = parse_l3_packet(pkt)
        if parsed:
            log_file.write(json.dumps(parsed) + "\n")

def run_tproxy(port, mode, uid, gid, log_path):
    socks = []
    families = [socket.AF_INET, socket.AF_INET6] if mode == "dual" else [socket.AF_INET]
    for fam in families:
        bind_ip = "::" if fam == socket.AF_INET6 else "127.0.0.1"
        opt_level = socket.IPPROTO_IPV6 if fam == socket.AF_INET6 else socket.IPPROTO_IP
        opt_name = IPV6_TRANSPARENT if fam == socket.AF_INET6 else IP_TRANSPARENT
        u = socket.socket(fam, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        u.setsockopt(opt_level, opt_name, 1)
        u.bind((bind_ip, port))
        socks.append((u, "udp", fam))

        t = socket.socket(fam, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        t.setsockopt(opt_level, opt_name, 1)
        t.bind((bind_ip, port))
        t.listen(32)
        socks.append((t, "tcp", fam))

    pid = os.fork()
    if pid > 0:
        for s, _, _ in socks:
            s.close()
        print(pid)
        return
    os.setsid()
    devnull = os.open("/dev/null", os.O_RDWR)
    os.dup2(devnull, 0)
    os.dup2(devnull, 1)
    os.dup2(devnull, 2)
    os.close(devnull)
    log_file = open(log_path, "a", buffering=1)
    os.setgroups([3003])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    while True:
        ready, _, _ = select.select([s for s, _, _ in socks], [], [], 1.0)
        for s in ready:
            kind, fam = [(k, f) for sk, k, f in socks if sk is s][0]
            family_num = 6 if fam == socket.AF_INET6 else 4
            if kind == "udp":
                data, peer = s.recvfrom(4096)
                log_file.write(json.dumps({
                    "family": family_num, "proto": 17, "srcIp": peer[0], "dstIp": "tproxy",
                    "srcPort": peer[1], "dstPort": port, "tag": extract_tag(data),
                }) + "\n")
            else:
                conn, peer = s.accept()
                dst = conn.getsockname()
                conn.settimeout(0.2)
                try:
                    data = conn.recv(4096)
                except OSError:
                    data = b""
                log_file.write(json.dumps({
                    "family": family_num, "proto": 6, "srcIp": peer[0], "dstIp": dst[0],
                    "srcPort": peer[1], "dstPort": dst[1], "tag": extract_tag(data),
                }) + "\n")
                conn.close()

def run_send(uid, gid, proto, dst_ip, dst_port, tag, bind_src, fwmark):
    fam = socket.AF_INET6 if ":" in dst_ip else socket.AF_INET
    stype = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    if fwmark != "-":
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        libc.setfsgid(gid)
        libc.setfsuid(uid)
        s = socket.socket(fam, stype)
        s.setsockopt(socket.SOL_SOCKET, SO_MARK, int(fwmark))
        os.setgroups([3003])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
    else:
        os.setgroups([3003])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        s = socket.socket(fam, stype)
    s.settimeout(0.25)
    try:
        if bind_src != "-":
            s.bind((bind_src, 0))
        payload = ("MXTAG:" + tag + "\n").encode("utf-8")
        if proto == "tcp":
            s.connect((dst_ip, dst_port))
            s.sendall(payload)
        else:
            s.sendto(payload, (dst_ip, dst_port))
        print("ok")
    except socket.timeout:
        print("timeout")
    except OSError as e:
        print(errno.errorcode.get(e.errno, f"errno_{e.errno}"))
    finally:
        s.close()

mode = sys.argv[1]
if mode == "isp":
    run_isp(sys.argv[2], sys.argv[3], sys.argv[4])
elif mode == "tun":
    run_tun(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
elif mode == "tproxy":
    run_tproxy(int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
elif mode == "send":
    run_send(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5], int(sys.argv[6]), sys.argv[7], sys.argv[8], sys.argv[9])
        """.trimIndent()
    }
}
