package com.material.xray.core.xray

import com.material.xray.core.model.FakeDnsSettings
import com.material.xray.core.model.ProfileRoutingOverrideEngine
import com.material.xray.core.model.RoutingRule
import com.material.xray.core.model.ServerConfig
import com.material.xray.core.model.SniffingMode
import com.material.xray.core.model.SubscriptionRouting
import com.material.xray.core.model.XrayLogLevel
import com.material.xray.core.model.XrayOutbound
import com.material.xray.core.model.XrayRuntimeSettings
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

class ConfigGenerator {
    private val json = Json

    fun rawConfigDefaultOutbound(rawJson: String): XrayOutbound? = RawConfigTunInjector(json).rawConfigDefaultOutbound(rawJson)

    fun effectiveDefaultOutbound(
        server: ServerConfig?,
        defaultOutbound: XrayOutbound,
        routingFallbackOutbound: XrayOutbound? = null,
    ): XrayOutbound {
        val rawConfig = server?.rawConfigJson?.takeIf(String::isNotBlank)
        if (rawConfig != null) {
            val overridden = ProfileRoutingOverrideEngine.apply(rawConfig, server.profileRoutingOverrides)
            rawConfigDefaultOutbound(overridden)?.let { return it }
        }
        return routingFallbackOutbound ?: defaultOutbound
    }

    fun generate(
        server: ServerConfig,
        tunName: String = "xray0",
        fwmark: Int = 255,
        dnsServers: String = "https://1.1.1.1/dns-query,https://1.0.0.1/dns-query",
        domesticDnsServers: String = "",
        preferProfileDns: Boolean = false,
        syntheticDnsAddress: String? = null,
        logLevel: XrayLogLevel = XrayLogLevel.default,
        defaultOutbound: XrayOutbound = XrayOutbound.default,
        bypassLan: Boolean = true,
        blockQuic: Boolean = false,
        allowIpv6: Boolean = false,
        routingRules: List<RoutingRule> = emptyList(),
        profileRoutingInsertIndex: Int = routingRules.size,
        routingDomainStrategy: String = SubscriptionRouting.DEFAULT_DOMAIN_STRATEGY,
        routingDomainMatcher: String? = null,
        routingFallbackOutbound: XrayOutbound? = null,
        appProxyRoutes: List<AppProxyRoute> = emptyList(),
        physicalInterface: String? = null,
        xrayApiEndpoint: XrayApiEndpoint = XrayApiEndpoint.UnixSocket(XRAY_API_SOCKET_NAME_PREFIX),
        xrayBufferSizeKiB: Int = XrayRuntimeSettings.DEFAULT_XRAY_BUFFER_SIZE_KIB,
        tunMtu: Int = XrayRuntimeSettings.DEFAULT_TUN_MTU,
        inbounds: List<XrayInbound>? = null,
        otherVpnDns: OtherVpnDns? = null,
        systemDnsServers: List<String> = emptyList(),
        sniffingMode: SniffingMode = SniffingMode.RouteOnly,
        fakeDnsIpv4Pool: String = FakeDnsSettings.DEFAULT_IPV4_POOL,
        fakeDnsIpv6Pool: String = FakeDnsSettings.DEFAULT_IPV6_POOL,
    ): String {
        val effectiveInbounds = inbounds ?: listOf(XrayInbound.Tun(tunName, TUN_INBOUND_TAG, tunMtu))
        val probeInbounds = effectiveInbounds.filter { it.tag == XRAY_LATENCY_PROBE_INBOUND_TAG }
        val dnsProxyInbounds = effectiveInbounds.filterIsInstance<XrayInbound.DnsProxy>()
        val trafficInbounds = effectiveInbounds.filter {
            it.tag != XRAY_LATENCY_PROBE_INBOUND_TAG && it !is XrayInbound.DnsProxy
        }
        val dataInboundTags = trafficInbounds.map { it.tag }
        val dnsProxyInboundTags = dnsProxyInbounds.map { it.tag }
        val hasTunnelInbound = trafficInbounds.any { it is XrayInbound.Tun || it is XrayInbound.Tproxy }
        val effectiveSniffingMode = if (sniffingMode == SniffingMode.FakeDns && !hasTunnelInbound) {
            SniffingMode.Override
        } else {
            sniffingMode
        }
        val fakeDnsEnabled = effectiveSniffingMode == SniffingMode.FakeDns
        val bootstrapDnsHosts = bootstrapDnsHosts(server, appProxyRoutes)
        if (server.rawConfigJson.isNotBlank()) {
            return injectTunIntoRawConfig(
                rawJson = ProfileRoutingOverrideEngine.apply(
                    server.rawConfigJson,
                    server.profileRoutingOverrides,
                ),
                tunName = tunName,
                fwmark = fwmark,
                dnsServers = dnsServers,
                domesticDnsServers = domesticDnsServers,
                preferProfileDns = server.subscriptionUseProfileDns ?: preferProfileDns,
                syntheticDnsAddress = syntheticDnsAddress,
                bootstrapDnsHosts = bootstrapDnsHosts,
                logLevel = logLevel,
                defaultOutbound = defaultOutbound,
                bypassLan = bypassLan,
                blockQuic = blockQuic,
                allowIpv6 = allowIpv6,
                routingRules = routingRules,
                profileRoutingInsertIndex = profileRoutingInsertIndex,
                routingDomainStrategy = routingDomainStrategy,
                routingDomainMatcher = routingDomainMatcher,
                routingFallbackOutbound = routingFallbackOutbound,
                appProxyRoutes = appProxyRoutes,
                physicalInterface = physicalInterface,
                xrayApiEndpoint = xrayApiEndpoint,
                xrayBufferSizeKiB = xrayBufferSizeKiB,
                tunMtu = tunMtu,
                // A raw config has no single `proxy` outbound for the probe to pin.
                inbounds = trafficInbounds + dnsProxyInbounds,
                otherVpnDns = otherVpnDns,
                systemDnsServers = systemDnsServers,
                sniffingMode = sniffingMode,
                fakeDnsIpv4Pool = fakeDnsIpv4Pool,
                fakeDnsIpv6Pool = fakeDnsIpv6Pool,
            )
        }

        val config = buildJsonObject {
            put("log", buildLogConfig(logLevel))
            if (fakeDnsEnabled) {
                put("fakedns", buildFakeDns(fakeDnsIpv4Pool, fakeDnsIpv6Pool, allowIpv6))
            }
            put(
                "dns",
                buildDns(
                    servers = dnsServers,
                    domesticServers = domesticDnsServers,
                    bootstrapHosts = bootstrapDnsHosts,
                    routingRules = routingRules,
                    bypassLan = bypassLan,
                    allowIpv6 = allowIpv6,
                    otherVpnDns = otherVpnDns,
                    systemDnsServers = systemDnsServers,
                    fakeDnsEnabled = fakeDnsEnabled,
                ),
            )
            put(
                "inbounds",
                buildJsonArray {
                    effectiveInbounds.forEach { add(it.toJson(effectiveSniffingMode)) }
                },
            )
            put(
                "outbounds",
                buildJsonArray {
                    buildCoreOutbounds(
                        defaultOutbound = routingFallbackOutbound ?: defaultOutbound,
                        proxyOutbound = buildProxyOutbound(server, fwmark, physicalInterface, tag = "proxy", allowIpv6 = allowIpv6),
                        directOutbound = buildDirectOutbound(fwmark, physicalInterface, allowIpv6),
                        dnsOutbound = buildDnsOutbound(fwmark, physicalInterface, allowIpv6),
                        blockOutbound = buildBlockOutbound(),
                        appProxyOutbounds = appProxyRoutes.filter { it.outboundTag != "proxy" }.map { route ->
                            buildProxyOutbound(route.server, fwmark, physicalInterface, tag = route.outboundTag, allowIpv6 = allowIpv6)
                        },
                    ).forEach { add(it) }
                    otherVpnDns?.let { add(buildOtherVpnOutbound(it, allowIpv6)) }
                },
            )
            put("api", buildStatsApi(xrayApiEndpoint))
            put("stats", buildStatsConfig())
            put("policy", buildStatsPolicy(xrayBufferSizeKiB))
            put(
                "routing",
                buildRouting(
                    routingRules = routingRules,
                    appProxyRoutes = appProxyRoutes,
                    bypassLan = bypassLan,
                    blockQuic = blockQuic,
                    dnsServers = dnsServers,
                    domesticDnsServers = domesticDnsServers,
                    syntheticDnsAddress = syntheticDnsAddress,
                    domainStrategy = routingDomainStrategy,
                    domainMatcher = routingDomainMatcher,
                    fallbackOutbound = routingFallbackOutbound ?: defaultOutbound,
                    allowIpv6 = allowIpv6,
                    dataInboundTags = dataInboundTags,
                    otherVpnDns = otherVpnDns,
                    systemDnsServers = systemDnsServers,
                    fakeDnsEnabled = fakeDnsEnabled,
                    fakeDnsIpv4Pool = fakeDnsIpv4Pool,
                    fakeDnsIpv6Pool = fakeDnsIpv6Pool,
                    dnsProxyInboundTags = dnsProxyInboundTags,
                ).withLatencyProbeRoute(probeInbounds.map { it.tag }),
            )
        }
        return json.encodeToString(JsonObject.serializer(), config)
    }

    fun injectTunIntoRawConfig(
        rawJson: String,
        tunName: String = "xray0",
        fwmark: Int = 255,
        dnsServers: String = "https://1.1.1.1/dns-query,https://1.0.0.1/dns-query",
        domesticDnsServers: String = "",
        preferProfileDns: Boolean = false,
        syntheticDnsAddress: String? = null,
        bootstrapDnsHosts: Map<String, List<String>> = emptyMap(),
        logLevel: XrayLogLevel = XrayLogLevel.default,
        defaultOutbound: XrayOutbound = XrayOutbound.default,
        bypassLan: Boolean = true,
        blockQuic: Boolean = false,
        allowIpv6: Boolean = false,
        routingRules: List<RoutingRule> = emptyList(),
        profileRoutingInsertIndex: Int = routingRules.size,
        routingDomainStrategy: String = SubscriptionRouting.DEFAULT_DOMAIN_STRATEGY,
        routingDomainMatcher: String? = null,
        routingFallbackOutbound: XrayOutbound? = null,
        appProxyRoutes: List<AppProxyRoute> = emptyList(),
        physicalInterface: String? = null,
        xrayApiEndpoint: XrayApiEndpoint = XrayApiEndpoint.UnixSocket(XRAY_API_SOCKET_NAME_PREFIX),
        xrayBufferSizeKiB: Int = XrayRuntimeSettings.DEFAULT_XRAY_BUFFER_SIZE_KIB,
        tunMtu: Int = XrayRuntimeSettings.DEFAULT_TUN_MTU,
        inbounds: List<XrayInbound>? = null,
        otherVpnDns: OtherVpnDns? = null,
        systemDnsServers: List<String> = emptyList(),
        sniffingMode: SniffingMode = SniffingMode.RouteOnly,
        fakeDnsIpv4Pool: String = FakeDnsSettings.DEFAULT_IPV4_POOL,
        fakeDnsIpv6Pool: String = FakeDnsSettings.DEFAULT_IPV6_POOL,
    ): String = RawConfigTunInjector(json).inject(
        rawJson = rawJson,
        tunName = tunName,
        fwmark = fwmark,
        dnsServers = dnsServers,
        domesticDnsServers = domesticDnsServers,
        preferProfileDns = preferProfileDns,
        syntheticDnsAddress = syntheticDnsAddress,
        bootstrapDnsHosts = bootstrapDnsHosts,
        logLevel = logLevel,
        defaultOutbound = routingFallbackOutbound ?: defaultOutbound,
        bypassLan = bypassLan,
        blockQuic = blockQuic,
        allowIpv6 = allowIpv6,
        routingRules = routingRules,
        profileRoutingInsertIndex = profileRoutingInsertIndex,
        routingDomainStrategy = routingDomainStrategy,
        routingDomainMatcher = routingDomainMatcher,
        appProxyRoutes = appProxyRoutes,
        physicalInterface = physicalInterface,
        xrayApiEndpoint = xrayApiEndpoint,
        xrayBufferSizeKiB = xrayBufferSizeKiB,
        tunMtu = tunMtu,
        inbounds = inbounds,
        otherVpnDns = otherVpnDns,
        systemDnsServers = systemDnsServers,
        sniffingMode = sniffingMode,
        fakeDnsIpv4Pool = fakeDnsIpv4Pool,
        fakeDnsIpv6Pool = fakeDnsIpv6Pool,
    )

    /**
     * Rewrites the keys the app owns per connect into a hand-edited config, leaving every other key
     * exactly as the user wrote it.
     *
     * A hand-edited config is captured from one connect but replayed on all later ones, and the
     * runtime identity is not stable between them: the control API endpoint is a fresh abstract
     * socket name or loopback port every time, and the TUN name is whatever was free. Replaying the
     * captured values would point the stats and routing clients at an endpoint nothing is listening
     * on, and would leave the port the core actually opens outside the loopback firewall rule that
     * was installed for the fresh one.
     *
     * Returns null when [configJson] is not a JSON object, so the caller can fall back rather than
     * hand the core a document it cannot patch.
     */
    fun applyRuntimeIdentity(
        configJson: String,
        tunName: String,
        xrayApiEndpoint: XrayApiEndpoint = XrayApiEndpoint.UnixSocket(XRAY_API_SOCKET_NAME_PREFIX),
        tunMtu: Int = XrayRuntimeSettings.DEFAULT_TUN_MTU,
        inbounds: List<XrayInbound>? = null,
        outboundMark: Int? = null,
        outboundInterface: String? = null,
        clearOutboundInterfaces: Boolean = false,
        sniffingMode: SniffingMode = SniffingMode.RouteOnly,
    ): String? {
        val original = runCatching { json.parseToJsonElement(configJson) as? JsonObject }.getOrNull() ?: return null
        val effectiveInbounds = inbounds ?: listOf(XrayInbound.Tun(tunName, TUN_INBOUND_TAG, tunMtu))
        val replacedInboundTags = replacedTrafficInboundTags(
            original["inbounds"] as? JsonArray,
            effectiveInbounds,
        )
        val dataInboundTags = effectiveInbounds
            .filter { it.tag != XRAY_LATENCY_PROBE_INBOUND_TAG && it !is XrayInbound.DnsProxy }
            .map { it.tag }
        val effectiveSniffingMode = when {
            original["fakedns"] != null -> SniffingMode.FakeDns
            sniffingMode == SniffingMode.FakeDns -> SniffingMode.Override
            else -> sniffingMode
        }

        val patched = original.toMutableMap()
        patched["inbounds"] = buildJsonArray { effectiveInbounds.forEach { add(it.toJson(effectiveSniffingMode)) } }
        val rewrittenRouting = (original["routing"] as? JsonObject)?.let { routing ->
            rewriteRoutingInboundTags(routing, replacedInboundTags, dataInboundTags)
        }
        val migratedOutbounds = (original["outbounds"] as? JsonArray)?.let(::migrateLegacyOutbounds)
        ensureDnsProxyRoutingRule(
            routing = rewrittenRouting,
            effectiveInbounds = effectiveInbounds,
            outbounds = migratedOutbounds,
        )?.let { patched["routing"] = it }
        migratedOutbounds?.let { migrated ->
            patched["outbounds"] = if (outboundMark != null || !outboundInterface.isNullOrBlank() || clearOutboundInterfaces) {
                patchSockoptRouting(
                    outbounds = migrated,
                    mark = outboundMark,
                    outboundInterface = outboundInterface?.takeIf(String::isNotBlank),
                    clearInterfaces = clearOutboundInterfaces,
                )
            } else {
                migrated
            }
        }
        patched["api"] = buildStatsApi(
            endpoint = xrayApiEndpoint,
            enableObservatory = original["observatory"] is JsonObject || original["burstObservatory"] is JsonObject,
        )
        return json.encodeToString(JsonObject.serializer(), JsonObject(patched))
    }

    // A mark is set on every dialing outbound so none of them can loop back into the tunnel, while
    // mark == 0 strips root-only sockopt keys when an edited config is replayed under VpnService.
    private fun patchSockoptRouting(
        outbounds: JsonArray,
        mark: Int?,
        outboundInterface: String?,
        clearInterfaces: Boolean,
    ): JsonArray = buildJsonArray {
        outbounds.forEach { outbound ->
            add((outbound as? JsonObject)?.let { patchOutboundSockopt(it, mark, outboundInterface, clearInterfaces) } ?: outbound)
        }
    }

    private fun patchOutboundSockopt(
        outboundObject: JsonObject,
        mark: Int?,
        outboundInterface: String?,
        clearInterfaces: Boolean,
    ): JsonObject {
        val tag = (outboundObject["tag"] as? JsonPrimitive)?.contentOrNull
        val protocol = (outboundObject["protocol"] as? JsonPrimitive)?.contentOrNull?.lowercase()
        val nonDialing = protocol == "blackhole" || protocol == "block" || protocol == "loopback"
        val preservesOtherVpnMark = tag == OTHER_VPN_OUTBOUND_TAG && (mark != null && mark > 0)
        val streamSettings = outboundObject["streamSettings"] as? JsonObject
        val sockopt = streamSettings?.get("sockopt") as? JsonObject
        val isChained = sockopt?.get("dialerProxy") != null
        val effectiveInterface = outboundInterface?.takeUnless { isChained || tag == OTHER_VPN_OUTBOUND_TAG }
        val patchedSockopt = sockopt.orEmpty().toMutableMap()
        applyMarkPatch(patchedSockopt, mark, nonDialing, preservesOtherVpnMark)
        applyInterfacePatch(patchedSockopt, effectiveInterface, nonDialing, clearInterfaces || isChained)
        if (patchedSockopt == sockopt.orEmpty()) return outboundObject
        val patchedStream = streamSettings.orEmpty().toMutableMap().apply {
            put("sockopt", JsonObject(patchedSockopt))
        }
        return JsonObject(outboundObject.toMutableMap().apply { put("streamSettings", JsonObject(patchedStream)) })
    }

    private fun applyMarkPatch(
        sockopt: MutableMap<String, kotlinx.serialization.json.JsonElement>,
        mark: Int?,
        nonDialing: Boolean,
        preservesOtherVpnMark: Boolean,
    ) {
        val canSetMark = !nonDialing && !preservesOtherVpnMark
        if (mark == 0) {
            sockopt.remove("mark")
        } else if (mark != null && mark > 0 && canSetMark) {
            sockopt["mark"] = JsonPrimitive(mark)
        }
    }

    private fun applyInterfacePatch(
        sockopt: MutableMap<String, kotlinx.serialization.json.JsonElement>,
        effectiveInterface: String?,
        nonDialing: Boolean,
        removeExisting: Boolean,
    ) {
        if (effectiveInterface != null && !nonDialing) {
            sockopt["interface"] = JsonPrimitive(effectiveInterface)
        } else if (removeExisting) {
            sockopt.remove("interface")
        }
    }

    /**
     * Extracts FakeDNS IPv4 and optional IPv6 CIDR pools declared in a hand-edited override config,
     * or returns null when the override does not enable FakeDNS.
     */
    fun extractOverrideFakeDnsPools(
        configJson: String,
        fallbackIpv4Pool: String = FakeDnsSettings.DEFAULT_IPV4_POOL,
        fallbackIpv6Pool: String = FakeDnsSettings.DEFAULT_IPV6_POOL,
    ): Pair<String, String?>? {
        val root = runCatching { json.parseToJsonElement(configJson) as? JsonObject }.getOrNull() ?: return null
        val fakeDnsElement = root["fakedns"] ?: return null
        val entries = when (fakeDnsElement) {
            is JsonArray -> fakeDnsElement.mapNotNull { it as? JsonObject }
            is JsonObject -> listOf(fakeDnsElement)
            else -> return null
        }
        val pools = entries.mapNotNull { (it["ipPool"] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
        val ipv4 = pools.firstOrNull { ':' !in it }?.let(FakeDnsSettings::normalizeIpv4Pool)
            ?: FakeDnsSettings.normalizeIpv4Pool(fallbackIpv4Pool)
        val ipv6 = pools.firstOrNull { ':' in it }?.let(FakeDnsSettings::normalizeIpv6Pool)
            ?: fallbackIpv6Pool.takeIf { entries.isEmpty() }?.let(FakeDnsSettings::normalizeIpv6Pool)
        return ipv4 to ipv6
    }

    /** Whether a raw profile's own DNS replaces the generated one, which leaves another VPN's zone out. */
    fun usesProfileDns(server: ServerConfig, preferProfileDns: Boolean): Boolean = (server.subscriptionUseProfileDns ?: preferProfileDns) &&
        server.rawConfigJson.isNotBlank() &&
        runCatching { json.parseToJsonElement(server.rawConfigJson).jsonObject["dns"] is JsonObject }.getOrDefault(false)

    private fun bootstrapDnsHosts(
        server: ServerConfig,
        appProxyRoutes: List<AppProxyRoute>,
    ): Map<String, List<String>> = (listOf(server) + appProxyRoutes.map { it.server })
        .flatMap { it.bootstrapDnsHosts.entries }
        .groupBy({ it.key }, { it.value })
        .mapValues { (_, addressLists) -> addressLists.flatten().distinct() }
}
