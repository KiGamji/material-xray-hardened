package com.material.xray.core.xray

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

private val GENERAL_TRAFFIC_INBOUND_PROTOCOLS = setOf("tun", "socks", "http", "mixed")
private val TRANSPARENT_INBOUND_PROTOCOLS = setOf("dokodemo-door", "tunnel")
private val NON_TUNNEL_INBOUND_TAGS = setOf(
    "api",
    XRAY_DNS_PROXY_INBOUND_TAG,
    XRAY_LATENCY_PROBE_INBOUND_TAG,
    XRAY_APP_HTTP_INBOUND_TAG,
)
private const val DEFAULT_TPROXY_INBOUND_TAG = "tproxy-in-default"

/**
 * Collects tunnel/proxy inbound tags from [originalInbounds] (plus canonical TUN/TPROXY tags) that
 * are no longer present in [effectiveInbounds], excluding DNS-only and control-API listeners.
 */
internal fun replacedTrafficInboundTags(
    originalInbounds: JsonArray?,
    effectiveInbounds: List<XrayInbound>,
): Set<String> {
    val effectiveTags = effectiveInbounds.mapTo(mutableSetOf()) { it.tag }
    val declaredTrafficTags = originalInbounds
        .orEmpty()
        .mapNotNull { it as? JsonObject }
        .filter(::isGeneralTrafficInbound)
        .mapNotNull { (it["tag"] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
    return (declaredTrafficTags + listOf(TUN_INBOUND_TAG, DEFAULT_TPROXY_INBOUND_TAG))
        .filterNot { it in effectiveTags }
        .toSet()
}

private fun isGeneralTrafficInbound(inbound: JsonObject): Boolean {
    val tag = (inbound["tag"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
    if (tag.isEmpty() || tag in NON_TUNNEL_INBOUND_TAGS) return false
    if (tag.contains("dns", ignoreCase = true)) return false
    val protocol = (inbound["protocol"] as? JsonPrimitive)?.contentOrNull?.trim()?.lowercase() ?: return false
    if (protocol in GENERAL_TRAFFIC_INBOUND_PROTOCOLS) return true
    if (protocol !in TRANSPARENT_INBOUND_PROTOCOLS) return false
    val port = (inbound["port"] as? JsonPrimitive)?.contentOrNull?.toIntOrNull()
    if (port == 53) return false
    val sockopt = ((inbound["streamSettings"] as? JsonObject)?.get("sockopt") as? JsonObject)
    val followRedirect = ((inbound["settings"] as? JsonObject)?.get("followRedirect") as? JsonPrimitive)
        ?.contentOrNull
        ?.equals("true", ignoreCase = true) == true
    return sockopt?.get("tproxy") != null || followRedirect
}

/** Rewrites any [replacedTags] in this rule's `inboundTag` field onto [dataInboundTags]. */
internal fun JsonObject.withRewrittenInboundTags(
    replacedTags: Set<String>,
    dataInboundTags: List<String>,
): JsonObject {
    if (replacedTags.isEmpty() || dataInboundTags.isEmpty()) return this
    val current = this["inboundTag"] ?: return this
    val updatedTags: List<String> = when (current) {
        is JsonPrimitive -> {
            val tag = current.contentOrNull ?: return this
            if (tag !in replacedTags) return this
            dataInboundTags.distinct()
        }

        is JsonArray -> {
            val rawTags = current.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            if (rawTags.size != current.size || rawTags.none { it in replacedTags }) return this
            rawTags.flatMap { tag -> if (tag in replacedTags) dataInboundTags else listOf(tag) }.distinct()
        }

        else -> return this
    }
    return JsonObject(this + ("inboundTag" to JsonArray(updatedTags.map(::JsonPrimitive))))
}

internal fun rewriteRoutingInboundTags(
    routing: JsonObject,
    replacedTags: Set<String>,
    dataInboundTags: List<String>,
): JsonObject {
    if (replacedTags.isEmpty() || dataInboundTags.isEmpty()) return routing
    val rules = routing["rules"] as? JsonArray ?: return routing
    var changed = false
    val rewritten = rules.map { element ->
        val rule = element as? JsonObject ?: return@map element
        val updated = rule.withRewrittenInboundTags(replacedTags, dataInboundTags)
        if (updated !== rule) changed = true
        updated
    }
    return if (changed) JsonObject(routing + ("rules" to JsonArray(rewritten))) else routing
}

internal fun ensureDnsProxyRoutingRule(
    routing: JsonObject?,
    effectiveInbounds: List<XrayInbound>,
    outbounds: JsonArray?,
): JsonObject? {
    if (effectiveInbounds.none { it is XrayInbound.DnsProxy }) return routing
    val dnsOutboundTag = outbounds
        .orEmpty()
        .mapNotNull { it as? JsonObject }
        .firstOrNull { (it["protocol"] as? JsonPrimitive)?.contentOrNull?.equals("dns", ignoreCase = true) == true }
        ?.let { (it["tag"] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
        ?: return routing
    val existingRules = (routing?.get("rules") as? JsonArray).orEmpty()
    val hasDnsProxyRule = existingRules.any { element ->
        val rule = element as? JsonObject ?: return@any false
        when (val inboundTag = rule["inboundTag"]) {
            is JsonPrimitive -> inboundTag.contentOrNull == XRAY_DNS_PROXY_INBOUND_TAG
            is JsonArray -> inboundTag.any { (it as? JsonPrimitive)?.contentOrNull == XRAY_DNS_PROXY_INBOUND_TAG }
            else -> false
        }
    }
    if (hasDnsProxyRule) return routing
    val dnsProxyRule = JsonObject(
        mapOf(
            "type" to JsonPrimitive("field"),
            "inboundTag" to JsonArray(listOf(JsonPrimitive(XRAY_DNS_PROXY_INBOUND_TAG))),
            "outboundTag" to JsonPrimitive(dnsOutboundTag),
        ),
    )
    val baseRouting = routing ?: JsonObject(emptyMap())
    return JsonObject(baseRouting + ("rules" to JsonArray(listOf(dnsProxyRule) + existingRules)))
}
