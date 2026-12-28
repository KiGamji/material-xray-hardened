package com.material.xray.core.model

import kotlinx.serialization.Serializable

@Serializable
data class SubscriptionRouting(
    val rules: List<RoutingRule>,
    val domainStrategy: String = DEFAULT_DOMAIN_STRATEGY,
    val domainMatcher: String? = null,
    val fallbackOutboundTag: String? = null,
) {
    fun normalized(): SubscriptionRouting = copy(
        rules = rules.mapIndexedNotNull { index, rule ->
            val outboundTag = rule.outboundTag.trim().takeIf { it.isNotEmpty() } ?: return@mapIndexedNotNull null
            rule.copy(
                id = rule.id.trim().ifEmpty { "subscription-rule-${index + 1}" },
                name = rule.name.trim().ifEmpty { "Rule ${index + 1}" },
                outboundTag = XrayOutbound.fromTagOrNull(outboundTag)?.tag ?: outboundTag,
                domains = rule.domains.cleanEntries(),
                ips = rule.ips.cleanEntries(),
                port = rule.port?.trim()?.ifEmpty { null },
                network = normalizeRoutingNetwork(rule.network),
                protocols = rule.protocols.cleanEntries(),
            )
        }.distinctBy { it.id },
        domainStrategy = normalizeDomainStrategy(domainStrategy),
        domainMatcher = normalizeDomainMatcher(domainMatcher),
        fallbackOutboundTag = normalizeFallbackOutboundTag(fallbackOutboundTag),
    )

    companion object {
        const val DEFAULT_DOMAIN_STRATEGY = "IPIfNonMatch"

        fun normalizeDomainStrategy(
            value: String?,
            default: String = DEFAULT_DOMAIN_STRATEGY,
        ): String = when (value?.trim()?.lowercase()) {
            "asis" -> "AsIs"
            "ipifnonmatch" -> "IPIfNonMatch"
            "ipondemand" -> "IPOnDemand"
            else -> default
        }

        fun normalizeDomainMatcher(value: String?): String? = when (value?.trim()?.lowercase()) {
            "hybrid" -> "hybrid"
            "linear" -> "linear"
            "mph" -> "mph"
            else -> null
        }

        fun normalizeFallbackOutboundTag(value: String?): String? = XrayOutbound.fromTagOrNull(value)?.tag

        private fun List<String>.cleanEntries(): List<String> = map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
    }
}
