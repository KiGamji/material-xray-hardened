package com.material.xray.feature.routing

import org.junit.Assert.assertEquals
import org.junit.Test

class RoutingRuleEntrySplitTest {
    @Test
    fun `splits comma and newline separated entries while preserving regex quantifiers and character classes`() {
        val raw = """
            domain:example.com, regexp:^api[0-9,_-]{1,3}\.example\.com$,
            geosite:category-ads-all
            regexp:^cdn\,alt\.example\.org$, full:exact.example.net
        """.trimIndent()

        assertEquals(
            listOf(
                "domain:example.com",
                """regexp:^api[0-9,_-]{1,3}\.example\.com$""",
                "geosite:category-ads-all",
                """regexp:^cdn\,alt\.example\.org$""",
                "full:exact.example.net",
            ),
            splitRoutingEntries(raw),
        )
    }

    @Test
    fun `does not swallow subsequent entries when an opening brace has no matching close brace`() {
        assertEquals(
            listOf("regexp:^broken{1", "domain:safe.example"),
            splitRoutingEntries("regexp:^broken{1, domain:safe.example"),
        )
    }

    @Test
    fun `treats literal brackets and braces inside RE2 character classes as plain characters`() {
        assertEquals(
            listOf("regexp:^a[[]b$", "regexp:^a[{]b$", "regexp:^c{1,2}$", "regexp:^d[^],]e$", "domain:next.example"),
            splitRoutingEntries("regexp:^a[[]b$, regexp:^a[{]b$, regexp:^c{1,2}$, regexp:^d[^],]e$, domain:next.example"),
        )
    }
}
