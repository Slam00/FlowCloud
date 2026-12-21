package io.github.dovecoteescapee.byedpi.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet4Address
import java.net.Inet6Address

class VpnRoutePlannerTest {
    @Test
    fun parseNumericAddressHandlesIpv4AndIpv6() {
        val v4 = VpnRoutePlanner.parseNumericAddress("1.1.1.1")
        assertTrue(v4 is Inet4Address)
        assertEquals("1.1.1.1", v4?.hostAddress)

        val v6 = VpnRoutePlanner.parseNumericAddress("2606:4700:4700::1111")
        assertTrue(v6 is Inet6Address)
        assertNotNull(VpnRoutePlanner.parseNumericAddress("::1"))
        assertNotNull(VpnRoutePlanner.parseNumericAddress("[fd00::1]"))

        assertNull(VpnRoutePlanner.parseNumericAddress("not-an-ip"))
        assertNull(VpnRoutePlanner.parseNumericAddress("999.1.1.1"))
        assertNull(VpnRoutePlanner.parseNumericAddress("01.1.1.1"))
        assertNull(VpnRoutePlanner.parseNumericAddress("example.com"))
    }

    @Test
    fun allowLanExcludesPrivateRangesAndPreservesPublicInternet() {
        val plan = VpnRoutePlanner.plan(allowLan = true, includeIpv6 = true, dnsServers = listOf("1.1.1.1"))
        assertTrue(plan.includedV4.isNotEmpty())
        assertTrue(plan.excludedV4.any { it.address == "192.168.0.0" && it.prefixLength == 16 })
        assertTrue(plan.excludedV6.any { it.address == "fc00::" && it.prefixLength == 7 })
        // Public 1.1.1.1/32 DNS route is preserved
        assertTrue(plan.includedV4.any { it.address == "1.1.1.1" && it.prefixLength == 32 })
        // None of the generated positive routes should be 0.0.0.0/0 or 192.168.0.0/16
        assertFalse(plan.includedV4.any { it.prefixLength == 0 })
        assertFalse(plan.includedV4.any { it.address == "192.168.0.0" && it.prefixLength == 16 })
    }

    @Test
    fun ipv6DisabledEmitsNoIpv6Routes() {
        val defaultPlan = VpnRoutePlanner.plan(allowLan = false, includeIpv6 = false, dnsServers = listOf("1.1.1.1"))
        assertEquals(listOf(VpnRoutePlanner.Cidr("0.0.0.0", 0, false)), defaultPlan.includedV4)
        assertTrue(defaultPlan.includedV6.isEmpty())
        assertTrue(defaultPlan.excludedV6.isEmpty())

        val lanPlan = VpnRoutePlanner.plan(allowLan = true, includeIpv6 = false, dnsServers = listOf("1.1.1.1"))
        assertTrue(lanPlan.includedV4.isNotEmpty())
        assertTrue(lanPlan.includedV6.isEmpty())
        assertTrue(lanPlan.excludedV6.isEmpty())
    }

    @Test
    fun appBypassSanitizeFiltersInvalidAndSelf() {
        val cleaned = AppBypassRepository.sanitize(
            setOf("com.example.app", "local.flowcloud.android", "bad pkg", "*", "org.telegram.messenger"),
            selfPackage = "local.flowcloud.android",
        )
        assertEquals(setOf("com.example.app", "org.telegram.messenger"), cleaned)
    }

    @Test
    fun diagnosticsRedactionStripsHostAndTargetIp() {
        val raw = "2026-12-21 TCP route WARP: host=secret.example.com target=203.0.113.5:443"
        val redacted = DiagnosticsRepository.redactSensitive(raw)
        assertFalse(redacted.contains("secret.example.com"))
        assertFalse(redacted.contains("203.0.113.5"))
        assertTrue(redacted.contains("host=<redacted>"))
        assertTrue(redacted.contains("target=<redacted>:443"))
    }
}
