package io.github.dovecoteescapee.byedpi.core

import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Computes VPN routes with optional LAN / CIDR exclusions across Android API 24–34
 * (adapted from usque-app's VpnRoutePlanner). On API 33+ callers can pass [excluded]
 * directly to VpnService.Builder.excludeRoute; on API < 33 [included] holds the
 * exact minimal positive CIDR complement.
 */
object VpnRoutePlanner {
    data class Cidr(val address: String, val prefixLength: Int, val isIpv6: Boolean)

    data class RoutePlan(
        val includedV4: List<Cidr>,
        val excludedV4: List<Cidr>,
        val includedV6: List<Cidr>,
        val excludedV6: List<Cidr>,
    )

    private const val MAX_GENERATED_ROUTES = 256

    val LAN_CIDRS_V4: List<Cidr> = listOf(
        Cidr("10.0.0.0", 8, false),
        Cidr("100.64.0.0", 10, false),
        Cidr("127.0.0.0", 8, false),
        Cidr("169.254.0.0", 16, false),
        Cidr("172.16.0.0", 12, false),
        Cidr("192.168.0.0", 16, false),
        Cidr("224.0.0.0", 4, false),
    )

    val LAN_CIDRS_V6: List<Cidr> = listOf(
        Cidr("::1", 128, true),
        Cidr("fc00::", 7, true),
        Cidr("fe80::", 10, true),
        Cidr("ff00::", 8, true),
    )

    fun plan(allowLan: Boolean, includeIpv6: Boolean, dnsServers: List<String> = emptyList()): RoutePlan {
        if (!allowLan) {
            return RoutePlan(
                includedV4 = listOf(Cidr("0.0.0.0", 0, false)),
                excludedV4 = emptyList(),
                includedV6 = if (includeIpv6) listOf(Cidr("::", 0, true)) else emptyList(),
                excludedV6 = emptyList(),
            )
        }
        val extraV4 = dnsServers.mapNotNull { ip ->
            parseNumericAddress(ip)?.takeIf { it is Inet4Address }?.hostAddress?.let { Cidr(it, 32, false) }
        }
        val extraV6 = dnsServers.mapNotNull { ip ->
            parseNumericAddress(ip)?.takeIf { it is Inet6Address }?.hostAddress?.let { Cidr(it, 128, true) }
        }
        val includedV4 = (subtract(Cidr("0.0.0.0", 0, false), LAN_CIDRS_V4) + extraV4).distinct()
        val includedV6 = if (includeIpv6) {
            (subtract(Cidr("::", 0, true), LAN_CIDRS_V6) + extraV6).distinct()
        } else {
            emptyList()
        }
        return RoutePlan(
            includedV4 = includedV4,
            excludedV4 = LAN_CIDRS_V4,
            includedV6 = includedV6,
            excludedV6 = if (includeIpv6) LAN_CIDRS_V6 else emptyList(),
        )
    }

    internal fun subtract(base: Cidr, exclusions: List<Cidr>): List<Cidr> {
        val bits = if (base.isIpv6) 128 else 32
        var current = listOf(toInterval(base, bits))
        for (ex in exclusions) {
            if (ex.isIpv6 != base.isIpv6 || ex.prefixLength <= 0) continue
            val exInt = toInterval(ex, bits)
            val next = ArrayList<Interval>(current.size + 8)
            for (item in current) {
                if (!item.overlaps(exInt)) {
                    next.add(item)
                } else {
                    subtractOne(item, exInt, bits, next)
                }
            }
            current = next
            if (current.size > MAX_GENERATED_ROUTES) {
                return listOf(base)
            }
        }
        return current.map { fromInterval(it, base.isIpv6, bits) }
    }

    private data class Interval(val start: BigInteger, val prefix: Int, val bits: Int) {
        val size: BigInteger get() = BigInteger.ONE.shiftLeft(bits - prefix)
        val end: BigInteger get() = start.add(size).subtract(BigInteger.ONE)

        fun overlaps(other: Interval): Boolean = start <= other.end && other.start <= end
        fun contains(other: Interval): Boolean = start <= other.start && end >= other.end
    }

    private fun subtractOne(a: Interval, b: Interval, bits: Int, out: MutableList<Interval>) {
        if (b.contains(a)) return
        if (!a.overlaps(b)) {
            out.add(a)
            return
        }
        val nextPrefix = a.prefix + 1
        val half = BigInteger.ONE.shiftLeft(bits - nextPrefix)
        val left = Interval(a.start, nextPrefix, bits)
        val right = Interval(a.start.add(half), nextPrefix, bits)
        subtractOne(left, b, bits, out)
        subtractOne(right, b, bits, out)
    }

    private fun toInterval(cidr: Cidr, bits: Int): Interval {
        val addr = parseNumericAddress(cidr.address)
            ?: throw IllegalArgumentException("Invalid IP: ${cidr.address}")
        val raw = BigInteger(1, addr.address)
        val shift = bits - cidr.prefixLength
        val masked = if (shift >= bits) BigInteger.ZERO else raw.shiftRight(shift).shiftLeft(shift)
        return Interval(masked, cidr.prefixLength, bits)
    }

    private fun fromInterval(interval: Interval, isIpv6: Boolean, bits: Int): Cidr {
        val byteLen = bits / 8
        val raw = interval.start.toByteArray()
        val padded = ByteArray(byteLen)
        val copyLen = minOf(raw.size, byteLen)
        val srcStart = raw.size - copyLen
        val dstStart = byteLen - copyLen
        System.arraycopy(raw, srcStart, padded, dstStart, copyLen)
        val ip = InetAddress.getByAddress(padded).hostAddress
            ?: if (isIpv6) "::" else "0.0.0.0"
        return Cidr(ip, interval.prefix, isIpv6)
    }

    /**
     * Parses a numeric IPv4 or IPv6 literal without ever triggering DNS lookup
     * (works on Android API 24–28 as well as API 29+ and JVM tests).
     */
    fun parseNumericAddress(value: String): InetAddress? {
        val text = value.trim().removePrefix("[").removeSuffix("]")
        if (text.isEmpty()) return null
        if (text.contains(':')) {
            return parseIpv6(text)
        }
        return parseIpv4(text)
    }

    private fun parseIpv4(text: String): InetAddress? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (part.isEmpty() || (part.length > 1 && part[0] == '0')) return null
            val n = part.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            bytes[i] = n.toByte()
        }
        return runCatching { InetAddress.getByAddress(bytes) }.getOrNull()
    }

    private fun parseIpv6(text: String): InetAddress? {
        val noZone = text.substringBefore('%')
        if (noZone.isEmpty()) return null
        val doubleColon = noZone.indexOf("::")
        if (doubleColon != noZone.lastIndexOf("::")) return null

        val headParts: List<String>
        val tailParts: List<String>
        if (doubleColon >= 0) {
            val head = noZone.substring(0, doubleColon)
            val tail = noZone.substring(doubleColon + 2)
            headParts = if (head.isEmpty()) emptyList() else head.split(':')
            tailParts = if (tail.isEmpty()) emptyList() else tail.split(':')
        } else {
            headParts = noZone.split(':')
            tailParts = emptyList()
        }

        val groups = ArrayList<Int>(8)
        for (p in headParts) {
            if (!appendIpv6Group(p, groups, isLast = doubleColon < 0 && p === headParts.last())) return null
        }
        val tailGroups = ArrayList<Int>(8)
        for (i in tailParts.indices) {
            if (!appendIpv6Group(tailParts[i], tailGroups, isLast = i == tailParts.lastIndex)) return null
        }

        if (doubleColon >= 0) {
            val missing = 8 - groups.size - tailGroups.size
            if (missing < 1) return null
            repeat(missing) { groups.add(0) }
            groups.addAll(tailGroups)
        } else if (groups.size != 8) {
            return null
        }

        val bytes = ByteArray(16)
        for (i in 0 until 8) {
            bytes[i * 2] = (groups[i] shr 8).toByte()
            bytes[i * 2 + 1] = (groups[i] and 0xff).toByte()
        }
        return runCatching { InetAddress.getByAddress(bytes) }.getOrNull()
    }

    private fun appendIpv6Group(part: String, out: MutableList<Int>, isLast: Boolean): Boolean {
        if (part.isEmpty()) return false
        if (isLast && part.contains('.')) {
            val v4 = parseIpv4(part)?.address ?: return false
            out.add(((v4[0].toInt() and 0xff) shl 8) or (v4[1].toInt() and 0xff))
            out.add(((v4[2].toInt() and 0xff) shl 8) or (v4[3].toInt() and 0xff))
            return true
        }
        if (part.length > 4) return false
        val value = part.toIntOrNull(16) ?: return false
        if (value !in 0..0xffff) return false
        out.add(value)
        return true
    }
}
