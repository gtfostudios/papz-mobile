package com.gtfostudios.papzmobile.security

import com.gtfostudios.papzmobile.jni.PapzRustBridge
import java.net.Inet4Address
import java.net.InetAddress

/**
 * Pure-Kotlin IPv4 CIDR firewall enforced at TCP socket accept() before reading HTTP bytes.
 * Defaults strictly to loopback + local Wi-Fi /24 and flags non-RFC1918 public ranges.
 */
data class Ipv4Cidr(
    val networkBits: Int,
    val prefixLen: Int,
    val canonical: String,
) {
    fun contains(addr: InetAddress): Boolean {
        val v4 = addr as? Inet4Address ?: return false
        val ipBits = bytesToInt(v4.address)
        val mask = prefixMask(prefixLen)
        return (ipBits and mask) == (networkBits and mask)
    }

    /** True if every IP in this CIDR falls inside RFC1918, loopback, CGNAT, or link-local ranges. */
    fun isPrivateOrLocal(): Boolean {
        if (prefixLen < 8) return false
        val a = (networkBits ushr 24) and 0xFF
        val b = (networkBits ushr 16) and 0xFF
        return when {
            a == 10 && prefixLen >= 8 -> true
            a == 127 && prefixLen >= 8 -> true
            a == 172 && (b in 16..31) && prefixLen >= 12 -> true
            a == 192 && b == 168 && prefixLen >= 16 -> true
            a == 100 && (b in 64..127) && prefixLen >= 10 -> true // Tailscale / CGNAT
            a == 169 && b == 254 && prefixLen >= 16 -> true
            else -> false
        }
    }

    companion object {
        fun parse(raw: String): Ipv4Cidr? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null
            val parts = trimmed.split('/')
            val ipPart = parts[0].trim()
            val prefix = when (parts.size) {
                1 -> 32
                2 -> parts[1].trim().toIntOrNull() ?: return null
                else -> return null
            }
            if (prefix !in 0..32) return null

            val octets = ipPart.split('.')
            if (octets.size != 4) return null
            var ipBits = 0
            for (o in octets) {
                val n = o.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                ipBits = (ipBits shl 8) or n
            }
            val mask = prefixMask(prefix)
            val net = ipBits and mask
            val canonIp = "${(net ushr 24) and 0xFF}.${(net ushr 16) and 0xFF}.${(net ushr 8) and 0xFF}.${net and 0xFF}"
            return Ipv4Cidr(net, prefix, "$canonIp/$prefix")
        }

        fun subnet24ForIp(ipv4: String): String? {
            val octets = ipv4.trim().split('.')
            if (octets.size != 4) return null
            if (octets.any { (it.toIntOrNull() ?: -1) !in 0..255 }) return null
            return "${octets[0]}.${octets[1]}.${octets[2]}.0/24"
        }

        private fun prefixMask(prefix: Int): Int =
            if (prefix == 0) 0 else (-1 shl (32 - prefix))

        private fun bytesToInt(b: ByteArray): Int =
            ((b[0].toInt() and 0xFF) shl 24) or
                ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
    }
}

object CidrFirewall {
    fun isAllowed(peer: InetAddress, allowedCidrs: List<String>): Boolean {
        if (peer.isLoopbackAddress) return true
        val peerIp = peer.hostAddress
        if (!peerIp.isNullOrBlank() && PapzRustBridge.isLoaded) {
            // Runs on CompanionServer IO worker thread; delegates IPv4/IPv6 matching to papz-mobile-core.
            val nativeResult = PapzRustBridge.checkIpAllowedSync(peerIp, allowedCidrs)
            if (nativeResult.isSuccess) {
                return nativeResult.getOrNull()?.allowed == true
            }
        }
        return isAllowedKotlinFallback(peer, allowedCidrs)
    }

    internal fun isAllowedKotlinFallback(peer: InetAddress, allowedCidrs: List<String>): Boolean {
        if (peer.isLoopbackAddress) return true
        for (raw in allowedCidrs) {
            val cidr = Ipv4Cidr.parse(raw) ?: continue
            if (cidr.contains(peer)) return true
        }
        return false
    }
}
