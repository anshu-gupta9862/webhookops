package com.anshu.webhookops.delivery;

import org.springframework.stereotype.Component;

import java.net.InetAddress;

/**
 * Pure IP-level SSRF guard that inspects raw IPv4/IPv6 address bytes
 * and blocks all non-public, loopback, private, link-local, metadata,
 * CGNAT, multicast, broadcast, and reserved ranges.
 */
@Component
public class SsrfIpValidator {

    public boolean isAllowed(InetAddress address) {
        return !isBlocked(address);
    }

    public boolean isBlocked(InetAddress address) {
        if (address == null) {
            return true;
        }
        return isBlockedBytes(address.getAddress());
    }

    /**
     * Package-private so unit tests can also test raw 16-byte IPv4-mapped IPv6
     * addresses directly (Java's InetAddress.getByName automatically shrinks
     * ::ffff:127.0.0.1 into 4 bytes, so this lets us verify both paths).
     */
    boolean isBlockedBytes(byte[] bytes) {
        if (bytes == null) {
            return true;
        }
        if (bytes.length == 4) {
            return isBlockedIpv4(bytes);
        }
        if (bytes.length == 16) {
            return isBlockedIpv6(bytes);
        }
        // Unknown address length -> fail closed (block)
        return true;
    }

    private boolean isBlockedIpv4(byte[] bytes) {
        // Java bytes are signed (-128..127). "& 0xFF" converts each byte to unsigned (0..255).
        int b0 = bytes[0] & 0xFF;
        int b1 = bytes[1] & 0xFF;
        int b2 = bytes[2] & 0xFF;

        // 0.0.0.0/8 - Unspecified / "this network"
        if (b0 == 0) {
            return true;
        }
        // 10.0.0.0/8 - Private network (RFC 1918)
        if (b0 == 10) {
            return true;
        }
        // 100.64.0.0/10 - CGNAT / Shared Address Space (100.64.0.0 - 100.127.255.255)
        if (b0 == 100 && b1 >= 64 && b1 <= 127) {
            return true;
        }
        // 127.0.0.0/8 - Loopback
        if (b0 == 127) {
            return true;
        }
        // 169.254.0.0/16 - Link-local & Cloud Metadata (169.254.169.254)
        if (b0 == 169 && b1 == 254) {
            return true;
        }
        // 172.16.0.0/12 - Private network (172.16.0.0 - 172.31.255.255)
        if (b0 == 172 && b1 >= 16 && b1 <= 31) {
            return true;
        }
        // 192.0.0.0/24 - IETF Protocol Assignments
        if (b0 == 192 && b1 == 0 && b2 == 0) {
            return true;
        }
        // 192.0.2.0/24 - TEST-NET-1 (Documentation)
        if (b0 == 192 && b1 == 0 && b2 == 2) {
            return true;
        }
        // 192.168.0.0/16 - Private network (RFC 1918)
        if (b0 == 192 && b1 == 168) {
            return true;
        }
        // 198.18.0.0/15 - Benchmarking (198.18.0.0 - 198.19.255.255)
        if (b0 == 198 && (b1 == 18 || b1 == 19)) {
            return true;
        }
        // 198.51.100.0/24 - TEST-NET-2 (Documentation)
        if (b0 == 198 && b1 == 51 && b2 == 100) {
            return true;
        }
        // 203.0.113.0/24 - TEST-NET-3 (Documentation)
        if (b0 == 203 && b1 == 0 && b2 == 113) {
            return true;
        }
        // 224.0.0.0/4 (Multicast: 224-239) and 240.0.0.0/4 (Reserved & Broadcast 255.255.255.255)
        if (b0 >= 224) {
            return true;
        }

        return false;
    }

    private boolean isBlockedIpv6(byte[] bytes) {
        // 1. Check for IPv4-mapped IPv6 (::ffff:0:0/96):
        //    First 10 bytes are 0x00, bytes 10 & 11 are 0xFF, last 4 bytes are the IPv4 address.
        if (isIpv4MappedIpv6(bytes)) {
            byte[] ipv4 = new byte[] { bytes[12], bytes[13], bytes[14], bytes[15] };
            return isBlockedIpv4(ipv4);
        }

        // 2. Check ::/96 (covers Unspecified ::, Loopback ::1, and deprecated IPv4-compatible ::a.b.c.d)
        if (hasLeadingZeroBytes(bytes, 12)) {
            return true;
        }

        int b0 = bytes[0] & 0xFF;
        int b1 = bytes[1] & 0xFF;
        int b2 = bytes[2] & 0xFF;
        int b3 = bytes[3] & 0xFF;

        // fc00::/7 - Unique Local Addresses (fc00:: through fdff::)
        // Binary 0xFE = 1111_1110 -> checks the top 7 bits equal 1111_110 (0xFC)
        if ((b0 & 0xFE) == 0xFC) {
            return true;
        }

        // fe80::/10 - Link-Local (fe80:: through febf::)
        // Binary 0xC0 = 1100_0000 -> checks top 2 bits of byte 1 are 10 (0x80)
        if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
            return true;
        }

        // fec0::/10 - Deprecated Site-Local
        if (b0 == 0xFE && (b1 & 0xC0) == 0xC0) {
            return true;
        }

        // ff00::/8 - Multicast
        if (b0 == 0xFF) {
            return true;
        }

        // 2001:db8::/32 - Documentation
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) {
            return true;
        }

        // 64:ff9b::/96 - NAT64 well-known prefix (can tunnel to internal IPv4)
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B
                && hasZeroRange(bytes, 4, 12)) {
            return true;
        }

        return false;
    }

    private boolean isIpv4MappedIpv6(byte[] bytes) {
        return hasLeadingZeroBytes(bytes, 10)
                && (bytes[10] & 0xFF) == 0xFF
                && (bytes[11] & 0xFF) == 0xFF;
    }

    private boolean hasLeadingZeroBytes(byte[] bytes, int count) {
        return hasZeroRange(bytes, 0, count);
    }

    private boolean hasZeroRange(byte[] bytes, int startInclusive, int endExclusive) {
        for (int i = startInclusive; i < endExclusive; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }
}