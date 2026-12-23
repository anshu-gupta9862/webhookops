package com.anshu.webhookops.delivery;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;

import static org.assertj.core.api.Assertions.assertThat;

class SsrfIpValidatorTest {

    private final SsrfIpValidator validator = new SsrfIpValidator();

    @ParameterizedTest
    @ValueSource(strings = {
            // Loopback
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            // Private IPv4 (RFC 1918)
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.255.254",
            // Link-local & Cloud Metadata
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "febf::1",
            // IPv6 Unique Local (fc00::/7)
            "fc00::1",
            "fd12:3456:789a::1",
            // CGNAT (100.64.0.0/10)
            "100.64.0.1",
            "100.127.255.254",
            // Unspecified, Multicast, Broadcast/Reserved
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "ff02::1",
            // IPv4-mapped IPv6 (blocked targets)
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1"
    })
    void blocksUnsafeIpAddresses(String ip) throws Exception {
        InetAddress address = InetAddress.getByName(ip);

        assertThat(validator.isBlocked(address))
                .as("Expected IP %s to be blocked", ip)
                .isTrue();
        assertThat(validator.isAllowed(address)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "93.184.216.34",
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            // Boundary checks just outside private / CGNAT ranges
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            // IPv4-mapped public IPv4 should unwrap and be allowed
            "::ffff:8.8.8.8"
    })
    void allowsPublicUnicastIpAddresses(String ip) throws Exception {
        InetAddress address = InetAddress.getByName(ip);

        assertThat(validator.isAllowed(address))
                .as("Expected public IP %s to be allowed", ip)
                .isTrue();
        assertThat(validator.isBlocked(address)).isFalse();
    }

    @Test
    void blocksRaw16ByteIpv4MappedIpv6Addresses() {
        // ::ffff:169.254.169.254 as raw 16 bytes
        byte[] rawMetadata = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                (byte) 0xFF, (byte) 0xFF,
                (byte) 169, (byte) 254, (byte) 169, (byte) 254
        };
        // ::ffff:127.0.0.1 as raw 16 bytes
        byte[] rawLoopback = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                (byte) 0xFF, (byte) 0xFF,
                127, 0, 0, 1
        };
        // ::ffff:8.8.8.8 as raw 16 bytes (public -> should pass)
        byte[] rawPublic = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                (byte) 0xFF, (byte) 0xFF,
                8, 8, 8, 8
        };

        assertThat(validator.isBlockedBytes(rawMetadata)).isTrue();
        assertThat(validator.isBlockedBytes(rawLoopback)).isTrue();
        assertThat(validator.isBlockedBytes(rawPublic)).isFalse();
    }

    @Test
    void blocksNullAddress() {
        assertThat(validator.isBlocked(null)).isTrue();
        assertThat(validator.isAllowed(null)).isFalse();
    }
}