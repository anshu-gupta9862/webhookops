package com.anshu.webhookops.delivery;

import org.apache.hc.client5.http.DnsResolver;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SsrfSafeDnsResolverTest {

    private final SsrfIpValidator ipValidator = new SsrfIpValidator();

    @Test
    void allowsHostWhenAllResolvedIpsArePublic() throws Exception {
        DnsResolver fakeDns = stubDns(
                InetAddress.getByName("93.184.216.34"),
                InetAddress.getByName("8.8.8.8")
        );
        SsrfSafeDnsResolver resolver = new SsrfSafeDnsResolver(ipValidator, fakeDns);

        InetAddress[] resolved = resolver.resolve("webhooks.example.com");

        assertThat(resolved).hasSize(2);
    }

    @Test
    void blocksHostWhenAnyResolvedIpInMultiIpAnswerIsPrivate() throws Exception {
        // Multi-IP answer: one public IP + one loopback IP -> MUST block entire lookup
        DnsResolver fakeDns = stubDns(
                InetAddress.getByName("93.184.216.34"),
                InetAddress.getByName("127.0.0.1")
        );
        SsrfSafeDnsResolver resolver = new SsrfSafeDnsResolver(ipValidator, fakeDns);

        assertThatThrownBy(() -> resolver.resolve("rebind.evil.test"))
                .isInstanceOf(SsrfBlockedException.class)
                .hasMessageContaining("127.0.0.1");
    }

    @Test
    void blocksHostResolvingToCloudMetadataIp() throws Exception {
        DnsResolver fakeDns = stubDns(InetAddress.getByName("169.254.169.254"));
        SsrfSafeDnsResolver resolver = new SsrfSafeDnsResolver(ipValidator, fakeDns);

        assertThatThrownBy(() -> resolver.resolve("metadata.evil.test"))
                .isInstanceOf(SsrfBlockedException.class)
                .hasMessageContaining("169.254.169.254");
    }

    @Test
    void throwsUnknownHostWhenDnsReturnsEmptyArray() {
        DnsResolver fakeDns = stubDns();
        SsrfSafeDnsResolver resolver = new SsrfSafeDnsResolver(ipValidator, fakeDns);

        assertThatThrownBy(() -> resolver.resolve("empty.test"))
                .isInstanceOf(UnknownHostException.class)
                .isNotInstanceOf(SsrfBlockedException.class);
    }

    private DnsResolver stubDns(InetAddress... addresses) {
        return new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                return addresses;
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };
    }
}