package com.anshu.webhookops.delivery;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Connection-time DNS resolver that inspects EVERY resolved IP address
 * right before Apache HttpClient opens a TCP socket.
 * If even ONE returned IP is blocked, the entire request is aborted.
 */
@Component
public class SsrfSafeDnsResolver implements DnsResolver {

    private final SsrfIpValidator ipValidator;
    private final DnsResolver delegate;

    @Autowired
    public SsrfSafeDnsResolver(SsrfIpValidator ipValidator) {
        this(ipValidator, SystemDefaultDnsResolver.INSTANCE);
    }

    // Package-private constructor so unit tests can inject fake DNS answers without real network calls
    SsrfSafeDnsResolver(SsrfIpValidator ipValidator, DnsResolver delegate) {
        this.ipValidator = ipValidator;
        this.delegate = delegate;
    }

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
        if (host == null || host.isBlank()) {
            throw new SsrfBlockedException("Blocked empty host");
        }

        InetAddress[] addresses = delegate.resolve(host);
        if (addresses == null || addresses.length == 0) {
            throw new UnknownHostException("No IP addresses resolved for host: " + host);
        }

        for (InetAddress address : addresses) {
            if (ipValidator.isBlocked(address)) {
                throw new SsrfBlockedException(
                        "SSRF protection blocked host '" + host + "' resolving to " + address.getHostAddress()
                );
            }
        }

        return addresses;
    }

    @Override
    public String resolveCanonicalHostname(String host) throws UnknownHostException {
        // Validate first so canonical lookup cannot bypass SSRF checks
        resolve(host);
        return host;
    }
}