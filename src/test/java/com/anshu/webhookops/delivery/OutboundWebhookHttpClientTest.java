package com.anshu.webhookops.delivery;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class OutboundWebhookHttpClientTest {

    private HttpServer localServer;
    private int port;
    private AtomicInteger localHitCount;
    private AtomicInteger secretRedirectTargetHits;

    @BeforeEach
    void setUp() throws Exception {
        localHitCount = new AtomicInteger();
        secretRedirectTargetHits = new AtomicInteger();

        localServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        port = localServer.getAddress().getPort();

        // /ok -> normal 200 OK
        localServer.createContext("/ok", exchange -> {
            localHitCount.incrementAndGet();
            byte[] body = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        // /redirect -> returns 302 pointing to /secret-target
        localServer.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + port + "/secret-target");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });

        // /secret-target -> MUST NEVER be hit if redirects are disabled
        localServer.createContext("/secret-target", exchange -> {
            secretRedirectTargetHits.incrementAndGet();
            byte[] body = "SECRET".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        // /huge -> returns 20 KB body (client should cut it off at 2 KB)
        localServer.createContext("/huge", exchange -> {
            byte[] body = "A".repeat(20_000).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            } catch (IOException ignored) {
                // Expected if the client aborts the connection after reading the byte cap
            }
        });

        // /slow -> sleeps 1500 ms (longer than the test's 250 ms response timeout)
        localServer.createContext("/slow", exchange -> {
            try {
                Thread.sleep(1500);
                byte[] body = "TOO_LATE".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException ignored) {
                // Expected after client times out and closes the socket
            }
        });

        // /rate-limited -> 429 with Retry-After header
        localServer.createContext("/rate-limited", exchange -> {
            byte[] body = "slow down".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Retry-After", "45");
            exchange.sendResponseHeaders(429, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        localServer.start();
    }

    @AfterEach
    void tearDown() {
        if (localServer != null) {
            localServer.stop(0);
        }
    }

    @Test
    void productionClientBlocksLocalhostLoopbackAndMetadataAtConnectTime() throws Exception {
        SsrfIpValidator ipValidator = new SsrfIpValidator();
        SsrfSafeDnsResolver safeDnsResolver = new SsrfSafeDnsResolver(ipValidator);
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();

        try (OutboundWebhookHttpClient prodClient = new OutboundWebhookHttpClient(safeDnsResolver, props)) {
            WebhookDispatchResult localhostRes = prodClient.send(
                    new WebhookDispatchRequest("http://localhost:" + port + "/ok", "{}", Map.of()));
            WebhookDispatchResult loopbackRes = prodClient.send(
                    new WebhookDispatchRequest("http://127.0.0.1:" + port + "/ok", "{}", Map.of()));
            WebhookDispatchResult metadataRes = prodClient.send(
                    new WebhookDispatchRequest("http://169.254.169.254/latest/meta-data/", "{}", Map.of()));

            assertThat(localhostRes.delivered()).isFalse();
            assertThat(localhostRes.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.SSRF_BLOCKED);

            assertThat(loopbackRes.delivered()).isFalse();
            assertThat(loopbackRes.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.SSRF_BLOCKED);

            assertThat(metadataRes.delivered()).isFalse();
            assertThat(metadataRes.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.SSRF_BLOCKED);

            // Prove zero HTTP requests ever reached our local server
            assertThat(localHitCount.get()).isZero();
        }
    }

    @Test
    void disablesAutomaticRedirects() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();

        try (OutboundWebhookHttpClient testClient = new OutboundWebhookHttpClient(SystemDefaultDnsResolver.INSTANCE, props)) {
            WebhookDispatchResult result = testClient.send(
                    new WebhookDispatchRequest("http://127.0.0.1:" + port + "/redirect", "{}", Map.of()));

            assertThat(result.delivered()).isFalse();
            assertThat(result.httpStatus()).isEqualTo(302);
            assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.HTTP_ERROR);
            assertThat(secretRedirectTargetHits.get()).isZero();
        }
    }

    @Test
    void truncatesLargeResponseBodiesToConfiguredLimit() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();
        props.setMaxResponseBodyBytes(2048);

        try (OutboundWebhookHttpClient testClient = new OutboundWebhookHttpClient(SystemDefaultDnsResolver.INSTANCE, props)) {
            WebhookDispatchResult result = testClient.send(
                    new WebhookDispatchRequest("http://127.0.0.1:" + port + "/huge", "{}", Map.of()));

            assertThat(result.delivered()).isTrue();
            assertThat(result.httpStatus()).isEqualTo(200);
            assertThat(result.responseBodyTruncated()).isTrue();
            assertThat(result.responseBody().getBytes(StandardCharsets.UTF_8).length).isEqualTo(2048);
        }
    }

    @Test
    void enforcesStrictResponseTimeout() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();
        props.setConnectTimeoutMs(1000);
        props.setResponseTimeoutMs(250);

        try (OutboundWebhookHttpClient testClient = new OutboundWebhookHttpClient(SystemDefaultDnsResolver.INSTANCE, props)) {
            WebhookDispatchResult result = testClient.send(
                    new WebhookDispatchRequest("http://127.0.0.1:" + port + "/slow", "{}", Map.of()));

            assertThat(result.delivered()).isFalse();
            assertThat(result.httpStatus()).isNull();
            assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.TIMEOUT);
        }
    }

    @Test
    void capturesRetryAfterHeaderOn429() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();

        try (OutboundWebhookHttpClient testClient = new OutboundWebhookHttpClient(SystemDefaultDnsResolver.INSTANCE, props)) {
            WebhookDispatchResult result = testClient.send(
                    new WebhookDispatchRequest("http://127.0.0.1:" + port + "/rate-limited", "{}", Map.of()));

            assertThat(result.delivered()).isFalse();
            assertThat(result.httpStatus()).isEqualTo(429);
            assertThat(result.retryAfterHeader()).isEqualTo("45");
            assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.HTTP_ERROR);
        }
    }
}