package com.anshu.webhookops.delivery;

import jakarta.annotation.PreDestroy;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.util.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;

@Component
public class OutboundWebhookHttpClient implements AutoCloseable {

    private final CloseableHttpClient httpClient;
    private final int maxResponseBodyBytes;

    // Production constructor: ALWAYS uses SsrfSafeDnsResolver (zero localhost bypass!)
    @Autowired
    public OutboundWebhookHttpClient(
            SsrfSafeDnsResolver dnsResolver,
            WebhookDeliveryProperties properties
    ) {
        this((DnsResolver) dnsResolver, properties);
    }

    // Package-private constructor used ONLY in unit tests to verify redirects,
    // timeouts, and body truncation against a local mock HTTP server without
    // weakening the production SSRF guard.
    OutboundWebhookHttpClient(
            DnsResolver dnsResolver,
            WebhookDeliveryProperties properties
    ) {
        this.maxResponseBodyBytes = properties.getMaxResponseBodyBytes();

        Timeout connectTimeout = Timeout.ofMilliseconds(properties.getConnectTimeoutMs());
        Timeout responseTimeout = Timeout.ofMilliseconds(properties.getResponseTimeoutMs());

        ConnectionConfig connectionConfig = ConnectionConfig.custom()
                .setConnectTimeout(connectTimeout)
                .setSocketTimeout(responseTimeout)
                .build();

        PoolingHttpClientConnectionManager connectionManager = PoolingHttpClientConnectionManagerBuilder.create()
                .setDnsResolver(dnsResolver)
                .setDefaultConnectionConfig(connectionConfig)
                .setMaxConnTotal(50)
                .setMaxConnPerRoute(10)
                .build();

        RequestConfig requestConfig = RequestConfig.custom()
                .setConnectionRequestTimeout(connectTimeout)
                .setResponseTimeout(responseTimeout)
                .setRedirectsEnabled(false)
                .build();

        this.httpClient = HttpClients.custom()
                .setConnectionManager(connectionManager)
                .setDefaultRequestConfig(requestConfig)
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .build();
    }

    public WebhookDispatchResult send(WebhookDispatchRequest request) {
        long startNanos = System.nanoTime();

        URI uri;
        try {
            uri = URI.create(request.url());
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if ((!"http".equals(scheme) && !"https".equals(scheme))
                    || uri.getHost() == null || uri.getHost().isBlank()) {
                return failure(startNanos, WebhookDispatchErrorCategory.INVALID_REQUEST,
                        "Unsupported or invalid webhook URL: " + request.url());
            }
        } catch (IllegalArgumentException ex) {
            return failure(startNanos, WebhookDispatchErrorCategory.INVALID_REQUEST,
                    "Malformed webhook URL: " + ex.getMessage());
        }

        HttpPost httpPost = new HttpPost(uri);
        String body = request.payloadJson() == null ? "" : request.payloadJson();
        httpPost.setEntity(new StringEntity(body, ContentType.APPLICATION_JSON));
        for (Map.Entry<String, String> entry : request.headers().entrySet()) {
            httpPost.setHeader(entry.getKey(), entry.getValue());
        }

        HttpHost target = HttpHost.create(uri);

        try (ClassicHttpResponse response = httpClient.executeOpen(target, httpPost, null)) {
            int status = response.getCode();
            Header retryAfter = response.getFirstHeader("Retry-After");
            String retryAfterValue = retryAfter != null ? retryAfter.getValue() : null;

            BoundedBody boundedBody = readBoundedBody(response.getEntity(), httpPost);
            long latencyMs = elapsedMs(startNanos);

            boolean delivered = status >= 200 && status < 300;
            WebhookDispatchErrorCategory category = delivered
                    ? WebhookDispatchErrorCategory.NONE
                    : WebhookDispatchErrorCategory.HTTP_ERROR;
            String errorMessage = delivered ? null : "Remote endpoint returned HTTP " + status;

            return new WebhookDispatchResult(
                    delivered,
                    status,
                    retryAfterValue,
                    boundedBody.text(),
                    boundedBody.truncated(),
                    latencyMs,
                    category,
                    errorMessage
            );
        } catch (SsrfBlockedException ex) {
            return failure(startNanos, WebhookDispatchErrorCategory.SSRF_BLOCKED, ex.getMessage());
        } catch (InterruptedIOException ex) {
            // Covers SocketTimeoutException and ConnectTimeoutException
            return failure(startNanos, WebhookDispatchErrorCategory.TIMEOUT,
                    "Webhook delivery timed out: " + ex.getMessage());
        } catch (UnknownHostException ex) {
            return failure(startNanos, WebhookDispatchErrorCategory.DNS_ERROR,
                    "DNS resolution failed: " + ex.getMessage());
        } catch (IOException ex) {
            return failure(startNanos, WebhookDispatchErrorCategory.CONNECTION_ERROR,
                    "Connection failed: " + ex.getMessage());
        }
    }

    private BoundedBody readBoundedBody(HttpEntity entity, HttpPost httpPost) throws IOException {
        if (entity == null) {
            return new BoundedBody("", false);
        }

        ByteArrayOutputStream buffer = new ByteArrayOutputStream(Math.min(maxResponseBodyBytes, 1024));
        boolean truncated = false;

        try (InputStream in = entity.getContent()) {
            if (in == null) {
                return new BoundedBody("", false);
            }
            byte[] chunk = new byte[1024];
            int totalRead = 0;

            while (true) {
                int remaining = maxResponseBodyBytes - totalRead;
                if (remaining == 0) {
                    // Peek 1 extra byte to see if the response actually exceeds our limit
                    if (in.read() != -1) {
                        truncated = true;
                        // Abort the connection immediately so we never drain a huge malicious body
                        httpPost.cancel();
                    }
                    break;
                }

                int toRead = Math.min(chunk.length, remaining);
                int bytesRead = in.read(chunk, 0, toRead);
                if (bytesRead == -1) {
                    break;
                }
                buffer.write(chunk, 0, bytesRead);
                totalRead += bytesRead;
            }
        }

        return new BoundedBody(buffer.toString(StandardCharsets.UTF_8), truncated);
    }

    private WebhookDispatchResult failure(
            long startNanos,
            WebhookDispatchErrorCategory category,
            String message
    ) {
        return new WebhookDispatchResult(
                false,
                null,
                null,
                null,
                false,
                elapsedMs(startNanos),
                category,
                message
        );
    }

    private long elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000L;
    }

    @Override
    @PreDestroy
    public void close() throws IOException {
        httpClient.close();
    }

    private record BoundedBody(String text, boolean truncated) {
    }
}