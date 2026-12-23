package com.anshu.webhookops.delivery;

import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * In-process webhook receiver for deterministic local testing and demos.
 * Eliminates any need to punch a localhost / 127.0.0.1 hole in the SSRF guard.
 */
@Component
public class InternalSandboxReceiver {

    public static final String SANDBOX_HOST = "sandbox.webhookops.internal";

    private static final Set<String> SUPPORTED_MODES = Set.of("200", "500", "429", "timeout", "flaky");
    private static final String DEFAULT_RETRY_AFTER_SECONDS = "30";
    private static final int DEFAULT_FLAKY_FAIL_COUNT = 2;

    private final WebhookDeliveryProperties properties;
    private final ConcurrentHashMap<String, AtomicInteger> flakyAttemptCounters = new ConcurrentHashMap<>();

    public InternalSandboxReceiver(WebhookDeliveryProperties properties) {
        this.properties = properties;
    }

    public boolean isSandboxUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return false;
        }
        try {
            return isSandboxUri(URI.create(rawUrl.trim()));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    public boolean isSandboxUri(URI uri) {
        if (uri == null || uri.getHost() == null) {
            return false;
        }
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            return false;
        }
        return SANDBOX_HOST.equalsIgnoreCase(uri.getHost());
    }

    public boolean isSupportedSandboxUri(URI uri) {
        if (!isSandboxUri(uri)) {
            return false;
        }
        String mode = extractMode(uri);
        return mode != null && SUPPORTED_MODES.contains(mode);
    }

    public WebhookDispatchResult receive(WebhookDispatchRequest request) {
        long startNanos = System.nanoTime();

        URI uri;
        try {
            uri = URI.create(request.url().trim());
        } catch (Exception ex) {
            return invalidSandboxResult(startNanos, "Invalid sandbox URL: " + request.url());
        }

        if (!isSandboxUri(uri)) {
            return invalidSandboxResult(startNanos, "URL is not an internal sandbox target: " + request.url());
        }

        String mode = extractMode(uri);
        if (mode == null || !SUPPORTED_MODES.contains(mode)) {
            return invalidSandboxResult(startNanos,
                    "Unsupported sandbox mode '" + mode + "'. Allowed modes: 200, 500, 429, timeout, flaky");
        }

        return switch (mode) {
            case "200" -> new WebhookDispatchResult(
                    true,
                    200,
                    null,
                    "{\"sandbox\":true,\"mode\":\"200\",\"status\":\"ok\"}",
                    false,
                    elapsedMs(startNanos),
                    WebhookDispatchErrorCategory.NONE,
                    null
            );
            case "500" -> new WebhookDispatchResult(
                    false,
                    500,
                    null,
                    "{\"sandbox\":true,\"mode\":\"500\",\"error\":\"simulated_server_error\"}",
                    false,
                    elapsedMs(startNanos),
                    WebhookDispatchErrorCategory.HTTP_ERROR,
                    "Sandbox simulated HTTP 500"
            );
            case "429" -> handleRateLimited(uri, startNanos);
            case "timeout" -> handleTimeout(startNanos);
            case "flaky" -> handleFlaky(uri, startNanos);
            default -> invalidSandboxResult(startNanos, "Unsupported sandbox mode: " + mode);
        };
    }

    public void resetFlakyState() {
        flakyAttemptCounters.clear();
    }

    private WebhookDispatchResult handleRateLimited(URI uri, long startNanos) {
        String retryAfter = extractQueryParam(uri, "retryAfter");
        if (retryAfter == null || retryAfter.isBlank()) {
            retryAfter = DEFAULT_RETRY_AFTER_SECONDS;
        }
        return new WebhookDispatchResult(
                false,
                429,
                retryAfter,
                "{\"sandbox\":true,\"mode\":\"429\",\"retryAfter\":\"" + retryAfter + "\"}",
                false,
                elapsedMs(startNanos),
                WebhookDispatchErrorCategory.HTTP_ERROR,
                "Sandbox simulated HTTP 429 Too Many Requests"
        );
    }

    private WebhookDispatchResult handleTimeout(long startNanos) {
        long delayMs = Math.max(0, properties.getSandboxTimeoutDelayMs());
        if (delayMs > 0) {
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
        return new WebhookDispatchResult(
                false,
                null,
                null,
                null,
                false,
                elapsedMs(startNanos),
                WebhookDispatchErrorCategory.TIMEOUT,
                "Sandbox simulated delivery timeout"
        );
    }

    private WebhookDispatchResult handleFlaky(URI uri, long startNanos) {
        int failCount = parsePositiveIntOrDefault(extractQueryParam(uri, "failCount"), DEFAULT_FLAKY_FAIL_COUNT);
        // Key by normalized path so e.g. /flaky/demo-a and /flaky/demo-b have independent counters
        String key = (uri.getPath() == null || uri.getPath().isBlank()) ? "/flaky" : uri.getPath();
        int attempt = flakyAttemptCounters
                .computeIfAbsent(key, ignored -> new AtomicInteger(0))
                .incrementAndGet();

        if (attempt <= failCount) {
            return new WebhookDispatchResult(
                    false,
                    500,
                    null,
                    "{\"sandbox\":true,\"mode\":\"flaky\",\"attempt\":" + attempt + ",\"status\":\"failing\"}",
                    false,
                    elapsedMs(startNanos),
                    WebhookDispatchErrorCategory.HTTP_ERROR,
                    "Sandbox simulated flaky failure on attempt " + attempt + " of " + failCount
            );
        }

        return new WebhookDispatchResult(
                true,
                200,
                null,
                "{\"sandbox\":true,\"mode\":\"flaky\",\"attempt\":" + attempt + ",\"status\":\"recovered\"}",
                false,
                elapsedMs(startNanos),
                WebhookDispatchErrorCategory.NONE,
                null
        );
    }

    private String extractMode(URI uri) {
        String path = uri.getPath();
        if (path == null || path.isBlank() || "/".equals(path)) {
            return null;
        }
        String stripped = path.startsWith("/") ? path.substring(1) : path;
        int slashIdx = stripped.indexOf('/');
        String firstSegment = slashIdx >= 0 ? stripped.substring(0, slashIdx) : stripped;
        return firstSegment.isBlank() ? null : firstSegment.toLowerCase(Locale.ROOT);
    }

    private String extractQueryParam(URI uri, String paramName) {
        String query = uri.getRawQuery();
        if (query == null || query.isBlank()) {
            return null;
        }
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(paramName)) {
                return pair.substring(eq + 1);
            }
        }
        return null;
    }

    private int parsePositiveIntOrDefault(String raw, int defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            int parsed = Integer.parseInt(raw.trim());
            return parsed > 0 ? parsed : defaultValue;
        } catch (NumberFormatException ex) {
            return defaultValue;
        }
    }

    private WebhookDispatchResult invalidSandboxResult(long startNanos, String message) {
        return new WebhookDispatchResult(
                false,
                null,
                null,
                null,
                false,
                elapsedMs(startNanos),
                WebhookDispatchErrorCategory.INVALID_REQUEST,
                message
        );
    }

    private long elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000L;
    }
}