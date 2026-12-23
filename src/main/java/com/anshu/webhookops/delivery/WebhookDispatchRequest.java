package com.anshu.webhookops.delivery;

import java.util.Map;

public record WebhookDispatchRequest(
        String url,
        String payloadJson,
        Map<String, String> headers
) {
    public WebhookDispatchRequest {
        headers = headers == null ? Map.of() : Map.copyOf(headers);
    }
}