package com.anshu.webhookops.delivery;

public record WebhookDispatchResult(
        boolean delivered,
        Integer httpStatus,
        String retryAfterHeader,
        String responseBody,
        boolean responseBodyTruncated,
        long latencyMs,
        WebhookDispatchErrorCategory errorCategory,
        String errorMessage
) {
}