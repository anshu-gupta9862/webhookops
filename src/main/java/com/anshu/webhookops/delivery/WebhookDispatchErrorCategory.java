package com.anshu.webhookops.delivery;

public enum WebhookDispatchErrorCategory {
    NONE,
    HTTP_ERROR,
    SSRF_BLOCKED,
    TIMEOUT,
    DNS_ERROR,
    CONNECTION_ERROR,
    INVALID_REQUEST
}