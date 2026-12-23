package com.anshu.webhookops.delivery;

import org.springframework.stereotype.Component;

/**
 * Top-level webhook dispatcher.
 * Routes reserved internal sandbox URLs in-process and sends all other URLs
 * through the SSRF-protected outbound HTTP client.
 */
@Component
public class WebhookDispatcher {

    private final InternalSandboxReceiver sandboxReceiver;
    private final OutboundWebhookHttpClient outboundHttpClient;

    public WebhookDispatcher(
            InternalSandboxReceiver sandboxReceiver,
            OutboundWebhookHttpClient outboundHttpClient
    ) {
        this.sandboxReceiver = sandboxReceiver;
        this.outboundHttpClient = outboundHttpClient;
    }

    public WebhookDispatchResult dispatch(WebhookDispatchRequest request) {
        if (request == null || request.url() == null || request.url().isBlank()) {
            return new WebhookDispatchResult(
                    false,
                    null,
                    null,
                    null,
                    false,
                    0L,
                    WebhookDispatchErrorCategory.INVALID_REQUEST,
                    "Webhook URL must not be blank"
            );
        }

        if (sandboxReceiver.isSandboxUrl(request.url())) {
            return sandboxReceiver.receive(request);
        }

        return outboundHttpClient.send(request);
    }
}