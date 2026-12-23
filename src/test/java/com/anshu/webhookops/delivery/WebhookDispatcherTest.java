package com.anshu.webhookops.delivery;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookDispatcherTest {

    @Test
    void routesSandboxUrlsInProcessWithoutNetworkCall() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();
        InternalSandboxReceiver sandboxReceiver = new InternalSandboxReceiver(props);
        SsrfSafeDnsResolver dnsResolver = new SsrfSafeDnsResolver(new SsrfIpValidator());

        try (OutboundWebhookHttpClient httpClient = new OutboundWebhookHttpClient(dnsResolver, props)) {
            WebhookDispatcher dispatcher = new WebhookDispatcher(sandboxReceiver, httpClient);

            WebhookDispatchResult okResult = dispatcher.dispatch(
                    new WebhookDispatchRequest("https://sandbox.webhookops.internal/200", "{}", Map.of()));
            WebhookDispatchResult rateLimitResult = dispatcher.dispatch(
                    new WebhookDispatchRequest("https://sandbox.webhookops.internal/429", "{}", Map.of()));

            assertThat(okResult.delivered()).isTrue();
            assertThat(okResult.httpStatus()).isEqualTo(200);

            assertThat(rateLimitResult.delivered()).isFalse();
            assertThat(rateLimitResult.httpStatus()).isEqualTo(429);
            assertThat(rateLimitResult.retryAfterHeader()).isEqualTo("30");
        }
    }

    @Test
    void routesLocalhostLoopbackAndMetadataToOutboundClientAndBlocksThem() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();
        InternalSandboxReceiver sandboxReceiver = new InternalSandboxReceiver(props);
        SsrfSafeDnsResolver dnsResolver = new SsrfSafeDnsResolver(new SsrfIpValidator());

        try (OutboundWebhookHttpClient httpClient = new OutboundWebhookHttpClient(dnsResolver, props)) {
            WebhookDispatcher dispatcher = new WebhookDispatcher(sandboxReceiver, httpClient);

            WebhookDispatchResult localhostRes = dispatcher.dispatch(
                    new WebhookDispatchRequest("http://localhost:8080/sandbox/200", "{}", Map.of()));
            WebhookDispatchResult loopbackRes = dispatcher.dispatch(
                    new WebhookDispatchRequest("http://127.0.0.1:8080/sandbox/200", "{}", Map.of()));
            WebhookDispatchResult metadataRes = dispatcher.dispatch(
                    new WebhookDispatchRequest("http://169.254.169.254/latest/meta-data/", "{}", Map.of()));

            assertThat(localhostRes.delivered()).isFalse();
            assertThat(localhostRes.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.SSRF_BLOCKED);

            assertThat(loopbackRes.delivered()).isFalse();
            assertThat(loopbackRes.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.SSRF_BLOCKED);

            assertThat(metadataRes.delivered()).isFalse();
            assertThat(metadataRes.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.SSRF_BLOCKED);
        }
    }

    @Test
    void rejectsBlankUrl() throws Exception {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();
        InternalSandboxReceiver sandboxReceiver = new InternalSandboxReceiver(props);
        SsrfSafeDnsResolver dnsResolver = new SsrfSafeDnsResolver(new SsrfIpValidator());

        try (OutboundWebhookHttpClient httpClient = new OutboundWebhookHttpClient(dnsResolver, props)) {
            WebhookDispatcher dispatcher = new WebhookDispatcher(sandboxReceiver, httpClient);

            WebhookDispatchResult result = dispatcher.dispatch(
                    new WebhookDispatchRequest("   ", "{}", Map.of()));

            assertThat(result.delivered()).isFalse();
            assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.INVALID_REQUEST);
        }
    }
}