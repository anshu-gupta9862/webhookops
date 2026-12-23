package com.anshu.webhookops.delivery;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class InternalSandboxReceiverTest {

    private InternalSandboxReceiver receiver;

    @BeforeEach
    void setUp() {
        WebhookDeliveryProperties props = new WebhookDeliveryProperties();
        props.setSandboxTimeoutDelayMs(25);
        receiver = new InternalSandboxReceiver(props);
    }

    @Test
    void mode200ReturnsImmediateSuccess() {
        WebhookDispatchResult result = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/200", "{\"event\":\"ping\"}", Map.of()));

        assertThat(result.delivered()).isTrue();
        assertThat(result.httpStatus()).isEqualTo(200);
        assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.NONE);
        assertThat(result.errorMessage()).isNull();
        assertThat(result.responseBody()).contains("\"mode\":\"200\"");
    }

    @Test
    void mode500ReturnsSimulatedServerError() {
        WebhookDispatchResult result = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/500", "{}", Map.of()));

        assertThat(result.delivered()).isFalse();
        assertThat(result.httpStatus()).isEqualTo(500);
        assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.HTTP_ERROR);
        assertThat(result.responseBody()).contains("\"mode\":\"500\"");
    }

    @Test
    void mode429ReturnsDefaultAndCustomRetryAfterHeader() {
        WebhookDispatchResult defaultResult = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/429", "{}", Map.of()));

        assertThat(defaultResult.delivered()).isFalse();
        assertThat(defaultResult.httpStatus()).isEqualTo(429);
        assertThat(defaultResult.retryAfterHeader()).isEqualTo("30");
        assertThat(defaultResult.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.HTTP_ERROR);

        WebhookDispatchResult customResult = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/429?retryAfter=90", "{}", Map.of()));

        assertThat(customResult.delivered()).isFalse();
        assertThat(customResult.httpStatus()).isEqualTo(429);
        assertThat(customResult.retryAfterHeader()).isEqualTo("90");
    }

    @Test
    void modeTimeoutReturnsTimeoutFailure() {
        WebhookDispatchResult result = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/timeout", "{}", Map.of()));

        assertThat(result.delivered()).isFalse();
        assertThat(result.httpStatus()).isNull();
        assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.TIMEOUT);
        assertThat(result.latencyMs()).isGreaterThanOrEqualTo(20L);
    }

    @Test
    void modeFlakyFailsDeterministicallyThenRecovers() {
        String url = "https://sandbox.webhookops.internal/flaky/order-demo?failCount=2";
        WebhookDispatchRequest req = new WebhookDispatchRequest(url, "{}", Map.of());

        WebhookDispatchResult attempt1 = receiver.receive(req);
        WebhookDispatchResult attempt2 = receiver.receive(req);
        WebhookDispatchResult attempt3 = receiver.receive(req);

        assertThat(attempt1.delivered()).isFalse();
        assertThat(attempt1.httpStatus()).isEqualTo(500);

        assertThat(attempt2.delivered()).isFalse();
        assertThat(attempt2.httpStatus()).isEqualTo(500);

        assertThat(attempt3.delivered()).isTrue();
        assertThat(attempt3.httpStatus()).isEqualTo(200);
        assertThat(attempt3.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.NONE);

        // Different path key starts its own independent counter at attempt 1
        WebhookDispatchResult separateKey = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/flaky/other-demo", "{}", Map.of()));
        assertThat(separateKey.delivered()).isFalse();
        assertThat(separateKey.httpStatus()).isEqualTo(500);
    }

    @Test
    void rejectsUnsupportedSandboxMode() {
        WebhookDispatchResult result = receiver.receive(
                new WebhookDispatchRequest("https://sandbox.webhookops.internal/999", "{}", Map.of()));

        assertThat(result.delivered()).isFalse();
        assertThat(result.httpStatus()).isNull();
        assertThat(result.errorCategory()).isEqualTo(WebhookDispatchErrorCategory.INVALID_REQUEST);
    }
}