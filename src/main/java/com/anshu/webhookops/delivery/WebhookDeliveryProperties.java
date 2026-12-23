package com.anshu.webhookops.delivery;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "webhookops.delivery")
public class WebhookDeliveryProperties {

    private long connectTimeoutMs = 3000;
    private long responseTimeoutMs = 5000;
    private int maxResponseBodyBytes = 4096;
    private long sandboxTimeoutDelayMs = 50;

    public long getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(long connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public long getResponseTimeoutMs() {
        return responseTimeoutMs;
    }

    public void setResponseTimeoutMs(long responseTimeoutMs) {
        this.responseTimeoutMs = responseTimeoutMs;
    }

    public int getMaxResponseBodyBytes() {
        return maxResponseBodyBytes;
    }

    public void setMaxResponseBodyBytes(int maxResponseBodyBytes) {
        this.maxResponseBodyBytes = maxResponseBodyBytes;
    }

    public long getSandboxTimeoutDelayMs() {
        return sandboxTimeoutDelayMs;
    }

    public void setSandboxTimeoutDelayMs(long sandboxTimeoutDelayMs) {
        this.sandboxTimeoutDelayMs = sandboxTimeoutDelayMs;
    }
}