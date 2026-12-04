package com.anshu.webhookops.dto;
import java.time.Instant;

public class PingResponse {
    private final String status;
    private final Instant timestamp;
    public PingResponse(String status, Instant timestamp) {
        this.status = status;
        this.timestamp = timestamp;
    }
    public String getStatus() {
        return status;
    }

    public Instant getTimestamp() {
        return timestamp;
    }
}
