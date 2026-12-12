package com.anshu.webhookops.dto;

import java.time.Instant;
import java.util.UUID;

public record ApiKeyResponse(
        UUID id,
        String name,
        String keyPrefix,
        Instant revokedAt,
        Instant lastUsedAt,
        Instant createdAt
) {
}