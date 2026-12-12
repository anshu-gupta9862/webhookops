package com.anshu.webhookops.dto;

import com.anshu.webhookops.entity.EndpointStatus;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record EndpointCreatedResponse(
        UUID id,
        String url,
        String description,
        EndpointStatus status,
        List<String> eventTypes,
        String signingSecret,
        Instant createdAt,
        Instant updatedAt
) {
}