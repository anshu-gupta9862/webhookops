package com.anshu.webhookops.dto;

import com.anshu.webhookops.entity.EndpointStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record EndpointResponse(
        UUID id,
        String url,
        String description,
        EndpointStatus status,
        List<String> eventTypes,
        Instant createdAt,
        Instant updatedAt
) {
}