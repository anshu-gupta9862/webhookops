package com.anshu.webhookops.dto;

import com.anshu.webhookops.entity.Role;

import java.time.Instant;
import java.util.UUID;

public record UserResponse(
        UUID id,
        String email,
        Role role,
        UUID tenantId,
        Instant createdAt
) {
}