package com.anshu.webhookops.security;

import com.anshu.webhookops.entity.Role;

import java.util.UUID;

public record TenantPrincipal(
        UUID userId,
        UUID tenantId,
        Role role
) {
}