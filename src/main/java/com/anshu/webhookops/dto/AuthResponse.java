package com.anshu.webhookops.dto;

public record AuthResponse(
        String token,
        String tokenType,
        UserResponse user
) {
}