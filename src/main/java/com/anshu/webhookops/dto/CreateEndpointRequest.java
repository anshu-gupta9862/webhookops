package com.anshu.webhookops.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;

import java.util.List;

public record CreateEndpointRequest(
        @NotBlank String url,
        String description,
        @NotEmpty List<@NotBlank String> eventTypes
) {
}