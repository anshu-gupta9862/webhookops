package com.anshu.webhookops.dto;

import com.anshu.webhookops.entity.EndpointStatus;

import java.util.List;

public record UpdateEndpointRequest(
        String url,
        String description,
        EndpointStatus status,
        List<String> eventTypes
) {
}