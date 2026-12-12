package com.anshu.webhookops.controller;

import com.anshu.webhookops.dto.CreateEndpointRequest;
import com.anshu.webhookops.dto.EndpointCreatedResponse;
import com.anshu.webhookops.dto.EndpointResponse;
import com.anshu.webhookops.dto.UpdateEndpointRequest;
import com.anshu.webhookops.security.TenantPrincipal;
import com.anshu.webhookops.service.WebhookEndpointService;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/endpoints")
@SecurityRequirement(name = "bearerAuth")
public class WebhookEndpointController {

    private final WebhookEndpointService webhookEndpointService;

    public WebhookEndpointController(WebhookEndpointService webhookEndpointService) {
        this.webhookEndpointService = webhookEndpointService;
    }

    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    @ResponseStatus(HttpStatus.CREATED)
    public EndpointCreatedResponse createEndpoint(
            @Valid @RequestBody CreateEndpointRequest request,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return webhookEndpointService.createEndpoint(request, principal);
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN', 'MEMBER')")
    public List<EndpointResponse> listEndpoints(
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return webhookEndpointService.listEndpoints(principal);
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ADMIN', 'MEMBER')")
    public EndpointResponse getEndpoint(
            @PathVariable UUID id,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return webhookEndpointService.getEndpoint(id, principal);
    }

    @PatchMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public EndpointResponse updateEndpoint(
            @PathVariable UUID id,
            @RequestBody UpdateEndpointRequest request,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return webhookEndpointService.updateEndpoint(id, request, principal);
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteEndpoint(
            @PathVariable UUID id,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        webhookEndpointService.deleteEndpoint(id, principal);
    }
}