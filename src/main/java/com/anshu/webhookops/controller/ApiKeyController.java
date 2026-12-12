package com.anshu.webhookops.controller;

import com.anshu.webhookops.dto.ApiKeyCreatedResponse;
import com.anshu.webhookops.dto.ApiKeyResponse;
import com.anshu.webhookops.dto.CreateApiKeyRequest;
import com.anshu.webhookops.security.TenantPrincipal;
import com.anshu.webhookops.service.ApiKeyService;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/api-keys")
@SecurityRequirement(name = "bearerAuth")
@PreAuthorize("hasRole('ADMIN')")
public class ApiKeyController {

    private final ApiKeyService apiKeyService;

    public ApiKeyController(ApiKeyService apiKeyService) {
        this.apiKeyService = apiKeyService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public ApiKeyCreatedResponse createApiKey(
            @Valid @RequestBody CreateApiKeyRequest request,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return apiKeyService.createApiKey(request, principal);
    }

    @GetMapping
    public List<ApiKeyResponse> listApiKeys(
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return apiKeyService.listApiKeys(principal);
    }

    @DeleteMapping("/{id}")
    public ApiKeyResponse revokeApiKey(
            @PathVariable UUID id,
            @AuthenticationPrincipal TenantPrincipal principal
    ) {
        return apiKeyService.revokeApiKey(id, principal);
    }
}