package com.anshu.webhookops.service;

import com.anshu.webhookops.dto.ApiKeyCreatedResponse;
import com.anshu.webhookops.dto.ApiKeyResponse;
import com.anshu.webhookops.dto.CreateApiKeyRequest;
import com.anshu.webhookops.entity.ApiKey;
import com.anshu.webhookops.entity.Tenant;
import com.anshu.webhookops.exception.ResourceNotFoundException;
import com.anshu.webhookops.repository.ApiKeyRepository;
import com.anshu.webhookops.repository.TenantRepository;
import com.anshu.webhookops.security.TenantPrincipal;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class ApiKeyService {

    private final ApiKeyRepository apiKeyRepository;
    private final TenantRepository tenantRepository;
    private final ApiKeyCryptoService apiKeyCryptoService;
    private final Clock clock;

    public ApiKeyService(
            ApiKeyRepository apiKeyRepository,
            TenantRepository tenantRepository,
            ApiKeyCryptoService apiKeyCryptoService,
            Clock clock
    ) {
        this.apiKeyRepository = apiKeyRepository;
        this.tenantRepository = tenantRepository;
        this.apiKeyCryptoService = apiKeyCryptoService;
        this.clock = clock;
    }

    @Transactional
    public ApiKeyCreatedResponse createApiKey(
            CreateApiKeyRequest request,
            TenantPrincipal principal
    ) {
        Tenant tenant = tenantRepository.findById(principal.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Tenant not found"));

        String plaintextKey = apiKeyCryptoService.generateApiKey();
        String keyPrefix = apiKeyCryptoService.extractKeyPrefix(plaintextKey);
        String keyHash = apiKeyCryptoService.hashApiKey(plaintextKey);
        Instant now = clock.instant();

        ApiKey apiKey = new ApiKey(
                UUID.randomUUID(),
                tenant,
                request.name().trim(),
                keyPrefix,
                keyHash,
                now
        );

        apiKeyRepository.save(apiKey);

        return new ApiKeyCreatedResponse(
                apiKey.getId(),
                apiKey.getName(),
                apiKey.getKeyPrefix(),
                plaintextKey,
                apiKey.getCreatedAt()
        );
    }

    @Transactional(readOnly = true)
    public List<ApiKeyResponse> listApiKeys(TenantPrincipal principal) {
        return apiKeyRepository.findAllByTenant_Id(principal.tenantId())
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public ApiKeyResponse revokeApiKey(UUID keyId, TenantPrincipal principal) {
        ApiKey apiKey = apiKeyRepository.findByIdAndTenant_Id(keyId, principal.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("API key not found"));

        if (apiKey.getRevokedAt() == null) {
            apiKey.revoke(clock.instant());
            apiKeyRepository.save(apiKey);
        }

        return toResponse(apiKey);
    }

    private ApiKeyResponse toResponse(ApiKey apiKey) {
        return new ApiKeyResponse(
                apiKey.getId(),
                apiKey.getName(),
                apiKey.getKeyPrefix(),
                apiKey.getRevokedAt(),
                apiKey.getLastUsedAt(),
                apiKey.getCreatedAt()
        );
    }
}