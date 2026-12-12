package com.anshu.webhookops.service;

import com.anshu.webhookops.dto.CreateEndpointRequest;
import com.anshu.webhookops.dto.EndpointCreatedResponse;
import com.anshu.webhookops.dto.EndpointResponse;
import com.anshu.webhookops.dto.UpdateEndpointRequest;
import com.anshu.webhookops.entity.EndpointStatus;
import com.anshu.webhookops.entity.EndpointSubscription;
import com.anshu.webhookops.entity.EndpointSubscriptionId;
import com.anshu.webhookops.entity.Tenant;
import com.anshu.webhookops.entity.WebhookEndpoint;
import com.anshu.webhookops.exception.BadRequestException;
import com.anshu.webhookops.exception.ResourceNotFoundException;
import com.anshu.webhookops.repository.EndpointSubscriptionRepository;
import com.anshu.webhookops.repository.TenantRepository;
import com.anshu.webhookops.repository.WebhookEndpointRepository;
import com.anshu.webhookops.security.TenantPrincipal;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
public class WebhookEndpointService {

    private final WebhookEndpointRepository webhookEndpointRepository;
    private final EndpointSubscriptionRepository endpointSubscriptionRepository;
    private final TenantRepository tenantRepository;
    private final SecretEncryptionService secretEncryptionService;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public WebhookEndpointService(
            WebhookEndpointRepository webhookEndpointRepository,
            EndpointSubscriptionRepository endpointSubscriptionRepository,
            TenantRepository tenantRepository,
            SecretEncryptionService secretEncryptionService,
            Clock clock
    ) {
        this.webhookEndpointRepository = webhookEndpointRepository;
        this.endpointSubscriptionRepository = endpointSubscriptionRepository;
        this.tenantRepository = tenantRepository;
        this.secretEncryptionService = secretEncryptionService;
        this.clock = clock;
    }

    @Transactional
    public EndpointCreatedResponse createEndpoint(
            CreateEndpointRequest request,
            TenantPrincipal principal
    ) {
        String normalizedUrl = validateAndNormalizeUrl(request.url());
        List<String> normalizedEventTypes = validateAndNormalizeEventTypes(request.eventTypes());

        Tenant tenant = tenantRepository.findById(principal.tenantId())
                .orElseThrow(() -> new ResourceNotFoundException("Tenant not found"));

        String plaintextSecret = generateSigningSecret();
        byte[] encryptedSecret = secretEncryptionService.encrypt(plaintextSecret);
        Instant now = clock.instant();

        WebhookEndpoint endpoint = new WebhookEndpoint(
                UUID.randomUUID(),
                tenant,
                normalizedUrl,
                request.description() == null ? null : request.description().trim(),
                EndpointStatus.ACTIVE,
                encryptedSecret,
                now,
                now
        );

        webhookEndpointRepository.save(endpoint);

        List<EndpointSubscription> subscriptions = normalizedEventTypes.stream()
                .map(eventType -> new EndpointSubscription(
                        new EndpointSubscriptionId(principal.tenantId(), endpoint.getId(), eventType),
                        endpoint
                ))
                .toList();

        endpointSubscriptionRepository.saveAll(subscriptions);

        return new EndpointCreatedResponse(
                endpoint.getId(),
                endpoint.getUrl(),
                endpoint.getDescription(),
                endpoint.getStatus(),
                normalizedEventTypes,
                plaintextSecret,
                endpoint.getCreatedAt(),
                endpoint.getUpdatedAt()
        );
    }

    @Transactional(readOnly = true)
    public List<EndpointResponse> listEndpoints(TenantPrincipal principal) {
        UUID tenantId = principal.tenantId();
        List<WebhookEndpoint> endpoints = webhookEndpointRepository.findAllByTenant_Id(tenantId);

        Map<UUID, List<String>> subscriptionsByEndpointId = endpointSubscriptionRepository
                .findAllById_TenantId(tenantId)
                .stream()
                .collect(Collectors.groupingBy(
                        sub -> sub.getId().getEndpointId(),
                        Collectors.mapping(EndpointSubscription::getEventType, Collectors.toList())
                ));

        return endpoints.stream()
                .map(endpoint -> toResponse(
                        endpoint,
                        subscriptionsByEndpointId.getOrDefault(endpoint.getId(), List.of())
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public EndpointResponse getEndpoint(UUID endpointId, TenantPrincipal principal) {
        UUID tenantId = principal.tenantId();
        WebhookEndpoint endpoint = webhookEndpointRepository
                .findByIdAndTenant_Id(endpointId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Webhook endpoint not found"));

        List<String> eventTypes = endpointSubscriptionRepository
                .findAllById_TenantIdAndId_EndpointId(tenantId, endpointId)
                .stream()
                .map(EndpointSubscription::getEventType)
                .toList();

        return toResponse(endpoint, eventTypes);
    }

    @Transactional
    public EndpointResponse updateEndpoint(
            UUID endpointId,
            UpdateEndpointRequest request,
            TenantPrincipal principal
    ) {
        UUID tenantId = principal.tenantId();
        WebhookEndpoint endpoint = webhookEndpointRepository
                .findByIdAndTenant_Id(endpointId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Webhook endpoint not found"));

        String updatedUrl = request.url() != null
                ? validateAndNormalizeUrl(request.url())
                : endpoint.getUrl();

        String updatedDescription = request.description() != null
                ? request.description().trim()
                : endpoint.getDescription();

        EndpointStatus updatedStatus = request.status() != null
                ? request.status()
                : endpoint.getStatus();

        endpoint.update(updatedUrl, updatedDescription, updatedStatus, clock.instant());
        webhookEndpointRepository.save(endpoint);

        List<String> eventTypes;
        if (request.eventTypes() != null) {
            List<String> normalizedEventTypes = validateAndNormalizeEventTypes(request.eventTypes());
            List<EndpointSubscription> existing = endpointSubscriptionRepository
                    .findAllById_TenantIdAndId_EndpointId(tenantId, endpointId);

            endpointSubscriptionRepository.deleteAll(existing);
            endpointSubscriptionRepository.flush();

            List<EndpointSubscription> replacements = normalizedEventTypes.stream()
                    .map(eventType -> new EndpointSubscription(
                            new EndpointSubscriptionId(tenantId, endpointId, eventType),
                            endpoint
                    ))
                    .toList();

            endpointSubscriptionRepository.saveAll(replacements);
            eventTypes = normalizedEventTypes;
        } else {
            eventTypes = endpointSubscriptionRepository
                    .findAllById_TenantIdAndId_EndpointId(tenantId, endpointId)
                    .stream()
                    .map(EndpointSubscription::getEventType)
                    .toList();
        }

        return toResponse(endpoint, eventTypes);
    }

    @Transactional
    public void deleteEndpoint(UUID endpointId, TenantPrincipal principal) {
        UUID tenantId = principal.tenantId();

        WebhookEndpoint endpoint = webhookEndpointRepository
                .findByIdAndTenant_Id(endpointId, tenantId)
                .orElseThrow(() -> new ResourceNotFoundException("Webhook endpoint not found"));

        List<EndpointSubscription> subscriptions = endpointSubscriptionRepository
                .findAllById_TenantIdAndId_EndpointId(tenantId, endpointId);

        endpointSubscriptionRepository.deleteAll(subscriptions);
        endpointSubscriptionRepository.flush();

        webhookEndpointRepository.delete(endpoint);
        webhookEndpointRepository.flush();
    }

    private String validateAndNormalizeUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new BadRequestException("Endpoint URL must not be blank");
        }
        String trimmed = rawUrl.trim();
        try {
            URI uri = URI.create(trimmed);
            String scheme = uri.getScheme();
            if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
                throw new BadRequestException("Endpoint URL must use http or https");
            }
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new BadRequestException("Endpoint URL must contain a valid host");
            }
            return trimmed;
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Invalid endpoint URL syntax");
        }
    }

    private List<String> validateAndNormalizeEventTypes(List<String> rawEventTypes) {
        if (rawEventTypes == null || rawEventTypes.isEmpty()) {
            throw new BadRequestException("At least one event type is required");
        }
        Set<String> deduplicated = new LinkedHashSet<>();
        for (String eventType : rawEventTypes) {
            if (eventType == null || eventType.isBlank()) {
                throw new BadRequestException("Event types must not be blank");
            }
            String trimmed = eventType.trim();
            if (trimmed.length() > 100) {
                throw new BadRequestException("Event type must be at most 100 characters");
            }
            deduplicated.add(trimmed);
        }
        return List.copyOf(deduplicated);
    }

    private String generateSigningSecret() {
        byte[] secretBytes = new byte[32];
        secureRandom.nextBytes(secretBytes);
        return "whsec_" + HexFormat.of().formatHex(secretBytes);
    }

    private EndpointResponse toResponse(WebhookEndpoint endpoint, List<String> eventTypes) {
        return new EndpointResponse(
                endpoint.getId(),
                endpoint.getUrl(),
                endpoint.getDescription(),
                endpoint.getStatus(),
                eventTypes,
                endpoint.getCreatedAt(),
                endpoint.getUpdatedAt()
        );
    }
}