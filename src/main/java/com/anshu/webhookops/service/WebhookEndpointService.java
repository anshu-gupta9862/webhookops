package com.anshu.webhookops.service;

import com.anshu.webhookops.delivery.InternalSandboxReceiver;
import com.anshu.webhookops.delivery.SsrfIpValidator;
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

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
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
    private final SsrfIpValidator ssrfIpValidator;
    private final InternalSandboxReceiver internalSandboxReceiver;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    public WebhookEndpointService(
            WebhookEndpointRepository webhookEndpointRepository,
            EndpointSubscriptionRepository endpointSubscriptionRepository,
            TenantRepository tenantRepository,
            SecretEncryptionService secretEncryptionService,
            SsrfIpValidator ssrfIpValidator,
            InternalSandboxReceiver internalSandboxReceiver,
            Clock clock
    ) {
        this.webhookEndpointRepository = webhookEndpointRepository;
        this.endpointSubscriptionRepository = endpointSubscriptionRepository;
        this.tenantRepository = tenantRepository;
        this.secretEncryptionService = secretEncryptionService;
        this.ssrfIpValidator = ssrfIpValidator;
        this.internalSandboxReceiver = internalSandboxReceiver;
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
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Invalid endpoint URL syntax");
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new BadRequestException("Endpoint URL must use http or https");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new BadRequestException("Endpoint URL must contain a valid host");
        }
        if (uri.getUserInfo() != null) {
            throw new BadRequestException("Endpoint URL must not contain embedded credentials");
        }

        // Allow reserved internal sandbox URLs only if they target a supported sandbox mode
        if (internalSandboxReceiver.isSandboxUri(uri)) {
            if (!internalSandboxReceiver.isSupportedSandboxUri(uri)) {
                throw new BadRequestException(
                        "Unsupported sandbox URL mode. Allowed modes: /200, /500, /429, /timeout, /flaky"
                );
            }
            return trimmed;
        }

        // Defense-in-depth registration checks (connection-time DNS validation remains authoritative)
        validateHostAtRegistration(uri.getHost());
        return trimmed;
    }

    private void validateHostAtRegistration(String rawHost) {
        String host = rawHost.toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isBlank()) {
            throw new BadRequestException("Endpoint URL must contain a valid host");
        }

        // 1. Block obvious local/internal hostnames (localhost, *.localhost, *.internal such as metadata.google.internal)
        if ("localhost".equals(host) || host.endsWith(".localhost") || host.endsWith(".internal")) {
            throw new BadRequestException("Endpoint URL must not target local or internal hosts");
        }

        // 2. Bracketed IPv6 literal, e.g. [::1] or [::ffff:127.0.0.1]
        if (host.startsWith("[") && host.endsWith("]")) {
            String literal = host.substring(1, host.length() - 1);
            if (literal.contains("%")) {
                throw new BadRequestException("Endpoint URL must not contain IPv6 zone identifiers");
            }
            try {
                InetAddress address = InetAddress.getByName(literal);
                if (ssrfIpValidator.isBlocked(address)) {
                    throw new BadRequestException("Endpoint URL targets a blocked IP address");
                }
            } catch (UnknownHostException ex) {
                throw new BadRequestException("Invalid IPv6 address in endpoint URL");
            }
            return;
        }

        // 3. Standard dotted-quad IPv4 literal (parsed directly into 4 bytes -> zero DNS lookup)
        byte[] ipv4Bytes = tryParseDottedQuadIpv4(host);
        if (ipv4Bytes != null) {
            try {
                InetAddress address = InetAddress.getByAddress(ipv4Bytes);
                if (ssrfIpValidator.isBlocked(address)) {
                    throw new BadRequestException("Endpoint URL targets a blocked IP address");
                }
            } catch (UnknownHostException ex) {
                throw new BadRequestException("Invalid IPv4 address in endpoint URL");
            }
            return;
        }

        // 4. Reject obfuscated numeric IP literals (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
        if (looksLikeObfuscatedNumericIp(host)) {
            throw new BadRequestException("Endpoint URL must not use obfuscated numeric IP addresses");
        }
    }

    private byte[] tryParseDottedQuadIpv4(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            // Reject leading zeros (like "0177") so octal tricks fall through to obfuscated IP check
            if (part.length() > 1 && part.charAt(0) == '0') {
                return null;
            }
            int value = 0;
            for (int c = 0; c < part.length(); c++) {
                char ch = part.charAt(c);
                if (ch < '0' || ch > '9') {
                    return null;
                }
                value = value * 10 + (ch - '0');
            }
            if (value > 255) {
                return null;
            }
            bytes[i] = (byte) value;
        }
        return bytes;
    }

    private boolean looksLikeObfuscatedNumericIp(String host) {
        String[] labels = host.split("\\.", -1);
        String lastLabel = labels[labels.length - 1];
        if (lastLabel.isEmpty()) {
            return true;
        }
        // Valid public DNS TLDs are never purely numeric or 0x-hex literals
        return lastLabel.matches("^[0-9]+$") || lastLabel.matches("^0x[0-9a-f]+$");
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