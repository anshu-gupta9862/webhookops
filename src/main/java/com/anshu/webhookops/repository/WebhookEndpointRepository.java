package com.anshu.webhookops.repository;

import com.anshu.webhookops.entity.WebhookEndpoint;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface WebhookEndpointRepository
        extends JpaRepository<WebhookEndpoint, UUID> {

    List<WebhookEndpoint> findAllByTenant_Id(UUID tenantId);

    Optional<WebhookEndpoint> findByIdAndTenant_Id(UUID id, UUID tenantId);
}