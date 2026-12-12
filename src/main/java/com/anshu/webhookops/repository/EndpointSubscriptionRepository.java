package com.anshu.webhookops.repository;

import com.anshu.webhookops.entity.EndpointSubscription;
import com.anshu.webhookops.entity.EndpointSubscriptionId;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EndpointSubscriptionRepository
        extends JpaRepository<EndpointSubscription, EndpointSubscriptionId> {

    List<EndpointSubscription> findAllById_TenantIdAndId_EndpointId(
            UUID tenantId,
            UUID endpointId
    );

    List<EndpointSubscription> findAllById_TenantId(UUID tenantId);
}