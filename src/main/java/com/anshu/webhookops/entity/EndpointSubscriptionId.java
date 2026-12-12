package com.anshu.webhookops.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

@Embeddable
public class EndpointSubscriptionId implements Serializable {

    @Column(name = "tenant_id")
    private UUID tenantId;

    @Column(name = "endpoint_id")
    private UUID endpointId;

    @Column(name = "event_type", length = 100)
    private String eventType;

    protected EndpointSubscriptionId() {
        // Required by JPA
    }

    public EndpointSubscriptionId(UUID tenantId, UUID endpointId, String eventType) {
        this.tenantId = tenantId;
        this.endpointId = endpointId;
        this.eventType = eventType;
    }

    public UUID getTenantId() {
        return tenantId;
    }

    public UUID getEndpointId() {
        return endpointId;
    }

    public String getEventType() {
        return eventType;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof EndpointSubscriptionId that)) return false;
        return Objects.equals(tenantId, that.tenantId)
                && Objects.equals(endpointId, that.endpointId)
                && Objects.equals(eventType, that.eventType);
    }

    @Override
    public int hashCode() {
        return Objects.hash(tenantId, endpointId, eventType);
    }
}