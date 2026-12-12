package com.anshu.webhookops.entity;

import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinColumns;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "endpoint_subscriptions")
public class EndpointSubscription {

    @EmbeddedId
    private EndpointSubscriptionId id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumns({
            @JoinColumn(
                    name = "tenant_id",
                    referencedColumnName = "tenant_id",
                    insertable = false,
                    updatable = false
            ),
            @JoinColumn(
                    name = "endpoint_id",
                    referencedColumnName = "id",
                    insertable = false,
                    updatable = false
            )
    })
    private WebhookEndpoint endpoint;

    protected EndpointSubscription() {
        // Required by JPA
    }

    public EndpointSubscription(EndpointSubscriptionId id,
                                WebhookEndpoint endpoint) {
        this.id = id;
        this.endpoint = endpoint;
    }

    public EndpointSubscriptionId getId() {
        return id;
    }

    public WebhookEndpoint getEndpoint() {
        return endpoint;
    }

    public String getEventType() {
        return id.getEventType();
    }
}