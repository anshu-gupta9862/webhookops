package com.anshu.webhookops.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "webhook_endpoints")
public class WebhookEndpoint {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false)
    private Tenant tenant;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String url;

    @Column
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private EndpointStatus status;

    @Column(name = "signing_secret_encrypted", nullable = false)
    private byte[] signingSecretEncrypted;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected WebhookEndpoint() {
        // Required by JPA
    }

    public WebhookEndpoint(UUID id, Tenant tenant, String url,
                           String description, EndpointStatus status,
                           byte[] signingSecretEncrypted,
                           Instant createdAt, Instant updatedAt) {
        this.id = id;
        this.tenant = tenant;
        this.url = url;
        this.description = description;
        this.status = status;
        this.signingSecretEncrypted = signingSecretEncrypted;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    public UUID getId() {
        return id;
    }

    public Tenant getTenant() {
        return tenant;
    }

    public String getUrl() {
        return url;
    }

    public String getDescription() {
        return description;
    }

    public EndpointStatus getStatus() {
        return status;
    }

    public byte[] getSigningSecretEncrypted() {
        return signingSecretEncrypted;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void update(String url, String description,
                       EndpointStatus status, Instant updatedAt) {
        this.url = url;
        this.description = description;
        this.status = status;
        this.updatedAt = updatedAt;
    }
}