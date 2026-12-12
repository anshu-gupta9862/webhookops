-- Stores API keys belonging to each tenant
CREATE TABLE api_keys (
                          id UUID PRIMARY KEY,
                          tenant_id UUID NOT NULL,
                          name VARCHAR(100) NOT NULL,
                          key_prefix VARCHAR(30) NOT NULL,
                          key_hash CHAR(64) NOT NULL,
                          revoked_at TIMESTAMPTZ,
                          last_used_at TIMESTAMPTZ,
                          created_at TIMESTAMPTZ NOT NULL,

                          CONSTRAINT fk_api_keys_tenant
                              FOREIGN KEY (tenant_id)
                                  REFERENCES tenants(id),

                          CONSTRAINT uq_api_keys_hash
                              UNIQUE (key_hash)
);

-- Speeds up queries that find API keys by tenant
CREATE INDEX idx_api_keys_tenant_id ON api_keys(tenant_id);


-- Stores webhook destinations registered by each tenant
CREATE TABLE webhook_endpoints (
                                   id UUID PRIMARY KEY,
                                   tenant_id UUID NOT NULL,
                                   url TEXT NOT NULL,
                                   description TEXT,
                                   status VARCHAR(20) NOT NULL,
                                   signing_secret_encrypted BYTEA NOT NULL,
                                   created_at TIMESTAMPTZ NOT NULL,
                                   updated_at TIMESTAMPTZ NOT NULL,

                                   CONSTRAINT fk_webhook_endpoints_tenant
                                       FOREIGN KEY (tenant_id)
                                           REFERENCES tenants(id),

                                   CONSTRAINT chk_webhook_endpoints_status
                                       CHECK (status IN ('ACTIVE', 'DISABLED')),

                                   CONSTRAINT uq_webhook_endpoints_tenant_id
                                       UNIQUE (tenant_id, id)
);



-- Stores event types subscribed to by each webhook endpoint
CREATE TABLE endpoint_subscriptions (
                                        tenant_id UUID NOT NULL,
                                        endpoint_id UUID NOT NULL,
                                        event_type VARCHAR(100) NOT NULL,

                                        CONSTRAINT pk_endpoint_subscriptions
                                            PRIMARY KEY (tenant_id, endpoint_id, event_type),

                                        CONSTRAINT fk_endpoint_subscriptions_endpoint
                                            FOREIGN KEY (tenant_id, endpoint_id)
                                                REFERENCES webhook_endpoints(tenant_id, id)
                                                ON DELETE CASCADE
);