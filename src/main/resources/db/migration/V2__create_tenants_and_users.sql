-- Stores each company using WebhookOps
CREATE TABLE tenants (
                         id UUID PRIMARY KEY,
                         name VARCHAR(150) NOT NULL,
                         created_at TIMESTAMPTZ NOT NULL
);
-- Stores users belonging to each tenant
CREATE TABLE users (
                       id UUID PRIMARY KEY,
                       tenant_id UUID NOT NULL,
                       email VARCHAR(255) NOT NULL,
                       password_hash VARCHAR(255) NOT NULL,
                       role VARCHAR(20) NOT NULL,
                       created_at TIMESTAMPTZ NOT NULL,

                       CONSTRAINT fk_users_tenant
                           FOREIGN KEY (tenant_id)
                               REFERENCES tenants(id),

                       CONSTRAINT chk_users_role
                           CHECK (role IN ('ADMIN', 'MEMBER'))
);

-- Speeds up queries that find users by tenant
CREATE INDEX idx_users_tenant_id ON users(tenant_id);
-- Prevent duplicate emails regardless of capitalization
CREATE UNIQUE INDEX idx_users_email_lower
    ON users (LOWER(email));