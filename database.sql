-- multi_tenant_system : complete database script (schema + permissions + demo data)
-- Usage:  createdb -U postgres multi_tenant_system
--         psql -U postgres -d multi_tenant_system -f database.sql
-- Demo passwords are all Password@123 (local use only).
BEGIN;

CREATE TABLE tenants (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       VARCHAR(150) NOT NULL,
    code       VARCHAR(50)  NOT NULL UNIQUE CHECK (code ~ '^[a-z0-9][a-z0-9-]{1,49}$'),
    status     VARCHAR(20)  NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- Global identity. One user may belong to many tenants.
CREATE TABLE users (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email             VARCHAR(254) NOT NULL UNIQUE CHECK (email = lower(email)),
    password_hash     TEXT         NOT NULL,
    is_platform_admin BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ
);

CREATE TABLE memberships (
    tenant_id  UUID         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id    UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    full_name  VARCHAR(100) NOT NULL,
    status     VARCHAR(20)  NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        VARCHAR(50)  NOT NULL,
    description VARCHAR(255) NOT NULL DEFAULT '',
    is_system   BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

CREATE TABLE permissions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    resource    VARCHAR(50)  NOT NULL,
    action      VARCHAR(50)  NOT NULL,
    description VARCHAR(255) NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    UNIQUE (resource, action)
);

-- Composite foreign keys make cross-tenant links impossible at database level.
CREATE TABLE role_permissions (
    tenant_id     UUID NOT NULL,
    role_id       UUID NOT NULL,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, role_id, permission_id),
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE user_roles (
    tenant_id  UUID        NOT NULL,
    user_id    UUID        NOT NULL,
    role_id    UUID        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, role_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES memberships(tenant_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, role_id) REFERENCES roles(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE refresh_tokens (
    id         UUID PRIMARY KEY,              -- JWT "jti"
    family_id  UUID        NOT NULL,          -- one login session
    tenant_id  UUID        NOT NULL,
    user_id    UUID        NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES memberships(tenant_id, user_id) ON DELETE CASCADE
);

CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   UUID         NOT NULL REFERENCES tenants(id),
    actor_id    UUID         REFERENCES users(id),
    action      VARCHAR(60)  NOT NULL,
    target_type VARCHAR(40)  NOT NULL,
    target_id   VARCHAR(64),
    details     JSONB        NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- Tenant-scoped indexes (every list query leads with tenant_id).
CREATE UNIQUE INDEX ux_roles_tenant_name      ON roles (tenant_id, lower(name));
CREATE INDEX ix_memberships_tenant_created    ON memberships (tenant_id, created_at DESC, user_id) WHERE deleted_at IS NULL;
CREATE INDEX ix_memberships_user              ON memberships (user_id);
CREATE INDEX ix_user_roles_role               ON user_roles (tenant_id, role_id);
CREATE INDEX ix_role_permissions_permission   ON role_permissions (permission_id);
CREATE INDEX ix_refresh_tokens_member         ON refresh_tokens (tenant_id, user_id) WHERE revoked_at IS NULL;
CREATE INDEX ix_refresh_tokens_user           ON refresh_tokens (user_id) WHERE revoked_at IS NULL;
CREATE INDEX ix_refresh_tokens_family         ON refresh_tokens (family_id);
CREATE INDEX ix_audit_tenant_created          ON audit_logs (tenant_id, created_at DESC, id DESC);
CREATE INDEX ix_audit_tenant_action           ON audit_logs (tenant_id, action, created_at DESC);
CREATE INDEX ix_audit_tenant_actor            ON audit_logs (tenant_id, actor_id, created_at DESC);
CREATE INDEX ix_audit_tenant_target           ON audit_logs (tenant_id, target_type, target_id);

INSERT INTO permissions (resource, action, description) VALUES
 ('tenant','read','View own organization'),
 ('user','create','Create users'),
 ('user','read','View and list users'),
 ('user','update','Update users'),
 ('user','delete','Soft-delete users'),
 ('role','create','Create roles'),
 ('role','read','View roles and assignments'),
 ('role','update','Update roles'),
 ('role','delete','Delete roles'),
 ('role','assign','Assign roles to users'),
 ('permission','read','View permission catalog'),
 ('permission','assign','Map permissions to roles'),
 ('audit','read','View audit logs')
ON CONFLICT (resource, action) DO NOTHING;

-- Tell the application's migration runner these are already applied.
CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());
INSERT INTO schema_migrations (version) VALUES ('000001_init'), ('000002_permissions');

-- Demo data for LOCAL USE ONLY. Every demo password is: Password@123
-- Safe to run repeatedly.

INSERT INTO tenants (id, name, code) VALUES
 ('11111111-1111-1111-1111-111111111111','Platform','platform'),
 ('22222222-2222-2222-2222-222222222222','Acme Corp','acme'),
 ('33333333-3333-3333-3333-333333333333','Globex Inc','globex')
ON CONFLICT DO NOTHING;

INSERT INTO users (id, email, password_hash, is_platform_admin) VALUES
 ('aaaaaaaa-0000-0000-0000-000000000001','super@platform.local','pbkdf2-sha256$600000$OdMBMpM9SJzLiLeLsB+MhQ$Ij9TwcW1O23Qh4qWpbezcNEuixaYCGiHWpaa1g7VKSE',TRUE),
 ('aaaaaaaa-0000-0000-0000-000000000002','admin@acme.local','pbkdf2-sha256$600000$cLXMMWBLWhfHJhzDsTOoLA$DZ3fXTmAlRR5k/4g3lWDbxhh4eKV+guTdPvbKHlfS+o',FALSE),
 ('aaaaaaaa-0000-0000-0000-000000000003','viewer@acme.local','pbkdf2-sha256$600000$Lh9R3qNc5YX7Xjq04A3arg$Stu+tJmjpi0spOE73TnOip8MJAFShUugWXk+25gktV0',FALSE),
 ('aaaaaaaa-0000-0000-0000-000000000004','admin@globex.local','pbkdf2-sha256$600000$Sn1euHR57Qku3WDxJpPYiw$56R6VfVDxjCzR3XUFWBLu6FRCML7FUItIlsBshQtwmI',FALSE)
ON CONFLICT DO NOTHING;

-- viewer@acme.local belongs to two tenants.
INSERT INTO memberships (tenant_id, user_id, full_name) VALUES
 ('11111111-1111-1111-1111-111111111111','aaaaaaaa-0000-0000-0000-000000000001','Super Admin'),
 ('22222222-2222-2222-2222-222222222222','aaaaaaaa-0000-0000-0000-000000000002','Acme Admin'),
 ('22222222-2222-2222-2222-222222222222','aaaaaaaa-0000-0000-0000-000000000003','Acme Viewer'),
 ('33333333-3333-3333-3333-333333333333','aaaaaaaa-0000-0000-0000-000000000004','Globex Admin'),
 ('33333333-3333-3333-3333-333333333333','aaaaaaaa-0000-0000-0000-000000000003','Acme Viewer')
ON CONFLICT DO NOTHING;

INSERT INTO roles (id, tenant_id, name, description, is_system) VALUES
 ('bbbbbbbb-0000-0000-0000-000000000001','11111111-1111-1111-1111-111111111111','admin','Full access within the tenant',TRUE),
 ('bbbbbbbb-0000-0000-0000-000000000002','22222222-2222-2222-2222-222222222222','admin','Full access within the tenant',TRUE),
 ('bbbbbbbb-0000-0000-0000-000000000003','33333333-3333-3333-3333-333333333333','admin','Full access within the tenant',TRUE),
 ('bbbbbbbb-0000-0000-0000-000000000004','22222222-2222-2222-2222-222222222222','viewer','Read-only access',FALSE)
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT r.tenant_id, r.id, p.id FROM roles r CROSS JOIN permissions p WHERE r.is_system
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (tenant_id, role_id, permission_id)
SELECT '22222222-2222-2222-2222-222222222222', 'bbbbbbbb-0000-0000-0000-000000000004', id FROM permissions WHERE action = 'read' AND resource IN ('tenant','user','role')
ON CONFLICT DO NOTHING;

-- Seed roles only for memberships that are still live.
INSERT INTO user_roles (tenant_id, user_id, role_id)
SELECT v.t::uuid, v.u::uuid, v.r::uuid FROM (VALUES
 ('11111111-1111-1111-1111-111111111111','aaaaaaaa-0000-0000-0000-000000000001','bbbbbbbb-0000-0000-0000-000000000001'),
 ('22222222-2222-2222-2222-222222222222','aaaaaaaa-0000-0000-0000-000000000002','bbbbbbbb-0000-0000-0000-000000000002'),
 ('22222222-2222-2222-2222-222222222222','aaaaaaaa-0000-0000-0000-000000000003','bbbbbbbb-0000-0000-0000-000000000004'),
 ('33333333-3333-3333-3333-333333333333','aaaaaaaa-0000-0000-0000-000000000004','bbbbbbbb-0000-0000-0000-000000000003')
) AS v(t,u,r)
JOIN memberships m ON m.tenant_id = v.t::uuid AND m.user_id = v.u::uuid AND m.deleted_at IS NULL
JOIN roles ro ON ro.tenant_id = v.t::uuid AND ro.id = v.r::uuid
ON CONFLICT DO NOTHING;

COMMIT;
