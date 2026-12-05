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
