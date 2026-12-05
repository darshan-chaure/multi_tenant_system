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
