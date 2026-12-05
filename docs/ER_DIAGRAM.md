# Database ER diagram

![ER diagram](er_diagram.png)

```mermaid
erDiagram
    TENANTS ||--o{ MEMBERSHIPS : has
    USERS ||--o{ MEMBERSHIPS : joins
    TENANTS ||--o{ ROLES : owns
    MEMBERSHIPS ||--o{ USER_ROLES : receives
    ROLES ||--o{ USER_ROLES : "assigned as"
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : "mapped by"
    MEMBERSHIPS ||--o{ REFRESH_TOKENS : "signs in"
    TENANTS ||--o{ AUDIT_LOGS : records
    USERS |o--o{ AUDIT_LOGS : performs

    TENANTS {
        uuid id PK
        varchar name
        varchar code UK
        varchar status
        timestamptz created_at
        timestamptz updated_at
    }
    USERS {
        uuid id PK
        varchar email UK
        text password_hash
        boolean is_platform_admin
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
    }
    MEMBERSHIPS {
        uuid tenant_id PK, FK
        uuid user_id PK, FK
        varchar full_name
        varchar status
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
    }
    ROLES {
        uuid id PK
        uuid tenant_id FK
        varchar name
        varchar description
        boolean is_system
        timestamptz created_at
        timestamptz updated_at
    }
    PERMISSIONS {
        uuid id PK
        varchar resource
        varchar action
        varchar description
        timestamptz created_at
    }
    ROLE_PERMISSIONS {
        uuid tenant_id PK, FK
        uuid role_id PK, FK
        uuid permission_id PK, FK
    }
    USER_ROLES {
        uuid tenant_id PK, FK
        uuid user_id PK, FK
        uuid role_id PK, FK
        timestamptz created_at
    }
    REFRESH_TOKENS {
        uuid id PK
        uuid family_id
        uuid tenant_id FK
        uuid user_id FK
        timestamptz expires_at
        timestamptz revoked_at
        timestamptz created_at
    }
    AUDIT_LOGS {
        bigint id PK
        uuid tenant_id FK
        uuid actor_id FK
        varchar action
        varchar target_type
        varchar target_id
        jsonb details
        timestamptz created_at
    }
```
