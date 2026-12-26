-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Initial schema. Every table that holds a tenant's data carries tenant_id
-- and is protected by row-level security: a transaction sees only the rows
-- of the tenant named in the setting app.tenant_id, or all rows when
-- app.provider is 'on'. FORCE makes this hold for the table owner too.
-- The server must not connect as a superuser or with BYPASSRLS.

CREATE TABLE tenants (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name               text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$'),
    display_name       text NOT NULL DEFAULT '',
    status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    polling_seconds    integer NOT NULL DEFAULT 300 CHECK (polling_seconds BETWEEN 10 AND 86399),
    auth_target_token  boolean NOT NULL DEFAULT true,
    auth_gateway_token boolean NOT NULL DEFAULT false,
    gateway_token_hash bytea,
    max_devices        integer,
    max_storage_bytes  bigint,
    -- login settings of the tenant's own identity provider; NULL means the
    -- provider's identity provider is used.
    login_settings     jsonb,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX tenants_name_lower ON tenants (lower(name));

-- API tokens for the management API. tenant_id NULL is a provider token.
-- No row-level security: a token is looked up before the tenant is known.
CREATE TABLE api_tokens (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint REFERENCES tenants (id) ON DELETE CASCADE,
    name       text NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used  timestamptz
);

CREATE TABLE server_secrets (
    name  text PRIMARY KEY,
    value bytea NOT NULL
);

CREATE TABLE releases (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       text NOT NULL,
    version    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name, version)
);

-- One .swu and zero or more .zck files per release.
CREATE TABLE artifacts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    release_id bigint NOT NULL REFERENCES releases (id) ON DELETE CASCADE,
    filename   text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('swu', 'zck')),
    size       bigint NOT NULL,
    sha1       text NOT NULL,
    md5        text NOT NULL,
    sha256     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (release_id, filename)
);
CREATE UNIQUE INDEX artifacts_one_swu ON artifacts (release_id) WHERE kind = 'swu';
CREATE INDEX artifacts_blob ON artifacts (tenant_id, sha256);

CREATE TABLE devices (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id            bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    controller_id        text NOT NULL CHECK (controller_id ~ '^[A-Za-z0-9_.:@-]{1,128}$'),
    name                 text NOT NULL DEFAULT '',
    token_hash           bytea,
    attributes           jsonb NOT NULL DEFAULT '{}',
    request_attributes   boolean NOT NULL DEFAULT true,
    installed_release_id bigint REFERENCES releases (id) ON DELETE SET NULL,
    last_poll            timestamptz,
    address              text NOT NULL DEFAULT '',
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, controller_id)
);

-- A deployment of one release to one device. DDI calls it an action; the
-- device reads the id as a C int.
CREATE TABLE actions (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (id < 2147483647),
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    device_id  bigint NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    release_id bigint NOT NULL REFERENCES releases (id) ON DELETE RESTRICT,
    kind       text NOT NULL DEFAULT 'forced' CHECK (kind IN ('forced', 'soft')),
    status     text NOT NULL DEFAULT 'pending' CHECK (status IN
                   ('pending', 'retrieved', 'running', 'canceling',
                    'finished', 'error', 'canceled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX actions_device_active ON actions (device_id, id)
    WHERE status IN ('pending', 'retrieved', 'running', 'canceling');

CREATE TABLE action_status (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    action_id    bigint NOT NULL REFERENCES actions (id) ON DELETE CASCADE,
    at           timestamptz NOT NULL DEFAULT now(),
    source       text NOT NULL CHECK (source IN ('device', 'server')),
    execution    text NOT NULL DEFAULT '',
    finished     text NOT NULL DEFAULT '',
    progress_cnt integer,
    progress_of  integer,
    details      jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX action_status_action ON action_status (action_id, id);

-- tenant_id NULL is an event of the provider.
CREATE TABLE audit_log (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id bigint REFERENCES tenants (id) ON DELETE CASCADE,
    at        timestamptz NOT NULL DEFAULT now(),
    actor     text NOT NULL,
    event     text NOT NULL,
    detail    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_tenant ON audit_log (tenant_id, id);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['releases', 'artifacts', 'devices', 'actions',
                             'action_status', 'audit_log']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$
            CREATE POLICY tenant_isolation ON %I
            USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
                   OR current_setting('app.provider', true) = 'on')
            WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
                   OR current_setting('app.provider', true) = 'on')
        $p$, t);
    END LOOP;
END
$$;
