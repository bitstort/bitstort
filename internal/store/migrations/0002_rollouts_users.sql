-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Milestone 2: tags, rollouts, roles, people and sessions, trusted
-- certificate authorities.

ALTER TABLE devices
    ADD COLUMN tags     text[] NOT NULL DEFAULT '{}',
    ADD COLUMN disabled boolean NOT NULL DEFAULT false;
CREATE INDEX devices_tags ON devices USING gin (tags);

ALTER TABLE tenants
    ADD COLUMN auth_certificate boolean NOT NULL DEFAULT false;

ALTER TABLE api_tokens
    ADD COLUMN role text NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'operator', 'viewer'));

-- A rollout brings one release to the devices matching a filter, group by
-- group. The devices and their groups are fixed when it is created.
CREATE TABLE rollouts (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            text NOT NULL,
    release_id      bigint NOT NULL REFERENCES releases (id) ON DELETE RESTRICT,
    kind            text NOT NULL DEFAULT 'forced' CHECK (kind IN ('forced', 'soft')),
    filter          jsonb NOT NULL DEFAULT '{}',
    status          text NOT NULL DEFAULT 'ready' CHECK (status IN
                        ('ready', 'scheduled', 'running', 'paused', 'finished', 'stopped')),
    start_at        timestamptz,
    -- A group is done when this share of its devices has installed.
    success_percent integer NOT NULL DEFAULT 100 CHECK (success_percent BETWEEN 1 AND 100),
    -- The rollout pauses when more than this share of a group has failed.
    error_percent   integer NOT NULL DEFAULT 10 CHECK (error_percent BETWEEN 0 AND 100),
    note            text NOT NULL DEFAULT '',
    created_by      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rollout_groups (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    rollout_id  bigint NOT NULL REFERENCES rollouts (id) ON DELETE CASCADE,
    position    integer NOT NULL,
    -- Share of all devices of the rollout reached once this group is done.
    percent     integer NOT NULL CHECK (percent BETWEEN 1 AND 100),
    status      text NOT NULL DEFAULT 'scheduled' CHECK (status IN ('scheduled', 'running', 'finished')),
    started_at  timestamptz,
    finished_at timestamptz,
    UNIQUE (rollout_id, position)
);

ALTER TABLE actions
    ADD COLUMN rollout_id          bigint REFERENCES rollouts (id) ON DELETE SET NULL,
    -- What the device ran when the action was created: the release a
    -- rollback deploys again.
    ADD COLUMN previous_release_id bigint REFERENCES releases (id) ON DELETE SET NULL;
CREATE INDEX actions_rollout ON actions (rollout_id) WHERE rollout_id IS NOT NULL;

CREATE TABLE rollout_targets (
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    rollout_id bigint NOT NULL REFERENCES rollouts (id) ON DELETE CASCADE,
    group_id   bigint NOT NULL REFERENCES rollout_groups (id) ON DELETE CASCADE,
    device_id  bigint NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    action_id  bigint REFERENCES actions (id) ON DELETE SET NULL,
    -- Set when the group started and the device ran the release already.
    skipped    boolean NOT NULL DEFAULT false,
    PRIMARY KEY (rollout_id, device_id)
);
CREATE INDEX rollout_targets_group ON rollout_targets (group_id);

-- Certificate authorities whose device certificates a tenant accepts.
CREATE TABLE tenant_cas (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        text NOT NULL,
    pem         text NOT NULL,
    fingerprint text NOT NULL,
    subject     text NOT NULL,
    not_after   timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, fingerprint)
);

-- People. tenant_id NULL is a person of the provider. A person is entered
-- by e-mail address and bound to the identity provider's subject at the
-- first login. No row-level security: the login looks a person up before a
-- tenant is known.
CREATE TABLE users (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint REFERENCES tenants (id) ON DELETE CASCADE,
    email      text NOT NULL CHECK (email = lower(email) AND email LIKE '%_@_%'),
    name       text NOT NULL DEFAULT '',
    role       text NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'operator', 'viewer')),
    subject    text,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_login timestamptz,
    UNIQUE NULLS NOT DISTINCT (tenant_id, email)
);

CREATE TABLE sessions (
    id_hash    bytea PRIMARY KEY,
    email      text NOT NULL,
    subject    text NOT NULL,
    name       text NOT NULL DEFAULT '',
    csrf       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['rollouts', 'rollout_groups', 'rollout_targets', 'tenant_cas']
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
