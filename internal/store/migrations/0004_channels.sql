-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Channels: a device follows a channel, and the release published to the
-- channel is deployed to its devices, also to those that join later.

CREATE TABLE channels (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name         text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$'),
    release_id   bigint REFERENCES releases (id) ON DELETE RESTRICT,
    kind         text NOT NULL DEFAULT 'forced' CHECK (kind IN ('forced', 'soft')),
    -- A device gets the release if it has no deployment of it made since.
    published_at timestamptz,
    published_by text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
ALTER TABLE channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE channels FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON channels
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');

ALTER TABLE devices ADD COLUMN channel_id bigint REFERENCES channels (id) ON DELETE SET NULL;
CREATE INDEX devices_channel ON devices (channel_id) WHERE channel_id IS NOT NULL;
