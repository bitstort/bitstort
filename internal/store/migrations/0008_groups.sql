-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Groups of devices. A device has a hardware type and a location next to
-- its tags; a group is a name for the devices that match conditions on
-- them, whichever devices those are at the time.

-- hardware is what an operator set. A device without it has the hardware
-- type it reports itself, as the attribute "hardware".
ALTER TABLE devices
    ADD COLUMN hardware text NOT NULL DEFAULT '' CHECK (length(hardware) <= 128),
    ADD COLUMN location text NOT NULL DEFAULT '' CHECK (length(location) <= 128);
CREATE INDEX devices_location ON devices (tenant_id, location) WHERE location <> '';

CREATE TABLE device_groups (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$'),
    -- The conditions: hardware, location, tags, attributes.
    filter     jsonb NOT NULL,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
ALTER TABLE device_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_groups
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');
