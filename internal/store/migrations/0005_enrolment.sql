-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Enrolment with a device key: a device proves that it holds a key, and
-- somebody of the tenant decides whether the key is accepted for the
-- controller id it claims.

ALTER TABLE tenants ADD COLUMN auth_device_key boolean NOT NULL DEFAULT false;

CREATE TABLE enrolments (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    controller_id text NOT NULL,
    -- The public key as DER SubjectPublicKeyInfo, and its SHA-256 in hex.
    public_key    bytea NOT NULL,
    fingerprint   text NOT NULL,
    status        text NOT NULL CHECK (status IN ('pending', 'preauthorized', 'accepted', 'rejected')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz,
    address       text NOT NULL DEFAULT '',
    decided_at    timestamptz,
    decided_by    text NOT NULL DEFAULT '',
    UNIQUE (tenant_id, controller_id, fingerprint)
);
-- A device has one accepted key.
CREATE UNIQUE INDEX enrolments_one_accepted ON enrolments (tenant_id, controller_id) WHERE status = 'accepted';
CREATE INDEX enrolments_status ON enrolments (tenant_id, status);

ALTER TABLE enrolments ENABLE ROW LEVEL SECURITY;
ALTER TABLE enrolments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON enrolments
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');
