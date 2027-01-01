-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- What the devices of a tenant downloaded, day by day (UTC): the figure
-- the provider needs to see what a tenant costs, besides its devices and
-- its stored files, which are counted where they are.
CREATE TABLE tenant_usage (
    tenant_id      bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    day            date NOT NULL,
    download_bytes bigint NOT NULL DEFAULT 0,
    -- The requests that sent a part of a file; a delta update makes many.
    requests       bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day)
);
ALTER TABLE tenant_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_usage FORCE ROW LEVEL SECURITY;
-- The provider's alone: a tenant does not read it.
CREATE POLICY provider_only ON tenant_usage
    USING (current_setting('app.provider', true) = 'on')
    WITH CHECK (current_setting('app.provider', true) = 'on');
