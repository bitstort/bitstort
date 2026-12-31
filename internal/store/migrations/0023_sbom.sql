-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The software bill of materials of a release: the file as it was
-- uploaded, compressed, and the packages it names. It is beside the
-- files of the release and is not sent to devices. It stays when a
-- deployed release is deleted and only marked so, as the record of what
-- the devices ran.
CREATE TABLE sboms (
    release_id   bigint PRIMARY KEY REFERENCES releases (id) ON DELETE CASCADE,
    tenant_id    bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    filename     text NOT NULL,
    format       text NOT NULL CHECK (format IN ('spdx', 'cyclonedx')),
    spec_version text NOT NULL DEFAULT '',
    -- The name the document gives itself.
    name         text NOT NULL DEFAULT '',
    -- Size and hash of the file as uploaded.
    size         bigint NOT NULL,
    sha256       text NOT NULL,
    packages     integer NOT NULL,
    components   integer NOT NULL,
    -- The file, gzip compressed.
    content      bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL DEFAULT ''
);
ALTER TABLE sboms ENABLE ROW LEVEL SECURITY;
ALTER TABLE sboms FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sboms
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');

CREATE TABLE sbom_packages (
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    release_id bigint NOT NULL REFERENCES sboms (release_id) ON DELETE CASCADE,
    name       text NOT NULL,
    version    text NOT NULL DEFAULT '',
    -- The software the package is a part of.
    component  text NOT NULL,
    license    text NOT NULL DEFAULT '',
    purl       text NOT NULL DEFAULT '',
    cpe        text NOT NULL DEFAULT '',
    PRIMARY KEY (release_id, name, version)
);
CREATE INDEX sbom_packages_component ON sbom_packages (tenant_id, lower(component));
ALTER TABLE sbom_packages ENABLE ROW LEVEL SECURITY;
ALTER TABLE sbom_packages FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sbom_packages
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');
