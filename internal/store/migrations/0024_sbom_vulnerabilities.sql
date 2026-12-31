-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- What the SBOM of a release itself says about known vulnerabilities:
-- a build records the ones it has patched and the ones that do not
-- apply. Read from the SBOM when it is uploaded; the server looks
-- nothing up.
ALTER TABLE sboms ADD COLUMN vulnerabilities integer NOT NULL DEFAULT 0;

CREATE TABLE sbom_vulnerabilities (
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    release_id bigint NOT NULL REFERENCES sboms (release_id) ON DELETE CASCADE,
    -- The identifier, such as CVE-2024-1234.
    id         text NOT NULL,
    -- The software it is about.
    component  text NOT NULL,
    version    text NOT NULL DEFAULT '',
    status     text NOT NULL CHECK (status IN ('fixed', 'not_affected', 'affected', 'under_investigation')),
    detail     text NOT NULL DEFAULT '',
    PRIMARY KEY (release_id, id, component)
);
CREATE INDEX sbom_vulnerabilities_id ON sbom_vulnerabilities (tenant_id, upper(id));
ALTER TABLE sbom_vulnerabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE sbom_vulnerabilities FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sbom_vulnerabilities
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');
