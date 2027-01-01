-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The check of releases against a public database of vulnerabilities
-- (the NVD). The SBOM of a release says what the build knew on the day
-- it was made; vulnerabilities that were found later are found by asking
-- again. The server asks only if whoever runs it switched this on, and
-- only about the releases of tenants that chose it: the names of the
-- software go to the database.
ALTER TABLE tenants ADD COLUMN cve_check boolean NOT NULL DEFAULT false;

-- The webhook can tell of what the check finds.
ALTER TABLE tenants DROP CONSTRAINT tenants_webhook_events_check;
ALTER TABLE tenants ADD CONSTRAINT tenants_webhook_events_check
    CHECK (webhook_events <@ ARRAY['alerts', 'rollouts', 'deployments', 'deployment_failures', 'devices', 'vulnerabilities']);

-- What the database says, kept by product ("vendor:name", the vendor *
-- where the SBOM names none). It is public knowledge and the same for
-- every tenant, so it is kept once and belongs to no tenant.
CREATE TABLE cve_products (
    product    text PRIMARY KEY,
    -- When the product was last asked about with success.
    checked_at timestamptz,
    -- Up to when the changes of the database were taken in.
    synced_to  timestamptz,
    entries    integer NOT NULL DEFAULT 0,
    -- Why the last try failed; empty when it did not.
    error      text NOT NULL DEFAULT '',
    next_try   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cve_products_due ON cve_products (next_try);

CREATE TABLE cve_entries (
    product   text NOT NULL REFERENCES cve_products (product) ON DELETE CASCADE,
    id        text NOT NULL,
    severity  text NOT NULL DEFAULT '',
    score     real NOT NULL DEFAULT 0,
    summary   text NOT NULL DEFAULT '',
    published timestamptz,
    modified  timestamptz,
    -- The versions that are vulnerable, as ranges.
    ranges    jsonb NOT NULL,
    PRIMARY KEY (product, id)
);

-- What was found for a release: a vulnerability of the database that is
-- about a piece of software in the version the release has.
CREATE TABLE release_cves (
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    release_id bigint NOT NULL REFERENCES sboms (release_id) ON DELETE CASCADE,
    id         text NOT NULL,
    product    text NOT NULL,
    component  text NOT NULL,
    version    text NOT NULL DEFAULT '',
    severity   text NOT NULL DEFAULT '',
    score      real NOT NULL DEFAULT 0,
    summary    text NOT NULL DEFAULT '',
    -- open, or what the SBOM itself says of it: the build fixed it, or
    -- it does not affect the software.
    state      text NOT NULL CHECK (state IN ('open', 'fixed', 'not_affected')),
    found_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (release_id, id, component)
);
CREATE INDEX release_cves_open ON release_cves (tenant_id, id) WHERE state = 'open';
CREATE INDEX release_cves_product ON release_cves (product);
ALTER TABLE release_cves ENABLE ROW LEVEL SECURITY;
ALTER TABLE release_cves FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON release_cves
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');

-- When the release was last compared with what the database says; null:
-- not yet, or the SBOM is new.
ALTER TABLE sboms ADD COLUMN cve_checked_at timestamptz;
