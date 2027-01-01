-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- What people decided about a vulnerability that the check found: it
-- does not affect the product, or it is accepted. A decision is about a
-- vulnerability in a piece of software, not in one release: it holds
-- for every release of the tenant that has that software, also those
-- that come later, so that a thing is decided once.
CREATE TABLE cve_decisions (
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id         text NOT NULL,
    component  text NOT NULL,
    decision   text NOT NULL CHECK (decision IN ('not_affected', 'accepted')),
    reason     text NOT NULL,
    decided_by text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id, component)
);
ALTER TABLE cve_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE cve_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON cve_decisions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');

-- A finding says whether its state is a decision of people, and not
-- what the SBOM records.
ALTER TABLE release_cves ADD COLUMN decided boolean NOT NULL DEFAULT false;
ALTER TABLE release_cves DROP CONSTRAINT release_cves_state_check;
ALTER TABLE release_cves ADD CONSTRAINT release_cves_state_check
    CHECK (state IN ('open', 'fixed', 'not_affected', 'accepted'));
