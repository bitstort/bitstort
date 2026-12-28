-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A tenant can be told about its alerts: the server posts each one to an
-- address the tenant names. The secret signs the message; empty for none.
ALTER TABLE tenants
    ADD COLUMN alert_webhook_url    text NOT NULL DEFAULT '' CHECK (length(alert_webhook_url) <= 500),
    ADD COLUMN alert_webhook_secret text NOT NULL DEFAULT '' CHECK (length(alert_webhook_secret) <= 200);

-- What is to be sent. A row is written together with the alert it tells
-- of, and sent afterwards, so that a slow receiver holds nothing up.
CREATE TABLE webhook_deliveries (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    event      text NOT NULL,
    payload    jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    attempts   integer NOT NULL DEFAULT 0,
    next_try   timestamptz NOT NULL DEFAULT now(),
    -- Set when it was delivered, or given up; last_error says which.
    done_at    timestamptz,
    last_error text NOT NULL DEFAULT ''
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_try) WHERE done_at IS NULL;
ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webhook_deliveries
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');
