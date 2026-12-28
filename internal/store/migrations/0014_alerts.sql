-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Alerts on metrics. A rule names a metric and a limit; a device whose
-- sample is beyond the limit has an alert until a sample is within it
-- again, or somebody clears it.

CREATE TABLE metric_rules (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    metric     text NOT NULL CHECK (metric ~ '^[a-z][a-z0-9_.]{0,39}$'),
    op         text NOT NULL CHECK (op IN ('above', 'below')),
    threshold  double precision NOT NULL,
    -- Only for the devices of this group; all devices without it. The
    -- rule goes away with its group.
    group_id   bigint REFERENCES device_groups (id) ON DELETE CASCADE,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX metric_rules_tenant ON metric_rules (tenant_id, metric);

CREATE TABLE metric_alerts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    rule_id    bigint NOT NULL REFERENCES metric_rules (id) ON DELETE CASCADE,
    device_id  bigint NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    raised_at  timestamptz NOT NULL DEFAULT now(),
    -- The value of the latest sample beyond the limit, and its time.
    value      double precision NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    -- Empty while the alert is open.
    cleared_at timestamptz,
    cleared_by text NOT NULL DEFAULT ''
);
-- A device has one open alert for a rule.
CREATE UNIQUE INDEX metric_alerts_open ON metric_alerts (rule_id, device_id) WHERE cleared_at IS NULL;
CREATE INDEX metric_alerts_tenant ON metric_alerts (tenant_id, raised_at DESC);
CREATE INDEX metric_alerts_device ON metric_alerts (device_id);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['metric_rules', 'metric_alerts'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format($p$
            CREATE POLICY tenant_isolation ON %I
            USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::bigint
                   OR current_setting('app.provider', true) = 'on')
            WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::bigint
                   OR current_setting('app.provider', true) = 'on')$p$, t);
    END LOOP;
END $$;
