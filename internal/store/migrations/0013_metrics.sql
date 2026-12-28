-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Metrics: numbers a device reports about itself, such as load, free
-- memory or a temperature.

-- A tenant asks its devices for metrics every metrics_seconds; 0 is off.
-- Hourly figures are kept metrics_keep_days.
ALTER TABLE tenants
    ADD COLUMN metrics_seconds   integer NOT NULL DEFAULT 0
        CHECK (metrics_seconds = 0 OR metrics_seconds BETWEEN 10 AND 86400),
    ADD COLUMN metrics_keep_days integer NOT NULL DEFAULT 90
        CHECK (metrics_keep_days BETWEEN 1 AND 365);

-- The latest sample of a device.
ALTER TABLE devices
    ADD COLUMN metrics    jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN metrics_at timestamptz;

-- Every sample, for a few days: one partition per day (UTC), so that old
-- samples go away by dropping a table. The server makes the partitions
-- of the coming days and drops the old ones. The table does not refer
-- to devices and tenants: a new partition would then have to lock those
-- tables. The samples of a deleted device go away with their day.
CREATE TABLE device_metrics (
    tenant_id bigint NOT NULL,
    device_id bigint NOT NULL,
    at        timestamptz NOT NULL DEFAULT now(),
    "values"  jsonb NOT NULL
) PARTITION BY RANGE (at);
CREATE INDEX device_metrics_device_at ON device_metrics (device_id, at);

-- Per hour (UTC), device and name: smallest, largest, sum and number of
-- the samples. Kept longer than the samples themselves.
CREATE TABLE device_metrics_hourly (
    tenant_id bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    device_id bigint NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    hour      timestamptz NOT NULL,
    name      text NOT NULL,
    min       double precision NOT NULL,
    max       double precision NOT NULL,
    sum       double precision NOT NULL,
    n         integer NOT NULL,
    PRIMARY KEY (device_id, hour, name)
);
CREATE INDEX device_metrics_hourly_hour ON device_metrics_hourly (hour);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['device_metrics', 'device_metrics_hourly'] LOOP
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
