-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A person of a tenant can be limited to groups of devices: the person
-- then sees, and as an operator updates, only the devices that are in
-- one of these groups, and what belongs to those devices.
--
-- The limit is kept by the database and not by each query: a request of
-- such a person runs with the setting app.groups, the ids of the groups,
-- and the policies below hide every row that belongs to another device.
-- Without the setting nothing changes: devices, the engine, tokens and
-- people who are not limited work as before.

-- limited says that the person is limited at all: with no group left,
-- such a person sees no device, and not all of them.
ALTER TABLE users ADD COLUMN limited boolean NOT NULL DEFAULT false
    CHECK (NOT limited OR role <> 'admin');

-- Like users, this table is read when a request is authorized, before
-- there is a tenant to set: no row security, and every query names the
-- tenant.
CREATE TABLE user_groups (
    tenant_id bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id   bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id  bigint NOT NULL REFERENCES device_groups (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX user_groups_group ON user_groups (group_id);

-- The groups a request is limited to; NULL: it is not. The policies ask
-- for it in a sub-select, so that it is worked out once for a query and
-- not for every row: a request without a limit pays next to nothing.
CREATE FUNCTION bitstort_scope() RETURNS bigint[] LANGUAGE sql STABLE AS $$
    SELECT string_to_array(NULLIF(current_setting('app.groups', true), ''), ',')::bigint[]
$$;

-- Whether a device with these values meets the conditions of a group.
-- The same conditions as the server uses to list the devices of a group.
CREATE FUNCTION device_in_filter(tags text[], attributes jsonb, hardware text, location text, f jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT (jsonb_typeof(f->'tags') IS DISTINCT FROM 'array'
            OR tags @> ARRAY(SELECT jsonb_array_elements_text(f->'tags')))
       AND (jsonb_typeof(f->'attributes') IS DISTINCT FROM 'object' OR attributes @> (f->'attributes'))
       AND (coalesce(f->>'hardware', '') = ''
            OR coalesce(nullif(hardware, ''), attributes->>'hardware', '') = f->>'hardware')
       AND (coalesce(f->>'location', '') = '' OR location = f->>'location')
$$;

-- The groups themselves: a limited person sees the own ones.
CREATE POLICY scope ON device_groups AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR id = ANY ((SELECT bitstort_scope())::bigint[]));

-- Devices: those in one of the groups. The check holds for a change
-- too: a limited person cannot move a device out of the own groups.
CREATE POLICY scope ON devices AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM device_groups g
        WHERE g.id = ANY ((SELECT bitstort_scope())::bigint[])
          AND device_in_filter(devices.tags, devices.attributes, devices.hardware, devices.location, g.filter)));

-- What belongs to a device is seen with the device.
CREATE POLICY scope ON actions AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id = actions.device_id));
CREATE POLICY scope ON action_status AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM actions a WHERE a.id = action_status.action_id));
CREATE POLICY scope ON action_logs AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM actions a WHERE a.id = action_logs.action_id));
CREATE POLICY scope ON device_metrics AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id = device_metrics.device_id));
CREATE POLICY scope ON device_metrics_hourly AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id = device_metrics_hourly.device_id));
CREATE POLICY scope ON metric_alerts AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id = metric_alerts.device_id));
CREATE POLICY scope ON rollout_targets AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM devices d WHERE d.id = rollout_targets.device_id));

-- A rollout: those made for one of the groups, and a limited person
-- makes no other. A rollout without a group is for all devices that
-- match its conditions, and the engine, which is not limited, would
-- take them all.
CREATE POLICY scope ON rollouts AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM device_groups g
        WHERE g.id = ANY ((SELECT bitstort_scope())::bigint[]) AND g.name = rollouts.filter->>'group'));
CREATE POLICY scope ON rollout_groups AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL OR EXISTS (SELECT 1 FROM rollouts r WHERE r.id = rollout_groups.rollout_id));

-- What is about all devices of the tenant is not for a limited person:
-- keys of devices that wait to be accepted, which are in no group yet,
-- and the audit log. The log is still written to.
CREATE POLICY scope ON enrolments AS RESTRICTIVE
    USING ((SELECT bitstort_scope()) IS NULL);
CREATE POLICY scope ON audit_log AS RESTRICTIVE FOR SELECT
    USING ((SELECT bitstort_scope()) IS NULL);
