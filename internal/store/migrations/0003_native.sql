-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The native protocol: what a device says about itself in "hello", the
-- log of a failed update, and a signal to the servers holding device
-- connections.

ALTER TABLE devices
    ADD COLUMN ustate    text NOT NULL DEFAULT '',
    ADD COLUMN slot      text NOT NULL DEFAULT '',
    ADD COLUMN bootcount integer,
    ADD COLUMN swupdate  text NOT NULL DEFAULT '',
    -- 'ddi' or 'native': what the device spoke last.
    ADD COLUMN protocol  text NOT NULL DEFAULT '';

CREATE TABLE action_logs (
    action_id bigint PRIMARY KEY REFERENCES actions (id) ON DELETE CASCADE,
    tenant_id bigint NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    log       text NOT NULL DEFAULT ''
);
ALTER TABLE action_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON action_logs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on')
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint
           OR current_setting('app.provider', true) = 'on');

-- Every server that holds a device's connection learns at once that
-- something changed for the device. The payload is the device's id only;
-- the server reads the rest itself, inside the tenant.
CREATE FUNCTION notify_device() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'actions' THEN
        PERFORM pg_notify('bitstort_device', NEW.device_id::text);
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM pg_notify('bitstort_device', OLD.id::text);
    ELSE
        PERFORM pg_notify('bitstort_device', NEW.id::text);
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER actions_notify AFTER INSERT OR UPDATE OF status ON actions
    FOR EACH ROW EXECUTE FUNCTION notify_device();
CREATE TRIGGER devices_notify AFTER DELETE OR UPDATE OF disabled ON devices
    FOR EACH ROW EXECUTE FUNCTION notify_device();
