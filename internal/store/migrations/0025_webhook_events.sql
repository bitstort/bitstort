-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The webhook of a tenant tells of more than alerts: of rollouts, of
-- deployments that ended, of devices that wait to be accepted. The
-- tenant chooses which; what was set up before goes on with alerts only.
ALTER TABLE tenants
    ADD COLUMN webhook_events text[] NOT NULL DEFAULT '{alerts}'
    CHECK (webhook_events <@ ARRAY['alerts', 'rollouts', 'deployments', 'deployment_failures', 'devices']);
