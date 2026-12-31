-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A limit on the updates that run at the same time: for a tenant, and a
-- lower one for a single rollout. A deployment is offered to its device
-- only when it is admitted, and it is admitted while fewer than the limit
-- are under way. Without a limit every deployment is admitted when its
-- device asks.
ALTER TABLE tenants ADD COLUMN max_concurrent_updates integer
    CHECK (max_concurrent_updates BETWEEN 1 AND 1000000);
ALTER TABLE rollouts ADD COLUMN max_concurrent integer
    CHECK (max_concurrent BETWEEN 1 AND 1000000);
ALTER TABLE actions ADD COLUMN admitted_at timestamptz;

-- What devices have fetched already is under way.
UPDATE actions SET admitted_at = updated_at WHERE status IN ('retrieved', 'running');

-- The deployments that hold a place.
CREATE INDEX actions_admitted ON actions (tenant_id, rollout_id)
    WHERE admitted_at IS NOT NULL AND status IN ('pending', 'retrieved', 'running');
