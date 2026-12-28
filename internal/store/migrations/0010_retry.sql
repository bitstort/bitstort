-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Automatic retry. A deployment that fails is made again, a number of
-- times and after a wait, if whoever made it said so.

ALTER TABLE actions
    -- How often this deployment is still made again when it fails, and
    -- how long the next one waits before the device gets it.
    ADD COLUMN retries_left       integer NOT NULL DEFAULT 0 CHECK (retries_left BETWEEN 0 AND 10),
    ADD COLUMN retry_wait_seconds integer NOT NULL DEFAULT 0 CHECK (retry_wait_seconds BETWEEN 0 AND 86400),
    -- 1 for the first deployment, 2 for the first retry.
    ADD COLUMN attempt            integer NOT NULL DEFAULT 1,
    -- The failed deployment this one repeats.
    ADD COLUMN retry_of           bigint REFERENCES actions (id) ON DELETE SET NULL,
    -- The device is not offered the deployment before this time.
    ADD COLUMN not_before         timestamptz;
CREATE INDEX actions_not_before ON actions (not_before) WHERE not_before IS NOT NULL;

-- The rule for the deployments of a rollout and of a channel.
ALTER TABLE rollouts
    ADD COLUMN retries            integer NOT NULL DEFAULT 0 CHECK (retries BETWEEN 0 AND 10),
    ADD COLUMN retry_wait_seconds integer NOT NULL DEFAULT 300 CHECK (retry_wait_seconds BETWEEN 10 AND 86400);
ALTER TABLE channels
    ADD COLUMN retries            integer NOT NULL DEFAULT 0 CHECK (retries BETWEEN 0 AND 10),
    ADD COLUMN retry_wait_seconds integer NOT NULL DEFAULT 300 CHECK (retry_wait_seconds BETWEEN 10 AND 86400);
