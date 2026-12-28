-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A time limit for the steps of a rollout. Without one a step waits
-- for its devices for ever, and a single device that stays away holds
-- the rollout.

-- How long a step may run before it is judged by the devices that have
-- answered; NULL for no limit.
ALTER TABLE rollouts ADD COLUMN step_timeout_seconds integer
    CHECK (step_timeout_seconds BETWEEN 60 AND 31536000);

ALTER TABLE rollout_groups
    -- From when the limit counts: the start of the step, or the last
    -- time the rollout was resumed while the step was running.
    ADD COLUMN clock_at timestamptz,
    -- The step was closed by the limit, with devices still open.
    ADD COLUMN timed_out boolean NOT NULL DEFAULT false;
UPDATE rollout_groups SET clock_at = started_at WHERE started_at IS NOT NULL;
