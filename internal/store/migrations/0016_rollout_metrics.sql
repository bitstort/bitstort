-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A rollout can have conditions on metrics: after the devices of a step
-- have installed, the rollout watches what they report for a while, and
-- pauses when too many of them are beyond a limit.
ALTER TABLE rollouts
    -- [{"metric": "temp_c", "op": "above", "threshold": 80}, ...]; none: no watching.
    ADD COLUMN metric_conditions   jsonb NOT NULL DEFAULT '[]',
    -- The rollout pauses when more than this share of the devices that
    -- reported is beyond a limit.
    ADD COLUMN metric_fail_percent integer NOT NULL DEFAULT 10 CHECK (metric_fail_percent BETWEEN 0 AND 100),
    -- How long a step is watched after its devices have installed.
    ADD COLUMN metric_wait_seconds integer NOT NULL DEFAULT 600 CHECK (metric_wait_seconds BETWEEN 10 AND 604800);

-- Since when the step is watched; empty before that.
ALTER TABLE rollout_groups ADD COLUMN watch_from timestamptz;
