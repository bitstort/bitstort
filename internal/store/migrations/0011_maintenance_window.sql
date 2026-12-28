-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Maintenance windows: the times of the week in which devices are given
-- an update. A window is {"days": [...], "start": "22:00",
-- "duration_minutes": 360, "timezone": "Europe/Berlin"}.

-- The tenant's window, used where a rollout or a channel names none.
ALTER TABLE tenants ADD COLUMN maintenance_window jsonb;

-- A rollout has its window from when it was made; NULL is none.
ALTER TABLE rollouts ADD COLUMN maintenance_window jsonb;

-- A channel lives long: it says where its window comes from, and the
-- tenant's one is looked up when the channel makes a deployment.
ALTER TABLE channels
    ADD COLUMN window_mode        text NOT NULL DEFAULT 'tenant' CHECK (window_mode IN ('tenant', 'none', 'own')),
    ADD COLUMN maintenance_window jsonb;

-- A deployment carries its window. While it is pending and the window
-- is closed, the device is not offered it. window_told: the connected
-- device was told that the window has opened.
ALTER TABLE actions
    ADD COLUMN maintenance_window jsonb,
    ADD COLUMN window_told        boolean NOT NULL DEFAULT false;
CREATE INDEX actions_window_waiting ON actions (id)
    WHERE maintenance_window IS NOT NULL AND status = 'pending' AND NOT window_told;
