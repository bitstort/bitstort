-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- How far a deployment is, as the device last told it over the native
-- protocol: the download and the installation in percent, and the step
-- of the installation. Only the latest values are kept.
ALTER TABLE actions ADD COLUMN progress jsonb;

-- The device sends the log of a failed installation by itself. With this
-- it is asked for the log of a good one as well: for somebody who follows
-- the update of one device, not for the devices of a rollout.
ALTER TABLE actions ADD COLUMN want_log boolean NOT NULL DEFAULT false;
