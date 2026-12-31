-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- When a device first asked for its deployment and was not given it,
-- because a limit on concurrent updates was reached: this tells a
-- deployment that waits for a place from one whose device has not asked.
ALTER TABLE actions ADD COLUMN waiting_since timestamptz;
