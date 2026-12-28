-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A free text about a device, written by an operator.
ALTER TABLE devices ADD COLUMN description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000);
