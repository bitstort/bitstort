-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A tenant can have a logo of its own, shown in the web UI in place of
-- Bitstort's. It is a small PNG, checked by the server before it is kept.
ALTER TABLE tenants
    ADD COLUMN logo    bytea CHECK (octet_length(logo) <= 262144),
    -- When the logo was set; empty without one.
    ADD COLUMN logo_at timestamptz,
    ADD CHECK ((logo IS NULL) = (logo_at IS NULL));
