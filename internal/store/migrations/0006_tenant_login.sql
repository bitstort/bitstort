-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A tenant's own identity provider is kept in tenants.login_settings as
-- {"issuer", "client_id", "client_secret"}. A session made with it is
-- good for that tenant only.

ALTER TABLE sessions ADD COLUMN tenant_id bigint REFERENCES tenants (id) ON DELETE CASCADE;
