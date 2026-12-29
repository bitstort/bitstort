-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- A release that was deployed could never be deleted, because its
-- deployments refer to it, and its files stayed for good. Such a release
-- can now be deleted when no device runs it: its files go, and the row
-- stays with this mark so that the deployments still say what they
-- brought. A release that was never deployed is removed as before.
ALTER TABLE releases ADD COLUMN deleted_at timestamptz;

-- The name and version of a deleted release can be given again.
ALTER TABLE releases DROP CONSTRAINT releases_tenant_id_name_version_key;
CREATE UNIQUE INDEX releases_name_version ON releases (tenant_id, name, version)
    WHERE deleted_at IS NULL;
