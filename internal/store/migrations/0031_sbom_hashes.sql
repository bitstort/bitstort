-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The SBOMs a release is made of, as its .swu lists them in
-- sw-description with "sbom": the sha256 of each file, and no name. An SBOM is not in
-- the .swu; the hash, signed with sw-description, binds it to the release,
-- and the server takes for a release only an SBOM whose hash the .swu lists.
-- NULL: the .swu lists none, and any SBOM is taken, as before.
ALTER TABLE artifacts ADD COLUMN sbom_hashes text[];

-- The files that are there are read again when the server starts.
UPDATE artifacts SET hardware_read = false WHERE kind = 'swu';
