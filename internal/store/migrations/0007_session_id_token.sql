-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The ID token of the login, to log the person out at the identity
-- provider as well when the session ends (id_token_hint).

ALTER TABLE sessions ADD COLUMN id_token text NOT NULL DEFAULT '';
