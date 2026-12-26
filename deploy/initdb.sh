#!/bin/sh
# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
#
# The server gets an ordinary role of its own: row-level security, which
# keeps the tenants apart, does not hold for a superuser.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -v pw="$BITSTORT_DB_PASSWORD" <<'SQL'
CREATE ROLE bitstort LOGIN PASSWORD :'pw';
CREATE DATABASE bitstort OWNER bitstort;
SQL
