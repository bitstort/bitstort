#!/bin/sh
# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Backup of a Bitstort that runs from deploy/compose.yaml: a dump of the
# database, the artifacts, and the settings. Run it as root on the host,
# once a day; docs/operation.rst has a timer for it and says how to
# restore.
#
#   BITSTORT_DEPLOY   the directory with compose.yaml and .env
#                     (default: the directory of this script)
#   BACKUP_DIR        where the backups go (default /opt/bitstort-backups)
#   KEEP_DAYS         backups older than this are removed (default 14)
#   KEYCLOAK_DIR      a Keycloak beside it, with its own compose.yaml and
#                     a database service "db" (default /opt/keycloak;
#                     skipped if there is none)
#   EXTRA_FILES       further files to copy, separated by spaces, such as
#                     the site of the reverse proxy
#
# Each backup is a directory of its own, named by its time. Artifacts
# never change once uploaded, so with rsync a file that the backup
# before has already is not copied again but linked: every backup is
# complete, and they share the space. Without rsync the artifacts are
# copied in full each time.
#
# The backup holds passwords and the server's secrets: the directory is
# readable by root only, and so must be any copy of it elsewhere.

set -eu

DEPLOY="${BITSTORT_DEPLOY:-$(cd "$(dirname "$0")" && pwd)}"
BACKUP_DIR="${BACKUP_DIR:-/opt/bitstort-backups}"
KEEP_DAYS="${KEEP_DAYS:-14}"
KEYCLOAK_DIR="${KEYCLOAK_DIR:-/opt/keycloak}"

umask 077
mkdir -p "$BACKUP_DIR/daily"
stamp="$(date +%Y-%m-%d_%H%M%S)"
last="$(find "$BACKUP_DIR/daily" -mindepth 1 -maxdepth 1 -type d ! -name '*.partial' | sort | tail -n 1)"
work="$BACKUP_DIR/daily/$stamp.partial"
mkdir "$work"
trap 'rm -rf "$work"' EXIT

say() { echo "backup: $*"; }

# dump DIR USER DATABASE FILE: a dump from the service "db" of a compose
# project, checked by letting pg_restore read it.
dump() {
	(cd "$1" && docker compose exec -T db pg_dump -U "$2" -Fc "$3") >"$4" </dev/null
	(cd "$1" && docker compose exec -T db pg_restore --list) <"$4" >/dev/null
	say "$3: $(du -h "$4" | cut -f1)"
}

# The database first: an artifact that is uploaded meanwhile is then in
# the backup without its entry, which does no harm; the other way round
# an entry would lack its file.
dump "$DEPLOY" postgres bitstort "$work/bitstort.dump"
(cd "$DEPLOY" && docker compose exec -T bitstortd bitstortd version) >"$work/version.txt" </dev/null

container="$(cd "$DEPLOY" && docker compose ps -q bitstortd)"
data="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$container")"
[ -d "$data" ] || { echo "backup: cannot find the artifacts of $container" >&2; exit 1; }
mkdir "$work/artifacts"
if command -v rsync >/dev/null; then
	if [ -n "$last" ] && [ -d "$last/artifacts" ]; then
		rsync -a --link-dest="$last/artifacts" "$data/" "$work/artifacts/"
	else
		rsync -a "$data/" "$work/artifacts/"
	fi
else
	cp -a "$data/." "$work/artifacts/"
fi
say "artifacts: $(find "$work/artifacts" -type f | wc -l) files, $(du -sh "$work/artifacts" | cut -f1) new in this backup"

mkdir -p "$work/settings/bitstort"
for f in .env compose.override.yaml; do
	[ ! -f "$DEPLOY/$f" ] || cp -p "$DEPLOY/$f" "$work/settings/bitstort/"
done

if [ -f "$KEYCLOAK_DIR/compose.yaml" ]; then
	dump "$KEYCLOAK_DIR" keycloak keycloak "$work/keycloak.dump"
	mkdir "$work/settings/keycloak"
	cp -p "$KEYCLOAK_DIR/compose.yaml" "$work/settings/keycloak/"
	[ ! -f "$KEYCLOAK_DIR/.env" ] || cp -p "$KEYCLOAK_DIR/.env" "$work/settings/keycloak/"
fi

if [ -n "${EXTRA_FILES:-}" ]; then
	mkdir "$work/settings/extra"
	for f in $EXTRA_FILES; do
		cp -p "$f" "$work/settings/extra/"
	done
fi

mv "$work" "$BACKUP_DIR/daily/$stamp"
trap - EXIT
say "done: $BACKUP_DIR/daily/$stamp"

# Old ones go only after a new one is there.
find "$BACKUP_DIR/daily" -mindepth 1 -maxdepth 1 -type d -mtime "+$KEEP_DAYS" -exec rm -rf {} +
find "$BACKUP_DIR/daily" -mindepth 1 -maxdepth 1 -type d -name '*.partial' -mmin +60 -exec rm -rf {} +
