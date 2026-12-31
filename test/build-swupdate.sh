#!/bin/sh
# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds SWUpdate as the acceptance test needs it:
#
#   test/build-swupdate.sh DIR
#
# leaves the binary in DIR/swupdate. DIR must not exist. SWUpdate is taken
# from the master of its repository; SWUPDATE_REPO names another place to
# clone it from, SWUPDATE_REF another branch, tag or commit.
#
# The suricatta backend for the native protocol (-S bitstort) is part of
# SWUpdate. A SWUpdate that does not have it is built all the same: the
# acceptance test then leaves out the scenarios of the native protocol,
# and this script says so.
#
# Needs git, a C compiler and make, and the development files of libconfig,
# json-c, libcurl, OpenSSL, libwebsockets, libubootenv, zlib, zstd and zchunk.

set -eu

DIR="${1:?usage: build-swupdate.sh DIR}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="${SWUPDATE_REPO:-https://github.com/sbabic/swupdate.git}"
REF="${SWUPDATE_REF:-master}"

git clone -q "$REPO" "$DIR"
cd "$DIR"
git checkout -q "$REF"
echo "SWUpdate $(git describe --always --tags) from $REPO"
cp "$ROOT/test/swupdate_defconfig" configs/bitstorttest_defconfig
make bitstorttest_defconfig >/dev/null
make -j"$(nproc)"
./swupdate --help | grep -q "module 'hawkbit'" || { echo "SWUpdate was built without the hawkBit backend" >&2; exit 1; }
if ! ./swupdate --help | grep -q "module 'bitstort'"; then
	echo "NOTE: this SWUpdate has no bitstort backend: the acceptance test leaves out the native protocol" >&2
elif ! ./swupdate --help | grep -q -- "--keyfile"; then
	echo "NOTE: the bitstort backend was built without device keys: the acceptance test leaves them out" >&2
fi
