#!/bin/sh
# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds SWUpdate with the patches of contrib/swupdate, as the acceptance
# test needs it:
#
#   test/build-swupdate.sh DIR
#
# leaves the binary in DIR/swupdate. DIR must not exist. The patches are
# applied to the commit they were made against; SWUPDATE_REPO names another
# place to clone SWUpdate from.
#
# Needs git, a C compiler and make, and the development files of libconfig,
# json-c, libcurl, OpenSSL, libwebsockets, libubootenv, zlib, zstd and zchunk.

set -eu

DIR="${1:?usage: build-swupdate.sh DIR}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="${SWUPDATE_REPO:-https://github.com/sbabic/swupdate.git}"
COMMIT=72a498934f9bc28d4d54b88f26784a0587d0fc9a

git clone -q "$REPO" "$DIR"
cd "$DIR"
git checkout -q "$COMMIT"
git -c user.name=build -c user.email=build@invalid am -q "$ROOT"/contrib/swupdate/0*.patch
cp "$ROOT/test/swupdate_defconfig" configs/bitstorttest_defconfig
make bitstorttest_defconfig >/dev/null
make -j"$(nproc)"
./swupdate --help | grep -q "module 'bitstort'" || { echo "SWUpdate was built without the bitstort backend" >&2; exit 1; }
./swupdate --help | grep -q -- "--keyfile" || { echo "SWUpdate was built without device keys" >&2; exit 1; }
