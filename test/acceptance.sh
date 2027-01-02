#!/bin/sh
# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Acceptance test: an unmodified SWUpdate, built with the suricatta hawkBit
# backend, updates itself from this server.
#
#   SWUPDATE=/path/to/swupdate BITSTORT_DATABASE_URL=postgres://... test/acceptance.sh
#
# SWUpdate needs CONFIG_SURICATTA_HAWKBIT, CONFIG_RAW and CONFIG_BOOTLOADER_NONE,
# and no CONFIG_SIGNED_IMAGES. With CONFIG_HW_COMPATIBILITY, and a backend for
# the native protocol that sends board and revision, the test also checks that
# a release goes only to the hardware it is made for. With SWUPDATE_TLS=1
# the test also runs over HTTPS with a device certificate; that needs
# CONFIG_SURICATTA_SSL and openssl, and checks there that the native protocol
# keeps to a pinned key of the server. With SWUPDATE_DELTA=1 it also runs a delta
# update; that needs CONFIG_DELTA and CONFIG_ZSTD, and the zchunk tools. Downloads
# are also cut off on the way, by the proxy in test/cutproxy. The database is
# migrated and gets one new tenant per run. Needs curl, jq and cpio.

set -eu

: "${SWUPDATE:?set SWUPDATE to the swupdate binary}"
: "${BITSTORT_DATABASE_URL:?set BITSTORT_DATABASE_URL}"
PORT="${BITSTORT_TEST_PORT:-18080}"
URL="http://127.0.0.1:$PORT"
TENANT="acc$$"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
SERVER_PID=""
CURL_CA=""
SWUPDATE_PID=""
# Board and revision of the devices here, for a SWUpdate that checks the
# hardware: every .swu of the test accepts the revision.
HW_OPT=""
if "$SWUPDATE" --help 2>&1 | grep -q -- "--hwrevision"; then
	HW_OPT="-H accboard:2.1"
fi
PROXY_PID=""
SENDER_PID=""
# Where the device finds the server; the scenarios with a network that
# fails put a proxy in between.
DEVICE_URL=""
NATIVE_URL=""

stop_swupdate() {
	if [ -n "$SWUPDATE_PID" ]; then
		kill "$SWUPDATE_PID" 2>/dev/null || true
		wait "$SWUPDATE_PID" 2>/dev/null || true
		SWUPDATE_PID=""
	fi
}

cleanup() {
	status=$?
	stop_swupdate
	if [ -n "$SENDER_PID" ]; then
		kill "$SENDER_PID" 2>/dev/null || true
	fi
	if [ -n "$PROXY_PID" ]; then
		kill "$PROXY_PID" 2>/dev/null || true
		wait "$PROXY_PID" 2>/dev/null || true
	fi
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	if [ "$status" -ne 0 ]; then
		echo "--- FAILED; last lines of the logs ---" >&2
		tail -n 25 "$WORK"/*.log >&2 || true
		# ACCEPTANCE_KEEP_LOGS=DIR keeps the whole logs of a failed run.
		if [ -n "${ACCEPTANCE_KEEP_LOGS:-}" ]; then
			mkdir -p "$ACCEPTANCE_KEEP_LOGS" && cp "$WORK"/*.log "$ACCEPTANCE_KEEP_LOGS"/ || true
		fi
	fi
	rm -rf "$WORK"
	exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

step() { echo "== $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# api METHOD PATH [JSON]: a management call; prints the answer.
api() {
	method="$1"; path="$2"; body="${3:-}"
	if [ -n "$body" ]; then
		curl -sS --fail-with-body -X "$method" -H "Authorization: Bearer $TOKEN" \
			-H 'Content-Type: application/json' --data "$body" "$URL/api/v1$path"
	else
		curl -sS --fail-with-body -X "$method" -H "Authorization: Bearer $TOKEN" "$URL/api/v1$path"
	fi
}

# wait_for SECONDS DESCRIPTION COMMAND...: until the command succeeds.
wait_for() {
	n=$(($1 * 5)); what="$2"; shift 2
	while ! "$@" >/dev/null 2>&1; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || fail "timed out waiting for $what"
		sleep 0.2
	done
}

deployment_is() {
	[ "$(api GET "/tenants/$TENANT/deployments/$1" | jq -r .status)" = "$2" ]
}

# make_swu VERSION: a .swu that writes hello.txt, with VERSION in it.
make_swu() {
	dir="$WORK/swu-$1"
	mkdir -p "$dir"
	echo "installed by release $1" >"$dir/hello.txt"
	cat >"$dir/sw-description" <<EOF
software =
{
	version = "$1";
	hardware-compatibility = [ "2.1" ];
	files: (
		{
			filename = "hello.txt";
			path = "$WORK/target/hello.txt";
		}
	);
}
EOF
	(cd "$dir" && printf 'sw-description\nhello.txt\n' | cpio -o -H crc --quiet >"$WORK/image-$1.swu")
}

# start_swupdate [EXTRA SURICATTA OPTIONS]
# make_delta VERSION: a release for delta update. delta-VERSION.img is the
# old image with a part changed; the SWU holds only the header of its ZCK
# file, and the device gets the ZCK file's address from the server.
make_delta() {
	local dir="$WORK/delta-$1" hsize
	mkdir -p "$dir"
	cp "$WORK/delta-old.img" "$WORK/delta-$1.img"
	# Change 200 KiB in the middle and add the version at the start.
	head -c 204800 /dev/urandom | dd of="$WORK/delta-$1.img" bs=1024 seek=1500 conv=notrunc status=none
	printf 'release %s' "$1" | dd of="$WORK/delta-$1.img" conv=notrunc status=none
	zck --output "$WORK/rootfs-$1.zck" -u --chunk-hash-type sha256 "$WORK/delta-$1.img" >/dev/null
	hsize="$(zck_read_header -v "$WORK/rootfs-$1.zck" | grep "Header size" | cut -d: -f2 | tr -d ' ')"
	head -c "$hsize" "$WORK/rootfs-$1.zck" >"$dir/rootfs.zck.header"
	cat >"$dir/sw-description" <<EOF
software = {
	version = "$1";
	hardware-compatibility = [ "2.1" ];
	images: (
		{
			filename = "rootfs.zck.header";
			type = "delta";
			device = "$WORK/target/delta.img";
			properties: {
				url = "dynamic";
				zckfile = "rootfs-$1.zck";
				chain = "raw";
				source = "$WORK/target/delta-source.img";
				zckloglevel = "error";
			};
		}
	);
}
EOF
	(cd "$dir" && printf 'sw-description\nrootfs.zck.header\n' | cpio -o -H crc --quiet >"$WORK/delta-$1.swu")
}

# delta_release VERSION: upload a delta release, print its id.
delta_release() {
	local id
	id="$("$WORK/bitstort" release create delta "$1" | jq -r .id)"
	"$WORK/bitstort" release upload "$id" "$WORK/delta-$1.swu" >/dev/null
	"$WORK/bitstort" release upload "$id" "$WORK/rootfs-$1.zck" >/dev/null
	echo "$id"
}

# delta_installed VERSION: the device has built the new image.
delta_installed() {
	cmp -s "$WORK/target/delta.img" "$WORK/delta-$1.img"
}

# delta_was_partial VERSION: the device downloaded less than half of the
# ZCK file, by its own account.
delta_was_partial() {
	local fetched whole
	fetched="$(grep "Total bytes to be downloaded" "$WORK/swupdate.log" | tail -n 1 | sed 's/.*: *//')"
	whole="$(stat -c %s "$WORK/rootfs-$1.zck")"
	[ -n "$fetched" ] && [ "$fetched" -gt 0 ] && [ "$fetched" -lt $((whole / 2)) ] ||
		fail "delta update downloaded ${fetched:-?} of $whole bytes"
}

start_swupdate() {
	TMPDIR="$WORK/tmp" "$SWUPDATE" -v $HW_OPT -u \
		"-S hawkbit -t $TENANT -u ${DEVICE_URL:-$URL} -i dev1 -k $DEVICE_TOKEN -p 1 --identify board acceptance --identify hardware accbox $*" \
		>>"$WORK/swupdate.log" 2>&1 &
	SWUPDATE_PID=$!
}

mkdir -p "$WORK/tmp" "$WORK/target" "$WORK/data"

step "build and start the server"
(cd "$ROOT" && go build -o "$WORK/bitstortd" ./cmd/bitstortd && go build -o "$WORK/bitstort" ./cmd/bitstort &&
	go build -o "$WORK/cutproxy" ./test/cutproxy)
export BITSTORT_DATA_DIR="$WORK/data" BITSTORT_LISTEN="127.0.0.1:$PORT"
TOKEN="$("$WORK/bitstortd" token -name "acceptance-$$" 2>>"$WORK/bitstortd.log")"
"$WORK/bitstortd" serve >>"$WORK/bitstortd.log" 2>&1 &
SERVER_PID=$!
wait_for 10 "the server" curl -sf "$URL/healthz"

step "tenant $TENANT, device, release 1.0.0"
api POST /tenants "{\"name\":\"$TENANT\"}" >/dev/null
api PATCH "/tenants/$TENANT" '{"polling_seconds":10}' >/dev/null
DEVICE_TOKEN="$(api POST "/tenants/$TENANT/devices" '{"controller_id":"dev1"}' | jq -r .target_token)"
make_swu 1.0.0
RELEASE="$(api POST "/tenants/$TENANT/releases" '{"name":"image","version":"1.0.0"}' | jq -r .id)"
curl -sS --fail-with-body -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$WORK/image-1.0.0.swu" \
	"$URL/api/v1/tenants/$TENANT/releases/$RELEASE/artifacts/image-1.0.0.swu" >/dev/null
ACTION="$(api POST "/tenants/$TENANT/deployments" "{\"controller_id\":\"dev1\",\"release_id\":$RELEASE}" | jq -r .id)"

step "SWUpdate polls, downloads and installs deployment $ACTION"
start_swupdate
wait_for 60 "the installed file" grep -q "release 1.0.0" "$WORK/target/hello.txt"
wait_for 20 "progress feedback" deployment_is "$ACTION" running
api GET "/tenants/$TENANT/deployments/$ACTION" |
	jq -e '[.history[] | select(.source == "device")] | length > 0' >/dev/null ||
	fail "no feedback from the device in the history"
api GET "/tenants/$TENANT/devices/dev1" | jq -e '.attributes.board == "acceptance"' >/dev/null ||
	fail "device attributes did not arrive"
stop_swupdate

step "after the restart SWUpdate confirms the update"
start_swupdate "-c 2"
wait_for 30 "the deployment to finish" deployment_is "$ACTION" finished
api GET "/tenants/$TENANT/devices/dev1" | jq -e '.installed.version == "1.0.0"' >/dev/null ||
	fail "the device does not show release 1.0.0 as installed"
stop_swupdate

step "a failing update is reported as an error"
# The destination directory does not exist, so the installation fails.
mkdir -p "$WORK/swu-bad"
echo "must not be installed" >"$WORK/swu-bad/hello.txt"
cat >"$WORK/swu-bad/sw-description" <<EOF
software =
{
	version = "1.0.1";
	hardware-compatibility = [ "2.1" ];
	files: (
		{
			filename = "hello.txt";
			path = "$WORK/no-such-directory/hello.txt";
		}
	);
}
EOF
(cd "$WORK/swu-bad" && printf 'sw-description\nhello.txt\n' | cpio -o -H crc --quiet >"$WORK/image-bad.swu")
RELEASE="$(api POST "/tenants/$TENANT/releases" '{"name":"image","version":"1.0.1"}' | jq -r .id)"
curl -sS --fail-with-body -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$WORK/image-bad.swu" \
	"$URL/api/v1/tenants/$TENANT/releases/$RELEASE/artifacts/image-bad.swu" >/dev/null
ACTION="$(api POST "/tenants/$TENANT/deployments" "{\"controller_id\":\"dev1\",\"release_id\":$RELEASE}" | jq -r .id)"
start_swupdate
wait_for 60 "the failed deployment" deployment_is "$ACTION" error
grep -q "release 1.0.0" "$WORK/target/hello.txt" || fail "the failed update changed the installed file"
stop_swupdate

step "a cancelled deployment is acknowledged by SWUpdate"
make_swu 2.0.0
RELEASE="$(api POST "/tenants/$TENANT/releases" '{"name":"image","version":"2.0.0"}' | jq -r .id)"
curl -sS --fail-with-body -X PUT -H "Authorization: Bearer $TOKEN" --data-binary "@$WORK/image-2.0.0.swu" \
	"$URL/api/v1/tenants/$TENANT/releases/$RELEASE/artifacts/image-2.0.0.swu" >/dev/null
ACTION="$(api POST "/tenants/$TENANT/deployments" "{\"controller_id\":\"dev1\",\"release_id\":$RELEASE}" | jq -r .id)"
# Fetch the deployment as the device would, so that the cancel has to go
# through the device.
curl -sS --fail-with-body -H "Authorization: TargetToken $DEVICE_TOKEN" \
	"$URL/$TENANT/controller/v1/dev1/deploymentBase/$ACTION" >/dev/null
api POST "/tenants/$TENANT/deployments/$ACTION/cancel" >/dev/null
deployment_is "$ACTION" canceling || fail "deployment is not waiting for the device to cancel"
start_swupdate
wait_for 30 "the cancel to be acknowledged" deployment_is "$ACTION" canceled
grep -q "release 1.0.0" "$WORK/target/hello.txt" || fail "the cancelled release was installed"
stop_swupdate

step "a rollout, made with the command-line client, reaches the device"
export BITSTORT_URL="$URL" BITSTORT_TOKEN="$TOKEN" BITSTORT_TENANT="$TENANT"
"$WORK/bitstort" device tag dev1 field >/dev/null
make_swu 3.0.0
RELEASE="$("$WORK/bitstort" release create image 3.0.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-3.0.0.swu" >/dev/null
ROLLOUT="$("$WORK/bitstort" rollout create -tags field -steps 100 "to the field" "$RELEASE" | jq -r .id)"
"$WORK/bitstort" rollout start "$ROLLOUT" >/dev/null
rollout_is() { [ "$("$WORK/bitstort" rollout show "$ROLLOUT" | jq -r .status)" = "$1" ]; }
start_swupdate
wait_for 60 "release 3.0.0 on the device" grep -q "release 3.0.0" "$WORK/target/hello.txt"
stop_swupdate
start_swupdate "-c 2"
wait_for 30 "the rollout to finish" rollout_is finished
"$WORK/bitstort" metrics | jq -e '.installed[0].release.version == "3.0.0" and .devices.online == 1' >/dev/null ||
	fail "the figures do not show release 3.0.0 on one online device"
stop_swupdate

step "a device is in a group by the hardware type it reports, and a rollout for the group reaches it"
# hardware_set is what an operator set; nobody did.
"$WORK/bitstort" device show dev1 | jq -e '.hardware == "accbox" and .hardware_set == ""' >/dev/null ||
	fail "the hardware type SWUpdate reports is not the device's: $("$WORK/bitstort" device show dev1 | jq -c '{hardware, hardware_set}')"
"$WORK/bitstort" group create -hardware accbox boxes >/dev/null
"$WORK/bitstort" group create -hardware otherbox others >/dev/null
[ "$("$WORK/bitstort" device list -group boxes | jq -r '[.[].controller_id] | join(",")')" = dev1 ] ||
	fail "the device is not in the group of its hardware type"
[ "$("$WORK/bitstort" device list -group others | jq length)" = 0 ] || fail "the device is in the group of another hardware type"
make_swu 3.1.0
RELEASE="$("$WORK/bitstort" release create image 3.1.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-3.1.0.swu" >/dev/null
"$WORK/bitstort" rollout create -group others -steps 100 "to the others" "$RELEASE" >/dev/null 2>&1 &&
	fail "a rollout for a group without devices was made"
ROLLOUT="$("$WORK/bitstort" rollout create -group boxes -steps 100 "to the boxes" "$RELEASE" | jq -r .id)"
"$WORK/bitstort" rollout start "$ROLLOUT" >/dev/null
start_swupdate
wait_for 60 "release 3.1.0 on the device" grep -q "release 3.1.0" "$WORK/target/hello.txt"
stop_swupdate
start_swupdate "-c 2"
wait_for 30 "the rollout for the group to finish" rollout_is finished
stop_swupdate

step "a release published to a channel reaches the device on it"
"$WORK/bitstort" channel create stable >/dev/null
"$WORK/bitstort" device channel dev1 stable >/dev/null
make_swu 3.5.0
RELEASE="$("$WORK/bitstort" release create image 3.5.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-3.5.0.swu" >/dev/null
[ "$("$WORK/bitstort" channel publish stable "$RELEASE" | jq -r .deployed_devices)" = 1 ] ||
	fail "publishing to the channel did not deploy to its one device"
start_swupdate
wait_for 60 "release 3.5.0 on the device" grep -q "release 3.5.0" "$WORK/target/hello.txt"
stop_swupdate
start_swupdate "-c 2"
channel_up_to_date() { [ "$("$WORK/bitstort" channel list | jq -r '.[0].up_to_date')" = 1 ]; }
wait_for 30 "the channel to show the device as up to date" channel_up_to_date
stop_swupdate
"$WORK/bitstort" device channel dev1 >/dev/null

if [ -n "${SWUPDATE_DELTA:-}" ]; then
	step "delta update over DDI (SWUpdate built with CONFIG_DELTA)"
	head -c 4194304 /dev/urandom >"$WORK/delta-old.img"
	cp "$WORK/delta-old.img" "$WORK/target/delta-source.img"
	: >"$WORK/target/delta.img"
	make_delta 1.0
	RELEASE="$(delta_release 1.0)"
	"$WORK/bitstort" deploy dev1 "$RELEASE" >/dev/null
	start_swupdate
	wait_for 90 "the image built from the old one and the downloaded chunks" delta_installed 1.0
	delta_was_partial 1.0
	stop_swupdate
	start_swupdate "-c 2"
	wait_for 30 "the delta deployment to finish" sh -c "'$WORK/bitstort' device show dev1 | jq -e '.installed.name == \"delta\"' >/dev/null"
	stop_swupdate
fi

# A network that fails during a download. The device reaches the server
# through a proxy that breaks the connection in the middle of an answer.
# make_big_swu VERSION: a .swu with 6 MiB in front of hello.txt, so that
# hello.txt is only written when the whole download has arrived.
make_big_swu() {
	dir="$WORK/swu-$1"
	mkdir -p "$dir"
	head -c 6291456 /dev/urandom >"$dir/blob.bin"
	echo "installed by release $1" >"$dir/hello.txt"
	cat >"$dir/sw-description" <<EOF
software =
{
	version = "$1";
	hardware-compatibility = [ "2.1" ];
	files: (
		{
			filename = "blob.bin";
			path = "$WORK/target/blob.bin";
		},
		{
			filename = "hello.txt";
			path = "$WORK/target/hello.txt";
		}
	);
}
EOF
	(cd "$dir" && printf 'sw-description\nblob.bin\nhello.txt\n' | cpio -o -H crc --quiet >"$WORK/image-$1.swu")
}
cuts_made() { grep -c "cut after" "$WORK/cutproxy.log" || true; }
resumes_made() { grep -c "trying resume" "$WORK/swupdate.log" || true; }

step "a download that is cut off is resumed where it stopped"
PROXY_PORT=$((PORT + 1))
"$WORK/cutproxy" -listen "127.0.0.1:$PROXY_PORT" -to "127.0.0.1:$PORT" -cut "$WORK/cut" >>"$WORK/cutproxy.log" 2>&1 &
PROXY_PID=$!
wait_for 10 "the proxy" curl -sf "http://127.0.0.1:$PROXY_PORT/healthz"
DEVICE_URL="http://127.0.0.1:$PROXY_PORT"
make_big_swu 4.1.0
RELEASE="$("$WORK/bitstort" release create image 4.1.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.1.0.swu" >/dev/null
ACTION="$("$WORK/bitstort" deploy dev1 "$RELEASE" | jq -r .id)"
# Twice: after 2 MiB of the .swu, and after 2 MiB of what was asked for then.
echo "2097152 2 .swu" >"$WORK/cut"
RESUMES="$(resumes_made)"
start_swupdate "-w 1"
wait_for 90 "release 4.1.0 on the device, after the cuts" grep -q "release 4.1.0" "$WORK/target/hello.txt"
[ "$(cuts_made)" = 2 ] || fail "the proxy cut the download $(cuts_made) times, not twice"
[ "$(resumes_made)" -ge $((RESUMES + 2)) ] || fail "SWUpdate did not resume the download"
cmp -s "$WORK/target/blob.bin" "$WORK/swu-4.1.0/blob.bin" || fail "the file installed from the resumed download differs from the one sent"
# It asked for the rest from where it had got to, not from the start: the
# first time from somewhere below 2 MiB (a reset loses what the device had
# not read yet), then from further on.
FROM="$(sed -n 's/.*asked with Range bytes=\([0-9]*\)-: .*image-4\.1\.0\.swu.*/\1/p' "$WORK/cutproxy.log" | tr '\n' ' ')"
set -- $FROM
[ $# = 2 ] && [ "$1" -gt 0 ] && [ "$1" -le 2097152 ] && [ "$2" -gt "$1" ] ||
	fail "SWUpdate did not ask for the rest of the download from where it was cut, but from: ${FROM:-nowhere}"
stop_swupdate
start_swupdate "-c 2"
wait_for 30 "the deployment with the resumed download to finish" deployment_is "$ACTION" finished
stop_swupdate

step "a download that keeps being cut off fails, and is reported"
make_big_swu 4.2.0
RELEASE="$("$WORK/bitstort" release create image 4.2.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.2.0.swu" >/dev/null
ACTION="$("$WORK/bitstort" deploy dev1 "$RELEASE" | jq -r .id)"
echo "1048576 100 .swu" >"$WORK/cut"
# Two more tries after the first, a second apart.
start_swupdate "-r 2 -w 1"
wait_for 90 "the deployment to fail" deployment_is "$ACTION" error
rm -f "$WORK/cut"
grep -q "release 4.1.0" "$WORK/target/hello.txt" || fail "a download that never arrived changed the installed file"
stop_swupdate
# Nothing deploys it again by itself: the device stays where it was.
start_swupdate
sleep 5
deployment_is "$ACTION" error || fail "the failed deployment changed its state"
grep -q "release 4.1.0" "$WORK/target/hello.txt" || fail "the device installed a release whose deployment had failed"
stop_swupdate

step "with a retry rule the server deploys again, and the device installs"
make_big_swu 4.3.0
RELEASE="$("$WORK/bitstort" release create image 4.3.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.3.0.swu" >/dev/null
ACTION="$("$WORK/bitstort" deploy -retries 2 -retry-wait 10s dev1 "$RELEASE" | jq -r .id)"
echo "1048576 100 .swu" >"$WORK/cut"
start_swupdate "-r 1 -w 1"
wait_for 90 "the first deployment to fail" deployment_is "$ACTION" error
RETRY="$("$WORK/bitstort" deployment list dev1 | jq -r '.[0].id')"
[ "$RETRY" != "$ACTION" ] || fail "the server made no retry for the failed deployment"
[ "$("$WORK/bitstort" deployment show "$RETRY" | jq -r '"\(.retry_of) \(.attempt) \(.status)"')" = "$ACTION 2 pending" ] ||
	fail "the retry is not the second try of deployment $ACTION: $("$WORK/bitstort" deployment show "$RETRY")"
# The network is back before the retry is due.
rm -f "$WORK/cut"
wait_for 120 "the retry to install" grep -q "release 4.3.0" "$WORK/target/hello.txt"
stop_swupdate
start_swupdate "-c 2"
wait_for 30 "the retry to finish" deployment_is "$RETRY" finished
[ "$("$WORK/bitstort" deployment list dev1 | jq -r '.[0].id')" = "$RETRY" ] || fail "a retry that succeeded was retried"
stop_swupdate

step "a deployment waits for its maintenance window"
make_swu 4.4.0
RELEASE="$("$WORK/bitstort" release create image 4.4.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.4.0.swu" >/dev/null
# A window that opens in two hours, and one that opened an hour ago.
CLOSED="daily $(date -u -d '+2 hours' +%H:%M) 15m UTC"
OPEN="daily $(date -u -d '-1 hour' +%H:%M) 3h UTC"
ACTION="$("$WORK/bitstort" deploy -window "$CLOSED" dev1 "$RELEASE" | jq -r .id)"
[ "$("$WORK/bitstort" deployment show "$ACTION" | jq -r .waits_for_window)" = true ] ||
	fail "a deployment whose window is closed does not wait"
start_swupdate
sleep 8
deployment_is "$ACTION" pending || fail "SWUpdate got a deployment whose maintenance window is closed"
grep -q "release 4.4.0" "$WORK/target/hello.txt" && fail "SWUpdate installed outside the maintenance window"
ACTION="$("$WORK/bitstort" deploy -window "$OPEN" dev1 "$RELEASE" | jq -r .id)"
wait_for 60 "the installation inside the window" grep -q "release 4.4.0" "$WORK/target/hello.txt"
stop_swupdate
start_swupdate "-c 2"
wait_for 30 "the deployment to finish" deployment_is "$ACTION" finished
stop_swupdate

step "a deployment is cancelled while SWUpdate downloads it"
make_big_swu 4.5.0
RELEASE="$("$WORK/bitstort" release create image 4.5.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.5.0.swu" >/dev/null
ACTION="$("$WORK/bitstort" deploy dev1 "$RELEASE" | jq -r .id)"
# 6 MiB at 100 KiB a second: a minute to cancel in.
start_swupdate "-n 100k"
wait_for 30 "the download to begin" deployment_is "$ACTION" running
sleep 3
"$WORK/bitstort" deployment cancel "$ACTION" >/dev/null
deployment_is "$ACTION" canceling || fail "a deployment the device downloads is not waiting for the device to cancel"
# SWUpdate asks the server while it downloads, once in a polling interval.
wait_for 45 "SWUpdate to stop the download and acknowledge the cancel" deployment_is "$ACTION" canceled
grep -q "release 4.5.0" "$WORK/target/hello.txt" && fail "the cancelled release was installed"
stop_swupdate
# The device goes on: the next deployment is installed.
make_swu 4.6.0
RELEASE="$("$WORK/bitstort" release create image 4.6.0 | jq -r .id)"
"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.6.0.swu" >/dev/null
ACTION="$("$WORK/bitstort" deploy dev1 "$RELEASE" | jq -r .id)"
start_swupdate
wait_for 60 "release 4.6.0 after the cancelled download" grep -q "release 4.6.0" "$WORK/target/hello.txt"
stop_swupdate
start_swupdate "-c 2"
wait_for 30 "the deployment after the cancelled download to finish" deployment_is "$ACTION" finished
stop_swupdate

if [ -n "${SWUPDATE_DELTA:-}" ]; then
	step "delta update: a download of chunks that is cut off"
	# The device has delta 1.0 from before; its source is still the old image.
	make_delta 1.5
	RELEASE="$(delta_release 1.5)"
	ACTION="$("$WORK/bitstort" deploy dev1 "$RELEASE" | jq -r .id)"
	CUTS="$(cuts_made)"
	echo "65536 1 .zck" >"$WORK/cut"
	start_swupdate "-w 1"
	wait_for 120 "the image built in spite of the cut" delta_installed 1.5
	[ "$(cuts_made)" = $((CUTS + 1)) ] || fail "the proxy did not cut the download of the chunks"
	stop_swupdate
	start_swupdate "-c 2"
	wait_for 30 "the delta deployment to finish" deployment_is "$ACTION" finished
	stop_swupdate
fi
DEVICE_URL=""
kill "$PROXY_PID" && wait "$PROXY_PID" 2>/dev/null || true
PROXY_PID=""

if [ -n "${SWUPDATE_TLS:-}" ]; then
	step "HTTPS with a device certificate (SWUpdate built with CONFIG_SURICATTA_SSL)"
	kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
	(
		cd "$WORK" && mkdir pki && cd pki
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Server CA" \
			-keyout server-ca.key -out server-ca.crt 2>/dev/null
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" \
			-keyout server.key -out server.csr 2>/dev/null
		printf 'subjectAltName=IP:127.0.0.1\n' >san.cnf
		openssl x509 -req -in server.csr -CA server-ca.crt -CAkey server-ca.key -CAcreateserial -days 2 \
			-extfile san.cnf -out server.crt 2>/dev/null
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Device CA" \
			-keyout device-ca.key -out device-ca.crt 2>/dev/null
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=certdev" \
			-keyout device.key -out device.csr 2>/dev/null
		openssl x509 -req -in device.csr -CA device-ca.crt -CAkey device-ca.key -CAcreateserial -days 2 \
			-out device.crt 2>/dev/null
	)
	URL="https://127.0.0.1:$PORT"
	CURL_CA="--cacert $WORK/pki/server-ca.crt"
	export BITSTORT_TLS_CERT="$WORK/pki/server.crt" BITSTORT_TLS_KEY="$WORK/pki/server.key"
	"$WORK/bitstortd" serve >>"$WORK/bitstortd.log" 2>&1 &
	SERVER_PID=$!
	wait_for 10 "the server on HTTPS" curl -sf --cacert "$WORK/pki/server-ca.crt" "$URL/healthz"
	export BITSTORT_URL="$URL" SSL_CERT_FILE="$WORK/pki/server-ca.crt"
	"$WORK/bitstort" settings auth_certificate=true >/dev/null
	"$WORK/bitstort" ca add "$WORK/pki/device-ca.crt" >/dev/null
	make_swu 4.0.0
	RELEASE="$("$WORK/bitstort" release create image 4.0.0 | jq -r .id)"
	"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-4.0.0.swu" >/dev/null
	cat >"$WORK/swupdate.cfg" <<EOF
globals :
{
	verbose = true;
};
suricatta :
{
	server = "hawkbit";
	tenant = "$TENANT";
	id = "certdev";
	url = "$URL";
	polldelay = 1;
	cafile = "$WORK/pki/server-ca.crt";
	sslkey = "$WORK/pki/device.key";
	sslcert = "$WORK/pki/device.crt";
};
delta :
{
	cafile = "$WORK/pki/server-ca.crt";
};
EOF
	# The first poll registers the device by its certificate.
	TMPDIR="$WORK/tmp" "$SWUPDATE" -v $HW_OPT -f "$WORK/swupdate.cfg" -u "" >>"$WORK/swupdate.log" 2>&1 &
	SWUPDATE_PID=$!
	wait_for 30 "the device to register by its certificate" "$WORK/bitstort" device show certdev
	ACTION="$("$WORK/bitstort" deploy certdev "$RELEASE" | jq -r .id)"
	deployment_tls_is() { [ "$("$WORK/bitstort" deployment show "$ACTION" | jq -r .status)" = "$1" ]; }
	wait_for 90 "release 4.0.0 on the device" grep -q "release 4.0.0" "$WORK/target/hello.txt"
	wait_for 20 "progress feedback over HTTPS" deployment_tls_is running
	stop_swupdate
	"$WORK/bitstort" device disable certdev >/dev/null
	TMPDIR="$WORK/tmp" "$SWUPDATE" -v $HW_OPT -f "$WORK/swupdate.cfg" -u "-c 2" >>"$WORK/swupdate.log" 2>&1 &
	SWUPDATE_PID=$!
	sleep 3
	deployment_tls_is running || fail "a disabled device closed its deployment"
	"$WORK/bitstort" device enable certdev >/dev/null
	wait_for 40 "the deployment to finish over HTTPS" deployment_tls_is finished
	stop_swupdate
fi

step "metrics: a program on the device posts them with the device's login"
has_metric() { "$WORK/bitstort" device show "$1" | jq -e ".metrics.$2 != null" >/dev/null; }
if BITSTORT_TARGET_TOKEN="$DEVICE_TOKEN" "$ROOT/contrib/metrics/bitstort-metrics.sh" -1 "$URL" "$TENANT" dev1 2>/dev/null; then
	fail "a sample was taken although metrics are switched off"
fi
"$WORK/bitstort" settings metrics_seconds=10 >/dev/null
BITSTORT_TARGET_TOKEN="$DEVICE_TOKEN" "$ROOT/contrib/metrics/bitstort-metrics.sh" -1 "$URL" "$TENANT" dev1 ||
	fail "the sample was not taken"
has_metric dev1 load1 || fail "the sample is not on the device"
"$WORK/bitstort" device metrics dev1 1 | jq -e '.series.load1 | length == 1' >/dev/null ||
	fail "the sample is not in the metrics of the device"
# It goes on by itself at the interval the server names; the second sample has the CPU usage.
BITSTORT_TARGET_TOKEN="$DEVICE_TOKEN" "$ROOT/contrib/metrics/bitstort-metrics.sh" "$URL" "$TENANT" dev1 2>>"$WORK/metrics.log" &
SENDER_PID=$!
wait_for 30 "a second sample, with the CPU usage" has_metric dev1 cpu_pct
kill "$SENDER_PID" 2>/dev/null || true
wait "$SENDER_PID" 2>/dev/null || true
SENDER_PID=""

if "$SWUPDATE" --help 2>&1 | grep -q "module 'bitstort'"; then
	step "native protocol: a deployment reaches the connected device at once"
	NATIVE_TOKEN="$("$WORK/bitstort" device create native1 | jq -r .target_token)"
	"$WORK/bitstort" settings polling_seconds=3600 >/dev/null # nothing here relies on polling
	start_native() {
		TMPDIR="$WORK/tmp" "$SWUPDATE" -v $HW_OPT $NATIVE_CFG -u \
			"-S bitstort -t $TENANT -u ${NATIVE_URL:-$URL} -i native1 -k $NATIVE_TOKEN --identify board acceptance $*" \
			>>"$WORK/swupdate.log" 2>&1 &
		SWUPDATE_PID=$!
	}
	native_is() { [ "$("$WORK/bitstort" device show native1 | jq -r "$1")" = "$2" ]; }
	deployment_now() { [ "$("$WORK/bitstort" deployment show "$ACTION" | jq -r .status)" = "$1" ]; }
	NATIVE_CFG=""
	[ -f "$WORK/swupdate.cfg" ] && NATIVE_CFG="-f $WORK/swupdate.cfg"
	start_native
	wait_for 20 "the device to say hello" native_is .protocol native
	native_is .attributes.board acceptance || fail "the attributes of hello are not on the server"
	make_swu 5.0.0
	RELEASE="$("$WORK/bitstort" release create image 5.0.0 | jq -r .id)"
	"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-5.0.0.swu" >/dev/null
	ACTION="$("$WORK/bitstort" deploy -log native1 "$RELEASE" | jq -r .id)"
	# Polling is an hour: only a push gets it there in seconds.
	wait_for 15 "release 5.0.0 on the device" grep -q "release 5.0.0" "$WORK/target/hello.txt"
	# What the device runs; a later scenario may install another release.
	NATIVE_INSTALLED=5.0.0
	reported_installed() {
		"$WORK/bitstort" deployment show "$ACTION" | jq -e '[.history[].execution] | index("installed")' >/dev/null
	}
	wait_for 10 "the device to report the install" reported_installed
	deployment_now running || fail "the deployment is not open while the device waits for the restart"
	# SWUpdate said how far it was, step by step, and sent the log that
	# the deployment asked for.
	"$WORK/bitstort" deployment show "$ACTION" |
		jq -e '.progress.download == 100 and .progress.install == 100 and .progress.steps >= 1 and .progress.step == .progress.steps' >/dev/null ||
		fail "the progress of the installation is not on the server: $("$WORK/bitstort" deployment show "$ACTION" | jq -c .progress)"
	"$WORK/bitstort" deployment show "$ACTION" | jq -e '.log_wanted and (.log | length > 0)' >/dev/null ||
		fail "the log of the installation was asked for and is not on the server"
	stop_swupdate

	step "native protocol: after the restart the device confirms"
	start_native "-c 2"
	wait_for 20 "the deployment to finish" deployment_now finished
	"$WORK/bitstort" device show native1 | jq -e '.installed.version == "5.0.0"' >/dev/null ||
		fail "the device does not show release 5.0.0 as installed"

	step "native protocol: a good installation sends its log only when asked"
	make_swu 5.0.1
	RELEASE="$("$WORK/bitstort" release create image 5.0.1 | jq -r .id)"
	"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-5.0.1.swu" >/dev/null
	ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
	wait_for 15 "release 5.0.1 on the device" grep -q "release 5.0.1" "$WORK/target/hello.txt"
	NATIVE_INSTALLED=5.0.1
	wait_for 10 "the device to report the install" reported_installed
	"$WORK/bitstort" deployment show "$ACTION" |
		jq -e '(.log_wanted | not) and .log == "" and .progress.install == 100' >/dev/null ||
		fail "a deployment that did not ask for the log: $("$WORK/bitstort" deployment show "$ACTION" | jq -c '{log_wanted, log, progress}')"
	stop_swupdate
	start_native "-c 2"
	wait_for 20 "the deployment to finish" deployment_now finished

	if command -v fw_setenv >/dev/null; then
		step "native protocol: SWUpdate sends the metrics it finds in a namespace of libubootenv"
		# Asked for since the scenario with the program; the device learns of it when it connects.
		has_metric native1 load1 && fail "the device sent metrics before it was told where they are"
		stop_swupdate
		cat >"$WORK/fw_env.yaml" <<EOF
metrics:
  size : 0x1000
  lockfile : $WORK/metrics.lock
  devices:
    - path : $WORK/metrics.env
vars:
  size : 0x1000
  lockfile : $WORK/vars.lock
  devices:
    - path : $WORK/vars.env
EOF
		truncate -s 4096 "$WORK/metrics.env" "$WORK/vars.env"
		set_metric() { fw_setenv -c "$WORK/fw_env.yaml" -m metrics -f /dev/null "$1" "$2" 2>/dev/null; }
		set_metric load1 0.42
		set_metric temp_c 41.5
		set_metric note "not a number"
		set_metric Bad_Name 1
		# The settings of this run, with the place of the variables added.
		if [ -n "$NATIVE_CFG" ]; then
			sed "s|verbose = true;|verbose = true; fwenv-config-location = \"$WORK/fw_env.yaml\"; namespace-vars = \"vars\";|" \
				"$WORK/swupdate.cfg" >"$WORK/metrics.cfg"
		else
			printf 'globals :\n{\n\tfwenv-config-location = "%s";\n\tnamespace-vars = "vars";\n};\n' "$WORK/fw_env.yaml" >"$WORK/metrics.cfg"
		fi
		printf 'bitstort :\n{\n\tmetrics-namespace = "metrics";\n};\n' >>"$WORK/metrics.cfg"
		KEEP_CFG="$NATIVE_CFG"
		NATIVE_CFG="-f $WORK/metrics.cfg"
		start_native "-c 2"
		wait_for 20 "the first sample" has_metric native1 load1
		"$WORK/bitstort" device show native1 | jq -e '.metrics == {"load1": 0.42, "temp_c": 41.5}' >/dev/null ||
			fail "the sample is not what is in the namespace: $("$WORK/bitstort" device show native1 | jq -c .metrics)"
		# A value that changes is in the next sample, at the interval of the server.
		set_metric load1 1.25
		new_value() { "$WORK/bitstort" device show native1 | jq -e '.metrics.load1 == 1.25' >/dev/null; }
		wait_for 30 "the next sample, with the new value" new_value
		[ "$("$WORK/bitstort" device metrics native1 1 | jq '.series.load1 | length')" -ge 2 ] ||
			fail "the samples are not in the metrics of the device"

		step "native protocol: a rollout pauses on a metric the device sends after its update"
		"$WORK/bitstort" device tag native1 watched >/dev/null
		make_swu 5.5.0
		RELEASE="$("$WORK/bitstort" release create image 5.5.0 | jq -r .id)"
		"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-5.5.0.swu" >/dev/null
		ROLLOUT="$("$WORK/bitstort" rollout create -tags watched -steps 100 -metric "temp_c above 40" \
			-metric-wait 10s "watched" "$RELEASE" | jq -r .id)"
		"$WORK/bitstort" rollout start "$ROLLOUT" >/dev/null
		wait_for 30 "release 5.5.0 on the device" grep -q "release 5.5.0" "$WORK/target/hello.txt"
		NATIVE_INSTALLED=5.5.0
		stop_swupdate
		start_native "-c 2"
		rollout_watches() { "$WORK/bitstort" rollout show "$ROLLOUT" | jq -e '.watching_step == 1' >/dev/null; }
		wait_for 30 "the step to be watched" rollout_watches
		# The device is at 41.5: beyond the limit.
		wait_for 60 "the rollout to pause" rollout_is paused
		"$WORK/bitstort" rollout show "$ROLLOUT" | jq -e '.note | contains("temp_c above 40")' >/dev/null ||
			fail "the rollout does not say why it paused: $("$WORK/bitstort" rollout show "$ROLLOUT" | jq -r .note)"
		# It cools down; resumed, the step is watched again and found well.
		set_metric temp_c 30
		cooled() { "$WORK/bitstort" device show native1 | jq -e '.metrics.temp_c == 30' >/dev/null; }
		wait_for 30 "the sample with the lower temperature" cooled
		"$WORK/bitstort" rollout resume "$ROLLOUT" >/dev/null
		wait_for 60 "the rollout to finish" rollout_is finished
		stop_swupdate
		NATIVE_CFG="$KEEP_CFG"
		start_native "-c 2"
	fi

	if [ -n "${SWUPDATE_DELTA:-}" ]; then
		step "native protocol: delta update"
		[ -f "$WORK/delta-old.img" ] || fail "the delta scenario over DDI did not run"
		make_delta 2.0
		RELEASE="$(delta_release 2.0)"
		ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
		wait_for 60 "the image built from the old one and the downloaded chunks" delta_installed 2.0
		delta_was_partial 2.0
		stop_swupdate
		start_native "-c 2"
		wait_for 20 "the delta deployment to finish" deployment_now finished
	fi

	step "native protocol: a failing update is reported with the device's log"
	RELEASE="$("$WORK/bitstort" release create image bad-native | jq -r .id)"
	"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-bad.swu" >/dev/null
	# The deployment is made while the device is away, and the device
	# comes back as one that restarted into a tested software. It must
	# get the deployment and fail at it: the restart is not its result,
	# and reporting "success" for it would end it as installed.
	stop_swupdate
	ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
	start_native "-c 2"
	wait_for 30 "the failure" deployment_now error
	"$WORK/bitstort" deployment show "$ACTION" | jq -e '.log | length > 0' >/dev/null ||
		fail "the failed deployment has no log of the device"
	grep -q "release $NATIVE_INSTALLED" "$WORK/target/hello.txt" || fail "the failed update changed the installed file"

	step "native protocol: cancel, and reconnect after the server was away"
	make_swu 6.0.0
	RELEASE="$("$WORK/bitstort" release create image 6.0.0 | jq -r .id)"
	"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-6.0.0.swu" >/dev/null
	stop_swupdate
	ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
	"$WORK/bitstort" deployment cancel "$ACTION" >/dev/null
	deployment_now canceled || fail "a deployment the device never got is not cancelled at once"
	connections() { grep -c "Connected to the server" "$WORK/swupdate.log"; }
	more_connections() { [ "$(connections)" -gt "$1" ]; }
	SEEN="$(connections)"
	start_native
	wait_for 20 "the device to connect" more_connections "$SEEN"
	SEEN="$(connections)"
	# The server goes away and comes back; the device finds it again.
	kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
	sleep 2
	"$WORK/bitstortd" serve >>"$WORK/bitstortd.log" 2>&1 &
	SERVER_PID=$!
	wait_for 10 "the server again" curl -sf $CURL_CA "$URL/healthz"
	wait_for 30 "the device to reconnect" more_connections "$SEEN"
	ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
	wait_for 15 "release 6.0.0 after the reconnect" grep -q "release 6.0.0" "$WORK/target/hello.txt"
	wait_for 10 "the device to report the install" reported_installed
	# Installed and waiting for the restart: a cancel comes too late.
	"$WORK/bitstort" deployment cancel "$ACTION" >/dev/null
	wait_for 10 "the cancel to be rejected" sh -c "'$WORK/bitstort' deployment show $ACTION | jq -e '[.history[].details[]] | index(\"Device rejected the cancel request.\")' >/dev/null"
	stop_swupdate

	# The proxy reads plain HTTP only.
	if [ "${URL#http://}" != "$URL" ]; then
		step "native protocol: a download that is cut off is resumed"
		start_native "-c 2"
		wait_for 30 "the deployment before to finish" deployment_now finished
		stop_swupdate
		"$WORK/cutproxy" -listen "127.0.0.1:$PROXY_PORT" -to "127.0.0.1:$PORT" -cut "$WORK/cut" >>"$WORK/cutproxy.log" 2>&1 &
		PROXY_PID=$!
		wait_for 10 "the proxy" curl -sf "http://127.0.0.1:$PROXY_PORT/healthz"
		NATIVE_URL="http://127.0.0.1:$PROXY_PORT"
		make_big_swu 6.5.0
		RELEASE="$("$WORK/bitstort" release create image 6.5.0 | jq -r .id)"
		"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-6.5.0.swu" >/dev/null
		CUTS="$(cuts_made)"
		echo "2097152 1 .swu" >"$WORK/cut"
		SEEN="$(connections)"
		start_native "-w 1"
		wait_for 20 "the device to connect through the proxy" more_connections "$SEEN"
		ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
		wait_for 90 "release 6.5.0 on the device, after the cut" grep -q "release 6.5.0" "$WORK/target/hello.txt"
		[ "$(cuts_made)" = $((CUTS + 1)) ] || fail "the proxy did not cut the download of the native device"
		grep -q "asked with Range bytes=[1-9][0-9]*-: .*image-6\.5\.0\.swu" "$WORK/cutproxy.log" ||
			fail "the native device did not ask for the rest of the download from where it was cut"
		cmp -s "$WORK/target/blob.bin" "$WORK/swu-6.5.0/blob.bin" || fail "the file installed from the resumed download differs from the one sent"
		wait_for 10 "the device to report the install" reported_installed
		stop_swupdate
		start_native "-c 2"
		wait_for 30 "the deployment with the resumed download to finish" deployment_now finished
		stop_swupdate
		NATIVE_URL=""
		kill "$PROXY_PID" && wait "$PROXY_PID" 2>/dev/null || true
		PROXY_PID=""
	fi

	step "native protocol: a cancel that comes while the device restarts, with a new deployment behind it"
	# Whatever the steps before left open is confirmed first.
	stop_swupdate
	# With a place for its variables SWUpdate keeps the number of the
	# deployment over the restart; without one it takes the number that
	# the server names.
	KEEP_CFG="$NATIVE_CFG"
	[ -f "$WORK/metrics.cfg" ] && NATIVE_CFG="-f $WORK/metrics.cfg"
	stored_number() { fw_printenv -c "$WORK/fw_env.yaml" -m vars -n bitstort_action 2>/dev/null || true; }
	start_native "-c 2"
	wait_for 30 "the deployment before to finish" deployment_now finished
	stop_swupdate
	for v in 6.7.0 6.8.0 6.9.0; do
		make_swu "$v"
		"$WORK/bitstort" release create image "$v" | jq -r .id >"$WORK/release-$v"
		"$WORK/bitstort" release upload "$(cat "$WORK/release-$v")" "$WORK/image-$v.swu" >/dev/null
	done
	SEEN="$(connections)"
	start_native
	wait_for 20 "the device to connect" more_connections "$SEEN"
	FIRST="$("$WORK/bitstort" deploy native1 "$(cat "$WORK/release-6.7.0")" | jq -r .id)"
	ACTION="$FIRST"
	wait_for 15 "release 6.7.0 on the device" grep -q "release 6.7.0" "$WORK/target/hello.txt"
	wait_for 10 "the device to report the install" reported_installed
	if [ -f "$WORK/metrics.cfg" ]; then
		[ "$(stored_number)" = "$FIRST" ] ||
			fail "SWUpdate did not store the number of the deployment it installed"
	fi
	# The device restarts. Meanwhile the deployment is cancelled, and
	# another one is made for the device.
	stop_swupdate
	"$WORK/bitstort" deployment cancel "$FIRST" >/dev/null
	deployment_now canceling || fail "the cancel does not wait for the device"
	SECOND="$("$WORK/bitstort" deploy native1 "$(cat "$WORK/release-6.8.0")" | jq -r .id)"
	deployment_now canceling || fail "the new deployment closed the one that is being cancelled"
	start_native "-c 2"
	# What the device says after the restart is about the first one: the
	# cancel came too late for it.
	wait_for 20 "the cancelled deployment to finish" deployment_now finished
	ACTION="$SECOND"
	wait_for 20 "release 6.8.0 on the device" grep -q "release 6.8.0" "$WORK/target/hello.txt"
	wait_for 10 "the device to report the install" reported_installed
	deployment_now running || fail "the second deployment is $("$WORK/bitstort" deployment show "$ACTION" | jq -r .status) before the device restarted"

	step "native protocol: what the device says after a restart is said once"
	# Once more a cancel that comes too late. After it the device must
	# not take its restart for the result of anything else.
	stop_swupdate
	"$WORK/bitstort" deployment cancel "$SECOND" >/dev/null
	start_native "-c 2"
	wait_for 20 "the second deployment to finish" deployment_now finished
	"$WORK/bitstort" device show native1 | jq -e '.installed.version == "6.8.0"' >/dev/null ||
		fail "the device does not show release 6.8.0 as installed"
	# The device does not see that the server restarts: it is held, and
	# finds a new deployment waiting when it connects again.
	sleep 1
	swupdate_pids() {
		echo "$SWUPDATE_PID"
		grep -ls "^PPid:[[:space:]]*$SWUPDATE_PID\$" /proc/[0-9]*/status | cut -d/ -f3
	}
	HELD="$(swupdate_pids)"
	kill -STOP $HELD
	kill "$SERVER_PID" && wait "$SERVER_PID" 2>/dev/null || true
	"$WORK/bitstortd" serve >>"$WORK/bitstortd.log" 2>&1 &
	SERVER_PID=$!
	wait_for 10 "the server again" curl -sf $CURL_CA "$URL/healthz"
	ACTION="$("$WORK/bitstort" deploy native1 "$(cat "$WORK/release-6.9.0")" | jq -r .id)"
	SEEN="$(connections)"
	kill -CONT $HELD
	wait_for 30 "the device to reconnect" more_connections "$SEEN"
	wait_for 20 "release 6.9.0 on the device" grep -q "release 6.9.0" "$WORK/target/hello.txt"
	wait_for 10 "the device to report the install" reported_installed
	deployment_now running || fail "the third deployment is $("$WORK/bitstort" deployment show "$ACTION" | jq -r .status) before the device restarted"
	stop_swupdate
	start_native "-c 2"
	wait_for 20 "the third deployment to finish" deployment_now finished
	if [ -f "$WORK/metrics.cfg" ]; then
		wait_for 10 "SWUpdate to forget the number of the closed deployment" sh -c "[ -z \"\$(fw_printenv -c '$WORK/fw_env.yaml' -m vars -n bitstort_action 2>/dev/null)\" ]"
	fi
	stop_swupdate

	step "native protocol: after a failure the retry is installed, also when the device restarted"
	# A release that cannot be installed as long as its directory is
	# missing: the first try fails, the retry can work.
	mkdir -p "$WORK/swu-6.9.5"
	echo "installed by release 6.9.5" >"$WORK/swu-6.9.5/hello.txt"
	cat >"$WORK/swu-6.9.5/sw-description" <<EOF
software =
{
	version = "6.9.5";
	hardware-compatibility = [ "2.1" ];
	files: (
		{
			filename = "hello.txt";
			path = "$WORK/target/later/hello.txt";
		}
	);
}
EOF
	(cd "$WORK/swu-6.9.5" && printf 'sw-description\nhello.txt\n' | cpio -o -H crc --quiet >"$WORK/image-6.9.5.swu")
	RELEASE="$("$WORK/bitstort" release create image 6.9.5 | jq -r .id)"
	"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-6.9.5.swu" >/dev/null
	SEEN="$(connections)"
	start_native
	wait_for 20 "the device to connect" more_connections "$SEEN"
	FIRST="$("$WORK/bitstort" deploy -retries 1 -retry-wait 15s native1 "$RELEASE" | jq -r .id)"
	ACTION="$FIRST"
	wait_for 30 "the first try to fail" deployment_now error
	if [ -f "$WORK/metrics.cfg" ]; then
		wait_for 10 "SWUpdate to forget the number of the failed deployment" sh -c "[ -z \"\$(fw_printenv -c '$WORK/fw_env.yaml' -m vars -n bitstort_action 2>/dev/null)\" ]"
	fi
	RETRY="$("$WORK/bitstort" deployment list native1 | jq -r '.[0].id')"
	[ "$RETRY" != "$FIRST" ] || fail "the server made no retry for the failed deployment"
	[ "$("$WORK/bitstort" deployment show "$RETRY" | jq -r '"\(.retry_of) \(.attempt) \(.status)"')" = "$FIRST 2 pending" ] ||
		fail "the retry is not the second try of deployment $FIRST: $("$WORK/bitstort" deployment show "$RETRY")"
	# The device restarts before the retry is due. The failure is on
	# the server and was acknowledged: the restart says nothing about
	# the retry, which is a deployment of its own and has to be tried.
	stop_swupdate
	mkdir -p "$WORK/target/later"
	SEEN="$(connections)"
	start_native
	wait_for 20 "the device to connect" more_connections "$SEEN"
	ACTION="$RETRY"
	wait_for 60 "the retry to install" grep -q "release 6.9.5" "$WORK/target/later/hello.txt"
	wait_for 10 "the device to report the install" reported_installed
	deployment_now running || fail "the retry is $("$WORK/bitstort" deployment show "$ACTION" | jq -r .status) before the device restarted"
	stop_swupdate
	start_native "-c 2"
	wait_for 20 "the retry to finish" deployment_now finished
	[ "$("$WORK/bitstort" deployment list native1 | jq -r '.[0].id')" = "$RETRY" ] || fail "a retry that succeeded was retried"
	"$WORK/bitstort" device show native1 | jq -e '.installed.version == "6.9.5" and .ustate == "ok"' >/dev/null ||
		fail "after the retry the device shows $("$WORK/bitstort" device show native1 | jq -c '{installed: .installed.version, ustate}')"
	stop_swupdate
	NATIVE_CFG="$KEEP_CFG"

	# A SWUpdate that does not know the setting ignores it, so the step
	# is for one that does; the pin needs HTTPS.
	if [ -n "${SWUPDATE_TLS:-}" ] && grep -aq pinnedpubkey "$SWUPDATE"; then
		step "native protocol: the device talks only to a server with the pinned key"
		PIN="$(openssl x509 -in "$WORK/pki/server.crt" -pubkey -noout | openssl pkey -pubin -outform DER |
			openssl dgst -sha256 -binary | openssl base64)"
		OTHER="$(printf 'another key' | openssl dgst -sha256 -binary | openssl base64)"
		pin_cfg() {
			{
				cat "$WORK/swupdate.cfg"
				printf 'bitstort :\n{\n\tpinnedpubkey = "%s";\n};\n' "$1"
			} >"$WORK/swupdate-pin.cfg"
		}
		KEEP_CFG="$NATIVE_CFG"
		NATIVE_CFG="-f $WORK/swupdate-pin.cfg"
		# The key of somebody else: the certificate is good, the
		# authority is trusted, and the device still does not connect.
		pin_cfg "sha256//$OTHER"
		SEEN="$(connections)"
		start_native
		sleep 6
		[ "$(connections)" = "$SEEN" ] || fail "the device connected to a server whose key is not the pinned one"
		kill -0 "$SWUPDATE_PID" 2>/dev/null || fail "SWUpdate ended on a key that is not the pinned one"
		stop_swupdate
		# The server's key, as the second of two: it connects, and the
		# download, which libcurl makes, passes the same pin.
		pin_cfg "sha256//$OTHER;sha256//$PIN"
		start_native
		wait_for 20 "the device to connect with the pinned key" more_connections "$SEEN"
		make_swu 6.9.7
		RELEASE="$("$WORK/bitstort" release create image 6.9.7 | jq -r .id)"
		"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-6.9.7.swu" >/dev/null
		ACTION="$("$WORK/bitstort" deploy native1 "$RELEASE" | jq -r .id)"
		wait_for 30 "release 6.9.7 on the device" grep -q "release 6.9.7" "$WORK/target/hello.txt"
		wait_for 10 "the device to report the install" reported_installed
		stop_swupdate
		start_native "-c 2"
		wait_for 20 "the deployment to finish" deployment_now finished
		stop_swupdate
		NATIVE_CFG="$KEEP_CFG"
	fi

	if "$SWUPDATE" --help 2>&1 | grep -q -- "--keyfile"; then
		step "native protocol: a device enrols with a key it created"
		"$WORK/bitstort" settings auth_device_key=true >/dev/null
		start_key() {
			TMPDIR="$WORK/tmp" "$SWUPDATE" -v $HW_OPT $NATIVE_CFG -u \
				"-S bitstort -t $TENANT -u $URL -i key1 -K $WORK/device.key $*" \
				>>"$WORK/swupdate.log" 2>&1 &
			SWUPDATE_PID=$!
		}
		# key_of STATUS: the fingerprint of key1's key with this status.
		key_of() {
			"$WORK/bitstort" enrolment list "$1" | jq -r '.[] | select(.controller_id == "key1") | .fingerprint'
		}
		start_key
		wait_for 20 "the device's key to wait at the server" sh -c "[ -n \"\$('$WORK/bitstort' enrolment list pending | jq -r '.[].id')\" ]"
		FINGERPRINT="$(key_of pending)"
		# SWUpdate creates the key on P-256 or, in newer versions, on P-384.
		grep -Eq "Device key: ECDSA P-(256|384), fingerprint \(SHA-256\) $FINGERPRINT" "$WORK/swupdate.log" ||
			fail "the server shows another fingerprint than the device"
		[ "$(stat -c %a "$WORK/device.key")" = 600 ] || fail "the key file is readable by others"
		"$WORK/bitstort" device show key1 >/dev/null 2>&1 && fail "the device exists before its key is accepted"
		"$WORK/bitstort" enrolment accept "$("$WORK/bitstort" enrolment list pending | jq -r '.[0].id')" >/dev/null
		key1_is() { [ "$("$WORK/bitstort" device show key1 | jq -r "$1")" = "$2" ]; }
		# The device tries again by itself, at the latest after some seconds.
		wait_for 60 "the accepted device to connect" key1_is .protocol native
		key1_is .key_fingerprint "$FINGERPRINT" || fail "the device does not show its key"
		make_swu 7.0.0
		RELEASE="$("$WORK/bitstort" release create image 7.0.0 | jq -r .id)"
		"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-7.0.0.swu" >/dev/null
		ACTION="$("$WORK/bitstort" deploy key1 "$RELEASE" | jq -r .id)"
		wait_for 15 "release 7.0.0 on the device" grep -q "release 7.0.0" "$WORK/target/hello.txt"
		wait_for 10 "the device to report the install" reported_installed
		stop_swupdate

		if command -v openssl >/dev/null; then
			step "native protocol: the device changes its key"
			# The new key is on the curve of the one SWUpdate created.
			CURVE=P-256
			openssl pkey -in "$WORK/device.key" -noout -text 2>/dev/null | grep -q "P-384" && CURVE=P-384
			openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:$CURVE -out "$WORK/device.key.new" 2>/dev/null
			NEW="$(openssl pkey -in "$WORK/device.key.new" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
			start_key "-c 2"
			wait_for 20 "the deployment to finish" deployment_now finished
			wait_for 20 "the new key at the server" sh -c "[ \"\$('$WORK/bitstort' device show key1 | jq -r .key_fingerprint)\" = '$NEW' ]"
			wait_for 10 "the new key to replace the old one on the device" sh -c "[ ! -e '$WORK/device.key.new' ]"
			[ "$(openssl pkey -in "$WORK/device.key" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)" = "$NEW" ] ||
				fail "the key file does not hold the new key"
			[ "$(key_of rejected)" = "$FINGERPRINT" ] || fail "the old key is not rejected after the change"
			# After a restart the device is known by the new key.
			stop_swupdate
			SEEN="$(connections)"
			start_key
			wait_for 20 "the device to connect with the new key" more_connections "$SEEN"
			FINGERPRINT="$NEW"
		else
			start_key "-c 2"
			wait_for 20 "the deployment to finish" deployment_now finished
		fi

		step "native protocol: a rejected key ends the connection"
		refusals() { grep -c "The server refuses this device" "$WORK/swupdate.log" || true; }
		more_refusals() { [ "$(refusals)" -gt "$1" ]; }
		SEEN="$(refusals)"
		"$WORK/bitstort" enrolment reject "$("$WORK/bitstort" enrolment list accepted | jq -r '.[] | select(.controller_id == "key1") | .id')" >/dev/null
		wait_for 10 "the device to be disconnected" more_refusals "$SEEN"
		stop_swupdate
	fi

	step "native protocol: a release goes only to the hardware it is made for"
	# SWUpdate knows its board and revision, here from -H as in every
	# step, and compares them with sw-description. The backend sends the same two values,
	# whatever identify says, and the server compares the same strings.
	HW_TOKEN="$("$WORK/bitstort" device create hw1 | jq -r .target_token)"
	start_hw() {
		TMPDIR="$WORK/tmp" "$SWUPDATE" -v $NATIVE_CFG $HW_OPT -u \
			"-S bitstort -t $TENANT -u ${NATIVE_URL:-$URL} -i hw1 -k $HW_TOKEN --identify hardware a-label $*" \
			>>"$WORK/swupdate.log" 2>&1 &
		SWUPDATE_PID=$!
	}
	hw_is() { [ "$("$WORK/bitstort" device show hw1 | jq -r "$1")" = "$2" ]; }
	start_hw
	wait_for 20 "the device to say hello" hw_is .protocol native
	if [ -n "$HW_OPT" ] && hw_is .attributes.hwrevision 2.1; then
		hw_is .attributes.hardware accboard || fail "hardware is not the board SWUpdate runs with: $("$WORK/bitstort" device show hw1 | jq -c .attributes)"
		# make_hw_swu VERSION LIST: one .swu for two boards, each with its
		# own files and revisions; LIST is what it accepts of accboard.
		make_hw_swu() {
			dir="$WORK/swu-$1"
			mkdir -p "$dir"
			echo "installed by release $1" >"$dir/hello.txt"
			cat >"$dir/sw-description" <<EOF
software =
{
	version = "$1";
	hardware-compatibility = [ "9.9" ];
	otherboard = {
		hardware-compatibility = [ "2.1" ];
		files: ( { filename = "hello.txt"; path = "$WORK/target/other.txt"; } );
	};
	accboard = {
		hardware-compatibility = [ $2 ];
		files: ( { filename = "hello.txt"; path = "$WORK/target/hello.txt"; } );
	};
}
EOF
			(cd "$dir" && printf 'sw-description\nhello.txt\n' | cpio -o -H crc --quiet >"$WORK/image-$1.swu")
		}
		# Revision 2.1 is accepted of the other board, and not of this one.
		make_hw_swu 7.1.0 '"1.0", "#RE:^3\\."'
		RELEASE="$("$WORK/bitstort" release create image 7.1.0 | jq -r .id)"
		"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-7.1.0.swu" >/dev/null
		"$WORK/bitstort" release show "$RELEASE" | jq -e '.hardware.boards.accboard == ["#RE:^3\\.", "1.0"] and .hardware.boards.otherboard == ["2.1"] and .hardware.others == ["9.9"]' >/dev/null ||
			fail "the hardware of the release is not what the .swu says: $("$WORK/bitstort" release show "$RELEASE" | jq -c .hardware)"
		REFUSED="$("$WORK/bitstort" deploy hw1 "$RELEASE" 2>&1)" && fail "a release for another revision was deployed"
		echo "$REFUSED" | grep -q "not made for this device: the device is board accboard revision 2.1" ||
			fail "the refusal does not say why: $REFUSED"
		# One that accepts it is deployed, and SWUpdate installs what is
		# in the section of its board.
		make_hw_swu 7.2.0 '"1.0", "#RE:^2\\.[0-5]$"'
		RELEASE="$("$WORK/bitstort" release create image 7.2.0 | jq -r .id)"
		"$WORK/bitstort" release upload "$RELEASE" "$WORK/image-7.2.0.swu" >/dev/null
		ACTION="$("$WORK/bitstort" deploy hw1 "$RELEASE" | jq -r .id)"
		wait_for 15 "release 7.2.0 on the device" grep -q "release 7.2.0" "$WORK/target/hello.txt"
		[ -e "$WORK/target/other.txt" ] && fail "SWUpdate installed the files of another board"
		wait_for 10 "the device to report the install" reported_installed
		stop_swupdate
		start_hw "-c 2"
		wait_for 20 "the deployment to finish" deployment_now finished
	else
		echo "NOTE: this SWUpdate does not send its board and revision: the check of the hardware is left out" >&2
	fi
	stop_swupdate
fi

echo "PASS"
