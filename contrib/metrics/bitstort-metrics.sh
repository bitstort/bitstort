#!/bin/sh
# SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Sends metrics of this device to a Bitstort server, with the login of the
# device. It is for devices whose SWUpdate does not send them itself, as
# with hawkBit's protocol, and an example of how to send values of your
# own: add them in values().
#
#   bitstort-metrics.sh [-1] URL TENANT DEVICE
#
# The login is taken from the environment: BITSTORT_TARGET_TOKEN or
# BITSTORT_GATEWAY_TOKEN. With a client certificate, put the options of
# curl in BITSTORT_CURL_OPTS, for example "--cert dev.pem --key dev.key".
#
# It sends a sample, waits for as long as the server says, and goes on;
# with -1 it sends one sample and ends. While metrics are switched off at
# the server it asks again every 10 minutes.
#
# Needs a shell, curl, sed and awk; the values are read from /proc and df.

set -u

ONCE=""
if [ "${1:-}" = "-1" ]; then
	ONCE=1
	shift
fi
if [ $# -ne 3 ]; then
	echo "usage: $0 [-1] URL TENANT DEVICE" >&2
	exit 2
fi
ENDPOINT="${1%/}/$2/controller/v1/$3/metrics"

if [ -n "${BITSTORT_TARGET_TOKEN:-}" ]; then
	AUTH="Authorization: TargetToken $BITSTORT_TARGET_TOKEN"
elif [ -n "${BITSTORT_GATEWAY_TOKEN:-}" ]; then
	AUTH="Authorization: GatewayToken $BITSTORT_GATEWAY_TOKEN"
else
	AUTH="X-No-Token: 1" # a client certificate in BITSTORT_CURL_OPTS
fi

CPU_BUSY=""
CPU_TOTAL=""

# values prints the sample as lines "name value". A name is up to 40
# characters of a-z 0-9 _ . and starts with a letter; a sample has at most
# 32 values.
values() {
	[ -r /proc/loadavg ] && echo "load1 $(cut -d' ' -f1 /proc/loadavg)"
	[ -r /proc/meminfo ] && awk '/^MemAvailable:/ { print "mem_available_mb", int($2 / 1024) }' /proc/meminfo
	[ -r /proc/uptime ] && awk '{ printf "uptime_h %.2f\n", $1 / 3600 }' /proc/uptime
	df -Pk / 2>/dev/null | awk 'NR == 2 { print "root_free_mb", int($4 / 1024) }'
	if [ -r /sys/class/thermal/thermal_zone0/temp ]; then
		awk '{ printf "temp_c %.1f\n", $1 / 1000 }' /sys/class/thermal/thermal_zone0/temp
	fi
	# Share of the time the CPUs were busy since the last sample.
	if [ -r /proc/stat ]; then
		set -- $(awk '/^cpu / { t = 0; for (i = 2; i <= 9; i++) t += $i; print t - $5 - $6, t }' /proc/stat)
		if [ -n "$CPU_TOTAL" ] && [ "$2" -gt "$CPU_TOTAL" ]; then
			echo "cpu_pct $(awk -v b="$(($1 - CPU_BUSY))" -v t="$(($2 - CPU_TOTAL))" 'BEGIN { printf "%.1f", 100 * b / t }')"
		fi
		CPU_BUSY="$1"
		CPU_TOTAL="$2"
	fi
	# Your own values, for example:
	# echo "door_open $(cat /sys/class/gpio/gpio17/value)"
}

while :; do
	# values runs here, not in a pipe, so that it remembers the CPU times.
	values >"${TMPDIR:-/tmp}/bitstort-metrics.$$"
	BODY="$(awk 'BEGIN { printf "{\"values\":{" } NF == 2 { printf "%s\"%s\":%s", sep, $1, $2; sep = "," } END { printf "}}" }' \
		"${TMPDIR:-/tmp}/bitstort-metrics.$$")"
	rm -f "${TMPDIR:-/tmp}/bitstort-metrics.$$"

	# shellcheck disable=SC2086
	ANSWER="$(curl -sS -m 30 ${BITSTORT_CURL_OPTS:-} -H "$AUTH" -H "Content-Type: application/json" \
		-d "$BODY" -w '\n%{http_code}' "$ENDPOINT")" || ANSWER="
000"
	CODE="$(printf '%s' "$ANSWER" | tail -n 1)"
	WAIT="$(printf '%s' "$ANSWER" | sed -n 's/.*"interval":\([0-9][0-9]*\).*/\1/p' | head -n 1)"
	case "$CODE" in
	200) ;;
	429) WAIT=10 ;; # too soon after the last sample: try again shortly
	403) WAIT=600 ;; # switched off at the server, or the device is not let in
	*) echo "$0: the server answered $CODE: $(printf '%s' "$ANSWER" | head -n 1)" >&2 ;;
	esac
	if [ -n "$ONCE" ]; then
		[ "$CODE" = 200 ]
		exit
	fi
	sleep "${WAIT:-60}"
done
