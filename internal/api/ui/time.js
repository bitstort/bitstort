// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only
//
// The server writes and reads times in UTC. This shows them in the time
// zone of the browser, with the UTC time as a tooltip, and lets a time
// be entered in that zone. Without it the pages stay in UTC and say so.
(function () {
	"use strict";

	function two(n) {
		return (n < 10 ? "0" : "") + n;
	}

	// "CET", or "GMT+1" where the browser knows no short name.
	function zoneAt(d) {
		try {
			var parts = new Intl.DateTimeFormat(undefined, {timeZoneName: "short"}).formatToParts(d);
			for (var i = 0; i < parts.length; i++) {
				if (parts[i].type === "timeZoneName") {
					return parts[i].value;
				}
			}
		} catch (e) {
			// An old browser: say it in hours from UTC.
		}
		var off = -d.getTimezoneOffset();
		return "UTC" + (off < 0 ? "-" : "+") + two(Math.floor(Math.abs(off) / 60)) + ":" + two(Math.abs(off) % 60);
	}

	function show(root) {
		var times = root.querySelectorAll("time[datetime]");
		for (var i = 0; i < times.length; i++) {
			var el = times[i];
			var d = new Date(el.getAttribute("datetime"));
			if (isNaN(d.getTime()) || el.hasAttribute("data-local")) {
				continue;
			}
			el.title = el.textContent;
			el.textContent = d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate()) + " " +
				two(d.getHours()) + ":" + two(d.getMinutes()) + ":" + two(d.getSeconds()) + " " + zoneAt(d);
			el.setAttribute("data-local", "");
		}
	}

	// A form with a time: the label names the zone the time is taken in,
	// and the form tells the server how far that is from UTC at the time
	// that was entered, which matters around a change of summer time.
	function forms() {
		var offsets = document.querySelectorAll("input[name=tz_offset]");
		for (var i = 0; i < offsets.length; i++) {
			(function (offset) {
				var form = offset.form;
				var when = form && form.querySelector("input[type=datetime-local]");
				if (!when) {
					return;
				}
				var zone = form.querySelector("[data-zone]");
				if (zone) {
					zone.textContent = "your time (" + zoneAt(new Date()) + ")";
				}
				form.addEventListener("submit", function () {
					var d = new Date(when.value);
					offset.value = when.value && !isNaN(d.getTime()) ? String(d.getTimezoneOffset()) : "";
				});
			})(offsets[i]);
		}
	}

	show(document);
	forms();
	document.addEventListener("bitstort:fresh", function () {
		show(document);
	});
})();
