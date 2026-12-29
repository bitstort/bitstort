// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only
//
// Keeps the page of a deployment that is under way up to date: every few
// seconds it fetches the page again and puts the new state in place of
// the old one. It stops when the deployment has ended. Without it the
// page shows the state it was loaded with.
(function () {
	"use strict";

	var EVERY = 3000;
	var live = document.getElementById("live");
	if (!live || !live.hasAttribute("data-live") || !window.fetch || !window.DOMParser) {
		return;
	}

	function again() {
		window.setTimeout(refresh, EVERY);
	}

	function refresh() {
		// A form somebody is about to send is not taken away.
		if (document.hidden || live.contains(document.activeElement)) {
			again();
			return;
		}
		fetch(window.location.href, {credentials: "same-origin", cache: "no-store"}).then(function (res) {
			if (!res.ok || res.redirected) {
				// Logged out, or the deployment is gone: a person reloads.
				return null;
			}
			return res.text();
		}).then(function (html) {
			if (html === null) {
				return;
			}
			var fresh = new DOMParser().parseFromString(html, "text/html").getElementById("live");
			if (!fresh) {
				return;
			}
			live.replaceWith(fresh);
			live = fresh;
			// The times in it are UTC again: time.js shows them anew.
			document.dispatchEvent(new Event("bitstort:fresh"));
			if (live.hasAttribute("data-live")) {
				again();
			}
		}).catch(again);
	}

	again();
})();
