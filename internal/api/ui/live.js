// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only
//
// Keeps what is under way on a page up to date. The server marks the
// parts that can still change with "data-live": a deployment that has
// not ended, a channel whose devices are updating. Every few seconds
// this fetches the page again and puts the new state of each part in
// place of the old one, until none is marked any more. Without it a
// page shows the state it was loaded with.
(function () {
	"use strict";

	var EVERY = 3000;
	if (!document.querySelector("[data-live][id]") || !window.fetch || !window.DOMParser) {
		return;
	}

	function again() {
		window.setTimeout(refresh, EVERY);
	}

	function refresh() {
		if (document.hidden) {
			again();
			return;
		}
		fetch(window.location.href, {credentials: "same-origin", cache: "no-store"}).then(function (res) {
			if (!res.ok || res.redirected) {
				// Logged out, or the page is gone: a person reloads.
				return null;
			}
			return res.text();
		}).then(function (html) {
			if (html === null) {
				return;
			}
			var page = new DOMParser().parseFromString(html, "text/html");
			var parts = document.querySelectorAll("[data-live][id]");
			var open = false;
			for (var i = 0; i < parts.length; i++) {
				var old = parts[i];
				var fresh = page.getElementById(old.id);
				// A form somebody is about to send is not taken away.
				if (!fresh || old.contains(document.activeElement)) {
					open = true;
					continue;
				}
				old.replaceWith(fresh);
				open = open || fresh.hasAttribute("data-live");
			}
			// The times in them are UTC again: time.js shows them anew.
			document.dispatchEvent(new Event("bitstort:fresh"));
			if (open) {
				again();
			}
		}).catch(again);
	}

	again();
})();
