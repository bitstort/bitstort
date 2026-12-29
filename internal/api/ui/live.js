// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only
//
// Keeps a page up to date. The server marks the parts that change by
// themselves with "data-live": a deployment that has not ended, the
// devices of a channel or a rollout that are updating, a list of
// devices. This fetches the page again and again and puts the new state
// of each part in place of the old one, until no part is marked any
// more. A part marked "idle" has nothing under way and is looked at
// less often. Without this a page shows the state it was loaded with.
(function () {
	"use strict";

	var BUSY = 3000, IDLE = 15000;
	var MARKED = "[data-live][id]";
	// What the server sent for each part the last time: a part is only
	// put in place when that has changed, so that a form in it which
	// somebody fills in stays as it is while nothing happens.
	var sent = {};

	if (!document.querySelector(MARKED) || !window.fetch || !window.DOMParser) {
		return;
	}

	function again() {
		var parts = document.querySelectorAll(MARKED);
		var wait = 0;
		for (var i = 0; i < parts.length; i++) {
			var pace = parts[i].getAttribute("data-live") === "idle" ? IDLE : BUSY;
			wait = wait ? Math.min(wait, pace) : pace;
		}
		if (wait) {
			window.setTimeout(refresh, wait);
		}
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
			var parts = document.querySelectorAll(MARKED);
			var changed = false;
			for (var i = 0; i < parts.length; i++) {
				var old = parts[i];
				var fresh = page.getElementById(old.id);
				// A form somebody is about to send is not taken away.
				if (!fresh || old.contains(document.activeElement)) {
					continue;
				}
				var text = fresh.outerHTML;
				if (sent[old.id] === text) {
					continue;
				}
				sent[old.id] = text;
				old.replaceWith(fresh);
				changed = true;
			}
			if (changed) {
				// The times in them are UTC again: time.js shows them anew.
				document.dispatchEvent(new Event("bitstort:fresh"));
			}
			again();
		}).catch(again);
	}

	again();
})();
