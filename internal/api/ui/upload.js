// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only
//
// Shows how far the upload of a file is, for every form that asks for
// it. Without it the form sends the file as before, only silently.
(function () {
	"use strict";

	if (!window.FormData) {
		return;
	}
	// A page can have several uploads, the .swu and the SBOM of a release,
	// and they may run at the same time. The page is only shown anew when
	// the last of them has ended: going there earlier would end the others.
	var running = 0;
	// The page of an upload the server refused, to go to at the end: what
	// went wrong counts more than what went well.
	var refused = "";
	// The lines of the uploads that have ended and wait for the others.
	var waiting = [];

	// Leaving the page ends the uploads: the browser asks first.
	function leaving(ev) {
		ev.preventDefault();
		ev.returnValue = "";
	}

	function begun() {
		if (running === 0) {
			window.addEventListener("beforeunload", leaving);
		}
		running++;
	}

	function ended() {
		running--;
		if (running === 0) {
			window.removeEventListener("beforeunload", leaving);
		}
	}

	// What the server says about an upload is in the address it sends
	// the browser to.
	function answer(url, name) {
		try {
			return new URL(url, window.location.href).searchParams.get(name) || "";
		} catch (e) {
			return "";
		}
	}

	// Each form names the line that shows its progress.
	var forms = document.querySelectorAll("form[data-upload]");
	for (var i = 0; i < forms.length; i++) {
		var line = document.getElementById(forms[i].getAttribute("data-upload") || "upload-progress");
		if (line) {
			watch(forms[i], line);
		}
	}

	function size(n) {
		if (n >= 1073741824) {
			return (n / 1073741824).toFixed(2) + " GiB";
		}
		if (n >= 1048576) {
			return (n / 1048576).toFixed(0) + " MiB";
		}
		return Math.ceil(n / 1024) + " KiB";
	}

	function watch(form, box) {
		var bar = box.querySelector("progress");
		var text = box.querySelector("span");
		var cancel = box.querySelector("button");
		var send = form.querySelector("button");
		var xhr = null;

		function stopped(why) {
			ended();
			if (running === 0) {
				// Nothing is left to wait for, and this page stays, to
				// say what happened to this upload.
				for (var i = 0; i < waiting.length; i++) {
					waiting[i].line.textContent = waiting[i].result + " Load the page again to see it.";
				}
				waiting = [];
			}
			xhr = null;
			send.disabled = false;
			bar.hidden = true;
			cancel.hidden = true;
			text.textContent = why;
		}

		form.addEventListener("submit", function (ev) {
			if (xhr) {
				ev.preventDefault();
				return;
			}
			ev.preventDefault();
			var started = Date.now();
			xhr = new XMLHttpRequest();
			xhr.upload.addEventListener("progress", function (e) {
				if (!e.lengthComputable || e.total === 0) {
					return;
				}
				var percent = Math.floor(100 * e.loaded / e.total);
				bar.value = percent;
				if (e.loaded >= e.total) {
					text.textContent = "All sent, the server is storing the file…";
					return;
				}
				var line = percent + " % · " + size(e.loaded) + " of " + size(e.total);
				var seconds = (Date.now() - started) / 1000;
				if (seconds >= 3 && e.loaded > 0) {
					var left = Math.round(seconds * (e.total - e.loaded) / e.loaded);
					line += " · about " + (left >= 90 ? Math.round(left / 60) + " minutes" : left + " seconds") + " left";
				}
				text.textContent = line;
			});
			xhr.addEventListener("load", function () {
				// The server answered with the page to go to, which says
				// whether the file was taken.
				var to = xhr.responseURL || window.location.href;
				var err = answer(to, "err");
				if (err && !refused) {
					refused = to;
				}
				ended();
				if (running === 0) {
					window.location.replace(refused || to);
					return;
				}
				// Another upload is under way: say here how this one
				// went, and stay.
				bar.hidden = true;
				cancel.hidden = true;
				var result = err || answer(to, "msg") || "Done.";
				waiting.push({line: text, result: result});
				text.textContent = result + " The page is shown anew when the other upload has ended.";
			});
			xhr.addEventListener("error", function () {
				stopped("The upload was interrupted: the connection to the server broke. Nothing was stored.");
			});
			xhr.addEventListener("abort", function () {
				stopped("Upload cancelled. Nothing was stored.");
			});
			xhr.open("POST", form.action);
			xhr.send(new FormData(form));

			send.disabled = true;
			bar.value = 0;
			bar.hidden = false;
			cancel.hidden = false;
			box.hidden = false;
			text.textContent = "Starting…";
			begun();
		});

		cancel.addEventListener("click", function () {
			if (xhr) {
				xhr.abort();
			}
		});
	}
})();
