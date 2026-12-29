// SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
// SPDX-License-Identifier: AGPL-3.0-only
//
// Shows how far the upload of a file is. It is the only script of the
// pages; without it the form sends the file as before, only silently.
(function () {
	"use strict";

	var form = document.querySelector("form[data-upload]");
	var box = document.getElementById("upload-progress");
	if (!form || !box || !window.FormData) {
		return;
	}
	var bar = box.querySelector("progress");
	var text = box.querySelector("span");
	var cancel = box.querySelector("button");
	var send = form.querySelector("button");
	var xhr = null;

	function size(n) {
		if (n >= 1073741824) {
			return (n / 1073741824).toFixed(2) + " GiB";
		}
		if (n >= 1048576) {
			return (n / 1048576).toFixed(0) + " MiB";
		}
		return Math.ceil(n / 1024) + " KiB";
	}

	// Leaving the page ends the upload: the browser asks first.
	function leaving(ev) {
		ev.preventDefault();
		ev.returnValue = "";
	}

	function stopped(why) {
		window.removeEventListener("beforeunload", leaving);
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
			window.removeEventListener("beforeunload", leaving);
			window.location.replace(xhr.responseURL || window.location.href);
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
		window.addEventListener("beforeunload", leaving);
	});

	cancel.addEventListener("click", function () {
		if (xhr) {
			xhr.abort();
		}
	});
})();
