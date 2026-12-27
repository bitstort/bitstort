.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

=========================
Native protocol (draft 1)
=========================

Both sides are implemented: the server, and a suricatta backend for
SWUpdate (``server_bitstort.c``, written in C) that is not part of
SWUpdate yet. This document describes what the two say to each other. The hawkBit DDI API stays; a device uses one or the
other.

What it changes against DDI
===========================

- The device keeps one WebSocket connection open. The server sends a
  deployment or a cancel at once; nothing waits for a poll.
- The server knows at once that a device is online or gone.
- The device reports its update state (``ustate``), the running slot and
  the boot counter, and sends its log when an update fails.
- A device can enrol with a key of its own in place of a token that was
  put on it.

Files are still downloaded over HTTP(S) with the existing curl channel,
from signed addresses that expire, as with DDI. Nothing large goes over
the WebSocket.

Connection
==========

::

    wss://<server>/<tenant>/device/v1/<controller id>

- WebSocket sub-protocol ``bitstort.v1``. A server that does not know the
  version refuses the upgrade; the number changes only for changes an old
  backend cannot ignore.
- Authentication at the upgrade request, as with DDI: ``Authorization:
  TargetToken <token>``, ``Authorization: GatewayToken <token>``, or a TLS
  client certificate. A refused device gets HTTP 401 or 403 and no
  connection. Enrolment with a device key is described below.
- One connection per device. A second one for the same device replaces
  the first.
- Messages are JSON objects in text frames, at most 64 KiB each. Each has
  ``"type"``. Unknown types and unknown fields are ignored, by both
  sides.
- Keep-alive: the server sends a WebSocket ping every ``heartbeat``
  seconds (60, or the tenant's polling interval if that is shorter) and
  closes the connection if no pong comes within 10 seconds. The device
  does the same in its direction with the ``heartbeat`` it is given, so
  that it notices a dead connection too. While pongs come, the device
  counts as online.
- Reconnect: after a lost or refused connection the device waits 1 s,
  doubling up to 5 minutes, each time with random jitter of up to half
  the wait. A successful ``welcome`` resets the wait.

In SWUpdate, a thread of the backend owns the connection (libwebsockets,
which SWUpdate already uses for the swuforward handler). A message from
the server wakes the suricatta loop, which then finds a pending action
exactly as it does after a poll of a hawkBit server.

Messages of the device
======================

``hello``
    First message after connecting, and the only one the server accepts
    first. ::

        {"type": "hello",
         "swupdate": "2026.05",
         "ustate": "ok",
         "slot": "A",
         "bootcount": 0,
         "attributes": {"board": "imx8", "hwrev": "2"}}

    ``ustate`` is SWUpdate's update state by name: ``ok``, ``installed``,
    ``testing``, ``failed``, ``not_available``, ``error``, ``wait``,
    ``in_progress``. ``slot`` and ``bootcount`` are left out by a device
    that has none. ``attributes`` are what ``--identify`` and the
    ``identify`` section give, as with DDI's configData.

``status``
    Progress and result of a deployment. ::

        {"type": "status", "deployment": 17, "state": "installing",
         "progress": 40, "messages": ["Installing rootfs"]}

    States, in order: ``received``, ``downloading``, ``installing``,
    ``installed`` (waiting for the restart), then one of ``success``,
    ``failure``, ``canceled``, ``rejected``. ``progress`` is 0 to 100
    within ``downloading`` and ``installing``. The last four end the
    deployment; the server answers them with ``ack``, and the device
    repeats an ending state after a reconnect until it got the ``ack``.

``log``
    The log of a failed update, in pieces of at most 32 KiB, sent before
    the ``failure`` status. ::

        {"type": "log", "deployment": 17, "seq": 0, "last": false,
         "text": "..."}

    The server appends the pieces as they come and keeps at most 1 MiB
    per deployment.

``attributes``
    Sent when attributes change while connected; same content as in
    ``hello``. The attributes sent replace those the server has.

Messages of the server
======================

``welcome``
    Answer to ``hello``. ::

        {"type": "welcome", "heartbeat": 60, "open": 17}

    ``open`` is the deployment the server considers open for this device,
    if any. After a restart this is how the device learns which
    deployment its ``ustate`` belongs to: with ``open`` set and ``ustate``
    ``testing`` it reports ``success``; with ``ustate`` ``failed`` it
    reports ``failure``. This is what the hawkBit backend does with the
    action id it gets from the server.

``deploy``
    ::

        {"type": "deploy", "deployment": 17, "kind": "forced",
         "release": {"name": "image", "version": "2.1.0"},
         "artifacts": [
           {"filename": "image.swu", "kind": "swu", "size": 73400320,
            "sha1": "...", "sha256": "...",
            "url": "https://.../image.swu?e=...&s=..."},
           {"filename": "rootfs.zck", "kind": "zck", "size": 61000000,
            "sha1": "...", "sha256": "...",
            "url": "https://.../rootfs.zck?e=...&s=..."}]}

    Exactly one artifact has ``kind`` ``swu``; the ``zck`` files are
    passed to SWUpdate's delta handler by file name, as today. The
    addresses expire; a device that needs fresh ones (a download resumed
    days later) reconnects and gets the ``deploy`` again. The server
    sends an open deployment again after every ``welcome`` until the
    device ended it; the device ignores a ``deploy`` for the deployment
    it is working on.

    ``sha1`` is there because it is the checksum SWUpdate's download
    channel computes today.

    ``kind`` is ``forced`` or ``soft``. The backend passes it to the
    installer as ``forced`` or ``attempt``, as the hawkBit backend does
    with hawkBit's update action; what follows from ``attempt`` is up to
    the device's own logic.

``cancel``
    ::

        {"type": "cancel", "deployment": 17}

    The device answers with status ``canceled``, or with ``rejected`` if
    it is past the point where it can stop (installing). Both are
    answered with ``ack``; after ``rejected`` the deployment goes on.

``ack``
    ::

        {"type": "ack", "deployment": 17, "state": "success"}

Closing
=======

Close codes of the server, beyond the standard ones:

- 4000: replaced by a new connection of the same device.
- 4001: the device was disabled or deleted, or the tenant suspended. The
  device keeps reconnecting, at the longest wait.
- 4002: protocol error: no ``hello`` first, not JSON, an unknown
  ``ustate`` or ``state``, a deployment that is not the device's. A
  message over 64 KiB closes with the standard code 1009.

Enrolment with a device key (second step)
=========================================

Not needed for the first version: tokens and certificates work from the
start. Proposed for after it:

- The device creates an ECDSA P-256 key at first start and keeps the
  private key. It connects without ``Authorization`` and sends the public
  key in ``hello``.
- The server answers with a ``challenge`` (a random value); the device
  signs it together with tenant and controller id and sends ``proof``.
- An unknown key makes the device *pending*. An admin accepts or rejects
  it in the UI, or pre-authorises keys before devices are shipped. Only
  an accepted device gets ``welcome``; the others are closed with a code
  of their own and retry at the longest wait.
- Key rotation: an accepted device sends a new public key, signed with
  the old one.

Not part of the protocol
========================

Channels (tracks) are a matter of the server alone: an operator puts
devices on a channel, and a release published to a channel is deployed to
them. The device sees an ordinary ``deploy``.
