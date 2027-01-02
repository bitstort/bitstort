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
  connection. ``Authorization: DeviceKey`` starts the enrolment with a
  device key, described below.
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
    ``identify`` section give, as with DDI's configData. Two are always
    among them, and are not the integrator's to set: ``hardware`` and
    ``hwrevision``, the name of the board and the revision SWUpdate runs
    with (``-H`` or its hardware revision file). They are the values
    SWUpdate compares with ``hardware-compatibility`` in sw-description;
    the server compares the same strings to send a release only to
    hardware it is made for. A device that knows neither leaves both
    out.

``status``
    Progress and result of a deployment. ::

        {"type": "status", "deployment": 17, "state": "installing",
         "progress": 40, "messages": ["Installing rootfs"]}

    States, in order: ``received``, ``downloading``, ``installing``,
    ``installed`` (waiting for the restart), then one of ``success``,
    ``failure``, ``canceled``, ``rejected``. ``progress`` is 0 to 100
    within ``downloading``; the server keeps each status in the history
    of the deployment, so they are few. The last four end the
    deployment; the server answers them with ``ack``, and the device
    repeats an ending state after a reconnect until it got the ``ack``.

    An ending state is answered with ``ack`` also when it changes
    nothing: for a deployment that is closed already, and for one that
    the server does not have for this device, as the number that a
    device kept from before its restart can be. Any other state of such
    a deployment is a protocol error.

``metrics``
    Numbers the device reports about itself, if the ``welcome`` asked
    for them. SWUpdate takes them from a namespace of libubootenv that a
    program on the device fills. ::

        {"type": "metrics", "values": {"load1": 0.4, "mem_free_mb": 212}}

    At most 32 values; a name is up to 40 characters of ``a-z``,
    ``0-9``, ``_`` and ``.`` and starts with a letter. There is no
    answer. The server takes the time at which the message arrives, and
    drops a sample that comes sooner than half the interval after the
    one before, or that was not asked for.

``progress``
    How far the deployment in work is, for somebody who watches it. ::

        {"type": "progress", "deployment": 17, "download": 60,
         "install": 35, "step": 2, "steps": 3, "image": "rootfs.ext4.gz"}

    ``download`` is the share of the SWU that arrived and ``install``
    the share of the installation over all its steps, both 0 to 100.
    SWUpdate installs while it downloads, so both move at the same
    time. ``step``, ``steps`` and ``image`` are SWUpdate's own count of
    the steps and what the current one installs; they can be left out.
    There is no answer. The server keeps the latest values only, and
    only for a deployment that is open; ``installed`` completes them.
    The backend sends it for a new step and for every five points.

``log``
    The log of an installation, in pieces of at most 32 KiB: of a failed
    one always, sent before the ``failure`` status, and of a good one if
    the ``deploy`` asked for it, sent before ``installed``. ::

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

    ``metrics``, when it is there, is the number of seconds between two
    ``metrics`` messages the server wants from the device; without it
    the device sends none. A change of this reaches a device when it
    connects the next time.

    ``open`` is the deployment the device was working on, if any: the
    oldest one that is not ended, provided the device said that it
    downloads, installs or has installed it. A deployment that is being
    cancelled comes before one that was made after it. A deployment the
    device has not begun is not named, also when it was made while the
    device was away: it comes with ``deploy`` after the ``welcome``, and
    the restart is not its result. After a restart the device's
    ``ustate`` is the result of a deployment: with ``testing`` the device
    reports ``success``, with ``failed`` it reports ``failure``. The
    deployment is the one whose number the device stored when it began to
    install it; a device that cannot store it takes ``open``. This is
    what the hawkBit backend does with its action id.

    The device says its ``ustate`` in ``hello`` only. The server follows
    it from there: it is ``installed`` after the status ``installed``, and
    ``ok`` after the end of a deployment, because the device resets its
    update state when the end is acknowledged.

    The device does this once, at the first ``welcome`` after it
    started. A deployment that a later ``welcome`` names is a new one
    and is installed: the restart is not its result.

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

    ``"log": true`` is added when somebody wants the log of the
    installation also if it goes well; see ``log``. It is left out
    otherwise, as it is for the deployments of rollouts and channels.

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

    A cancel can cross the end of the deployment, above all when it was
    asked for while the device restarted into the new software: the
    device is back with ``success`` and finds the ``cancel``. It answers
    with the end it has reported and still waits the ``ack`` for; the
    deployment ends as the device said, and the cancel came too late.
    The deployments made in the meantime follow.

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
- 4003: the device's key waits to be accepted.
- 4004: the device's key was rejected.

Enrolment with a device key
===========================

A device can authenticate with a key of its own in place of a token or a
certificate. Nothing secret has to be put on each device: the device
creates the key at its first start, and somebody of the tenant accepts
it, or makes it known beforehand. The tenant must allow it (setting
``auth_device_key``, off by default).

The key is an ECDSA key on the curve P-256 or P-384. The public key is
sent as DER (SubjectPublicKeyInfo) in base64, which says which curve it
is on; its fingerprint is the SHA-256 of that DER in hex, for either
curve, which is what ``openssl pkey -pubout -outform DER | sha256sum``
gives. Signatures are ECDSA, ASN.1 DER in base64, with the hash that
goes with the curve: SHA-256 for P-256, SHA-384 for P-384.

The messages do not depend on the kind of key, so that others can be
added. The backend in SWUpdate creates a key on P-384, on P-256 in
its first versions.

The exchange
------------

The device connects with ``Authorization: DeviceKey`` and no credentials;
the upgrade is granted to anybody. Then, within 10 seconds in all:

1. The device sends ``hello`` with the member ``key``.
2. The server answers with a value it chose at random::

       {"type": "challenge", "nonce": "<base64>"}

3. The device signs the four lines ``bitstort-enrol-v1``, the tenant and
   the controller id as it wrote them in the address, and the nonce,
   joined with a line feed and without one at the end, and sends::

       {"type": "proof", "signature": "<base64>"}

4. The server checks the signature and looks the key up for this
   controller id:

   - accepted: ``welcome``, and everything goes on as with a token;
   - made known beforehand: the key becomes the accepted one, the device
     is registered, ``welcome``;
   - unknown: the key is kept as pending and the connection is closed
     with code 4003; pending again closes with 4003 as well;
   - rejected: closed with code 4004.

Nothing else is accepted before ``welcome``; a missing or unusable key
or a wrong signature closes with 4002. A device sends nothing but
``hello`` and ``proof`` before ``welcome``.

After 4003 the device tries again with its usual growing wait, so that it
gets in within minutes once the key is accepted. After 4004 it waits the
longest time between tries.

A device has one accepted key. Accepting another key for the same
controller id rejects the one before, and a device connected with that
one is closed with 4001; so is a device whose key is rejected or
forgotten at the server, or whose tenant stops accepting keys.

What the signature covers: that the device holds the private key now, for
this tenant and controller id. It does not name the server. Use TLS, as
for everything else: without it somebody in between can pass the exchange
on.

Changing the key
----------------

A device that is connected with its key can replace it::

    {"type": "rekey", "key": "<new public key>", "signature": "<base64>"}

The signature is made with the *new* key over the four lines
``bitstort-rekey-v1``, tenant, controller id and the nonce of this
connection's ``challenge``. The server makes the new key the accepted
one, rejects the old one and answers::

    {"type": "rekeyed", "fingerprint": "<fingerprint of the new key>"}

A wrong signature, or a new key that was rejected before, closes with
4002. Only after ``rekeyed`` does the device drop the old key. If the
answer is lost, the device finds out at the next connection: the old key
is closed with 4004 and the new one is welcome.

In the SWUpdate backend
-----------------------

``-K <file>`` (or ``keyfile`` in the configuration) names the file with
the private key in PEM. If the file is missing the backend creates the
key, readable by its owner only, and logs the fingerprint to compare with
the one the server shows. To change the key, put the new private key
into ``<file>.new``: at its next connection the backend sends ``rekey``
and, when the server has answered, moves ``<file>.new`` over ``<file>``.
It needs ``CONFIG_SURICATTA_BITSTORT_KEY`` and OpenSSL.

Not part of the protocol
========================

Channels (tracks) are a matter of the server alone: an operator puts
devices on a channel, and a release published to a channel is deployed to
them. The device sees an ordinary ``deploy``.
