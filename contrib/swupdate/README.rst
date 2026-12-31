.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

Patches for SWUpdate
====================

The suricatta backend for Bitstort's native protocol is part of SWUpdate.
The patches here are changes to SWUpdate that are not part of it yet.
They are under SWUpdate's licence, GPL-2.0-only, not under the licence
of this repository, and they were made against SWUpdate commit d6c603ce.
A patch leaves this directory when SWUpdate has it.

- ``0001-channel_curl-add-pinnedpubkey-to-pin-the-server-s-public-key.patch``:
  the setting ``pinnedpubkey`` for a channel. The device downloads only
  from a server whose certificate has one of the named public keys. It
  holds for every backend that uses the channel.
- ``0002-suricatta-bitstort-check-pinnedpubkey-on-the-WebSocket.patch``:
  the same pin for the connection of the Bitstort backend, checked
  before a token or anything else is sent. It needs OpenSSL.

::

    cd swupdate
    git am /path/to/000*.patch

Then, in the ``suricatta`` or the ``bitstort`` section of the
configuration::

    pinnedpubkey = "sha256//<SHA-256 of the server's public key, in base64>";

``docs/keys.rst`` says how to get the value, why two keys are pinned,
and what to tell certbot.

``test/build-swupdate.sh DIR`` clones SWUpdate's master, applies the
patches and builds it with ``test/swupdate_defconfig``; the pipeline in
``.gitlab-ci.yml`` does that and so checks that the patches still apply.
A patch that SWUpdate already has is left out, and the script says so.
