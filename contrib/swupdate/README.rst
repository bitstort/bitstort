.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

SWUpdate backend for the native protocol
========================================

``0001-suricatta-add-a-backend-for-Bitstort.patch`` adds the suricatta
server ``bitstort`` to SWUpdate. It is a patch for SWUpdate and under
SWUpdate's licence, GPL-2.0-only, not under the licence of this repository.
It was made against SWUpdate commit 72a49893 and is not part of SWUpdate
yet.

::

    cd swupdate
    git am /path/to/0001-suricatta-add-a-backend-for-Bitstort.patch

Enable ``CONFIG_SURICATTA_BITSTORT`` (it needs libwebsockets), and start
SWUpdate with::

    swupdate -u "-S bitstort -t <tenant> -u https://bitstort.example.com -i <device id> -k <target token>"

``test/acceptance.sh`` runs the native scenarios when the SWUpdate binary it
is given has this backend.
