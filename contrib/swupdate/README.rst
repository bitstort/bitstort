.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

SWUpdate backend for the native protocol
========================================

The patches add the suricatta server ``bitstort`` to SWUpdate. They are
patches for SWUpdate and under SWUpdate's licence, GPL-2.0-only, not under
the licence of this repository. They were made against SWUpdate commit
72a49893 and are not part of SWUpdate yet.

- ``0001-suricatta-add-a-backend-for-Bitstort.patch``: the backend.
- ``0002-suricatta-bitstort-enrol-with-a-device-key.patch``: enrolment
  with a key the device creates, in place of a token.
- ``0003-suricatta-bitstort-send-metrics.patch``: metrics. SWUpdate
  sends the variables of a namespace of libubootenv, which a program on
  the device fills; ``metrics-namespace`` in the ``bitstort`` section of
  the configuration file names it.
- ``0004-suricatta-bitstort-tell-how-far-an-installation-is.patch``:
  progress. SWUpdate tells the server how far the download and the
  installation are, step by step, and sends the log of a good
  installation when the deployment asks for it.

::

    cd swupdate
    git am /path/to/000*.patch

Enable ``CONFIG_SURICATTA_BITSTORT`` (it needs libwebsockets), and start
SWUpdate with a token::

    swupdate -u "-S bitstort -t <tenant> -u https://bitstort.example.com -i <device id> -k <target token>"

or, with ``CONFIG_SURICATTA_BITSTORT_KEY`` (it needs OpenSSL), with a key
file that the device creates if it is missing::

    swupdate -u "-S bitstort -t <tenant> -u https://bitstort.example.com -i <device id> -K /etc/swupdate/device.key"

``test/build-swupdate.sh DIR`` clones SWUpdate, applies the patches and
builds it with ``test/swupdate_defconfig``; the pipeline in
``.gitlab-ci.yml`` does that and so checks that the patches still apply.

``test/acceptance.sh`` runs the native scenarios when the SWUpdate binary it
is given has this backend, and the scenarios with a device key when the
binary knows ``--keyfile``, and the scenario with metrics when
``fw_setenv`` of libubootenv is there.
