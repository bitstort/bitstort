.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

===================================
A device from a Yocto build
===================================

This page is for whoever builds the image of a device: what the image
needs so that the device finds its Bitstort server, shows up there as
what it is, and reports the result of an update. The device side is
SWUpdate; nothing of Bitstort is installed on a device.

It assumes an image that already updates with SWUpdate: two copies of
the root file system (or a rescue system), a ``sw-description`` and a
bootloader that falls back. That is described in SWUpdate's own
documentation and is the same for any server.

Two ways to talk to the server
==============================

- **The native protocol**, with SWUpdate's backend ``bitstort``. The
  device keeps one connection open; a deployment or a cancel reaches it
  at once, the server knows whether the device is there, and the device
  can enrol with a key of its own, send metrics and the log of a failed
  installation. This is what a new device should use.
- **hawkBit's DDI**, with SWUpdate's backend ``hawkbit``. For devices in
  the field whose software cannot change before the first update: they
  poll the new server as they polled hawkBit. ``docs/ddi-contract.rst``
  says what is the same and what is not.

The rest of the page is about the native protocol.

SWUpdate in the image
=====================

The backend came into SWUpdate's master branch in December 2026. Until
a release of SWUpdate has it, take the recipe of ``meta-swupdate`` that
builds from git, for example in the configuration of the distribution::

    PREFERRED_VERSION_swupdate = "2026.12.2+git%"

In the configuration of SWUpdate (the ``defconfig`` of a
``swupdate_%.bbappend``)::

    CONFIG_SURICATTA=y
    CONFIG_SURICATTA_SSL=y
    CONFIG_SURICATTA_BITSTORT=y
    # the device enrols with a key of its own; needs OpenSSL
    CONFIG_SURICATTA_BITSTORT_KEY=y
    CONFIG_SSL_IMPL_OPENSSL=y
    CONFIG_CHANNEL_CURL_SSL=y
    # as before: the device installs only what was signed
    CONFIG_SIGNED_IMAGES=y
    CONFIG_HASH_VERIFY=y
    # the state of an update is kept in the bootloader's environment
    CONFIG_UPDATE_STATE_CHOICE_BOOTLOADER=y
    CONFIG_UPDATE_STATE_BOOTLOADER="ustate"

``CONFIG_SURICATTA_BITSTORT`` needs libwebsockets, which the recipe of
``meta-swupdate`` adds when the option is set. Both backends can be
built in; ``-S`` on the command line chooses one.

The image also needs the certificates of the public authorities, if the
server has a certificate from one of them::

    IMAGE_INSTALL:append = " ca-certificates"

and a clock that is right when SWUpdate starts: with a clock at 1970 no
certificate is valid yet. A device without a battery for its clock
needs the time from the network first.

The configuration file
======================

SWUpdate reads the section ``suricatta`` and then the section
``bitstort``; what is set in the second replaces the first. A device
that moves from hawkBit keeps its ``suricatta`` section and gets a
``bitstort`` section with what differs::

    globals :
    {
        public-key-file = "/etc/swupdate-cert.pem";
        # where SWUpdate keeps the number of the deployment it installs
        namespace-vars = "vars";
    };

    suricatta :
    {
        id = "DEVICE-ID";
        retry = 4;
        retrywait = 200;
    };

    bitstort :
    {
        tenant = "acme";
        url = "https://bitstort.example.com";
        keyfile = "/data/swupdate/bitstort.key";
    };

Start SWUpdate with ``-S bitstort`` in the arguments of suricatta::

    swupdate -f /run/swupdate/swupdate.cfg -u "-S bitstort"

``tenant`` and ``url`` are the same for all devices of a product and can
be in the image. The two things that differ from device to device are
its name and what proves who it is.

The name of a device
====================

``id`` is the name the server knows the device by. It must be unique in
the tenant and should not change in the life of the device: derive it
from something of the hardware, such as a serial number or the address
of the first network interface. A common way is a template of the
configuration in the image and a script that runs before SWUpdate and
fills it in::

    # /usr/lib/swupdate/conf.d/07-swupdate-config
    CFGFILE=/run/swupdate/swupdate.cfg
    mkdir -p /run/swupdate
    cp /etc/swupdate.cfg $CFGFILE
    MAC=$(cat /sys/class/net/eth0/address | tr : -)
    sed -i $CFGFILE -e "s/DEVICE-ID/box-$MAC/"
    chmod 600 $CFGFILE

The files in ``conf.d`` are read by the script that starts SWUpdate, in
the order of their names.

Who the device is
=================

One of three, and only one may be set:

``keyfile``
    The device makes a key at its first start and enrols with it; the
    server gets the public half. Nothing secret is in the image and
    nothing is typed on a device. Somebody accepts the key on the
    server, or the keys are made known beforehand from a list of the
    production. Put the file on a partition that an update leaves alone.
    This is the way for a new product; "Device keys in production" in
    ``docs/operation.rst`` has the details.

``gatewaytoken``
    One token of the tenant for all devices; a device registers itself
    at its first contact. Simple, and as weak as that sounds: whoever
    reads the token from one device can register devices. Useful on the
    bench, and to bring a first batch in.

``targettoken``
    A token of one device, which the server gives out when the device
    is created there. It has to get onto that device.

A device with a certificate (``sslkey`` and ``sslcert``) and without any
of the three is known by its certificate, if the tenant trusts the
authority that issued it.

A token in the image is the same token on every device. If a token is
used, keep it out of the image: in the bootloader's environment, written
in production, from where the script above puts it into the
configuration at each start. With ``targettoken = "DEVICE-TOKEN";`` in
the template::

    TOKEN=$(fw_printenv -n bitstort_targettoken)
    sed -i $CFGFILE -e "s/DEVICE-TOKEN/$TOKEN/"

The configuration then holds a secret: make it readable by root only,
as the script above does.

What the device says about itself
=================================

The section ``identify`` is a list of names and values that the server
shows on the page of the device and that groups and filters can use.
The entry ``hardware`` is taken as the hardware type of the device::

    identify : (
        { name = "hardware"; value = "box-v2"; },
        { name = "serial-number"; value = "0042"; }
    );

Values that are only known on the device are written by the same script
as above, at the end of the configuration.

For a system with two copies, the server can show which copy runs and
the boot counter, from variables of the bootloader's environment::

    bitstort :
    {
        slot-variable = "rootfs_slot";
        bootcount-variable = "bootcount";
    };

After an update
===============

SWUpdate reports "installed" and the deployment stays open until the
device has restarted into the new software. What the device says then
decides the result, and it is the image that has to say it:

- The new software runs: start SWUpdate with ``-c 2`` in the arguments
  of suricatta. The deployment is finished.
- The bootloader fell back to the old software: start it with ``-c 3``.
  The deployment has failed.
- Nothing to report: no ``-c``.

Without ``-c``, SWUpdate reads the state from the variable ``ustate`` of
the bootloader's environment. It sets that to ``1`` (installed) itself
when it has written an update; turning this into "the new software
runs" or "it failed" after the restart is up to the image. The script
that builds the arguments is the place for it, since only the image
knows how it tells a first boot of new software from a fallback::

    # /usr/lib/swupdate/conf.d/09-swupdate-args
    SURICATTA_ARGS="-S bitstort"
    if new_software_runs_for_the_first_time; then
        SURICATTA_ARGS="$SURICATTA_ARGS -c 2"
    elif bootloader_fell_back; then
        SURICATTA_ARGS="$SURICATTA_ARGS -c 3"
    fi
    SWUPDATE_SURICATTA_ARGS="$SURICATTA_ARGS"

Report success only once the new software has shown that it works: that
it reached the network is the least, since a device that cannot reach
the server cannot be repaired by it.

Set ``namespace-vars`` in ``globals``, to a namespace of libubootenv:
SWUpdate keeps there the number of the deployment it installs. Without
it, a device that restarts into a deployment the server has cancelled in
the meantime can report its result for the wrong one.

Metrics
=======

SWUpdate measures nothing. It sends the numbers it finds in a namespace
of libubootenv, which a program on the device fills; ``docs/operation.rst``
under "Metrics" has the set-up and ``contrib/metrics/bitstort-metrics.sh``
is a script to start from. Put the namespace on a file in memory, not on
flash: the values change every minute.

The files for the server
========================

The build gives the server three things, see ``docs/ci.rst``:

- the ``.swu``, signed;
- for a delta update, one ``.zck`` for each artifact that is delivered
  as delta, made in the build from the same image;
- the SBOM: ``IMAGE-MACHINE.rootfs.spdx.json`` beside the image in
  ``tmp/deploy/images/MACHINE`` (or ``.spdx.tar.zst`` up to scarthgap),
  which a build with ``create-spdx`` writes without further ado.

Checking a first device
=======================

On the device, the log of SWUpdate says what it does::

    journalctl -u swupdate -f

- "Device key: ECDSA P-384, fingerprint (SHA-256) …" (P-256 with an
  older SWUpdate): the key was made.
  The same fingerprint is on the server under *Device keys*; accept it.
- "The device key waits to be accepted at the server": nobody has yet.
- A device that is connected shows as online on the server at once, with
  its attributes.

Then deploy a release to this one device before any rollout, and let it
fail once on purpose (a ``.swu`` for other hardware): the device should
report the failure and stay on its software.
