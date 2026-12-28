.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

==========================
Device API: the DDI subset
==========================

The server speaks the part of hawkBit's Direct Device Integration (DDI) API
that SWUpdate's suricatta hawkBit backend (``suricatta/server_hawkbit.c``)
uses. A device that works with hawkBit works with this server by changing
the URL, the tenant and the token. This document is the contract; the code
is ``internal/api/ddi.go``, the test with a real SWUpdate is
``test/acceptance.sh``.

Addresses
=========

All device calls are below ``/{tenant}/controller/v1/{controllerId}``.

``{tenant}`` is the tenant's name, compared without case. ``{controllerId}``
is 1 to 128 characters of ``A-Z a-z 0-9 _ . : @ -``.

=======  ================================================  =====================================
Method   Path                                              Purpose
=======  ================================================  =====================================
GET      ``/``                                             poll
GET      ``/deploymentBase/{actionId}``                    the deployment to install
POST     ``/deploymentBase/{actionId}/feedback``           progress and result
GET      ``/cancelAction/{actionId}``                      the deployment to cancel
POST     ``/cancelAction/{actionId}/feedback``             answer to the cancel
PUT      ``/configData``                                   the device's attributes
GET      ``/softwaremodules/{id}/artifacts/{file}``        download, with Range
GET      ``/softwaremodules/{id}/artifacts/{file}.MD5SUM`` MD5 of the file
=======  ================================================  =====================================

Next to these, and not part of hawkBit's protocol, ``POST /metrics``
takes a sample of metrics with the same login; see "Metrics" in
``operation.rst``.

The device takes every address after the first one from the ``_links`` of
an earlier answer. SWUpdate builds only the feedback and configData
addresses itself, from its own settings. The server therefore has to know
the address devices reach it at: ``BITSTORT_PUBLIC_URL``, or the ``Host``
header of the request.

Authentication
==============

``Authorization: TargetToken <token>``
    The token of this one device. The device is created beforehand through
    the management API, which shows the token once. On by default.

``Authorization: GatewayToken <token>``
    One token for all devices of the tenant. A device unknown to the server
    is registered by its first poll. Off by default; a tenant setting.

A wrong token, an unknown device and an unknown tenant all get ``401``. A
suspended tenant gets ``403``.

A device can also present a client certificate, if the tenant accepts
certificates. It is checked against the certificate authorities of that
tenant; its common name must be the controller id. See
``docs/operation.rst``.

Poll
====

.. code-block:: json

    {
      "config": { "polling": { "sleep": "00:05:00" } },
      "_links": {
        "deploymentBase": { "href": "https://.../deploymentBase/12" },
        "configData":     { "href": "https://.../configData" }
      }
    }

``config.polling.sleep`` is the tenant's polling interval as ``HH:MM:SS``.
In the acceptance test SWUpdate followed it even when started with its own
``--polldelay``.

``_links`` holds at most one of ``deploymentBase`` and ``cancelAction``: the
oldest deployment of the device that is not closed. ``configData`` is
present when the server wants the attributes: after registration and after
every closed deployment. Without any link the member is left out.

Deployment
==========

.. code-block:: json

    {
      "id": "12",
      "deployment": {
        "download": "forced",
        "update": "forced",
        "chunks": [ {
          "part": "os",
          "name": "image",
          "version": "1.0.0",
          "artifacts": [ {
            "filename": "image.swu",
            "size": 12345,
            "hashes": { "sha1": "...", "md5": "...", "sha256": "..." },
            "_links": {
              "download": { "href": "https://.../artifacts/image.swu?e=...&s=..." },
              "md5sum":   { "href": "https://.../artifacts/image.swu.MD5SUM?e=...&s=..." }
            }
          } ]
        } ]
      }
    }

* ``id`` is a decimal number that fits a C ``int``; SWUpdate parses it so.
* ``download`` and ``update`` are ``forced``, or ``attempt`` for a soft
  deployment. ``skip`` is not sent yet (it belongs to maintenance windows).
* There is always exactly one chunk: a release is one ``.swu``, plus one
  ``.zck`` for each artifact delivered as delta. SWUpdate installs the
  ``.swu`` and hands the address of every ``.zck`` to its delta downloader
  (sw-description then says ``url = "dynamic"`` or has no url).
* SWUpdate requires ``filename``, ``hashes.sha1`` and ``size``, and refuses
  files that end in neither ``.swu`` nor ``.zck``; so does the upload.
* The link is called ``download`` and ``md5sum`` when the server's address
  is https, ``download-http`` and ``md5sum-http`` when it is http. SWUpdate
  built without TLS support only reads ``download-http``.

The device reads the deployment again at every poll and during the download.
Only the first read changes the state, from ``pending`` to ``retrieved``.

Download
========

Every download address carries an expiry time ``e`` and a signature ``s``
over tenant, device, release, file name and expiry. With a valid signature
no token is needed. This is what makes delta update work: SWUpdate's
downloader process fetches the chunks of a ``.zck`` and does not send the
device's token. Without a signature the device's token is checked.

A file is served only while the device has an open deployment of its
release. The address lives for ``BITSTORT_DOWNLOAD_URL_TTL`` (24 h); a device
gets fresh addresses each time it reads the deployment.

The server answers ``Range`` requests, with one range (resume of an
interrupted download) and with several (``multipart/byteranges``, used by
delta update), and sends the SHA-1 as ``ETag``.

Limits that come from SWUpdate's fixed buffers: a file name is at most 128
characters of ``A-Z a-z 0-9 . _ + -`` here (SWUpdate: 256 bytes), and the
whole address must stay below 1024 bytes.

Feedback
========

.. code-block:: json

    {
      "id": 12,
      "time": "20261226T182421",
      "status": {
        "execution": "proceeding",
        "result": { "finished": "none", "progress": { "cnt": 1, "of": 1 } },
        "details": [ "Installing Update Chunk Artifacts." ]
      }
    }

``execution`` is one of ``closed``, ``proceeding``, ``canceled``,
``scheduled``, ``rejected``, ``resumed``, ``downloaded``, ``download``;
``result.finished`` one of ``success``, ``failure``, ``none``. Both are
required. ``time`` is ignored: the server's clock is used.

Effect on the deployment:

===========================  ====================================
Feedback                     State of the deployment
===========================  ====================================
``closed`` + ``failure``     ``error``
``closed`` + other           ``finished``; the release counts as installed
``canceled``                 ``canceled``
anything else                ``running``
===========================  ====================================

Feedback for a closed deployment gets ``410``. At most 50 details of 1024
bytes are kept per feedback and 1000 feedbacks per deployment.

SWUpdate reports ``proceeding`` while it installs, and after the
installation. The final ``closed`` with ``success`` or ``failure`` comes
after the restart into the new software, when SWUpdate is started with
``--confirm`` or finds the state in the bootloader environment. Until then
the deployment stays ``running``.

Cancel
======

A deployment the device has not fetched is cancelled on the server at once.
Otherwise the deployment goes to ``canceling`` and the poll offers
``cancelAction`` in place of ``deploymentBase``:

.. code-block:: json

    { "id": "12", "cancelAction": { "stopId": "12" } }

Feedback to ``/cancelAction/{actionId}/feedback``:

==============================  ==========================================
Feedback                        State of the deployment
==============================  ==========================================
``closed`` + not ``failure``    ``canceled``
``canceled``                    ``canceled``
``rejected``                    ``running``: the device goes on installing
``closed`` + ``failure``        ``running``
==============================  ==========================================

Assigning a new deployment to a device cancels the open one in the same
way; the device gets the new one after it has answered the cancel.

Attributes
==========

.. code-block:: json

    { "mode": "replace", "data": { "board": "example", "hw_revision": "1.0" } }

``mode`` is ``merge`` (default), ``replace`` or ``remove``. SWUpdate sends
``replace`` with what its ``identify`` settings hold. At most 100
attributes, names up to 128 bytes, values up to 512 bytes.

Not implemented
===============

These parts of DDI are not used by SWUpdate and are planned for later:
``confirmationBase``, ``installedBase``, maintenance windows,
``actionHistory`` in the deployment, download-only deployments.
