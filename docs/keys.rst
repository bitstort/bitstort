.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

=====================
Keys and certificates
=====================

Four different secrets take part in an update. They belong to different
people, and mixing them up is the usual way an installation ends up
weaker than it looks. This page says which is which, who holds it, and
what happens when one is lost or has to change.

.. list-table::
   :header-rows: 1
   :widths: 22 26 26 26

   * - Secret
     - Proves
     - Held by
     - Known to the server
   * - Signing key of the software
     - that a ``.swu`` comes from the maker of the device
     - the build, or a signing service
     - no, not even the public half
   * - Key, token or certificate of a device
     - which device connects
     - each device
     - the public key, a hash of the token, or the authority
   * - Key of the server's certificate
     - that the device talks to its server
     - the reverse proxy
     - it is the server's own
   * - API token, password of a person
     - who gives orders to the server
     - a pipeline, a person's identity provider
     - a hash of the token

The signing key is the one that protects the devices. The others
protect the server, and the fleet's good order: with any of them an
attacker can annoy, watch or stall, and with none of them can they make
a device install software that its maker did not sign.

The signing key of the software
===============================

SWUpdate installs a ``.swu`` only if its description is signed with a
key whose public half is in the running image, and each file in it has
the hash the description names. This is SWUpdate's "signed images"
(``CONFIG_SIGNED_IMAGES``), described in its documentation; it is not a
feature of the server, and it works the same from a USB stick.

**The server takes no part in it.** It stores the ``.swu`` as it comes,
does not open it and cannot say whether it is signed. That is on
purpose: if the server could sign, whoever breaks into the server could
update the fleet with anything. So:

- A device without signed images installs whatever the server offers.
  Do not connect such a device to a server on the internet.
- A valid signature says who made the file, not that it is the right
  file for the device. Hardware compatibility is checked by SWUpdate
  (``hardware-compatibility`` in the description, ``-H`` on the
  device); an older, signed release is still signed. If going back
  must be impossible, SWUpdate's ``no-downgrading`` refuses it on the
  device.

Making the key, with RSA::

    openssl genrsa -aes256 -out swu-signing.pem 3072
    openssl rsa -in swu-signing.pem -out swu-public.pem -outform PEM -pubout

The public file goes into the image and is named in ``swupdate.cfg``
(``public-key-file`` in ``globals``) or with ``-k``. With
``meta-swupdate`` the build signs when it is told where the key is::

    SWUPDATE_SIGNING = "RSA"
    SWUPDATE_PRIVATE_KEY = "/secure/swu-signing.pem"
    SWUPDATE_PASSWORD_FILE = "/secure/swu-signing.pass"

or with certificates (``SWUPDATE_SIGNING = "CMS"``, ``SWUPDATE_CMS_CERT``
and ``SWUPDATE_CMS_KEY``), which lets several signers be told apart and
one be withdrawn.

Where the private key lives is the question that decides how safe the
fleet is. In rising order: a file on the build machine; a secret of the
pipeline that only jobs of protected branches see; a signing step of
its own, on another machine, that the build hands the description to
(``SWUPDATE_SIGNING = "CUSTOM"``); a hardware module behind that step.
Whoever can make the pipeline sign and can start a rollout needs
nothing else.

Changing the signing key
------------------------

A device checks with the public key it has. A new key therefore takes
two releases:

1. A release signed with the **old** key, whose image holds the **new**
   public key (with CMS: the new certificate). Roll it out to all
   devices, and wait for those that were away; "Devices that stay away"
   in ``docs/operation.rst`` finds them.
2. From then on, releases signed with the new key.

A device that missed step 1 refuses every later release. Keep the
release of step 1, and deploy it first to a device that comes back
after a long time. If the old key was stolen and not merely retired,
step 1 is a race that cannot be won from the server: the thief can sign
too. What limits the harm then is that the thief also needs a way to
bring a file to the devices, which is the next two secrets.

What proves which device connects
=================================

A device shows the server one of: a key of its own, a token, or a
certificate. ``docs/operation.rst`` has a section on each ("Devices",
"Device keys", "Device certificates") and ``docs/yocto.rst`` says how
they get into an image. In short:

.. list-table::
   :header-rows: 1
   :widths: 20 40 40

   * - Way
     - If it leaks from one device
     - To change it
   * - Device key
     - that one device can be played; reject the key on the server
     - the device changes it by itself: a new key as ``FILE.new``
   * - Target token
     - that one device can be played; make a new token
     - ``bitstort device token ID``, and bring it to the device
   * - Gateway token
     - anybody can register devices in the tenant and play any device
       that uses it
     - ``bitstort gateway-token``, and bring it to **all** devices
   * - Certificate
     - that one device can be played until the certificate ends; there
       is no revocation list
     - a new certificate from the authority; disable the device
       meanwhile

Somebody who plays a device gets its software offered, can report
false results and false metrics, and can keep the real device from
being seen. They cannot change what other devices get. If the software
itself is to be kept from them, it has to be encrypted in the ``.swu``
(SWUpdate's encrypted images), with a key the devices hold.

The server keeps only a hash of each token: a token that was lost
cannot be shown again, only replaced.

The certificate of the server
=============================

The device checks that it talks to its server as a browser does: the
certificate must be for the name in the URL and issued by an authority
the device trusts. Which authorities those are is the choice with
consequences.

**The public authorities** (the package ``ca-certificates``). Nothing to
manage, and the certificate renews by itself with Let's Encrypt. The
device then trusts more than a hundred authorities: any of them can
issue a certificate for the server's name. And the bundle in an image
ages; a device that sleeps on a shelf for years may wake up without
the authority that signs the server's certificate by then.

**One authority, named in the configuration**::

    suricatta :
    {
        cafile = "/etc/swupdate/server-ca.pem";
    };

The device accepts only certificates of this authority. It can be the
one public authority the server uses, or an authority of your own that
exists only to sign the server's certificate; then nobody else can
issue one. Make its certificate last longer than the devices do, and
keep its key offline. The same ``cafile`` holds for the download of the
software, which comes from the same server. A file may hold several
authorities, which is how one is replaced: first an update that adds
the new one, then the server changes.

**The public key of the server, pinned.** The device accepts the server
only if its certificate has a given public key, whoever issued it::

    suricatta :
    {
        pinnedpubkey = "sha256//YhKJKSzoTt2b5FP18fvpHo7fJYqQCjAa3HWY3tvRMwE=";
    };

The value is the SHA-256 of the key::

    openssl x509 -in server.crt -pubkey -noout | openssl pkey -pubin -outform DER |
        openssl dgst -sha256 -binary | openssl base64

This needs a SWUpdate that knows the setting ``pinnedpubkey``: it is in
SWUpdate's master since January 2027 and in the releases after that,
for the native protocol; its documentation describes it under
"suricatta". An older SWUpdate ignores the line and gives no protection,
so check with a wrong value that the device refuses to connect. The pin is
checked for the connection to the server and for the download.

A pin outlives certificates only if the key stays. certbot makes a new
key at each renewal unless told otherwise::

    certbot renew --reuse-key

or ``reuse_key = True`` in the renewal configuration of the
certificate. Without it, the first renewal locks every pinned device
out.

Always pin two keys, separated by ``;``: the one in use and a spare
whose private half is kept offline. If the server is lost or its key
stolen, the spare is the only way back to the devices that does not
involve visiting them. To replace a key in good order: an update that
adds the new pin, wait until all devices have it, change the key on the
server, and with a later update drop the old pin.

Which of the three: the public authorities for a start and for devices
that are easy to reach; one authority in ``cafile`` for a product in
the field; a pin on top where the threat includes an authority being
tricked, and where somebody owns the task of keeping the spare key.

A device that cannot check the server (``nocheckcert``, ``-x``) sends
its token to anybody who answers. That is for a bench, never for a
product.

Orders to the server
====================

- **API tokens** are for programs. Each has a role and a tenant; give a
  pipeline its own token with the role ``operator``, not an admin's,
  and replace it when somebody who knew it leaves. The audit log names
  the token behind each action.
- **People** log in through the identity provider, which is where
  second factors, password rules and leaving employees are dealt with.
- With **approvals** switched on in a tenant, starting a rollout takes
  an admin's agreement; then a stolen operator token alone starts
  nothing.
- The **provider's** tokens and accounts see all tenants. They are made
  on the command line of the server only.

When something is lost
======================

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - What
     - What to do
   * - Signing key lost (not stolen)
     - Nothing can be signed for the devices in the field any more.
       There is no way around it from the server; keep a copy of the
       key in a second safe place before this happens.
   * - Signing key stolen
     - Change it as above, at once. Check the audit log and the records
       of the rollouts for releases nobody remembers.
   * - A device's key or token
     - Reject the key or make a new token; see the table above.
   * - Gateway token
     - Make a new one, and switch "Accept the gateway token" off in the
       tenant's settings as soon as the devices have something better.
   * - Key of the server's certificate
     - A new key and certificate. Devices with the public authorities
       or a ``cafile`` follow by themselves; pinned devices follow only
       if the new key was pinned as the spare.
   * - API token
     - Delete it under Settings or with ``bitstort token delete ID``;
       it is refused at once. Look at what it did in the audit log.
   * - The database
     - Restore the backup, see ``docs/operation.rst``. Devices keep
       their keys and tokens and are known again after the restore; a
       device registered since the backup registers again or has to be
       accepted again.
