.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

=====================
Operating the server
=====================

Installation
============

The server is one program, ``bitstortd``, and needs PostgreSQL. ``bitstortd``
without arguments lists its commands and all settings; settings are
environment variables.

The database role of the server must be an ordinary one: no superuser and
no ``BYPASSRLS``. Tenants are kept apart by row-level security as well as
by the server's own checks, and PostgreSQL does not apply row-level
security to such roles. The server logs a warning at start if it has one.

``deploy/compose.yaml`` runs the server and PostgreSQL in containers.

Put a reverse proxy that ends TLS in front of the server, or give the
server a certificate itself with ``BITSTORT_TLS_CERT`` and ``BITSTORT_TLS_KEY``.
``BITSTORT_PUBLIC_URL`` is the address devices and browsers use; download
addresses and the login redirect are built from it. Set
``BITSTORT_TRUST_PROXY=true`` only behind a proxy that sets the
``X-Forwarded-*`` headers itself and removes those a client sent.

On a hosted server behind a reverse proxy
-----------------------------------------

The proxy ends TLS and is not part of ``deploy/compose.yaml``. The
containers listen on ``127.0.0.1:8080`` of the host only, unless
``BITSTORT_BIND`` says otherwise.

1. Copy the repository to the host. In ``deploy/`` copy ``env.example``
   to ``.env`` and set the two database passwords,
   ``BITSTORT_PUBLIC_URL`` to the address of the proxy
   (``https://bitstort.example.com``), ``BITSTORT_TRUST_PROXY=true``, and
   the ``BITSTORT_OIDC_*`` values of the identity provider. Register
   ``<public URL>/auth/callback`` there as redirect address and
   ``<public URL>/auth/logged-out`` as address after a logout.
2. ``docker compose up -d --build`` in ``deploy/``.
3. Create the first provider admin and a token for the command-line
   client::

       docker compose exec bitstortd bitstortd user -email admin@example.com -role admin
       docker compose exec bitstortd bitstortd token -name admin -role admin

   ``bitstortd user -remove -email admin@example.com`` takes a person of
   the provider away again, and with ``-tenant`` a person of that tenant.
   Somebody who is logged in loses the access with the next request.

4. Let the proxy pass everything to ``127.0.0.1:8080``. It must

   - pass WebSocket upgrades (the native protocol, under
     ``/<tenant>/device/v1/``) and not close such a connection while it is
     idle for less than two minutes: the server pings every 60 seconds at
     most;
   - allow request bodies as large as the largest artifact, and not
     buffer them to disk if that can be avoided;
   - pass ``Range`` requests through (delta updates);
   - set ``Host``, ``X-Forwarded-Proto`` and ``X-Forwarded-For`` itself.

   For nginx, inside the ``server`` block for the name::

       client_max_body_size 0;
       proxy_request_buffering off;
       location / {
           proxy_pass http://127.0.0.1:8080;
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header X-Forwarded-Proto $scheme;
           proxy_set_header X-Forwarded-For $remote_addr;
           proxy_set_header Upgrade $http_upgrade;
           proxy_set_header Connection $connection_upgrade;
           proxy_read_timeout 300s;
       }

   with ``map $http_upgrade $connection_upgrade { default upgrade; ''
   close; }`` in the ``http`` block.

   Device certificates need more: the proxy asks for a client certificate
   without checking it (``ssl_verify_client optional_no_ca;``) and passes
   it on with ``proxy_set_header X-Client-Cert $ssl_client_escaped_cert;``.
   It must set this header on every request, so that a client cannot send
   one of its own.

Nothing here is backed up by itself: see "Backups" below.

Backups
-------

What has to be kept: the database, the artifacts, and ``deploy/.env``.
``deploy/backup.sh`` takes all three, on the host, as root::

    BACKUP_DIR=/opt/bitstort-backups KEEP_DAYS=14 deploy/backup.sh

- Each run makes a directory of its own under ``daily/``, named by its
  time: ``bitstort.dump`` (``pg_dump``, read back once as a check),
  ``artifacts/``, ``settings/`` and the version that made it.
- Artifacts never change once uploaded. With ``rsync`` on the host, a
  file that the backup before has already is linked and not copied:
  every backup is complete, and together they need the space once.
- Backups older than ``KEEP_DAYS`` are removed, after a new one is there.
- A Keycloak beside the server (``KEYCLOAK_DIR``, default
  ``/opt/keycloak``, with a database service ``db``) is dumped as well;
  ``EXTRA_FILES`` names further files to keep, such as the site of the
  reverse proxy.
- The backup holds the passwords of ``.env`` and the server's secrets.
  Its directory is readable by root only; a copy elsewhere must be kept
  as carefully.
- The script fails, with a message, if a step fails; a run that did not
  end leaves nothing behind under ``daily/``.

It stays on the same host. A disk that fails takes the backups with it:
copy ``BACKUP_DIR`` to another machine as well.

Once a night with systemd, ``/etc/systemd/system/bitstort-backup.service``::

    [Unit]
    Description=Backup of Bitstort
    After=docker.service
    Requires=docker.service

    [Service]
    Type=oneshot
    Environment=BACKUP_DIR=/opt/bitstort-backups KEEP_DAYS=14
    ExecStart=/opt/bitstort/deploy/backup.sh

and ``bitstort-backup.timer``, enabled with ``systemctl enable --now
bitstort-backup.timer``::

    [Timer]
    OnCalendar=*-*-* 03:20:00
    Persistent=true

    [Install]
    WantedBy=timers.target

``systemctl status bitstort-backup.service`` and ``journalctl -u
bitstort-backup.service`` say how the last run went.

To restore, on a host with the same version of Bitstort or a newer one,
in ``deploy/`` with the ``.env`` of the backup in place::

    docker compose up -d db
    docker compose stop bitstortd
    docker compose exec -T db psql -U postgres -c "DROP DATABASE IF EXISTS bitstort" \
        -c "CREATE DATABASE bitstort OWNER bitstort"
    docker compose exec -T db pg_restore -U postgres -d bitstort < BACKUP/bitstort.dump
    docker compose create bitstortd
    docker compose cp -a BACKUP/artifacts/. bitstortd:/data/
    docker compose up -d

Wait until the database answers before the second step. ``-a`` keeps
the owner of the files, without which the server cannot read them.
A newer version brings the restored database to its own at the start.
Sessions of people are in the database: who was logged in at the time
of the backup is logged in again.

Versions
========

Bitstort counts its versions as 0.1.0, 0.2.0 and so on; fixes to one of
them count the last number, as 0.1.1. While the first number is 0, a new
version may change what an earlier one did. A version is a tag in the
repository.
``bitstortd version`` and ``bitstort version`` print it, the server
logs it when it starts, and the web UI shows it under the menu.

A build is given its version from the tag::

    go build -ldflags "-X bitstort/internal/version.Version=$(git describe --tags --dirty)" ./cmd/bitstortd

and the image with ``--build-arg VERSION=...``, or ``BITSTORT_VERSION``
in ``deploy/.env``. A build that was given none is a development build
and says so, with the commit it was made from where that is known:
``0.2.0-dev+9c7965061852``.

Updating
========

The server brings the database to its own version when it starts:
stop the old server, start the new one. ``bitstortd migrate`` does only
that and exits.

- Every change to the tables is a numbered step that the server carries
  with it; the database remembers which steps it has had, and the server
  applies those that are missing, in order. Versions can be skipped.
- A step is done completely or not at all. If one fails the server does
  not start, and the database is as it was before that step.
- With several instances of the server, stop all of them before the new
  version starts: an old one is not made for the tables of a newer one.
- There is no way back, and that is meant so: a database that a newer
  version has changed is not for an older one. The server does not
  check this: that an older version is not started against a newer
  database is for whoever runs the server to see to. Take a backup of the
  database before an update; going back is restoring that backup and
  starting the old version. The files of the releases are not touched by
  an update and need no restoring.

Provider and tenants
====================

The provider runs the server and creates tenants. A tenant has its own
devices, releases, deployments, rollouts, people, tokens and audit log,
and sees nothing of another tenant: another tenant's address answers
"not found".

Handing a tenant to a customer: a provider admin creates the tenant
together with its first admin, in the UI ("First admin") or with
``bitstort tenant create -admin carol@example.com NAME``. That person logs
in at the identity provider with this address, lands directly in the
tenant, and adds further people there under Settings. Somebody who
belongs to one tenant never sees the list of tenants.

A tenant can have a logo of its own, so that the pages look like the
customer's: it is shown at the top of the menu in place of Bitstort's,
to the people who work in that tenant. Without one, Bitstort's is shown.
It is set when the tenant is created, or later by an admin of the tenant
under Settings, Logo, or with ``bitstort logo FILE.png`` (``bitstort logo
off`` removes it). The file is a PNG of at most 256 KiB, 32 to 512 pixels
wide and high; other formats are refused. It is shown at most 184 pixels
wide and 56 high, made smaller as needed and never cut, and on a dark
page on a white plate. The pages before the login show Bitstort's logo.

People and tokens belong either to one tenant or to the provider. Those of
the provider work in every tenant. Only a provider admin creates tenants,
suspends them and sets their limits.

Roles
-----

viewer
    reads everything in the tenant.
operator
    also works with devices, releases, deployments and rollouts.
admin
    also changes the tenant's settings, people, tokens and certificate
    authorities.

People limited to groups of devices
-----------------------------------

A viewer or an operator can be limited to one or more groups of devices:
a service partner who looks after the machines of one plant, a team that
owns one product line. An admin sets it under Settings, People, with
"Only the devices of the groups" and the names of the groups, or with::

    bitstort user set -groups plant-north,lab nora@example.com operator
    bitstort user set -groups none nora@example.com viewer
    bitstort user set nora@example.com operator

The first limits the person to the devices of two groups, the second to
no device at all, and the third takes the limit away. The list of people
shows for each of them the groups, or "all".

Such a person

- sees the devices that are in one of these groups, and of them
  everything: deployments with their history and logs, metrics, alerts.
  Of any other device the person sees nothing: not in a list, not in a
  number on the overview, not by asking for it by name, which answers
  "not found" as for a device that does not exist;
- sees these groups and no other, and the rollouts that were made for one
  of these groups;
- reads releases, channels, software lists and vulnerabilities as
  everybody else: they are the tenant's, not a device's. How many devices
  run a release counts the person's own devices;
- does not see the audit log, and not the keys of devices that wait to be
  accepted: such a device is in no group yet.

As an operator the person deploys a release to these devices, cancels
their deployments, deploys their previous release again, clears their
alerts, and makes, starts, pauses, stops, rolls back and deletes rollouts
for one of these groups; a rollout must name the group. Everything else
that changes something stays with the people who are not limited: releases
and their files, channels, groups, rules for alerts, decisions about
vulnerabilities, creating and deleting devices, and the properties of a
device. The last is on purpose: tags, location and hardware type are what
puts a device into a group, and whoever changes them moves the device
into or out of somebody's sight.

What is to know:

- A device is in a group while it matches the group's conditions, so what
  a limited person sees follows the devices by itself. A device that
  leaves the group leaves the person's sight together with its history.
- A group that is deleted is taken from the people limited to it. Who was
  limited to that group alone sees no device afterwards, and not all of
  them.
- An admin cannot be limited, and neither can an API token or somebody of
  the provider: a token always works in the whole tenant.
- What a limited person does is in the audit log under the person's name,
  like everything else.
- The limit is kept by the database and not by each page: a request of
  such a person runs with row policies that hide what belongs to other
  devices, so a list, a search, a count or an export cannot show more
  than the pages do. Devices, the rollout engine and people without a
  limit are not affected. For a limited person the database checks every
  device it looks at against the groups, which takes some 80 ms for a
  tenant of 20 000 devices on each list.

API tokens
----------

A program talks to the server with an API token: a pipeline, a script,
the command-line client. An admin creates one under Settings, with a
name and a role; it is shown once, and the server keeps a hash of it.
::

    bitstort token ci operator
    bitstort token list
    bitstort token delete 4

The list shows each token's name, role, and when it was last used: a
token nobody has used for a year is one to delete. A deleted token is
refused from the next request on. Give each program a token of its own,
so that one can be replaced without the others, and delete a token when
somebody who knew it leaves; the audit log names the token behind each
action.

The provider's tokens are made, listed and deleted on the command line
of the server::

    bitstortd token -name ops
    bitstortd token -list
    bitstortd token -remove 2

People
------

People log in at an OpenID Connect identity provider
(``BITSTORT_OIDC_ISSUER``, ``BITSTORT_OIDC_CLIENT_ID``,
``BITSTORT_OIDC_CLIENT_SECRET``; redirect address
``<public URL>/auth/callback``). It is the identity provider of the
server: the people of the provider log in there, and so do the people of
every tenant that has none of its own. Without any identity provider
there is no web UI, and the API works with tokens only.

A tenant's own identity provider
--------------------------------

A customer can log in with the accounts of their own company. A provider
admin sets it for the tenant, in the tenant's Settings under *Login* or
with::

    bitstort settings oidc_issuer=https://login.customer.example \
        oidc_client_id=bitstort oidc_client_secret=...

The customer registers ``<public URL>/auth/callback`` as redirect address
and ``<public URL>/auth/logged-out`` as address after a logout at their
identity provider; they are the same addresses for every tenant.
``oidc_issuer=""`` goes back to the server's identity provider. The
client secret is stored in the database as it is, and is never shown
again.

What follows from it:

- The tenant's people log in at ``<public URL>/ui/t/<tenant>/``. That
  address leads to the tenant's identity provider; ``<public URL>/ui/``
  leads to the server's.
- The tenant's identity provider is trusted for this tenant only.
  Whatever address it reports for a person, the login reaches the
  entries of this tenant and nothing else: not another tenant, and not
  the provider's people.
- The tenant's people get in through it only. Somebody with the same
  address at the server's identity provider does not get into the
  tenant.
- People of the provider keep logging in at the server's identity
  provider and work in every tenant; so a provider admin can always
  repair a tenant's login settings.
- Changing the issuer or the client logs the tenant's people out. Their
  entries are matched by e-mail address again at the next login, since
  the accounts of the old identity provider mean nothing to the new one.
- Only a provider admin sets it, not the tenant's admin: the server
  fetches the issuer's address, and that is not something to leave to
  anybody who has a tenant.

Logging in at the identity provider gives no access by itself. An admin
enters a person's e-mail address with a role (web UI: Settings; API:
``/users``; first person: ``bitstortd user``). At the first login the entry
is bound to that account of the identity provider; the same address from
another account is refused afterwards. An address the identity provider
does not mark as verified is refused, unless that identity provider is
trusted without the mark, see below.

Identity providers
------------------

Any identity provider with OpenID Connect discovery and the
authorization code flow can be used. The server asks for the scopes
``openid email profile`` and needs, in the ID token, an address for the
person (``email``) and a mark that it is verified (``email_verified``).

Tested: Keycloak. Expected to work, not tested: Google
(``https://accounts.google.com``; it has no logout address, so a logout
ends the session at the server only), GitLab, Authentik, Okta, Auth0.
Not usable: GitHub's login, which is not OpenID Connect; SAML or LDAP
without a broker such as Keycloak in front.

An identity provider that does not say ``email_verified`` is refused
unless it is trusted without it:

- the server's one with ``BITSTORT_OIDC_ALLOW_UNVERIFIED_EMAIL=true``,
- a tenant's own one with the tenant's setting
  ``oidc_allow_unverified_email`` (web UI: the box in Settings, Login;
  provider admin only).

Each setting is for its identity provider alone. Trusting one means: who
administers it decides which address a person has. For a tenant's own
one that is the customer, and it reaches only the customer's tenant.

Keycloak
~~~~~~~~

Tested with Keycloak 26. This is one way to run it beside the server,
on the same host and under the same name; a Keycloak that is already
there needs only the realm and the client below.

Keycloak runs in its own compose project with its own database, bound
to the loopback interface, under a path of its own::

    services:
      db:
        image: postgres:17-alpine
        restart: always
        environment:
          POSTGRES_USER: keycloak
          POSTGRES_DB: keycloak
          POSTGRES_PASSWORD: ${KEYCLOAK_DB_PASSWORD:?}
        volumes:
          - db:/var/lib/postgresql/data
      keycloak:
        image: quay.io/keycloak/keycloak:26.8.4
        restart: always
        command: start
        depends_on: [db]
        environment:
          KC_DB: postgres
          KC_DB_URL: jdbc:postgresql://db/keycloak
          KC_DB_USERNAME: keycloak
          KC_DB_PASSWORD: ${KEYCLOAK_DB_PASSWORD:?}
          KC_HTTP_ENABLED: "true"
          KC_HTTP_RELATIVE_PATH: /keycloak
          KC_HOSTNAME_STRICT: "false"
          KC_PROXY_HEADERS: xforwarded
          KC_BOOTSTRAP_ADMIN_USERNAME: ${KEYCLOAK_ADMIN_USER:?}
          KC_BOOTSTRAP_ADMIN_PASSWORD: ${KEYCLOAK_ADMIN_PASSWORD:?}
        ports:
          - "127.0.0.1:8082:8080"
    volumes:
      db:

The passwords are in a file ``.env`` beside it, readable by root only.
The administrator named there is Keycloak's own, not one of Bitstort.

The proxy passes on only what a login needs, and not the realm of
Keycloak's administrators. For nginx, in the ``server`` block of the
name, before ``location /``::

    location ~ ^/keycloak/(realms|resources)/ {
        proxy_pass http://127.0.0.1:8082;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Port $server_port;
        proxy_buffer_size 128k;
        proxy_buffers 4 256k;
    }
    location ^~ /keycloak/realms/master/ { return 404; }
    location /keycloak/ { return 404; }

Keycloak takes its own address from the request. Its administration is
therefore reached through ssh, and with exactly the address of the
forwarded port, or the console stops with a timeout
("3rd party check iframe")::

    ssh -L 8082:127.0.0.1:8082 root@fleet.example.com
    http://127.0.0.1:8082/keycloak/admin/

In the administration:

1. Create a realm, for example ``bitstort``. Leave ``master`` to
   Keycloak's administrators.
2. In the realm, create a client: OpenID Connect, a client ID such as
   ``bitstort``, *Client authentication* on, *Standard flow* only.

   - Valid redirect URIs: ``<public URL>/auth/callback``
   - Valid post logout redirect URIs: ``<public URL>/auth/logged-out``

   The client's secret is on its page *Credentials*.
3. Create the people as users of the realm, each with an e-mail address
   and *Email verified* on; without the mark the server refuses the
   login, see above. With a mail server set in the realm, Keycloak can
   verify the addresses itself.

The server gets, in its ``.env``::

    BITSTORT_OIDC_ISSUER=https://fleet.example.com/keycloak/realms/bitstort
    BITSTORT_OIDC_CLIENT_ID=bitstort
    BITSTORT_OIDC_CLIENT_SECRET=...

The issuer is the public address, as Keycloak says it through the
proxy: ``<issuer>/.well-known/openid-configuration`` must answer from
outside and name the same issuer. The server runs in a container and
reaches Keycloak through that public address as well.

``deploy/backup.sh`` dumps this Keycloak's database with the server's,
see `Backups`_.

Microsoft Entra ID
~~~~~~~~~~~~~~~~~~

Not tested against a real directory; what follows is from Microsoft's
documentation and from Entra ID's published configuration.

- The issuer is that of one directory:
  ``https://login.microsoftonline.com/<directory (tenant) id>/v2.0``.
  The addresses for every directory (``common``, ``organizations``) do
  not work: the tokens name the person's directory as issuer, not them.
  So the application is registered for "accounts in this organizational
  directory only".
- In the registration, as redirect addresses of a "Web" platform:
  ``<public URL>/auth/callback`` and ``<public URL>/auth/logged-out``.
  A client secret is created there too.
- Entra ID never says ``email_verified``, so the identity provider has
  to be trusted without it, as above. Then the person's address is the
  claim ``email``, and for an account without a mailbox, which gets no
  ``email``, the name the person logs in with (``preferred_username``),
  if it has the form of an address. Enter people in Bitstort with the
  address they have there.
- Without that setting a login is still accepted if the token says
  ``xms_edov: true``, Entra ID's mark that the owner of the address's
  domain is verified. It is an optional claim that has to be added to
  the registration, and it comes only together with ``email``.

Microsoft advises against deciding access by ``email`` or
``preferred_username``, because an administrator of the directory can
change them. Here they are used once: at a person's first login, to find
the entry an admin made for them. The entry is then bound to the
account (``sub``), and the same address from another account is refused.

Logging out
-----------

"Log out" ends the session at the server and, if the identity provider
offers it (``end_session_endpoint``, OpenID Connect RP-Initiated Logout),
the login there as well: otherwise the identity provider would let the
person straight in again without a password. The browser goes to the
identity provider and comes back to ``<public URL>/auth/logged-out``.

That address must be registered at the identity provider as an address
allowed after a logout (Keycloak: "Valid post logout redirect URIs").
If it is not, the session at the server is ended all the same, but the
identity provider shows an error ("Invalid redirect uri" at Keycloak) and
the person stays logged in there.

With an identity provider that has no such address, only the session at
the server ends, and the page after the logout says so.

The server keeps the ID token of a login with the session, to name the
login it ends at the identity provider. It is deleted with the session.

Somebody who is logged in at the identity provider with an account that
has no access is offered "Log in with another account"; the identity
provider is then asked to show its login again.

Devices
=======

A tenant chooses how its devices authenticate (Settings):

target token
    one secret per device, shown once when the device is created.
gateway token
    one secret for the tenant. A device the server does not know is
    registered by its first poll.
certificate
    the device presents a TLS client certificate. See below.

A disabled device is refused whatever it presents; this is how a single
device is revoked.

Device certificates
-------------------

The server checks device certificates; it does not issue them. The tenant
uploads the certificates of the authorities it issues device certificates
with. A device is accepted if its certificate chains to one of the
*tenant's* authorities, is valid now, allows client authentication, and
has the controller id as common name. A device the server does not know
is registered by its first poll.

To revoke one device, disable it. To revoke all devices of an authority,
remove the authority. Certificate revocation lists are not supported.

If the server ends TLS itself, it asks each client for a certificate.
Behind a reverse proxy, the proxy must ask for the certificate (without
checking it against a fixed authority, or against all authorities of all
tenants) and pass it on in the header ``X-Client-Cert``, as URL-encoded
PEM. The server reads that header only with ``BITSTORT_TRUST_PROXY=true``;
the proxy must remove the header from requests of clients. With nginx::

    ssl_verify_client optional_no_ca;
    proxy_set_header X-Client-Cert $ssl_client_escaped_cert;

On the device, SWUpdate is configured with ``sslkey`` and ``sslcert`` in
the ``suricatta`` section of ``swupdate.cfg``.

Releases and deployments
========================

A release is one ``.swu`` file, plus one ``.zck`` file for each artifact
delivered as delta update. Files can be added until the release is first
deployed.

A release that was never deployed can be deleted at any time. One that
was deployed can be deleted when nothing needs it any more:

- no deployment of it is open, and no rollout of it is under way,
- no channel publishes it,
- no device runs it.

Its files are then removed, which frees the storage, and it leaves the
list of releases. Its deployments stay in the history and still say which
release they brought; its name and version can be given to a new release.
A device that moved on from it can no longer be brought back to it.

A device that is lost keeps the release it last reported for good. For
that case the delete can be forced: in the UI with the box "Also if
devices still run it", on the command line with
``bitstort release delete -force ID``. Open deployments, rollouts and
channels are not overruled by it.

A deployment gives one release to one device. A device has at most one
open deployment; a new one cancels the open one. The device reports progress while it installs; the final result
arrives after it restarted into the new software and SWUpdate confirmed
it. What the server shows is what the device last reported at a poll, so
it can be as old as the polling interval.

The hardware a release is made for
----------------------------------

A ``.swu`` says in its ``sw-description`` on which hardware it runs, with
``hardware-compatibility``, and SWUpdate on a device refuses one that is
not for it. Nothing is installed then, but the deployment is a failed
one: in a rollout it counts against the step, and with retries the
device is asked again. The server reads the same lines when the ``.swu``
is uploaded and does not send a release to a device it is not made for.

The page of a release says what was read, "Made for: ...", and
``hardware`` of the release in the API holds it.

A device says what it is with two attributes: ``hardware``, the name of
its board, and ``hwrevision``, its revision. The server compares these
strings, as they are, with what the ``.swu`` says, so they must be the
very values SWUpdate on the device compares: what it was started with
(``-H <board>:<revision>``) or read from its hardware revision file,
``/etc/hwrevision``.

Over the native protocol SWUpdate sends the two by itself, from the
values it works with, whether or not ``identify`` is set, and an entry of
``identify`` with one of these names is replaced by them: the integrator
has nothing to do, and cannot tell the server anything else than what the
device checks. This is in SWUpdate's master since January 2027; an older
SWUpdate sends only what ``identify`` holds.

A device that speaks DDI sends what ``identify`` holds. For the check
both must be set there, with exactly these values::

    identify : (
        { name = "hardware";   value = "myboard"; },
        { name = "hwrevision"; value = "1.0"; }
    );

``hardware`` is also the hardware type of the device in groups and
filters, so with SWUpdate sending it the hardware type is the name of the
board. An operator can still set another hardware type for a device on
its page, for groups; the check goes by what the device says.

With both known,

- a deployment made by hand is refused, with what the device is and what
  the ``.swu`` accepts;
- a rollout leaves such devices out when it is made, and its page says
  how many of the filter were left out. A rollout whose filter matches
  only such devices is refused;
- a channel does not deploy its release to such devices. The list of
  channels shows how many are left out, and they get the release at the
  next publish after they report a revision that fits.

One ``.swu`` can be made for several boards. Each board then has a
section of its own in ``sw-description``, named after the board, and may
have its own list of revisions there; a board without one, or without a
section, is judged by the list that is common::

    software = {
        version = "2.0";
        hardware-compatibility = [ "3.0" ];
        boardA = {
            hardware-compatibility = [ "1.0", "#RE:^1\.[2-4]$" ];
            images: ( ... );
        };
        boardB = {
            hardware-compatibility = [ "2.0" ];
            images: ( ... );
        };
    }

The server keeps the list of each board and the common one, "board
boardA revision 1.0, ...; board boardB revision 2.0; other boards
revision 3.0", and judges a device by the list of its board, as SWUpdate
does: here a boardA of revision 1.3 fits, a boardA of revision 2.0 does
not, and any other board fits with revision 3.0 only. Without a common
list no other board fits at all. An entry is a revision, or after
``#RE:`` a regular expression. A section that refers to another with
``ref`` is followed.

The server holds nothing back that a device could take:

- A ``.swu`` that says nothing, or whose ``sw-description`` the server
  cannot read, because it is encrypted or read by a program on the
  device, is sent to every device, as before. So is every release to a
  device that does not send both ``hardware`` and ``hwrevision``.
- SWUpdate also looks for the list inside the software set and mode the
  device runs with (``-e stable,copy1``), which the server does not
  know. Every list that some set and mode has counts for the server, so
  it may accept a device that then refuses; it never refuses one that
  would accept.
- The check is the server's help against a mistake, and not what keeps
  a wrong image off a device: that stays SWUpdate's check on the device,
  which a device should have switched on.

Files uploaded with an older server are read once when the server
starts.

Times
-----

The server keeps and writes every time in UTC. The web UI shows them in
the time zone of the browser, with the UTC time as a tooltip, and takes
the start time of a rollout in that zone; the label of the field says
which one it is. A browser that runs no script sees and enters UTC, and
the pages say so. The API and the command line are in UTC throughout,
and the time axis of the charts is too. A maintenance window names its
own time zone.

Following a deployment
----------------------

The page of a deployment shows how far it is with two bars, one for the
download and one for the installation, and with the step SWUpdate is at
and what it installs. While the deployment is open the page brings
itself up to date every few seconds. A device that speaks DDI, or runs a
backend without this, shows the download only.

The other pages whose state changes by itself do the same: a channel
while its devices are updating, a rollout that waits or runs, and, a few
times a minute, the overview, the lists of devices and rollouts, a
device and a group. The forms of a page are left alone. The page of the
device keys is not brought up to date, so that a key is not moved away
under the button somebody is about to press.

A device sends the log of its installer by itself when the installation
fails. To get it for a good installation as well, tick "Send the log of
the installation" when deploying to a device, or give ``-log`` to
``bitstort deploy``. It is off unless asked for, and the deployments of
rollouts and channels never ask: nobody reads the logs of a thousand
devices that went well. The log is at the foot of the deployment's page.

Rollback
--------

A device that fails to start new software rolls back by itself (this is
SWUpdate's and the bootloader's job) and reports the failure. To go back
on purpose, "deploy the previous release again" creates a deployment of
the release the device ran before its last deployment.

Rollouts
========

A rollout gives one release to many devices in steps.

- The devices are chosen by a filter (tags, or all devices) when the
  rollout is created, and split over the steps: ``10, 50, 100`` makes
  three steps that reach 10 %, 50 % and all of the devices. Devices
  added later are not part of it.
- A rollout starts when it is started, at once or at a given time.
- The next step starts when ``success_percent`` of the current step's
  devices have installed the release.
- If more than ``error_percent`` of a step's devices fail, the rollout
  pauses.
  Resume it, stop it, or roll it back.
- Stop cancels the open deployments. Roll back also deploys, to each
  device that installed the release, the release it ran before.
- A device that has the release already when its step starts is left
  out and counts as installed.

Running a rollout again
-----------------------

A rollout that is finished or stopped cannot be started a second time.
To reach the devices it missed, those that failed or never came, run it
again: "Run again for the rest" on the rollout's page, or::

    bitstort rollout again ID

This makes a new rollout with the same release, the same steps and
settings, and the name with "(again)", for the devices of the old
rollout that did not install there: those that failed, were cancelled,
never answered, or were never reached because the rollout was stopped.
It is created, not started: look at it, then start it, and if the
tenant asks for approvals the start is asked for like any other.

- Its devices are exactly those the old rollout missed. A device that
  came to match the old rollout's filter since is no part of it, and
  one that no longer matches still is. The page of the new rollout
  names the old one as its choice of devices.
- A device among them that got the release some other way in the
  meantime is left out when its step starts, and counts as installed.
- A device that still has an open deployment of the old rollout gets a
  new one from the new rollout, and the old one is cancelled.
- When every device of a rollout has installed, there is nothing to
  run again, and the server says so.

The same choice can be made for any new rollout through the API, with
``rest_of_rollout`` in its filter.

It is not needed for devices that were only away: such a device keeps
its deployment and gets the release when it comes back. Nor for a
failure that a retry repairs, if the rollout was created with retries.

The record of a rollout
-----------------------

When somebody asks how an update was brought out, a customer, an
auditor or an authority, the answer is the record of the rollout: one
file with everything the server knows about it. It is on the page of
the rollout, and::

    bitstort rollout record ID > rollout-ID-record.json
    bitstort rollout record -csv ID > rollout-ID-devices.csv

The JSON file has:

- the rollout with its settings, steps and state, who created it, and
  who asked for its start and who approved it;
- the release with the SHA-256 of each of its files and of its SBOM, so
  that the record names exactly what was deployed;
- each device with its step and its result: ``installed``,
  ``had the release`` (left out because it ran it already), ``failed``,
  ``cancelled``, ``open`` or ``not reached``; the number of its
  deployments, when the last one began and ended, the release it ran
  before, and the last message it sent;
- the events of the audit log that belong to the rollout: who started,
  paused, resumed or stopped it, and when;
- when the record was made, by whom, and by which version of the
  server.

The CSV file is the table of the devices alone, for a spreadsheet.

Anybody who may read the tenant may take the record. It is a statement
of this server, as true as its database, and it is not signed: whoever
needs it beyond doubt keeps the file where it cannot be changed. A
device that was deleted since is no longer in it, and a rollout that
was deleted has none; take the record before deleting.

Approval
--------

A tenant can ask for an approval before a rollout starts ("Rollouts need
an approval" in the tenant's settings, ``rollout_approval``; off by
default)::

    bitstort settings rollout_approval=true

- Starting a rollout then asks for its start: the rollout waits
  (``waiting_approval``) and nothing is deployed.
- An admin of the tenant approves or denies it, with a remark if they
  like: on the rollout's page, or with ``bitstort rollout approve
  [-remark TEXT] ID`` and ``bitstort rollout deny [-remark TEXT] ID``.
  An approved rollout starts, at once or at the time that was asked
  for. The start of a denied rollout can be asked for again.
- An operator cannot approve. An admin can, also a start they asked for
  themselves: for a tenant with one admin the approval is a second step
  with a record, not the check of a second person.
- Only the start needs the approval. Pausing, resuming, stopping and
  rolling back do not, so that a rollout can always be halted at once. A
  rollout that is scheduled has its approval: a new time for it is not
  asked for again.
- Who asked, who decided and the remark stay with the rollout and are in
  the audit log (``rollout.approval_requested``, ``rollout.approved``,
  ``rollout.denied``).
- Deployments to one device and releases published to a channel need no
  approval.

When the setting is switched off, a rollout that still waits is started
by starting it again.

Updates at the same time
------------------------

A rollout gives every device of a step its deployment at once, and each
device starts to download at its next poll: a step of 5000 devices is
5000 downloads within one polling interval. A limit on the updates that
run at the same time spreads them out. There are three, and a deployment
has to pass all that are set:

- the server's, over all tenants: ``BITSTORT_MAX_CONCURRENT_UPDATES`` in
  the server's environment (``deploy/.env``); 0, the default, is no
  limit. It keeps one tenant from using up a shared server.
- the tenant's: "Updates at the same time, at most" in the tenant's
  settings, ``max_concurrent_updates``; an admin sets it::

      bitstort settings max_concurrent_updates=200
      bitstort settings max_concurrent_updates=null

- a rollout's own, for its devices only: "Devices that update at the
  same time" when the rollout is created, ``max_concurrent``,
  ``bitstort rollout create -max-concurrent 50``.

How it works:

- A device is offered its deployment only while fewer deployments than
  the limit are under way. Under way is a deployment from the moment
  its device is offered it until it ends: installed, failed or
  cancelled.
- The other devices are told nothing and keep polling; each is served
  as a place comes free, in the order in which they ask. A device on
  the native protocol is sent its deployment a few seconds after a
  place came free.
- The limits count every deployment: of rollouts, of channels and those
  made by hand. A deployment made by hand may therefore wait behind a
  rollout.
- A deployment that is held back stays ``pending``, and says why: the
  pages of the deployment and of its device show "waits for a free
  place", the API ``waits_for_place`` and since when
  (``waiting_since``). A rollout's page counts its devices that wait. A
  pending deployment without that note has not been asked for by its
  device yet.
- A deployment whose device has not been heard of for an hour no longer
  counts, so that devices which vanish in the middle of an update do
  not hold the places for ever. Such a device still goes on when it
  comes back.
- A rollout's page shows how many of its devices update now. A step
  takes longer with a limit: choose the time limit of a step with that
  in mind.

The limit is on the number of updates, not on their speed. To limit the
speed of one download, use the reverse proxy; in nginx, a second
``location`` beside ``location /``, with the same ``proxy_`` lines::

    location ~ ^/[^/]+/controller/v1/[^/]+/softwaremodules/ {
        limit_rate 500k;
        proxy_pass http://127.0.0.1:8080;
        ...
    }

The bandwidth the server needs is then at most the number of updates at
the same time, times that speed.

The time limit of a step
------------------------

A step waits for its devices. A device that does not come, because it is
switched off or has no network, neither installs nor fails, and without
a time limit its step never ends: with ``success_percent`` at 100, one
such device holds the whole rollout. Give a rollout a time limit for its
steps (``step_timeout_seconds``; web UI: hours; ``bitstort rollout create
-timeout 72h``):

- When a step has run that long, the devices that have not answered are
  left behind, and the step is judged by those that have: if
  ``success_percent`` of them installed, the step is done and the next
  one starts.
- A device that was left behind keeps its deployment and gets the
  release when it comes back. The rollout's page shows such a step as
  finished "at the time limit", with the number still open.
- If nobody answered in that time, or too few of those that answered
  installed, the rollout pauses and says so. Resuming it gives the step
  its time once more. Time during which a rollout is paused does not
  count.
- Failures are counted as before, against all devices of the step.

Choose the limit by how the devices are used: longer than the time a
device is normally away, such as a weekend or a holiday shutdown.

The software in a release (SBOM)
================================

A software bill of materials says which software is in an image: the
packages, their versions and their licences. A release can have one. It
is uploaded beside the ``.swu`` and is not a part of it: the server
keeps it, and no device ever downloads it.

With it the server answers three questions:

- What is in this release? The page of the release lists the packages,
  with a search, and gives the file back as it was uploaded.
- What changes with this update? "Compare with the earlier release"
  shows the software in another version, new, or gone.
- Which devices run this software? "Find software" on the page
  "Releases" looks through the SBOMs of all releases for a name, and
  says which releases hold it, in which version, and how many devices
  run each of them, with the list of those devices one step further.
  This is the question when a vulnerability in a library is published.

What the SBOM itself records about vulnerabilities, the server shows:
see "Vulnerabilities the build recorded". Left to itself the server
looks nothing up. It can: see "Vulnerabilities that became known
later", which is off unless it is switched on. The file the server
gives back is also the input for other tools that do.

SBOMs listed in a .swu
----------------------

An SBOM is not inside the ``.swu``: it is kept beside the release. To
bind the two, ``sw-description`` can list the SHA-256 of the SBOMs of the
release, with ``sbom``: one hash, or a list when the release is
made of several, such as the root file system, the firmware of a
microcontroller and containers::

    software = {
        version = "2.0";
        sbom = [ "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                 "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752" ];
        ...
    }

The hash is that of the SBOM file exactly as it was published, the
``.spdx.json`` or the ``.spdx.tar.zst``; the build fills it in. There is
no name: the hash says which file it is. ``sw-description`` is signed, so
the hashes are, and a device checks that signature.

The server reads the hashes when the ``.swu`` is uploaded and compares.
A ``.swu`` with an entry that is not a SHA-256, 64 hexadecimal digits, is
refused at the upload: SWUpdate would refuse it on every device.

- An SBOM sent for the release must have one of these hashes. Another
  file is refused, with the hash it has and the ones the ``.swu`` lists:
  the SBOM of another build, or of another product, does not end up
  beside this release by mistake.
- The other way round, a ``.swu`` that lists SBOMs is refused if the
  release has an SBOM already and it is not one of them. Delete that
  SBOM, or upload the ``.swu`` that belongs to it.
- The server keeps the file unchanged, and gives back the very bytes it
  got: the hash of what is downloaded is the one in the ``.swu``.

The page of a release says "listed in the .swu" beside the hash of its
SBOM, and a release without an SBOM shows the hashes its ``.swu`` asks
for. In the API the release has ``sbom_hashes``, and its SBOM
``listed_in_swu``.

What is to know:

- A ``.swu`` that lists no SBOM takes any, as before.
- The server keeps one SBOM for a release. If the ``.swu`` lists several,
  each of them is accepted, and the one sent last is kept.
- The server compares hashes; it has no key and does not check the
  signature of ``sw-description``. That the hashes are the signer's is
  what the device verifies when it installs.
- A ``.swu`` that was uploaded to an older server is read when the server
  starts. An SBOM that is there and turns out not to be listed stays, and
  is marked "not listed in the .swu" on the page of the release.
- SWUpdate must know the field: an older one ignores it.

Formats
-------

The file is one of:

- SPDX 3, as a Yocto build with ``create-spdx`` writes it since release
  5.1 (styhead): the file ``IMAGE-MACHINE.rootfs.spdx.json`` beside the
  image in ``tmp/deploy/images/MACHINE``. Such a file names, beside the
  packages installed in the image, their sources, recipes and every
  single file. The server takes the installed packages; the rest stays
  in the file.
- The archive ``IMAGE-MACHINE.rootfs.spdx.tar.zst`` that Yocto releases
  up to 5.0 (scarthgap) write: SPDX 2.2 in one document for the image,
  one for each package and one for each recipe, the tools of the build
  among them. The server takes the packages the document of the image
  says it contains, and for each the recipe it was built from.
- SPDX 2.2 or 2.3 as one JSON document.
- CycloneDX, any version in JSON.

A JSON document may be compressed with zstd or gzip.

A file may have up to 256 MiB; the SPDX file of a large image has some
tens. The server keeps it compressed in its database, so it is in the
backup, and it does not count against the tenant's quota of storage.

Software and packages
---------------------

A build splits one piece of software into many packages: OpenSSL comes
as ``libssl3``, ``libcrypto3``, ``openssl-bin`` and more. Each of them
names the software it is a part of in its package URL
(``pkg:yocto/core/openssl@3.5.0``), and the server reads it from there;
in an archive of SPDX 2.2 it is the recipe the package was built from.
The search finds a text in either name, so "openssl" finds ``libssl3``;
the comparison is by software, so that a new kernel is one line and not
one for each of its modules. A package that came or went while its
software stayed the same is listed by itself.

Vulnerabilities the build recorded
----------------------------------

A Yocto build knows which published vulnerabilities of its software it
has patched, and which do not apply to it, and writes that into its
SPDX 3 file. The server reads it with the packages. The page of the
release says how many there are and lists them, with a search: the
vulnerability, the software and its version, whether it is fixed or
does not affect the release, and what the build says to it, such as
"fix-file-included" or why it does not apply. "Find software" takes the
identifier of a vulnerability too, and names the releases that record
it and the devices on them.

This is the knowledge of the build on the day it made the image, and
only what it recorded:

- a vulnerability published afterwards is not in it;
- one the build left open is as a rule not in it either: the files
  seen so far have entries for "fixed" and "not affected" and none for
  "affected";
- a release that does not record a vulnerability may still have it.

So the list answers "was this one handled in this release", not "is
this release safe". For that, switch on the check of the next section,
or give the file to a tool that follows the databases of
vulnerabilities. Statements about the build's own tools,
which are not in the image, are left out. The archives of SPDX 2.2 and
CycloneDX files are not read for vulnerabilities.

Vulnerabilities that became known later
---------------------------------------

A release is built once and runs for years, and the vulnerabilities of
its software are published in that time. The server can follow them: it
asks the National Vulnerability Database (NVD) what it knows of each
piece of software in the SBOMs, and compares the versions.

This is off by default, and it takes two switches:

- whoever runs the server sets ``BITSTORT_CVE_CHECK=nvd`` in the
  server's environment (``deploy/.env``). The server then calls out to
  ``services.nvd.nist.gov``, which it does for nothing else.
  ``BITSTORT_NVD_API_KEY`` takes a key that the NVD gives for free; with
  it the server may ask ten times as often. ``BITSTORT_NVD_URL`` names
  another address for a mirror with the same interface.
- an admin of the tenant ticks "Check the releases for
  vulnerabilities" in the tenant's settings, ``cve_check``::

      bitstort settings cve_check=true

  The names of the tenant's software are sent to the NVD that way, one
  at a time and without versions: ``openssl``, not ``openssl 3.0.1``.
  Nothing else is sent, and nothing about a tenant that did not choose
  the check.

What it does:

- For every piece of software that has a CPE name in an SBOM it fetches
  all vulnerabilities of that product once, and after that once a day
  what changed. It keeps the answers, one copy for all tenants.
- It compares the version in the SBOM with the ranges of versions the
  NVD names as vulnerable. The NVD can be asked by version too, but it
  answers that only for versions it has catalogued and says nothing for
  any other, so a new version would look clean.
- A vulnerability that the SBOM itself records as fixed or as not
  affecting the release is not open: a Yocto build that patched it says
  so in its SPDX 3 file, and the server believes it.
- A release is compared when its SBOM is uploaded and whenever the NVD
  has something new about its software, also years later.

The page of a release says how many open vulnerabilities it has, how
many of them are critical or high, and lists them with severity, score
and the text of the NVD. "Open vulnerabilities" on the page "Releases"
lists them over all releases, one line for each vulnerability with the
releases that have it and the devices that run those; "Only in releases
that devices run" leaves what is in the field now. The command line has the same, and the open
vulnerabilities of all releases with the devices that run them::

    bitstort release cves 12
    bitstort release cves -all 12 openssl
    bitstort release cves 12 '!linux-raspberrypi !ffmpeg'
    bitstort cves -installed

The search takes several words, which all have to be in the identifier
or the name of the software, and a word with ``!`` before it leaves
out what has it. One piece of software can have most of the entries,
as a rule the kernel: ``!linux`` hides it and shows the rest.

When the check finds something new in a release, the audit log gets one
event ``vulnerability.found`` for that release, with how many are new,
how many of them critical and high, the identifiers of the twenty worst
and the number of devices that run the release. The webhook posts it if
"Vulnerabilities" is ticked there.

Putting findings away
~~~~~~~~~~~~~~~~~~~~~

A real image has many findings, and most of them are not its problem:
the kernel alone brings hundreds, for drivers and file systems that are
not built into it. The list is of use once what was looked at can be
put away. An operator decides, for one finding or for many:

- "does not affect the product" (``not_affected``): the code is not
  built in, not reachable, or not used that way;
- "accepted" (``accepted``): it does affect the product and stays as it
  is, for a reason.

Both need the reason, and the audit log keeps it with the name of who
decided (``vulnerability.decided``). A finding that was put away is no
longer open and no longer counted; the list shows it with its reason
under "put away by people", and from there it can be opened again.

A decision is about the vulnerability in that piece of software, not
about one release: it holds for every release of the tenant that has
the software, and for the ones that come. So a vulnerability is decided
once, and the next image does not bring it back as news. It is not
bound to a version: if the vulnerability matters again after a change
in the product, open it again.

On the page the list is narrowed first, by severity, with the search,
and with words of the description, and then either the lines that are ticked are put away or, with
the box "All that this search shows", everything the search leaves, on
all pages. On the command line::

    bitstort release cves -severity critical,high 12 '!linux'
    bitstort cve decide not_affected "no Bluetooth in the product" CVE-2026-1234 linux-raspberrypi
    bitstort cve decide -release 12 -severity medium,low accepted "reviewed 2027-01, next check in June" linux-raspberrypi
    bitstort release cves -text bluetooth 12 linux-raspberrypi
    bitstort cve decide -release 12 -text bluetooth not_affected "no Bluetooth in the product" linux-raspberrypi
    bitstort cve decide open "" CVE-2026-1234 linux-raspberrypi
    bitstort cve decisions

The words of the description are what makes the kernel's findings
manageable: most of them are about a subsystem, and its name is in the
text ("bluetooth", "nfs", "xen", "btrfs"). Look at what a word finds
before it is put away: the text is the first 500 characters of what the
NVD writes, a word can be in it for another reason, and a word with
``!`` before it leaves out.

What the build itself recorded as fixed or as not affecting the release
stays as the build said it; a decision neither changes nor replaces it.
A decision is a statement of the tenant's own people. The server does
not check it.

The first time is slow. Without a key the NVD allows five questions in
thirty seconds and the server asks one every 6.5 seconds; an image of
300 pieces of software needs about half an hour, and the Linux kernel
alone has some 20000 entries, which come in ten answers. Until then the
page of the release says that the check has not come to it yet. The
page "Server" shows the provider how far the check is and why a
question failed; a product that failed is tried again after an hour.

How far to trust it:

- It is as good as the names in the SBOM. Software without a CPE name
  is not looked at, and the page says how many pieces that is; CycloneDX
  files from some tools name none. A wrong CPE name finds nothing or
  the wrong thing.
- A fix applied as a patch, while the version stays the same, shows as
  open unless the SBOM records it. Yocto's SPDX 3 files do; its older
  archives and most CycloneDX files do not, and for those the list is
  longer than it should be.
- Where the NVD says a vulnerability needs a certain operating system or
  a second piece of software, the condition is not looked at and the
  vulnerability is listed.
- Versions are compared number by number; a version that does not
  follow that, such as a date or a commit, can be placed wrongly.
- The NVD is behind with some entries, and a vulnerability it has not
  given versions for is not found.

So an empty list is not proof that a release is safe, and a full one is
a list of things to look at. This product uses the NVD API but is not
endorsed or certified by the NVD.

Sending it
----------

On the page of the release under "Software in the release (SBOM)", or
after a build::

    bitstort release upload 12 image.swu
    bitstort release sbom 12 image.rootfs.spdx.json

    bitstort release packages 12 openssl
    bitstort release vulnerabilities 12 CVE-2024
    bitstort release compare 11 12
    bitstort software find openssl 3.5
    bitstort software find CVE-2024-52616

An operator sends it. Unlike the files of a release, the SBOM can be
sent or replaced after the release was deployed, and removed again
(``bitstort release sbom 12 off``): it describes the release and changes
nothing of what devices get. The audit log has who sent which file, with
its SHA-256, which is also on the page of the release. That is the tie
between the SBOM and the image: the server does not check that the two
belong together.

When a deployed release is deleted its SBOM stays, as the record of what
the devices ran; the search still finds it and marks the release as
deleted.

A device counts for the release it last installed through this server.
A device that was never updated by it, or runs software installed some
other way, is not found by the search.

The audit log as a file
=======================

The audit log says who did what and when: people, tokens, devices and
the server itself. To keep it outside the server, or to load it into
another tool, it can be had as a file, on the page of the audit log
and with::

    bitstort audit export > audit.csv
    bitstort audit export -jsonl -from 2026-12-01 -to 2026-12-31 > december.jsonl
    bitstort audit export -q dev42

- CSV is for a spreadsheet. The columns are ``id``, ``at``, ``tenant``,
  ``actor``, ``event`` and ``detail``; the details of an event are
  JSON in one cell.
- JSON Lines (``-jsonl``) is one event a line, with the same fields
  and the details as an object::

      {"actor":"user:ann@example.com","at":"2026-12-28T14:03:11Z","detail":{"rollout":12},"event":"rollout.started","id":4711,"tenant":"acme"}

  Log tools such as Elastic, Splunk or Loki read this as it is.
- The events are oldest first. ``id`` grows with each event, so the
  next export can go on where the last one ended.
- ``-from`` and ``-to`` are days in UTC, the last day with all of it, or
  times such as ``2026-12-31T14:00:00Z``. ``-q`` is the search of the
  page.
- A file has at most 100000 events. With more the server says so and
  sends nothing: ask for the log in parts, by time.
- A viewer may export. That somebody did is in the audit log itself,
  as ``audit.exported``.

Large fleets: pages and search
==============================

The lists that grow with a fleet come in pages: devices, deployments,
device keys and the audit log. The web UI shows a hundred entries at a
time, says how many there are, and leads to the others. The list of
devices, the device keys and the audit log have a search:

- devices: the text is looked for in the device's id, its name,
  hardware type, location and description, and in what the device
  reports about itself, so a serial number or a MAC address finds its
  device;
- device keys: in the device's id and in the fingerprint;
- the audit log: in who did it, in the event and in its details, so the
  id of a device finds what happened to it.

Upper and lower case are the same. A search and a filter (a group, a
tag, overdue devices) work together.

Over the API, ``?limit=`` (1 to 1000) and ``?offset=`` choose the page,
``?q=`` searches, and the header ``X-Total-Count`` of the answer says
how many entries there are in all. Without ``limit`` a list gives its
first 1000 entries::

    bitstort device list -search SN-4711
    bitstort device list -limit 100 -offset 200

Devices that stay away
======================

A device is *overdue* when it has polled before, but not within twice
the tenant's polling interval. Nothing is done to such a device: it is
not disabled or removed, its token, certificate or key stays good, and a
deployment made for it waits, without an end, until it comes back. It
then gets the latest release deployed to it, not each one in turn.

To find such devices:

- the overview counts them, and the count leads to their list;
- the list of devices marks them, and can be limited to them
  (``?overdue=true``) or to the devices that were not seen for a number
  of days (``?not_seen_days=30``; a device that never polled counts from
  the day it was created)::

      bitstort device list -overdue
      bitstort device list -not-seen 90

What to do with them is for a person to decide: disable or delete a
device that is gone for good, and cancel its deployment if a rollout
without a time limit waits for it.

A network that fails
====================

Nothing is lost at the server when a connection breaks; the device comes
again. What the acceptance test shows with a real SWUpdate, whose
connection is cut in the middle of an answer:

- A download of a ``.swu`` that breaks is taken up again from where the
  device had got to, with a range request, and the file that is
  installed is the one that was sent. SWUpdate does this five times by
  default, five seconds apart (``-r`` and ``-w`` of the suricatta
  options).
- A delta update whose download of chunks breaks is completed as well;
  the delta handler asks again for the chunks it does not have.
- A download that breaks every time fails when the tries are used up.
  The device reports it, the deployment ends as ``error``, and what was
  installed stays. Without a retry rule nothing deploys it again by
  itself: deploy again, or publish the release to the channel again.
  With one the server does it, see `Automatic retry`_.
- Over the native protocol a download that breaks is taken up again in
  the same way, with a range request.
- A deployment that is cancelled while SWUpdate downloads it is stopped:
  SWUpdate asks the server once in a polling interval during a
  download, ends the download, and acknowledges the cancel. Nothing of
  the release is installed, and the next deployment goes through.
- With the native protocol a device whose connection is gone connects
  again, waiting from one second up to five minutes between tries, and
  is then told again what is open for it.

The address of a download is good for 24 hours
(``BITSTORT_DOWNLOAD_URL_TTL``). A device that is cut off for longer
gets a new address with its next poll, and starts that download anew.

Not covered by a test: a connection that breaks at the moment the device
reports its result.

Automatic retry
===============

A deployment, a rollout and a channel can carry a retry rule: how often
a deployment is made again for a device that reports it as failed, and
how long to wait first. Without a rule nothing is retried; that is the
default. ::

    bitstort deploy -retries 3 -retry-wait 5m dev1 7
    bitstort rollout create -retries 3 NAME 7
    bitstort channel publish -retries 3 stable 7

- A retry is a new deployment of the same release to the same device.
  The failed one stays as it is, ``error``, with its history; the new
  one names it (``retry_of``) and counts the tries (``attempt``).
- The device is offered the retry only after the wait: five minutes
  unless said otherwise, and twice as long after each further failure,
  up to a day. Three retries after five minutes are tried 5, 10 and 20
  minutes after the failure before. A device that polls gets the retry
  with the first poll after that time; a device on the native protocol
  is sent it.
- At most ten retries. When they are used up the last deployment stays
  ``error``.
- In a rollout a device that is being retried counts as open, not as
  failed. It counts as failed, and towards the threshold that pauses
  the rollout, when its retries are used up. So a rollout with retries
  notices a bad release later; a time limit for the step bounds that. A
  rollout that was stopped retries nothing.
- A retry that waits can be cancelled like any deployment, and a new
  deployment for the device replaces it. A deployment that was cancelled
  is not retried.
- A channel keeps its rule from one publish to the next unless the
  publish names another.

The server retries every failure the device reports, whatever the
cause: SWUpdate reports a download that broke in the same way as an
image that does not install, and the server does not guess from the
text of the messages. An image that can never be installed is therefore
downloaded once more for each retry. This is why the number is small
and bounded, and why it is off unless asked for.

Maintenance windows
===================

A maintenance window says when devices are given updates: on some days
of the week, from a time of day, for a length of time, in a time zone.
It is written as ``DAYS START LENGTH [TIMEZONE]``::

    sat,sun 22:00 6h Europe/Berlin
    mon-fri 01:00 90m
    daily 02:00 4h UTC

The days are ``daily``, a list or a range; the length is 15 minutes to
24 hours; without a time zone it is UTC. A window that opens in the
evening goes on into the next day. Summer time is followed: the window
opens at its time of day and stays open for its length. The API takes
the same text, or an object with ``days``, ``start``,
``duration_minutes`` and ``timezone``. ::

    bitstort settings maintenance_window="sat,sun 22:00 6h Europe/Berlin"
    bitstort settings maintenance_window=null
    bitstort rollout create -window "daily 01:00 4h UTC" NAME 7
    bitstort rollout create -window none NAME 7
    bitstort channel publish -window tenant stable 7
    bitstort deploy -window tenant dev1 7

- The tenant has at most one window. A rollout takes it, as it is when
  the rollout is made, unless the rollout names its own or ``none``. A
  channel takes it as it is each time the channel deploys, unless the
  channel has its own or ``none``; a channel keeps its choice from one
  publish to the next.
- A deployment made by hand, and a roll back, wait for no window: they
  are somebody's decision at that moment. ``-window`` says otherwise.
- While the window is closed, a device is not offered the deployment,
  over either protocol. The deployment stays ``pending``; the API shows
  ``waits_for_window`` and when the window opens next. A device that
  polls gets it with its first poll in the window, so a device whose
  polling interval is longer than the window can miss it; a device on
  the native protocol is sent it when the window opens.
- The window says when an update may begin. An update the device has
  fetched is not stopped when the window closes, and its result is
  taken at any time.
- A retry waits for the window of the deployment it repeats.
- A step of a rollout waits for its devices also while the window is
  closed, and the time limit of a step runs on. Choose a limit longer
  than the time from one window to the next.

The server does not use the download-only state that DDI has for the
time before a window. SWUpdate installs while it downloads, and it
reports a deployment that it is told to skip as finished.

Device keys
===========

With "Accept device keys" in the tenant's settings (``auth_device_key``),
a device with the native backend can come without a token: it creates a
key at its first start and proves that it holds it. This is off by
default.

- A key the tenant does not know waits under *Device keys* as pending.
  No device exists yet. The device logs the fingerprint of its key at
  start; compare it with the one shown before accepting, since anybody
  who can reach the server can ask with any controller id.
- Accepting registers the device, which can then be tagged, put on a
  channel or given a deployment before it connects. The device gets in at
  its next try, within minutes.
- Rejecting keeps the key and refuses it. Rejecting or forgetting the
  accepted key of a connected device disconnects it.
- A key can be made known beforehand, for example from a list made in
  production: the device is accepted at its first connection.
- A device has one accepted key. Accepting a second key for the same
  controller id (a replaced board) rejects the first.
- A device can change its key by itself; the old one is then listed as
  rejected.
- Deleting a device forgets its keys; the device would have to be
  accepted again.

A tenant keeps at most 1000 pending keys; further unknown keys are
refused without being kept. A pending key that was not seen for 30 days
is forgotten. Every request, decision and change of key is in the audit
log.

The private key is a file on the device and is as safe as that file. Keys
in a TPM or another secure element are not supported.

::

    bitstort settings auth_device_key=true
    bitstort enrolment list pending
    bitstort enrolment accept 12
    bitstort enrolment preauthorize dev42 dev42-public.pem

Device keys in production
-------------------------

Nobody copies a key onto a device. SWUpdate creates it: at its first
start with ``keyfile`` set and no such file, the backend makes an ECDSA
key and writes it as PEM, readable by root only. The key is on the
curve P-384, on P-256 with the first versions of the backend; the
server takes both, and a device keeps the key it has. The server only
ever gets the public key, and a signature that proves the device holds
the private one.

Where the file is decides what the device is:

- Put it on a partition that updates leave alone (a data partition, not
  the root file system), in a directory that exists. An update then
  keeps the identity of the device.
- If the file is lost (the partition was wiped, the storage replaced),
  SWUpdate creates a new key at its next start. The device waits as
  pending again; accepting the new key rejects the old one.
- Whoever has the file is the device. An image of the data partition
  written to a second device gives two devices one key: create the keys
  on the devices, not in the image.

There are two ways to get the devices of a production run accepted.

**Make the keys known beforehand.** In the end-of-line test, start
SWUpdate once (the key is created even without a network), read the
public key and keep it with the id of the device::

    openssl pkey -in /data/swupdate/bitstort.key -pubout

The list of ids and public keys then goes to the server, by the command
line, the API (``POST .../enrolments``) or the page *Device keys*::

    bitstort enrolment preauthorize gateway-0042 gateway-0042.pem

A device whose key is known is accepted and registered at its first
connection, with nobody watching. The id must be the one the device
connects with (``id`` in ``swupdate.cfg``). Only the public key leaves
the device, so the list is no secret; what matters is that nobody can
add to it on the way to the server.

A key can also be created on the production station and written to the
device, in place of the one SWUpdate would make::

    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out bitstort.key
    openssl pkey -in bitstort.key -pubout -out public.pem

The private key then passes through the station, which the first way
avoids.

**Accept by hand.** Without a list, each device waits as pending after
its first connection. Compare the fingerprint the server shows with the
one of the device before accepting. SWUpdate logs it at each start; it
is the SHA-256 of the public key and can be computed from the file::

    openssl pkey -in /data/swupdate/bitstort.key -pubout -outform DER | sha256sum

This suits a handful of devices. For a series it is slow, and a
fingerprint that nobody compares protects nothing.

In service:

- A board that was replaced comes with a new key under the old id:
  accept it, and the key of the old board is rejected.
- To change the key of a device, put a new private key into
  ``<keyfile>.new``. The device announces it with its old key and then
  uses the new one; the old one is listed as rejected.
- A device that is taken out of service is disabled or deleted; its key
  then opens nothing.

What a device says about itself
===============================

A device sends name and value pairs to the server; with SWUpdate these
are the lines of the ``identify`` section of ``swupdate.cfg``, or
``--identify NAME VALUE`` on the command line. The server keeps them as
the device's attributes and shows all of them on the device's page.

Some names have a meaning for the web UI, which shows them as system
information on the overview of a device::

    identify : (
        { name = "hardware";    value = "gateway-v2"; },
        { name = "hw_revision"; value = "C"; },
        { name = "serial";      value = "SN-20260042"; },
        { name = "os";          value = "Yocto scarthgap"; },
        { name = "os_version";  value = "5.0.6"; },
        { name = "kernel";      value = "6.12.3"; },
        { name = "arch";        value = "aarch64"; },
        { name = "bootloader";  value = "U-Boot 2026.01"; },
        { name = "hostname";    value = "gw-0042"; },
        { name = "mac";         value = "00:11:22:33:44:55"; },
        { name = "ip";          value = "10.1.2.3"; }
    );

``board`` is shown as well. ``hardware`` and ``hwrevision`` are shown with
the device itself, in one line as its hardware type, "myboard revision
1.0"; with ``hwrevision``, which SWUpdate sends by itself, ``hw_revision``
is not shown beside it. The server shows what the device sends and
does not find anything out by itself; what is not set is not shown.
``hardware`` is also the hardware type of the device, see `Groups`_.
``hardware`` and ``hwrevision``, the board and its revision as SWUpdate
has them, are what the server compares with the hardware a release is
made for, see `The hardware a release is made for`_; over the native
protocol SWUpdate sends them by itself.

An operator can add a name, a location, tags and a free description to
a device; a device does not send these.

Metrics
=======

A device can report numbers about itself: its load, free memory, a
temperature, whatever the integrator finds worth watching. The server
keeps them and shows them on the device's page, under Metrics. A tenant
switches this on by saying how often a sample is wanted::

    bitstort settings metrics_seconds=300 metrics_keep_days=90
    bitstort device metrics dev42
    bitstort device metrics dev42 720

- ``metrics_seconds`` is the time between two samples of a device, 10
  seconds to a day; 0, the default, switches metrics off.
  A device connected over the native protocol hears it when it
  connects: when the value changes, the server closes the connections
  of the tenant's devices, and they come again within seconds.
- A sample is a set of names with a number each, at most 32. A name is
  up to 40 characters of ``a-z``, ``0-9``, ``_`` and ``.`` and starts
  with a letter: ``load1``, ``mem_free_mb``, ``temp_c``. The server does
  not know what a name means; it helps to put the unit into it.
- A sample comes one of two ways, and both end in the same place. Over
  the native protocol SWUpdate sends a ``metrics`` message; the
  ``welcome`` tells it how often. Or a program on the device posts it,
  with the login of the device::

      curl -H "Authorization: TargetToken $TOKEN" -d '{"values": {"load1": 0.4, "temp_c": 41.5}}' \
          https://bitstort.example.com/acme/controller/v1/dev42/metrics

  The answer names the interval. A device that uses hawkBit's protocol
  has only this second way.
- The time of a sample is when it reached the server; the clock of a
  device is not relied on. A sample that comes sooner than half the
  interval after the one before is refused (429).
- Every sample is kept for 7 days. For each hour the smallest, the
  largest and the mean value are kept for ``metrics_keep_days``, 90 if
  nothing is said, at most a year. A chart of a short time shows the
  samples, a chart of a long time the hours.
- The latest sample is part of the device: ``metrics`` and
  ``metrics_at`` in what ``bitstort device show`` prints.

SWUpdate measures nothing itself. With the backend for the native
protocol it sends the variables of a namespace of libubootenv, and a
program on the device fills that namespace; who may write there is
ruled by libubootenv. The namespace is named in ``swupdate.cfg``::

    globals :
    {
        fwenv-config-location = "/etc/fw_env.yaml";
    };
    bitstort :
    {
        metrics-namespace = "metrics";
    };

and is a set of its own in the configuration of libubootenv. The values
change often, so the set belongs on a file in memory, not on flash::

    metrics:
      size : 0x1000
      lockfile : /run/metrics.lock
      devices:
        - path : /run/metrics.env

    # once after each start: the file, and an empty set in it
    truncate -s 4096 /run/metrics.env
    fw_setenv -c /etc/fw_env.yaml -m metrics -f /dev/null started 1
    # then, whenever there is a new value
    fw_setenv -c /etc/fw_env.yaml -m metrics load1 0.42

- A variable is sent when its name is a name for a value and its value
  is a number; anything else in the namespace is left out.
- SWUpdate sends what it finds. A value that nobody updates any more is
  sent again and again: a program that stops measuring should remove its
  variables.
- Without ``metrics-namespace`` SWUpdate sends nothing, whatever the
  server asks for.

For a device that uses hawkBit's protocol, and as an example of posting
samples, ``contrib/metrics/bitstort-metrics.sh`` reads a few values
from ``/proc`` (load, memory, uptime, CPU usage, free space, a
temperature) and posts them at the interval the server names::

    BITSTORT_TARGET_TOKEN=... bitstort-metrics.sh https://bitstort.example.com acme dev42

Metrics and rollouts
--------------------

A device can install an update and be unwell afterwards: too hot, short
of memory, restarting. A rollout can have its own conditions on metrics
for that (``metric_conditions``; web UI: "Pause when devices are unwell
after the update"; ``bitstort rollout create -metric "temp_c above 80"``,
which can be given several times)::

    bitstort rollout create -steps 10,50,100 \
        -metric "temp_c above 80" -metric "mem_available_mb below 50" \
        -metric-percent 10 -metric-wait 30m  "spring update" 7

- When the devices of a step have installed, the step is not closed at
  once. It is watched for a time (``metric_wait_seconds``; default twice
  the tenant's metrics interval), and the next step waits. The rollout's
  page says which step is being watched and since when.
- After that time the step is judged by the latest sample of each of its
  devices that reported after its update. A sample from before the update
  says nothing about it and does not count. A device that ran the release
  already is not judged.
- If more than ``metric_fail_percent`` (default 10) of those devices are
  beyond one of the limits, the rollout pauses and says how many. "Beyond"
  is strictly above or below, as for alerts; a device that does not report
  a metric is within its limit.
- If none of the devices that installed reported in that time, the rollout
  pauses as well: nothing is known, and that is not taken as "well".
  Choose the wait longer than the metrics interval, and longer than a
  device needs to come back after an update.
- Resuming a rollout that paused for this watches the step anew, for as
  long again. A step that its time limit closed is watched like any other.
- These conditions belong to the rollout. They have nothing to do with the
  tenant's alert rules, raise no alerts and send nothing to the webhook;
  the pause is in the audit log as ``rollout.paused``.
- A rollout with conditions cannot be created while metrics are switched
  off for the tenant. If they are switched off later, its steps pause
  because nobody reports.

The watch looks at one moment, the end of the wait. A value that was
beyond the limit in between and came back does not pause the rollout.

Alerts
------

A rule names a metric and a limit. A device whose sample is beyond the
limit has an alert, shown on the overview, under Alerts and on the
device's page. ::

    bitstort alert rule add temp_c above 80
    bitstort alert rule add -group plant-a-gateways mem_available_mb below 50
    bitstort alert rules
    bitstort alert list
    bitstort alert list all
    bitstort alert clear 12
    bitstort alert rule delete 3

- ``above`` and ``below`` are meant strictly: a value at the limit is
  within it. With ``-group`` the rule is for the devices of that group
  only.
- A device has one open alert for a rule, however many samples are
  beyond the limit; the alert shows the latest of them.
- The first sample within the limit clears the alert. So does a sample
  of a device that has left the rule's group. A sample without the
  metric changes nothing.
- Rules are looked at when a sample arrives. A device that sends nothing
  raises nothing and clears nothing: for a device that is gone, or that
  no longer sends the metric, somebody clears the alert. That a device
  is silent shows as overdue, not as an alert.
- Raising and clearing are in the audit log, as ``alert.raised`` and
  ``alert.cleared``.
- Deleting a rule removes its alerts; deleting a group removes the
  rules made for it. A tenant has at most 100 rules.

Telling another system: the webhook
-----------------------------------

A tenant can name an address, and the server posts to it what happens:
alerts, rollouts, deployments that ended, devices that wait to be
accepted. A ticket system or a chat can be fed this way. An admin sets
it in the settings or with::

    bitstort alert webhook https://hooks.example.com/bitstort "a secret of 16 characters or more"
    bitstort alert webhook events alerts,rollouts,deployment_failures
    bitstort alert webhook test
    bitstort alert webhook off

What is posted is chosen by the tenant. A new webhook has ``alerts``
only.

``alerts``
  ``alert.raised`` and ``alert.cleared``.

``rollouts``
  What happens to a rollout: ``rollout.created``,
  ``rollout.approval_requested``, ``rollout.approved``,
  ``rollout.denied``, ``rollout.scheduled``, ``rollout.started``,
  ``rollout.paused``, ``rollout.resumed``, ``rollout.step.timeout``,
  ``rollout.finished``, ``rollout.stopped``, ``rollout.rolled_back``,
  ``rollout.again``, ``rollout.deleted``. The one to watch is
  ``rollout.paused`` with ``"by": "server"``: the server stopped at a
  step, and ``note`` says why.

``deployment_failures``
  ``deployment.error``: a device reported that the installation failed.

``deployments``
  Every deployment that ended: ``deployment.finished``,
  ``deployment.error``, ``deployment.canceled``. This is one message for
  each device, so a rollout to 10000 devices is 10000 messages.

``devices``
  ``enrolment.requested``: a device came with a key nobody accepted
  yet, see `Device keys`_.

``vulnerabilities``
  ``vulnerability.found``: the check against the database of
  vulnerabilities found something new in a release, see
  `Vulnerabilities that became known later`_. One message for each
  release, with ``new``, ``critical``, ``high``, ``ids`` and
  ``devices``.

The message is JSON::

    {"event": "alert.raised", "tenant": "acme", "device": "dev42",
     "metric": "temp_c", "op": "above", "threshold": 80, "value": 91.5,
     "id": 17, "at": "2026-12-28T14:03:11Z"}

    {"event": "rollout.paused", "tenant": "acme", "by": "server",
     "rollout": 12, "note": "Step 2: 3 of 10 devices failed, more than 20 %.",
     "id": 18, "at": "2026-12-28T14:09:40Z"}

    {"event": "deployment.error", "tenant": "acme", "by": "device:dev42",
     "device": "dev42", "deployment": 311, "release": 7,
     "id": 19, "at": "2026-12-28T14:09:41Z"}

- ``event`` is also in the header ``X-Bitstort-Event``. Besides the
  events above there is ``test``, which is sent whatever was chosen.
- For everything but alerts the message is the entry of the audit log:
  ``by`` is who did it (``user:…``, ``token:…``, ``device:…`` or
  ``server``), and the other fields are the entry's details. Rollouts,
  deployments and releases are named by their numbers. An alert that was
  cleared has ``cleared_by``: ``sample``, or who cleared it.
- With a secret the header ``X-Bitstort-Signature`` is ``sha256=``
  followed by the HMAC-SHA256 of the body with the secret, in hex. The
  receiver should check it: the address alone does not say who calls.
  The secret is never shown again; saving the address without a secret
  keeps the stored one.
- A message is sent within a few seconds, after what it tells of is
  stored: a slow receiver holds up no device. An answer other than 2xx,
  or none within 10 seconds, is a failure. A message is tried three
  times, a minute and then four minutes apart; after that it is given up
  and the audit log has ``alert_webhook.failed`` with the reason.
- Messages are sent in the order of what happened, at most 50 in one
  go, but one that is tried again can arrive after a later one, and in
  rare cases twice: ``id`` and ``at`` tell them apart.

There is no e-mail: something that turns the message into a mail, a
chat message or a page is what the address is for.

The export for Prometheus (``/metrics``, with a provider token) has per
tenant ``bitstort_alerts_open`` and ``bitstort_devices_reporting``, the
devices that sent a sample within twice the interval. With
``/metrics?device_metrics=1`` it also has the latest sample of every
device that still reports, as ``bitstort_device_metric`` with the labels
``tenant``, ``device`` and ``name``. That is one series per device and
value, which is a lot with many devices: it has to be asked for.

Not there yet: conditions on metrics for a rollout.

Groups
======

A device has, next to its name and tags, a hardware type and a location.
A group is a name for the devices of a tenant that match conditions on
these: a hardware type, a location, tags, or several of them. ::

    bitstort device hardware dev42 gateway-v2
    bitstort device location dev42 "Plant A"
    bitstort group create -hardware gateway-v2 -location "Plant A" plant-a-gateways
    bitstort group show plant-a-gateways
    bitstort rollout create -group plant-a-gateways -steps 10,50,100 "2.0 for plant A" 7

- The page of a group, and ``bitstort group show``, say how its
  devices are doing: how many are online, overdue or were never seen,
  which releases they run, and which rollouts were made for the group.
- Nobody puts a device into a group. It is in the group while it matches:
  a device that is added later, or moved to another location, is in the
  right groups by itself. A device can be in any number of groups.
- A device must match every condition a group has. A group for a
  hardware type alone has all devices of that type; with a location as
  well, those of them at that location.
- The hardware type is what an operator set for the device. Where
  nothing is set, it is what the device reports itself as the attribute
  ``hardware``; with SWUpdate that is a line in the ``identify`` section
  of ``swupdate.cfg``::

      identify : (
          { name = "hardware"; value = "gateway-v2"; }
      );

  So a fleet needs no hand-work for it. The location is always set by
  an operator; a device does not know where it stands.
- A group's free name is its own, and a tag is the free field of a
  device: a group "with tag ``pilot``" is a group by a name you choose.
- A rollout for a group gets the devices that are in the group when the
  rollout is created, and keeps them: a device that comes into the group
  afterwards is not added, and deleting the group changes nothing for
  the rollout. A rollout can combine a group with tags or a channel; a
  device must then match all of them.
- Disabled devices are shown in a group's list and left out of its
  rollouts; the number on the Groups page counts what a rollout reaches.
- Through the API a group can also have conditions on any attribute the
  devices report (``attributes``).

Groups and channels are different things. A group says which devices
are meant, and something is done with it: a rollout. A channel is
followed by a device and keeps bringing it the release published there.

Channels
========

A channel is a name such as ``stable`` or ``beta`` with at most one
release. A device follows at most one channel; an operator puts it there.

- Publishing a release to a channel deploys it at once to every device of
  the channel that does not run it. An open deployment of another release
  is cancelled, as with any new deployment.
- A device that joins the channel later, or is enabled again, gets the
  release then.
- A device where the release failed or was cancelled is not tried again
  by itself, unless the channel has a retry rule (`Automatic retry`_).
  Publishing the same release again tries those devices again.
- Taking the release away from a channel stops this; deployments already
  made go on.
- A release that is published in a channel cannot be deleted.

Publishing reaches all devices of the channel at once. To go in steps,
make a rollout limited to the channel first, and publish the release when
the rollout is through: the rollout brings the release to the devices that
exist, the channel to those that come later.

Devices do not choose their channel. Over both device protocols a device
sees an ordinary deployment.

Figures and audit log
=====================

The overview page and ``/api/v1/tenants/{tenant}/metrics`` show devices
(online, overdue, never seen), installed releases, and results per
release. ``/metrics`` gives figures of all tenants in the Prometheus text
format; it needs a provider token.

The audit log records who changed what: people by e-mail address, tokens
by name, devices by controller id.

What each tenant uses
=====================

Whoever runs the server for several tenants has to know what each of
them uses of it: to see who fills the disk and the line, and as the
figures for an invoice. The page "Usage" in the web UI shows it, to the
people of the provider only, beside "Tenants" and "Server"; for somebody
of a tenant it does not exist. ``/api/v1/usage`` has the same as JSON,
with a provider token::

    bitstort usage

For each tenant, and as a sum:

- devices: how many there are, and how many of them were seen in the
  last 30 days;
- releases and uploaded files: the bytes the tenant's files take on the
  disk. A file that several releases have is counted once;
- downloads: the bytes the server sent to the tenant's devices, in this
  month, in the last one, and month by month for a year. With delta
  update this is what was really fetched, not the size of the files;
- updates installed in this month.

Months are those of UTC. Downloads are counted from the version that
introduced this on, by day, and kept for two years. They are written to
the database every few seconds, so a server that is killed loses what
it counted in the seconds before.

A tenant can have a limit on its devices and on its files; the page
shows it beside the figure. Only the provider sets them::

    BITSTORT_TENANT=acme bitstort settings max_devices=500 max_storage_bytes=10737418240
    BITSTORT_TENANT=acme bitstort settings max_devices=null

At the limit of devices no new device is created or registers itself;
at the limit of storage an upload is refused. There is no limit on
downloads: they are shown, not stopped.

The load of the server
======================

Whoever runs the server has to know when it has too much to do, to give
it a bigger machine or a second one in time. The page "Server" in the
web UI shows it, to the people of the provider only: it is beside
"Tenants", outside any tenant, and for somebody of a tenant, an admin
included, it does not exist. ``/api/v1/server`` has the same as JSON,
and ``/metrics`` for a monitoring system; both need a provider token.

What it shows:

- the machine: its load average and the number of CPUs, free memory,
  and free space on the disk with the uploaded files. In a container
  these are the figures of the whole machine, with whatever else runs
  on it;
- requests: how many per second, the average and the slowest answer,
  how many took longer than a second and how many ended with an error
  of the server, in the last five minutes, and what they were: devices
  polling, devices connecting, downloads, the management API, the web
  UI;
- devices and updates: devices, online and connected ones, updates
  under way against the server's limit, deployments that wait for a
  free place, downloads now and their speed;
- the database: connections in use of those the server may open, how
  long a request waited for one on average, and its size.

At the top the page says what in these figures speaks for a server
with too much to do; ``warnings`` in the JSON has the same sentences:

- the load of the last five minutes is at or above the number of CPUs;
- less than a tenth of the memory, or of the disk, is left;
- more than one request in twenty took longer than a second;
- requests ended with an error of the server;
- requests waited more than 20 ms on average for a connection to the
  database.

The figures on requests are counted in the server and start at zero when
it starts; they are not kept. For a history, and for an alarm when
nobody looks, let a monitoring system read ``/metrics``. Besides the
figures per tenant it has ``bitstort_host_load5`` and
``bitstort_host_cpus``, ``bitstort_requests_total`` by kind,
``bitstort_request_average_seconds``, ``bitstort_requests_slow``,
``bitstort_requests_failed``, ``bitstort_database_connections`` and
``bitstort_database_wait_seconds``, ``bitstort_downloads``,
``bitstort_devices_connected``, ``bitstort_host_memory_available_bytes``
and ``bitstort_disk_free_bytes``.

When the server is busy during rollouts only, a limit on the updates
that run at the same time may be all it needs: see "Updates at the same
time".
