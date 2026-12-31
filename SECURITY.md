<!--
SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Security

Bitstort decides which software devices install. A fault in it can
matter for a whole fleet, so reports of vulnerabilities are welcome and
are dealt with first.

## Reporting a vulnerability

Do not send it to the mailing list, which is public, and do not open an
issue. Write to the maintainer:

    Stefano Babic <stefano.babic@swupdate.org>

with `[bitstort security]` in the subject. Say, as far as you know it:

- what an attacker can do, and what they need for it (no account, a
  device's credentials, an account in a tenant, an account of the
  provider);
- the version of the server (`bitstortd version`, or the foot of the
  menu in the web UI) and how it is set up, as far as it matters;
- the steps to see it, or a request that shows it.

You get an answer that the report arrived within a week. A fix is
prepared out of sight, released, and then described in the release's
notes with your name, unless you would rather not be named. If you plan
to publish yourself, say when: the date is agreed, not guessed.

## Which versions get fixes

The latest release. Bitstort is at 0.x: there are no maintenance
branches, and a fix comes as a new release that an installation updates
to. `docs/operation.rst` says how an update is done.

## What belongs here

- The server `bitstortd`: the device interfaces (hawkBit DDI and the
  native protocol), the management API, the web UI, the separation of
  tenants.
- The command-line client `bitstort`, and the files in `deploy/` and
  `contrib/`.

A fault in SWUpdate's backend for Bitstort, which runs on the device, is
a fault in SWUpdate: report it as SWUpdate asks for.

## What Bitstort does not protect

It helps to know the limits when judging a report, or an installation:

- The server does not open, check or sign a `.swu`. That a device
  installs only what its maker built is the work of SWUpdate's signed
  images, with a key the server never sees. Whoever controls the server
  can offer devices any file, and a device without signed images
  installs it.
- TLS ends at the reverse proxy in front of the server. The server
  trusts what the proxy tells it (the client's address, a client
  certificate) when `BITSTORT_TRUST_PROXY` is set, so it must be
  reachable through the proxy only.
- The people of the provider see all tenants. Tenants are kept apart
  from each other, not from whoever runs the server.
- The record of a rollout and the audit log are as true as the database;
  they are not signed.
