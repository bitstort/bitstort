<!--
SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
SPDX-License-Identifier: AGPL-3.0-only
-->

<p align="center"><img src="logos/bitstort-logo.svg" alt="Bitstort" width="220"></p>

# Bitstort

A fleet management server for SWUpdate.

An update server for devices running [SWUpdate](https://swupdate.org).
It speaks the hawkBit DDI API, so a device that uses SWUpdate's suricatta
hawkBit backend works with it unchanged. One server hosts several tenants;
each tenant sees only its own devices, releases and deployments.

## The name

Bitstort is named in the tradition of its predecessor: hawkBit took its
name from the hawkbit flower (Hypochaeris / Leontodon), a hardy
wildflower. Bitstort continues that: a bistort is a wildflower with a
characteristically twisted root, and "bitstort" is what happens when
software bits meet a stubborn plant. The update agent takes root on your
devices and pulls, again and again, until it gets what it needs.

## Status

Two milestones are done: the device API, and what people need to run a
fleet with it.

- device API (hawkBit DDI): poll, download, install, progress, result,
  cancel, device attributes
- devices authenticate with a target token, a gateway token, or a client
  certificate checked against the tenant's own certificate authorities
  (the server checks certificates; it does not issue them)
- releases of one `.swu` plus `.zck` files for delta update, served with
  Range requests
- an SBOM beside a release, as SPDX (from a Yocto build, old or new) or
  CycloneDX: the software in a release, what changes from one release
  to the next, which devices run a given piece of software, and the
  vulnerabilities the build recorded as fixed or not applying; a `.swu`
  can list the hashes of its SBOMs, and the server then takes no other
- optional, and off by default: a check of the releases against the
  National Vulnerability Database, for the vulnerabilities that became
  known after a release was built, with the devices that run it, and
  a way to put a finding away with a reason, once for all releases
- groups of devices by hardware type, location and tags, and rollouts
  for a group
- deployments to one device, and rollouts to many: in steps by percent,
  start time, pause, stop on failures, roll back, and a time limit so
  that devices that stay away do not hold a rollout; a rollout can
  watch the metrics of the devices after each step and pause when too
  many are beyond a limit; a tenant can ask for an admin's
  approval before a rollout starts
- a limit on the updates that run at the same time, for the server, a
  tenant or one rollout, so that a step of thousands of devices does not
  download at once
- automatic retry, if asked for: a deployment that fails is made again
  a number of times, after a wait that grows
- maintenance windows: a tenant, a rollout or a channel says on which
  days and at what time devices are given updates
- metrics: devices report numbers about themselves, such as load or a
  temperature; the server keeps them and shows them as charts, and
  raises an alert when a value is beyond a limit
- webhook: the server posts to an address of the tenant what the tenant
  chose: alerts, what happens to rollouts, deployments that ended or
  failed, devices that wait to be accepted
- enrolment with a device key (native protocol): the device creates an
  ECDSA key (P-384 or P-256), somebody accepts it at
  the server or makes it known beforehand; the device can change its key
- a release goes only to hardware it is made for: the server reads
  `hardware-compatibility` from the `.swu`, also of one made for
  several boards, and leaves other devices out of a deployment
- channels: a release published to a channel is deployed to the devices
  that follow it, also to those that join later
- web UI, with login at an OpenID Connect identity provider, and roles;
  a tenant can have its own identity provider, which is trusted for that
  tenant only
  viewer, operator, admin; a viewer or operator can be limited to groups
  of devices, and the database keeps the other devices out of sight
- for large fleets: the lists of devices, deployments, device keys and
  the audit log come in pages, and can be searched, also by what a
  device reports about itself such as a serial number
- management API (`/api/v1`, described in `docs/openapi.yaml`), API tokens
  with a role, and the command-line client `bitstort`
- the record of a rollout as one file: what was deployed, with the
  hashes of its files and its SBOM, who approved it, and the result on
  each device
- audit log, also as a file (CSV or JSON Lines), figures per tenant,
  Prometheus metrics at `/metrics`
- what each tenant uses, for whoever runs the server and for no tenant:
  devices, stored files, downloads by month, with limits on devices and
  storage
- the load of the server, for whoever runs it and for no tenant: the
  machine, requests and how fast they are answered, updates under way,
  the database, with what speaks for a server that needs a bigger machine
- a native protocol over WebSocket, where deployments and cancels reach a
  device at once (`docs/native-protocol.rst`); the suricatta backend for
  it is part of SWUpdate (`-S bitstort`)

Tested against a real SWUpdate (`test/acceptance.sh`): install and
confirmation, a failing update, cancel, a rollout, a channel, HTTPS with a device
certificate, delta update, and the same over the native protocol with
the patched SWUpdate, including enrolment with a device key and a change
of the key. In the delta test the device rebuilt a 4 MiB image
from its old one and downloaded less than half of the `.zck` file.

Not there yet: certificate revocation lists.

## Build and run

Go 1.26 and PostgreSQL are needed. The database role must be an ordinary
one (no superuser, no `BYPASSRLS`): the isolation between tenants is also
enforced by row-level security, which such roles skip.

```sh
createuser --pwprompt bitstort
createdb --owner bitstort bitstort

go build -o bitstortd ./cmd/bitstortd
export BITSTORT_DATABASE_URL=postgres://bitstort:PASSWORD@localhost/bitstort
export BITSTORT_PUBLIC_URL=http://bitstort.example.com:8080   # as devices reach it
./bitstortd token -name admin      # prints a provider token, once
./bitstortd serve
```

`./bitstortd` without arguments lists all settings.

## First update

```sh
API=http://localhost:8080/api/v1
AUTH="Authorization: Bearer <provider token>"

curl -H "$AUTH" -d '{"name":"acme"}' $API/tenants
curl -H "$AUTH" -d '{"controller_id":"dev1"}' $API/tenants/acme/devices
#   -> "target_token", shown once
curl -H "$AUTH" -d '{"name":"image","version":"1.0"}' $API/tenants/acme/releases
#   -> "id" of the release
curl -H "$AUTH" -T image.swu $API/tenants/acme/releases/1/artifacts/image.swu
curl -H "$AUTH" -d '{"controller_id":"dev1","release_id":1}' $API/tenants/acme/deployments
curl -H "$AUTH" $API/tenants/acme/deployments/1
```

On the device:

```sh
swupdate -u "-t acme -u http://bitstort.example.com:8080 -i dev1 -k <target token>"
```

A token for one tenant only: `POST $API/tenants/acme/tokens` with
`{"name":"ci","role":"operator"}`, or
`./bitstortd token -tenant acme -role operator -name ci`.

The same with the command-line client:

```sh
go build -o bitstort ./cmd/bitstort
export BITSTORT_URL=http://localhost:8080 BITSTORT_TOKEN=<token> BITSTORT_TENANT=acme
./bitstort device create dev1
./bitstort release create image 1.0
./bitstort release upload 1 image.swu
./bitstort deploy dev1 1
```

## Web UI

Set `BITSTORT_OIDC_ISSUER`, `BITSTORT_OIDC_CLIENT_ID` and
`BITSTORT_OIDC_CLIENT_SECRET`, register `<public URL>/auth/callback` as
redirect address and `<public URL>/auth/logged-out` as address after a
logout at the identity provider, and let the first person in. Which
identity providers work, and what Microsoft Entra ID needs, is in
[docs/operation.rst](docs/operation.rst).

```sh
./bitstortd user -email you@example.com -role admin           # provider
./bitstortd user -tenant acme -email them@example.com -role operator
```

## Docker

`deploy/compose.yaml` runs the server with PostgreSQL; see the comment at
its top.

## Tests

```sh
# Go tests; the database is wiped
BITSTORT_TEST_DATABASE_URL=postgres://bitstort:PASSWORD@localhost/bitstort_test go test ./...

# a real SWUpdate against the server
SWUPDATE=/path/to/swupdate BITSTORT_DATABASE_URL=postgres://... test/acceptance.sh
# also HTTPS with a device certificate, and delta update
SWUPDATE_TLS=1 SWUPDATE_DELTA=1 SWUPDATE=... BITSTORT_DATABASE_URL=... test/acceptance.sh
# build the SWUpdate these tests need, from SWUpdate's master
test/build-swupdate.sh /tmp/swupdate    # then SWUPDATE=/tmp/swupdate/swupdate
```

## Documentation

- [docs/operation.rst](docs/operation.rst): installation, people and
  roles, device certificates, rollouts
- [docs/yocto.rst](docs/yocto.rst): a device from a Yocto build
- [docs/keys.rst](docs/keys.rst): signing keys, device keys, the
  certificate of the server and how to pin it
- [docs/ci.rst](docs/ci.rst): from a build to the fleet, with examples
  for GitLab CI and GitHub Actions
- [docs/ddi-contract.rst](docs/ddi-contract.rst): the device API
- [docs/native-protocol.rst](docs/native-protocol.rst): the native
  protocol over WebSocket
- [docs/openapi.yaml](docs/openapi.yaml): the management API

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Patches, bug reports and
questions go by mail to SWUpdate's mailing list,
swupdate@googlegroups.com, with `[bitstort]` in the subject; the
repository on GitHub is a mirror. Commits are signed off under the
[Developer Certificate of Origin](DCO); there is no contributor licence
agreement.

## Security

A vulnerability is reported in private, not to the list: see
[SECURITY.md](SECURITY.md).

## Licence

AGPL-3.0-only, see [LICENSE](LICENSE).

The logos, in [logos/](logos/) and as the web UI shows them, are under
CC-BY-SA-4.0 like the logo of SWUpdate, see [logos/LICENSE](logos/LICENSE).
The script in `contrib/metrics`, which is meant to be copied to devices
and changed there, is under the MIT licence, see
[contrib/metrics/LICENSE](contrib/metrics/LICENSE).
