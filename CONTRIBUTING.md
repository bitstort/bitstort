<!--
SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
SPDX-License-Identifier: AGPL-3.0-only
-->

# Contributing to Bitstort

Contributions are welcome: fixes, features, tests, documentation.

## How to send a change

Changes come as patches by mail, as for SWUpdate, to SWUpdate's mailing
list:

    swupdate@googlegroups.com

Put `bitstort` in the subject prefix, so that the patches are told apart
from SWUpdate's:

    git config format.subjectPrefix "bitstort][PATCH"
    git send-email --to=swupdate@googlegroups.com origin/main

The subject then reads `[bitstort][PATCH] ...`. A series of several
patches gets a cover letter (`--cover-letter`) that says what it is for.
A new version of a patch is sent as `[bitstort][PATCH v2]`, with what
changed since the version before below the `---` line.

Bug reports and questions go to the same list, with `[bitstort]` in the
subject.

The repository on GitHub is a mirror: pull requests and issues there are
not looked at.

## Licence of contributions

Bitstort is under AGPL-3.0-only. A contribution is accepted under the
same licence, and you keep the copyright of what you write. A new file
starts with the two SPDX lines the other files have, with your name in
the copyright line.

The suricatta backend for the native protocol is part of SWUpdate, not
of this repository: changes to it go the way of SWUpdate's patches, to
SWUpdate's mailing list. The patches in `contrib/swupdate` are such
changes on their way: they are under SWUpdate's licence, GPL-2.0-only.

## Sign your work: Developer Certificate of Origin

Every commit must carry a line

    Signed-off-by: Your Name <your.address@example.com>

with your real name and an address you can be reached at; `git commit -s`
adds it. With that line you state what the [Developer Certificate of
Origin](DCO) says: that you wrote the change or otherwise have the right
to submit it under the project's licence. It is the same rule as in the
Linux kernel and in SWUpdate. Nothing has to be signed on paper.

The pipeline refuses commits without this line.

If you contribute for your employer, make sure you are allowed to: the
sign-off is your statement, not your employer's.

### A contributor licence agreement may follow

There is no contributor licence agreement today. One may be introduced
later, to make it possible to offer Bitstort under other terms next to
AGPL. A draft is in [docs/cla-proposal.md](docs/cla-proposal.md); it is a
proposal and not in force. If it comes, it applies only to contributions
made after it was introduced. What was contributed under the DCO alone
stays under AGPL-3.0-only and cannot be offered under other terms without
its author's consent.

## Before you send a patch

- `gofmt` and `go vet ./...` are clean.
- `go test -race ./...` passes; it needs a PostgreSQL database and an
  ordinary role, see the README.
- If the change touches what a device sees (the DDI API, the native
  protocol, downloads), run `test/acceptance.sh` against a real SWUpdate;
  `test/build-swupdate.sh` builds one.
- A change in behaviour comes with a test and with the change to the
  documentation in `docs/`.
- A database change is a new file in `internal/store/migrations`;
  existing migrations are not edited.

The pipeline in `.gitlab-ci.yml` runs all of the above.

## Commits

One commit does one thing. The message says what changes and why, in the
imperative ("Add channels"), with a subject line of at most about 70
characters and a body that explains the reason when it is not obvious.

## Security problems

Please do not write to the mailing list about a security problem: it is
public. Write to the maintainer directly, at the address in the
copyright lines.
