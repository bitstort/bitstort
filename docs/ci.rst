.. SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
.. SPDX-License-Identifier: AGPL-3.0-only

==========================
From a build to the fleet
==========================

A build that ends with a ``.swu`` can hand it to the server by itself:
create the release, upload its files and its SBOM, and bring it to the
devices, or leave that last step to a person. This page shows how, with
the command-line client and with plain HTTP.

What the pipeline needs
=======================

- The address of the server and the name of the tenant.
- An API token of the tenant with the role ``operator``. An admin makes
  one under Settings, or with ``bitstort token ci operator``; it is shown
  once. Keep it as a secret of the pipeline (a masked variable), not in
  the repository. A token is for one tenant: it sees and changes nothing
  of another.
- The client ``bitstort``, or ``curl`` and ``jq``.

The client is one file without dependencies. Build it once and keep it
where the pipeline finds it::

    git clone https://github.com/bitstort/bitstort
    cd bitstort
    CGO_ENABLED=0 go build -o bitstort ./cmd/bitstort

It reads three variables::

    export BITSTORT_URL=https://bitstort.example.com
    export BITSTORT_TENANT=acme
    export BITSTORT_TOKEN=...      # the secret

The steps
=========

A release is a name and a version, and they are unique together. Use the
version of the build::

    VERSION=1.4.2
    ID=$(bitstort release create image "$VERSION" | jq -r .id)

    bitstort release upload "$ID" image.swu
    # one .zck for each artifact delivered as delta update, if any
    bitstort release upload "$ID" rootfs.zck
    # the SBOM: from a Yocto build the .spdx.json beside the image,
    # with older releases the .spdx.tar.zst
    bitstort release sbom "$ID" image.rootfs.spdx.json

A command that fails ends with a status other than 0 and the server's
message, so a pipeline stops there. Creating a release that exists is
such a failure: a pipeline that runs twice for one version does not
replace what was uploaded. The files of a release can no longer change
once it was deployed; the SBOM can still be sent later.

What comes next is a decision of who owns the fleet. Three common ones:

**Leave it to a person.** The pipeline stops here. Somebody looks at the
release, at what changed in its software against the one before
(``bitstort release compare OLD NEW``), and starts a rollout in the web
UI.

**A channel for the devices of the developers.** Devices that follow a
channel get what is published on it, at once::

    bitstort channel publish development "$ID"

A build of the main branch that publishes to a channel named
``development``, which only test devices follow, gives every commit a
run on real hardware without touching the fleet.

**A rollout that waits for its start.** The pipeline prepares it, a
person starts it, and with approvals switched on an admin has to agree::

    bitstort rollout create -group line1 -steps 5,25,100 -error 5 \
        -timeout 72h -retries 1 "image $VERSION" "$ID"

It is created and not started. ``bitstort rollout start ID`` starts it,
which a pipeline can do too; whether it should is the question of how
much a green build is trusted.

After a rollout, its record is one file for the archive of the build
system::

    bitstort rollout record 7 > rollout-7-record.json

GitLab CI
=========

``BITSTORT_URL``, ``BITSTORT_TENANT`` and ``BITSTORT_TOKEN`` are
variables of the project, the token masked and protected::

    publish:
      stage: deploy
      rules:
        - if: $CI_COMMIT_TAG
      script:
        - ID=$(bitstort release create image "$CI_COMMIT_TAG" | jq -r .id)
        - bitstort release upload "$ID" build/image.swu
        - bitstort release sbom "$ID" build/image.rootfs.spdx.json
        - bitstort rollout create -group line1 -steps 5,25,100 "image $CI_COMMIT_TAG" "$ID"

    development:
      stage: deploy
      rules:
        - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
      script:
        - ID=$(bitstort release create image "0.0.0-$CI_COMMIT_SHORT_SHA" | jq -r .id)
        - bitstort release upload "$ID" build/image.swu
        - bitstort channel publish development "$ID"

GitHub Actions
==============

::

    jobs:
      publish:
        if: startsWith(github.ref, 'refs/tags/')
        runs-on: ubuntu-latest
        env:
          BITSTORT_URL: ${{ vars.BITSTORT_URL }}
          BITSTORT_TENANT: ${{ vars.BITSTORT_TENANT }}
          BITSTORT_TOKEN: ${{ secrets.BITSTORT_TOKEN }}
        steps:
          - uses: actions/download-artifact@v4
            with:
              name: image
          - run: |
              ID=$(bitstort release create image "$GITHUB_REF_NAME" | jq -r .id)
              bitstort release upload "$ID" image.swu
              bitstort release sbom "$ID" image.rootfs.spdx.json

Without the client
==================

Everything the client does is a request to the management API, which
``docs/openapi.yaml`` describes. The same steps with ``curl``::

    API=$BITSTORT_URL/api/v1/tenants/$BITSTORT_TENANT
    AUTH="Authorization: Bearer $BITSTORT_TOKEN"

    ID=$(curl -fsS -H "$AUTH" -d "{\"name\":\"image\",\"version\":\"$VERSION\"}" \
        $API/releases | jq -r .id)
    curl -fsS -H "$AUTH" -T image.swu $API/releases/$ID/artifacts/image.swu
    curl -fsS -H "$AUTH" -T image.rootfs.spdx.json \
        "$API/releases/$ID/sbom?filename=image.rootfs.spdx.json"
    curl -fsS -H "$AUTH" -X POST -d "{\"release_id\":$ID}" \
        $API/channels/development/publish

``-f`` makes ``curl`` fail on an error of the server, as the client
does. ``-T`` sends the file as the body of a ``PUT``, as it is, without
loading it into memory.

Things to decide once
=====================

- **Who signs.** The ``.swu`` is signed in the build, with a key the
  server never gets; see ``docs/keys.rst``. A pipeline that can sign and
  can start a rollout can bring any software to the fleet: keep the
  signing key and the token of the server in different hands where that
  matters, or let a person start the rollout.
- **How large an upload may be.** The reverse proxy in front of the
  server limits it (``client_max_body_size`` in nginx), and so does
  ``BITSTORT_MAX_ARTIFACT_BYTES`` of the server.
- **What is kept.** Each release stays on the server with its files
  until it is deleted. A pipeline that makes a release for every commit
  should delete the old ones (``bitstort release delete ID``), which the
  server refuses while a device still runs one, or the tenant's quota of
  storage ends the uploads.
