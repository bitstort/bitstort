-- SPDX-FileCopyrightText: 2026 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- Approval of rollouts. With the tenant's setting on, the start of a
-- rollout is asked for and an admin of the tenant approves or denies it.
ALTER TABLE tenants ADD COLUMN rollout_approval boolean NOT NULL DEFAULT false;

-- waiting_approval: the start was asked for. denied: an admin said no;
-- the start can be asked for again.
ALTER TABLE rollouts DROP CONSTRAINT rollouts_status_check;
ALTER TABLE rollouts ADD CONSTRAINT rollouts_status_check CHECK (status IN
    ('ready', 'waiting_approval', 'denied', 'scheduled', 'running', 'paused', 'finished', 'stopped'));

-- Who asked for the start and when, and who decided, when, and with
-- which remark. Kept after the decision, as the record of it.
ALTER TABLE rollouts
    ADD COLUMN requested_by    text NOT NULL DEFAULT '',
    ADD COLUMN requested_at    timestamptz,
    ADD COLUMN decided_by      text NOT NULL DEFAULT '',
    ADD COLUMN decided_at      timestamptz,
    ADD COLUMN decision        text NOT NULL DEFAULT '' CHECK (decision IN ('', 'approved', 'denied')),
    ADD COLUMN decision_remark text NOT NULL DEFAULT '' CHECK (length(decision_remark) <= 1000);
