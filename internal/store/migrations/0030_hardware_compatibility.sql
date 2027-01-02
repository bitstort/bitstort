-- SPDX-FileCopyrightText: 2027 Stefano Babic <stefano.babic@swupdate.org>
-- SPDX-License-Identifier: AGPL-3.0-only

-- The hardware a release is made for, as its .swu says in sw-description
-- with hardware-compatibility: for each board that has a section of its
-- own the revisions accepted, and those accepted of any other board.
--     {"boards": {"boardA": ["1.0", "#RE:^1\\.[23]$"]}, "others": ["2.0"]}
-- NULL: the .swu says nothing that the server can read, and nothing is
-- checked. hardware_read: the file was looked at; files from before this
-- are read when the server starts.
ALTER TABLE artifacts
    ADD COLUMN hardware      jsonb,
    ADD COLUMN hardware_read boolean NOT NULL DEFAULT false;

-- Whether a device is one the release is made for. The device says what
-- it is with two attributes: hardware, the name of its board, and
-- hwrevision, its revision. They are the values SWUpdate on the device
-- compares with sw-description, and SWUpdate sends them by itself over
-- the native protocol. The strings are compared as they are, as SWUpdate
-- does: the list of the board if it has one, else the common list; an
-- entry is the revision itself or, after "#RE:", a regular expression
-- that matches it.
--
-- The server must not hold back what a device would take, so everything
-- that is not known fits: a release without a list, a device that does
-- not say both, an expression the database does not understand.
CREATE FUNCTION hardware_fits(hardware jsonb, board text, revision text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    entry text;
BEGIN
    IF hardware IS NULL OR coalesce(board, '') = '' OR coalesce(revision, '') = '' THEN
        RETURN true;
    END IF;
    FOR entry IN SELECT jsonb_array_elements_text(
        coalesce(hardware->'boards'->board, hardware->'others', '[]'::jsonb))
    LOOP
        IF left(entry, 4) = '#RE:' THEN
            BEGIN
                IF revision ~ substr(entry, 5) THEN
                    RETURN true;
                END IF;
            EXCEPTION WHEN OTHERS THEN
                RETURN true;
            END;
        ELSIF entry = revision THEN
            RETURN true;
        END IF;
    END LOOP;
    RETURN false;
END
$$;

-- How many devices of a rollout's filter were left out when it was made,
-- because the release is not made for their hardware.
ALTER TABLE rollouts ADD COLUMN left_out integer NOT NULL DEFAULT 0;
