-- Saved network discovery jobs: rerun on a schedule (Settings → discovery
-- interval, 6h by default) so new Webux servers show up without a manual scan.
CREATE TABLE discovery_jobs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    targets          TEXT    NOT NULL,              -- e.g. "10.0.0.0/24, 10.0.1.10-10.0.1.40"
    ports            TEXT    NOT NULL DEFAULT '8989', -- comma separated
    enabled          INTEGER NOT NULL DEFAULT 1,    -- 0 = paused (manual runs still work)
    created_at       INTEGER NOT NULL,
    created_by       TEXT    NOT NULL,
    last_run_at      INTEGER NOT NULL DEFAULT 0,    -- when the last run finished
    last_status      TEXT    NOT NULL DEFAULT '',   -- '' (never) | ok | partial | error
    last_error       TEXT    NOT NULL DEFAULT '',
    last_seconds     REAL    NOT NULL DEFAULT 0,
    last_scanned     INTEGER NOT NULL DEFAULT 0,
    last_responding  INTEGER NOT NULL DEFAULT 0,
    last_webux       INTEGER NOT NULL DEFAULT 0,
    results_json     TEXT    NOT NULL DEFAULT '[]'  -- []Candidate from the last run
);

-- The identity an operator must sign in as at the external 2FA provider
-- (Okta / Google) when one is configured in Settings. Empty = derive from
-- username + the configured email domain, or fall back to local TOTP.
ALTER TABLE operators ADD COLUMN idp_email TEXT NOT NULL DEFAULT '';
