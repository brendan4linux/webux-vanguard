-- Vanguard initial schema. All timestamps are unix seconds (UTC).

CREATE TABLE operators (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash    TEXT    NOT NULL,              -- argon2id PHC string
    role             TEXT    NOT NULL DEFAULT 'operator' CHECK (role IN ('admin','operator')),
    totp_secret_enc  BLOB,                          -- AES-GCM sealed, NULL until enrolment starts
    totp_enabled     INTEGER NOT NULL DEFAULT 0,
    totp_last_step   INTEGER NOT NULL DEFAULT 0,    -- last accepted TOTP time step (replay guard)
    failed_attempts  INTEGER NOT NULL DEFAULT 0,
    locked_until     INTEGER NOT NULL DEFAULT 0,
    disabled         INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    last_login_at    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE recovery_codes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    operator_id  INTEGER NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    code_hash    TEXT    NOT NULL,                  -- SHA-256 hex of the normalised code
    used_at      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_recovery_operator ON recovery_codes(operator_id);

-- Opaque session tokens; only the SHA-256 of the token is stored.
-- stage: 'password' = password ok, second factor (or enrolment) still required
--        'full'     = fully authenticated
CREATE TABLE sessions (
    token_hash    TEXT    PRIMARY KEY,
    operator_id   INTEGER NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    stage         TEXT    NOT NULL CHECK (stage IN ('password','full')),
    mfa_attempts  INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    ip            TEXT    NOT NULL DEFAULT '',
    user_agent    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_sessions_operator ON sessions(operator_id);

CREATE TABLE nodes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    url           TEXT    NOT NULL,                 -- e.g. https://10.0.0.5:8989
    fingerprint   TEXT    NOT NULL,                 -- pinned SHA-256 of the node's leaf cert, hex
    token_enc     BLOB    NOT NULL,                 -- AES-GCM sealed Webux API token
    tags          TEXT    NOT NULL DEFAULT '',      -- comma separated
    notes         TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    created_by    TEXT    NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'unknown', -- unknown | online | offline | error
    last_seen_at  INTEGER NOT NULL DEFAULT 0,
    last_polled_at INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT    NOT NULL DEFAULT '',
    info_json     TEXT    NOT NULL DEFAULT '{}',    -- last GET /api/system/info
    stats_json    TEXT    NOT NULL DEFAULT '{}'     -- last GET /api/system/stats
);

CREATE TABLE audit_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        INTEGER NOT NULL,
    operator  TEXT    NOT NULL,
    action    TEXT    NOT NULL,
    target    TEXT    NOT NULL DEFAULT '',
    detail    TEXT    NOT NULL DEFAULT '',
    ip        TEXT    NOT NULL DEFAULT '',
    success   INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_audit_ts ON audit_log(ts);

CREATE TABLE settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
