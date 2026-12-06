-- Shared credentials: one Webux token (e.g. a fleet-wide SSO bypass or
-- admin-scope service token) referenced by many nodes, so it is stored and
-- rotated in one place.

CREATE TABLE credentials (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    token_enc   BLOB    NOT NULL,            -- AES-GCM sealed, bound to "credential:<id>:token"
    notes       TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    created_by  TEXT    NOT NULL,
    rotated_at  INTEGER NOT NULL DEFAULT 0
);

-- NULL = the node has its own token in nodes.token_enc.
ALTER TABLE nodes ADD COLUMN credential_id INTEGER REFERENCES credentials(id) ON DELETE RESTRICT;
CREATE INDEX idx_nodes_credential ON nodes(credential_id);
