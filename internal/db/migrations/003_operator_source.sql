-- Where an operator's password lives: 'local' = argon2id hash in this table,
-- 'pam' = the host's own Linux account (password_hash is empty).
ALTER TABLE operators ADD COLUMN source TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local','pam'));
