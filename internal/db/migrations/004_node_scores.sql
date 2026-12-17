-- Last health / security hardening / performance tuning scores read from
-- each node (GET /api/health, /api/hardening, /api/performance), refreshed
-- less often than status because health checks run commands on the node.
ALTER TABLE nodes ADD COLUMN scores_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE nodes ADD COLUMN scores_at INTEGER NOT NULL DEFAULT 0;
