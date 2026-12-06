// SPDX-License-Identifier: AGPL-3.0-or-later

// Package audit records every security-relevant operator action.
package audit

import (
	"database/sql"
	"log/slog"
	"time"
)

// Entry is one audit log row.
type Entry struct {
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	Operator string `json:"operator"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
	IP       string `json:"ip"`
	Success  bool   `json:"success"`
}

// Log writes audit entries to SQLite and to the structured log.
type Log struct{ DB *sql.DB }

// Record writes an entry. Failures to write are logged, never fatal.
func (l *Log) Record(operator, action, target, detail, ip string, success bool) {
	ok := 0
	if success {
		ok = 1
	}
	if _, err := l.DB.Exec(`INSERT INTO audit_log (ts, operator, action, target, detail, ip, success) VALUES (?,?,?,?,?,?,?)`,
		time.Now().Unix(), operator, action, target, detail, ip, ok); err != nil {
		slog.Error("audit write failed", "err", err)
	}
	slog.Info("audit", "operator", operator, "action", action, "target", target, "ip", ip, "success", success)
}

// List returns entries newest first. beforeID=0 starts at the newest.
func (l *Log) List(limit int, beforeID int64, operator string) ([]Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, ts, operator, action, target, detail, ip, success FROM audit_log WHERE 1=1`
	args := []any{}
	if beforeID > 0 {
		q += ` AND id < ?`
		args = append(args, beforeID)
	}
	if operator != "" {
		q += ` AND operator = ?`
		args = append(args, operator)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := l.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var ok int
		if err := rows.Scan(&e.ID, &e.TS, &e.Operator, &e.Action, &e.Target, &e.Detail, &e.IP, &ok); err != nil {
			return nil, err
		}
		e.Success = ok == 1
		out = append(out, e)
	}
	return out, rows.Err()
}
