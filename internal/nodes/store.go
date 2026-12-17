// SPDX-License-Identifier: AGPL-3.0-or-later

// Package nodes is Vanguard's inventory of enrolled Webux servers and the
// poller that keeps their status current.
package nodes

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/secrets"
)

var (
	ErrNotFound = errors.New("node not found")
	ErrExists   = errors.New("a node with that name already exists")
	nameRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	tagRe       = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)
)

// Node is an enrolled Webux server. The API token is never returned.
type Node struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	URL          string          `json:"url"`
	Fingerprint  string          `json:"fingerprint"`
	Tags         []string        `json:"tags"`
	Notes        string          `json:"notes"`
	CredentialID *int64          `json:"credential_id"`   // shared credential, or nil = own token
	Credential   string          `json:"credential_name"` // its name, for display
	CreatedAt    int64           `json:"created_at"`
	CreatedBy    string          `json:"created_by"`
	Status       string          `json:"status"`
	LastSeenAt   int64           `json:"last_seen_at"`
	LastPolledAt int64           `json:"last_polled_at"`
	LastError    string          `json:"last_error"`
	Info         json.RawMessage `json:"info"`
	Stats        json.RawMessage `json:"stats"`
	Scores       json.RawMessage `json:"scores"` // see Scores
	ScoresAt     int64           `json:"scores_at"`
}

// Input is what an admin supplies to create or edit a node.
type Input struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Fingerprint string `json:"fingerprint"`
	Token       string `json:"token"` // empty on edit = keep existing
	// CredentialID selects a shared credential instead of a per-node token.
	CredentialID *int64   `json:"credential_id"`
	Tags         []string `json:"tags"`
	Notes        string   `json:"notes"`
}

// Store persists nodes; tokens are sealed with the secrets box.
type Store struct {
	DB  *sql.DB
	Box *secrets.Box
}

func tokenAAD(id int64) string { return fmt.Sprintf("node:%d:token", id) }

func (in *Input) normalise(requireToken bool) error {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return errors.New("name must be 1-63 characters: letters, digits, '.', '_' or '-'")
	}
	u, err := NormaliseURL(in.URL)
	if err != nil {
		return err
	}
	in.URL = u
	fp, err := NormaliseFingerprint(in.Fingerprint)
	if err != nil {
		return err
	}
	in.Fingerprint = fp
	in.Token = strings.TrimSpace(in.Token)
	if in.CredentialID != nil && in.Token != "" {
		return errors.New("choose either a shared credential or a per-server token, not both")
	}
	if requireToken && in.Token == "" && in.CredentialID == nil {
		return errors.New("a Webux API token or shared credential is required")
	}
	if len(in.Token) > 512 {
		return errors.New("token is too long")
	}
	seen := map[string]bool{}
	tags := []string{}
	for _, t := range in.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		if !tagRe.MatchString(t) {
			return fmt.Errorf("invalid tag %q", t)
		}
		seen[t] = true
		tags = append(tags, t)
	}
	in.Tags = tags
	if len(in.Notes) > 2000 {
		return errors.New("notes are too long")
	}
	return nil
}

const nodeCols = `n.id, n.name, n.url, n.fingerprint, n.tags, n.notes, n.credential_id, COALESCE(c.name, ''),
	n.created_at, n.created_by, n.status, n.last_seen_at, n.last_polled_at, n.last_error, n.info_json, n.stats_json,
	n.scores_json, n.scores_at`

const nodeFrom = ` FROM nodes n LEFT JOIN credentials c ON c.id = n.credential_id`

func scanNode(row interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var tags, info, stats, scores string
	var cred sql.NullInt64
	err := row.Scan(&n.ID, &n.Name, &n.URL, &n.Fingerprint, &tags, &n.Notes, &cred, &n.Credential, &n.CreatedAt, &n.CreatedBy,
		&n.Status, &n.LastSeenAt, &n.LastPolledAt, &n.LastError, &info, &stats, &scores, &n.ScoresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if cred.Valid {
		n.CredentialID = &cred.Int64
	}
	n.Tags = []string{}
	if tags != "" {
		n.Tags = strings.Split(tags, ",")
	}
	n.Info, n.Stats, n.Scores = json.RawMessage(info), json.RawMessage(stats), json.RawMessage(scores)
	return &n, nil
}

func (s *Store) List() ([]Node, error) {
	rows, err := s.DB.Query(`SELECT ` + nodeCols + nodeFrom + ` ORDER BY n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (s *Store) Get(id int64) (*Node, error) {
	return scanNode(s.DB.QueryRow(`SELECT `+nodeCols+nodeFrom+` WHERE n.id=?`, id))
}

// Create enrols a node. The token is sealed bound to the new row's id.
func (s *Store) Create(in Input, by string) (*Node, error) {
	if err := in.normalise(true); err != nil {
		return nil, err
	}
	if err := s.checkCredential(in.CredentialID); err != nil {
		return nil, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO nodes (name, url, fingerprint, token_enc, credential_id, tags, notes, created_at, created_by)
		VALUES (?,?,?,x'',?,?,?,?,?)`, in.Name, in.URL, in.Fingerprint, in.CredentialID, strings.Join(in.Tags, ","), in.Notes, time.Now().Unix(), by)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrExists
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	if in.CredentialID == nil {
		sealed, err := s.Box.Seal([]byte(in.Token), tokenAAD(id))
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE nodes SET token_enc=? WHERE id=?`, sealed, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.Get(id)
}

// Update edits a node; an empty token keeps the stored one. Changing URL,
// fingerprint or token resets status so stale data isn't shown as current.
func (s *Store) Update(id int64, in Input) (*Node, error) {
	if err := in.normalise(false); err != nil {
		return nil, err
	}
	cur, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if err := s.checkCredential(in.CredentialID); err != nil {
		return nil, err
	}
	// Switching from a shared credential back to a per-node token needs a token.
	if in.CredentialID == nil && cur.CredentialID != nil && in.Token == "" {
		return nil, errors.New("enter a token for this server, or keep a shared credential")
	}
	credChanged := !sameID(cur.CredentialID, in.CredentialID)
	reset := cur.URL != in.URL || cur.Fingerprint != in.Fingerprint || in.Token != "" || credChanged
	q := `UPDATE nodes SET name=?, url=?, fingerprint=?, tags=?, notes=?, credential_id=?`
	args := []any{in.Name, in.URL, in.Fingerprint, strings.Join(in.Tags, ","), in.Notes, in.CredentialID}
	if in.Token != "" {
		sealed, err := s.Box.Seal([]byte(in.Token), tokenAAD(id))
		if err != nil {
			return nil, err
		}
		q += `, token_enc=?`
		args = append(args, sealed)
	} else if in.CredentialID != nil {
		q += `, token_enc=x''` // drop any old per-node token
	}
	if reset {
		q += `, status='unknown', last_error='', info_json='{}', stats_json='{}'`
	}
	q += ` WHERE id=?`
	args = append(args, id)
	if _, err := s.DB.Exec(q, args...); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrExists
		}
		return nil, err
	}
	return s.Get(id)
}

func (s *Store) Delete(id int64) error {
	res, err := s.DB.Exec(`DELETE FROM nodes WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func sameID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Store) checkCredential(id *int64) error {
	if id == nil {
		return nil
	}
	if _, err := s.GetCredential(*id); err != nil {
		return errors.New("shared credential not found")
	}
	return nil
}

// credentials returns what the poller needs to reach a node, resolving a
// shared credential when the node uses one.
func (s *Store) credentials(id int64) (url, fp, token string, err error) {
	var sealed []byte
	var cred sql.NullInt64
	// credential_id must come before token_enc: with the ncruces driver, a
	// column scanned after a zero-length BLOB came back as 0 (seen in v0.21.3).
	if err = s.DB.QueryRow(`SELECT url, fingerprint, credential_id, token_enc FROM nodes WHERE id=?`, id).
		Scan(&url, &fp, &cred, &sealed); err != nil {
		return
	}
	if cred.Valid {
		token, err = s.credentialToken(cred.Int64)
		return
	}
	plain, err := s.Box.Open(sealed, tokenAAD(id))
	return url, fp, string(plain), err
}

func (s *Store) recordPoll(id int64, status, errMsg string, info, stats []byte) {
	now := time.Now().Unix()
	if status == "online" {
		s.DB.Exec(`UPDATE nodes SET status=?, last_error='', last_polled_at=?, last_seen_at=?, info_json=?, stats_json=? WHERE id=?`,
			status, now, now, string(info), string(stats), id)
		return
	}
	if len(errMsg) > 500 {
		errMsg = errMsg[:500]
	}
	s.DB.Exec(`UPDATE nodes SET status=?, last_error=?, last_polled_at=? WHERE id=?`, status, errMsg, now, id)
}

func (s *Store) recordScores(id int64, scores []byte) {
	s.DB.Exec(`UPDATE nodes SET scores_json=?, scores_at=? WHERE id=?`, string(scores), time.Now().Unix(), id)
}
