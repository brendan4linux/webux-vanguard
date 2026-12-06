// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Credential is a shared Webux token used by many nodes. The token itself is
// never returned by the API.
type Credential struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Notes     string `json:"notes"`
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
	RotatedAt int64  `json:"rotated_at"`
	NodeCount int    `json:"node_count"`
}

// CredentialInput creates or edits a credential; empty Token on edit = keep.
type CredentialInput struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	Notes string `json:"notes"`
}

var ErrCredentialInUse = errors.New("credential is still used by one or more servers")

func credentialAAD(id int64) string { return fmt.Sprintf("credential:%d:token", id) }

func (in *CredentialInput) normalise(requireToken bool) error {
	in.Name = strings.TrimSpace(in.Name)
	if !nameRe.MatchString(in.Name) {
		return errors.New("name must be 1-63 characters: letters, digits, '.', '_' or '-'")
	}
	in.Token = strings.TrimSpace(in.Token)
	if requireToken && in.Token == "" {
		return errors.New("a token is required")
	}
	if len(in.Token) > 512 {
		return errors.New("token is too long")
	}
	if len(in.Notes) > 2000 {
		return errors.New("notes are too long")
	}
	return nil
}

const credCols = `c.id, c.name, c.notes, c.created_at, c.created_by, c.rotated_at,
	(SELECT COUNT(*) FROM nodes n WHERE n.credential_id = c.id)`

func scanCredential(row interface{ Scan(...any) error }) (*Credential, error) {
	var c Credential
	err := row.Scan(&c.ID, &c.Name, &c.Notes, &c.CreatedAt, &c.CreatedBy, &c.RotatedAt, &c.NodeCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

func (s *Store) ListCredentials() ([]Credential, error) {
	rows, err := s.DB.Query(`SELECT ` + credCols + ` FROM credentials c ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Credential{}
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Store) GetCredential(id int64) (*Credential, error) {
	return scanCredential(s.DB.QueryRow(`SELECT `+credCols+` FROM credentials c WHERE c.id=?`, id))
}

func (s *Store) CreateCredential(in CredentialInput, by string) (*Credential, error) {
	if err := in.normalise(true); err != nil {
		return nil, err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO credentials (name, token_enc, notes, created_at, created_by) VALUES (?, x'', ?, ?, ?)`,
		in.Name, in.Notes, time.Now().Unix(), by)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, errors.New("a credential with that name already exists")
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	sealed, err := s.Box.Seal([]byte(in.Token), credentialAAD(id))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE credentials SET token_enc=? WHERE id=?`, sealed, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetCredential(id)
}

// UpdateCredential renames and/or rotates. Rotation takes effect for every
// node using it on their next poll (the poller rebuilds clients on change).
func (s *Store) UpdateCredential(id int64, in CredentialInput) (*Credential, bool, error) {
	if err := in.normalise(false); err != nil {
		return nil, false, err
	}
	if _, err := s.GetCredential(id); err != nil {
		return nil, false, err
	}
	q, args := `UPDATE credentials SET name=?, notes=?`, []any{in.Name, in.Notes}
	rotated := in.Token != ""
	if rotated {
		sealed, err := s.Box.Seal([]byte(in.Token), credentialAAD(id))
		if err != nil {
			return nil, false, err
		}
		q += `, token_enc=?, rotated_at=?`
		args = append(args, sealed, time.Now().Unix())
	}
	q += ` WHERE id=?`
	args = append(args, id)
	if _, err := s.DB.Exec(q, args...); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, false, errors.New("a credential with that name already exists")
		}
		return nil, false, err
	}
	c, err := s.GetCredential(id)
	return c, rotated, err
}

func (s *Store) DeleteCredential(id int64) error {
	c, err := s.GetCredential(id)
	if err != nil {
		return err
	}
	if c.NodeCount > 0 {
		return ErrCredentialInUse
	}
	_, err = s.DB.Exec(`DELETE FROM credentials WHERE id=?`, id)
	return err
}

func (s *Store) credentialToken(id int64) (string, error) {
	var sealed []byte
	if err := s.DB.QueryRow(`SELECT token_enc FROM credentials WHERE id=?`, id).Scan(&sealed); err != nil {
		return "", err
	}
	plain, err := s.Box.Open(sealed, credentialAAD(id))
	return string(plain), err
}
