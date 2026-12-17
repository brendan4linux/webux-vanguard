// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"os/user"
	"strings"
	"time"
)

// System checks a password against this host's accounts and looks up the
// user's groups. HostSystem is the real one; tests swap in a fake.
type System interface {
	// Authenticate returns nil only if the host accepts the password and the
	// account is usable (not locked or expired).
	Authenticate(username, password string) error
	// Groups returns every group the user belongs to (primary and
	// supplementary). An error means the user does not exist or the
	// lookup failed.
	Groups(username string) ([]string, error)
}

// HostSystem authenticates through PAM when built with `-tags pam` (CGO +
// libpam, the same as Webux's PAM build), or else verifies /etc/shadow in
// pure Go like Webux's default build.
type HostSystem struct {
	// Service is the /etc/pam.d file to use.
	Service string
}

func (h HostSystem) Authenticate(username, password string) error {
	if password == "" || !validSystemUsername(username) {
		return errors.New("authentication failed")
	}
	return systemAuthenticate(h.Service, username, password)
}

// Groups asks `id -Gn` first, because it goes through NSS and so also sees
// SSSD/LDAP/AD groups, then falls back to Go's /etc/group reader.
func (h HostSystem) Groups(username string) ([]string, error) {
	if !validSystemUsername(username) {
		return nil, errors.New("invalid username")
	}
	if _, err := user.Lookup(username); err != nil {
		// Pure-Go lookup only reads /etc/passwd; let id(1) decide for
		// directory users.
		if out, idErr := runID("-u", username); idErr != nil || len(out) == 0 {
			return nil, errors.New("no such user")
		}
	}
	if out, err := runID("-Gn", username); err == nil {
		return strings.Fields(string(out)), nil
	}
	u, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	gids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(gids))
	for _, gid := range gids {
		if g, err := user.LookupGroupId(gid); err == nil {
			names = append(names, g.Name)
		}
	}
	return names, nil
}

func runID(flag, username string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "id", flag, "--", username).Output()
	return bytes.TrimSpace(out), err
}

// validSystemUsername rejects names that could be read as options or that
// no Linux account can have.
func validSystemUsername(u string) bool {
	if u == "" || len(u) > 64 || strings.HasPrefix(u, "-") {
		return false
	}
	for _, r := range u {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-', r == '@', r == '$':
		default:
			return false
		}
	}
	return true
}
