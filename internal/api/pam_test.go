// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"errors"
	"testing"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/auth"
)

// fakeHost stands in for PAM + NSS.
type fakeHost struct {
	passwords map[string]string
	groups    map[string][]string
}

func (f *fakeHost) Authenticate(u, p string) error {
	if pw, ok := f.passwords[u]; ok && pw == p {
		return nil
	}
	return errors.New("authentication failed")
}

func (f *fakeHost) Groups(u string) ([]string, error) {
	if _, ok := f.passwords[u]; !ok {
		return nil, errors.New("no such user")
	}
	return f.groups[u], nil
}

func TestPAMLoginRequiresGroupThen2FA(t *testing.T) {
	h := newHarness(t)
	host := &fakeHost{
		passwords: map[string]string{"alice": "alice-pw", "bob": "bob-pw", "carol": "carol-pw"},
		groups:    map[string][]string{"alice": {"alice", "webux"}, "bob": {"bob", "sudo"}, "carol": {"carol", "fleetops", "fleetadmins"}},
	}
	h.auth.PAM = &auth.PAMPolicy{System: host, Group: "webux", DefaultRole: auth.RoleAdmin}

	if code, b := h.call("GET", "/api/auth/state", nil); code != 200 || b["setup_required"] != false || b["pam"] != true {
		t.Fatalf("state with PAM and no operators: %d %v", code, b)
	}

	// Right password but not in the group: refused, nothing provisioned.
	if code, b := h.call("POST", "/api/auth/login", map[string]string{"username": "bob", "password": "bob-pw"}); code != 401 || b["error"] != "invalid username or password" {
		t.Fatalf("bob (not in webux): %d %v", code, b)
	}
	if _, err := h.auth.GetOperatorByName("bob"); err == nil {
		t.Fatal("bob was provisioned despite failing the group check")
	}
	// In the group, wrong password.
	if code, _ := h.call("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "nope"}); code != 401 {
		t.Fatalf("alice bad password: %d", code)
	}

	// In the group, right password: provisioned, but still has to enrol 2FA.
	code, b := h.call("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "alice-pw"})
	if code != 200 || b["needs_enrolment"] != true {
		t.Fatalf("alice login: %d %v", code, b)
	}
	if code, _ := h.call("GET", "/api/nodes", nil); code != 401 {
		t.Fatalf("PAM password alone reached /api/nodes: %d", code)
	}
	h.call("POST", "/api/auth/logout", nil)
	secret, _ := h.enrol(h.cli, "alice", "alice-pw")
	code, b = h.call("GET", "/api/me", nil)
	op := b["operator"].(map[string]any)
	if code != 200 || op["source"] != "pam" || op["role"] != "admin" {
		t.Fatalf("alice /api/me: %d %v", code, b)
	}

	// Password is the server's, not Vanguard's.
	if code, _ := h.call("POST", "/api/me/password", map[string]string{"current": "alice-pw", "new": "a-brand-new-password"}); code != 409 {
		t.Fatalf("PAM user changed password in Vanguard: %d", code)
	}

	// Second sign-in uses TOTP.
	h.call("POST", "/api/auth/logout", nil)
	h.call("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "alice-pw"})
	h.clock = h.clock.Add(30 * time.Second)
	if code, b := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": auth.GenerateTOTP(secret, h.clock)}); code != 200 {
		t.Fatalf("alice TOTP: %d %v", code, b)
	}

	// Leaving the group ends open sessions and blocks the next sign-in.
	host.groups["alice"] = []string{"alice"}
	if got := h.auth.RevokeLostAccess(); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("RevokeLostAccess = %v", got)
	}
	if code, _ := h.call("GET", "/api/me", nil); code != 401 {
		t.Fatalf("session survived leaving the group: %d", code)
	}
	if code, _ := h.call("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "alice-pw"}); code != 401 {
		t.Fatalf("alice signed in after leaving the group: %d", code)
	}

	// Configurable group + admin_group role mapping.
	h.auth.PAM = &auth.PAMPolicy{System: host, Group: "fleetops", AdminGroup: "fleetadmins", DefaultRole: auth.RoleOperator}
	c := h.newClient()
	if code, b := h.do(c, "POST", "/api/auth/login", map[string]string{"username": "carol", "password": "carol-pw"}, true); code != 200 {
		t.Fatalf("carol in custom group: %d %v", code, b)
	}
	if o, _ := h.auth.GetOperatorByName("carol"); o == nil || o.Role != auth.RoleAdmin {
		t.Fatalf("carol should be admin via admin_group: %+v", o)
	}
	host.groups["carol"] = []string{"carol", "fleetops"}
	h.do(c, "POST", "/api/auth/login", map[string]string{"username": "carol", "password": "carol-pw"}, true)
	if o, _ := h.auth.GetOperatorByName("carol"); o.Role != auth.RoleOperator {
		t.Fatalf("carol should be demoted after leaving admin_group: %+v", o)
	}

	// A local account with the same name wins over PAM.
	if _, err := h.auth.CreateOperator("bob", "local-bob-password", auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.do(h.newClient(), "POST", "/api/auth/login", map[string]string{"username": "bob", "password": "local-bob-password"}, true); code != 200 {
		t.Fatalf("local bob: %d", code)
	}

	// Turning PAM off locks PAM operators out.
	h.auth.PAM = nil
	if code, _ := h.do(h.newClient(), "POST", "/api/auth/login", map[string]string{"username": "carol", "password": "carol-pw"}, true); code != 401 {
		t.Fatalf("carol signed in with PAM disabled: %d", code)
	}
	if code, b := h.call("GET", "/api/auth/state", nil); b["pam"] != false || code != 200 {
		t.Fatalf("state with PAM off: %v", b)
	}
}
