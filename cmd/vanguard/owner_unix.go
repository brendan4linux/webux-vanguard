//go:build unix

package main

import (
	"fmt"
	"os"
	"os/user"
	"syscall"
)

// checkDataDirOwner stops `sudo vanguard admin …` from creating root-owned
// database files that the packaged service (running as the vanguard user)
// could then not open.
func checkDataDirOwner(dataDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		return nil // not created yet; nothing to protect
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	name := fmt.Sprint(st.Uid)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	return fmt.Errorf("%s belongs to user %q; run this as that user, e.g.: sudo -u %s vanguard admin …", dataDir, name, name)
}
