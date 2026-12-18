// Webux Vanguard — central management for a fleet of Webux servers.
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/brendan4linux/webux-vanguard/internal/api"
	"github.com/brendan4linux/webux-vanguard/internal/audit"
	"github.com/brendan4linux/webux-vanguard/internal/auth"
	"github.com/brendan4linux/webux-vanguard/internal/config"
	"github.com/brendan4linux/webux-vanguard/internal/db"
	"github.com/brendan4linux/webux-vanguard/internal/nodes"
	"github.com/brendan4linux/webux-vanguard/internal/secrets"
	"github.com/brendan4linux/webux-vanguard/internal/settings"
	"github.com/brendan4linux/webux-vanguard/internal/tlsutil"
)

var (
	version = "dev"
	commit  = "unknown"
)

const usage = `Usage:
  vanguard [-config PATH]                         run the server
  vanguard admin create   -username NAME [-role admin|operator]   local (non-PAM) account
  vanguard admin password -username NAME          set a new password
  vanguard admin reset-2fa -username NAME         force 2FA re-enrolment (local or PAM)
  vanguard admin local-2fa                        switch 2FA back to authenticator codes
                                                  (if Okta/Google sign-in is broken)

Linux users in the pam.group (default "webux") sign in with their own
password through PAM; they need no "admin create".
  vanguard -version
`

func main() {
	// Everything Vanguard writes (DB, keys, certs) is private to its user.
	syscall.Umask(0o077)
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(adminCmd(os.Args[2:]))
	}

	cfgPath := flag.String("config", "/etc/vanguard/config.yaml", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage); flag.PrintDefaults() }
	flag.Parse()
	if *showVersion {
		fmt.Printf("vanguard %s (%s)\n", version, commit)
		return
	}
	if err := serve(*cfgPath); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

type deps struct {
	cfg  *config.Config
	db   *sql.DB
	box  *secrets.Box
	auth *auth.Service
}

func open(cfgPath string) (*deps, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	box, err := secrets.LoadOrCreate(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	database, err := db.Open(cfg.DataDir + "/vanguard.db")
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(database); err != nil {
		return nil, err
	}
	svc := &auth.Service{
		DB: database, Box: box,
		IdleTimeout: cfg.Session.IdleTimeout, MaxLifetime: cfg.Session.MaxLifetime,
	}
	if cfg.PAM.Enabled {
		svc.PAM = &auth.PAMPolicy{
			System:      auth.HostSystem{Service: cfg.PAM.Service},
			Group:       cfg.PAM.Group,
			AdminGroup:  cfg.PAM.AdminGroup,
			DefaultRole: cfg.PAM.DefaultRole,
		}
	}
	return &deps{cfg: cfg, db: database, box: box, auth: svc}, nil
}

func serve(cfgPath string) error {
	d, err := open(cfgPath)
	if err != nil {
		return err
	}
	defer d.db.Close()

	if d.cfg.PAM.Enabled {
		slog.Info("PAM sign-in enabled", "backend", auth.Backend(), "service", d.cfg.PAM.Service,
			"group", d.cfg.PAM.Group, "admin_group", d.cfg.PAM.AdminGroup, "default_role", d.cfg.PAM.DefaultRole)
	} else if n, _ := d.auth.CountOperators(); n == 0 {
		slog.Warn("no operator accounts yet: create the first admin with `vanguard admin create -username <name>`")
	}
	auditLog := &audit.Log{DB: d.db}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := &nodes.Store{DB: d.db, Box: d.box}
	poller := &nodes.Poller{Store: store, Interval: d.cfg.PollInterval}
	go poller.Run(ctx)

	appSettings := &settings.Store{DB: d.db, Box: d.box}
	jobs := &nodes.JobRunner{
		Store:    store,
		Interval: appSettings.DiscoveryInterval,
		OnRun: func(j *nodes.DiscoveryJob, by string) {
			detail := fmt.Sprintf("%s: %d responding, %d Webux, %d not enrolled", j.LastStatus, j.LastResponding, j.LastWebux, j.New)
			if j.LastError != "" {
				detail = "error: " + j.LastError
			}
			auditLog.Record(by, "discovery.job.run", j.Name, detail, "local", j.LastStatus != "error")
		},
	}
	go jobs.Run(ctx)

	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				d.auth.PruneSessions()
			}
		}
	}()

	// Someone removed from the group (or whose Linux account is deleted)
	// loses their open Vanguard sessions within a minute, not at expiry.
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				for _, u := range d.auth.RevokeLostAccess() {
					auditLog.Record("system", "session.revoke", u, "no longer allowed by PAM group "+d.cfg.PAM.Group, "local", true)
				}
			}
		}
	}()

	dist, err := fs.Sub(webFS, "dist")
	if err != nil {
		return err
	}
	srv := &api.Server{
		Auth: d.auth, Audit: auditLog, Nodes: store, Poller: poller,
		Remote: &nodes.Remote{Store: store},
		Jobs:   jobs, Settings: appSettings, OIDC: &auth.OIDC{},
		WebFS: dist, Version: version,
	}

	tlsCfg, err := tlsutil.Load(tlsutil.Config{CertFile: d.cfg.TLSCertFile, KeyFile: d.cfg.TLSKeyFile, DataDir: d.cfg.DataDir})
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              d.cfg.ListenAddr,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		httpSrv.Shutdown(sctx)
	}()
	slog.Info("vanguard listening", "addr", "https://"+d.cfg.ListenAddr, "version", version)
	if err := httpSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ── admin subcommands (run on the Vanguard host, so shell access = trust) ──

func adminCmd(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	sub := args[0]
	fset := flag.NewFlagSet("admin "+sub, flag.ExitOnError)
	cfgPath := fset.String("config", "/etc/vanguard/config.yaml", "path to config file")
	username := fset.String("username", "", "operator username")
	role := fset.String("role", auth.RoleAdmin, "admin or operator (create only)")
	fset.Parse(args[1:])
	if *username == "" && sub != "local-2fa" {
		fmt.Fprintln(os.Stderr, "-username is required")
		return 2
	}
	if cfg, err := config.Load(*cfgPath); err == nil {
		if err := checkDataDirOwner(cfg.DataDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	d, err := open(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer d.db.Close()
	log := &audit.Log{DB: d.db}

	switch sub {
	case "create":
		pw, err := readNewPassword()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		op, err := d.auth.CreateOperator(*username, pw, *role)
		if err != nil {
			fmt.Fprintln(os.Stderr, "create failed:", err)
			return 1
		}
		log.Record("cli", "operator.create", op.Username, "role="+op.Role, "local", true)
		fmt.Printf("Created %s %q. They will be asked to set up 2FA at first sign-in.\n", op.Role, op.Username)
	case "password":
		op, err := d.auth.GetOperatorByName(*username)
		if err != nil {
			fmt.Fprintln(os.Stderr, "no such operator")
			return 1
		}
		pw, err := readNewPassword()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := d.auth.SetPassword(op.ID, op.Username, pw, ""); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		log.Record("cli", "operator.password", op.Username, "all sessions ended", "local", true)
		fmt.Println("Password updated; all sessions for this operator were ended.")
	case "reset-2fa":
		op, err := d.auth.GetOperatorByName(*username)
		if err != nil {
			fmt.Fprintln(os.Stderr, "no such operator")
			return 1
		}
		if err := d.auth.ResetTOTP(op.ID); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		log.Record("cli", "operator.reset_2fa", op.Username, "", "local", true)
		fmt.Println("2FA removed; the operator must enrol again at next sign-in.")
	case "local-2fa":
		st := &settings.Store{DB: d.db, Box: d.box}
		prev := st.MFA().Provider
		if err := st.ResetMFA(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		log.Record("cli", "settings.mfa", "", "provider "+prev+" → local (break-glass)", "local", true)
		fmt.Println("2FA is back to authenticator codes for everyone. Okta/Google settings were kept;")
		fmt.Println("operators who never set up an authenticator app will enrol at next sign-in.")
	default:
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	return 0
}

func readNewPassword() (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		// Non-interactive (scripts/tests): first line of stdin.
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no password on stdin")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprintf(os.Stderr, "New password (min %d chars): ", auth.MinPasswordLen)
	a, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat password: ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("passwords do not match")
	}
	return string(a), nil
}
