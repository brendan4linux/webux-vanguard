# webux-vanguard

Command and control for managing two or more [Webux](https://github.com/brendan4linux/webux) installs centrally.

Vanguard is a single Go binary with an embedded Svelte 5 UI, built on the same
stack and design system as Webux (chi, SQLite, IBM Plex, midnight-blue/emerald
tokens copied from `webux/web/src/app.css`), so it looks and feels native.

## Status: v0.2

What works today:

- **Sign in with the server's own Linux accounts (PAM)**, like Webux: anyone who can log in to
  the Vanguard host *and* is in the `webux` group (configurable) can sign in. Local break-glass
  accounts still work. Roles: `admin` and `operator`.
- **Mandatory TOTP 2FA**: every operator enrolls an authenticator app at first sign-in
  (QR code or setup key), and gets 10 single-use recovery codes.
- **Server inventory**: enroll Webux nodes by URL, pinned TLS certificate fingerprint and
  API token. Vanguard polls each node's `/api/system/info` and `/api/system/stats` and shows
  a fleet overview (status, CPU/memory/disk, tags, filter). Every 5 minutes (and on "poll now")
  it also reads each node's system health checks, security hardening score and performance
  tuning score (`/api/health`, `/api/hardening`, `/api/performance`) and shows them per server.
- **Connect**: admins can open any server's own Webux, already signed in, from the fleet
  overview. See *Connect (sign-in handoff)* below.
- **Control** (v0.3): admins can manage a server from a side panel on the fleet overview,
  without signing in to it: services, disks, users, ports, interfaces, firewall, service
  map, containers, databases, webservers, packages, files, cron, and a terminal window.
  See *Control panel* below.
- **Shared credentials**: store one Webux token (e.g. a fleet-wide SSO bypass token) once,
  use it for many servers, and rotate it in one place.
- **Bulk add**: scan IPv4 ranges (up to a /22) for Webux servers, or import a CSV/XLSX list,
  review each certificate, and enroll them all with a shared credential. Discovered servers
  are named after their own hostname (from the Webux certificate), falling back to reverse DNS.
- **Audit log** of every sign-in attempt and operator action.

Not yet: bulk actions (service restarts, package upgrades, health-check push), live
WebSocket streaming, WebAuthn. See *Roadmap*.

## Install

Packages are built for the same distros and architectures as Webux:

| | amd64 | arm64 | armv7 |
|---|---|---|---|
| Debian / Ubuntu / Raspberry Pi OS (`.deb`) | `vanguard_<ver>_amd64.deb` | `vanguard_<ver>_arm64.deb` | `vanguard_<ver>_armhf.deb` |
| RHEL / Rocky / Alma / Fedora (`.rpm`) | `vanguard-<ver>-1.x86_64.rpm` | `vanguard-<ver>-1.aarch64.rpm` | `vanguard-<ver>-1.armv7hl.rpm` |
| Arch / Manjaro / CachyOS (`.pkg.tar.zst`) | `vanguard-<ver>-1-x86_64.pkg.tar.zst` | `vanguard-<ver>-1-aarch64.pkg.tar.zst` | `vanguard-<ver>-1-armv7h.pkg.tar.zst` |
| Anything else (`.tar.gz`) | `vanguard-<ver>-linux-amd64.tar.gz` | `…-linux-arm64.tar.gz` | `…-linux-armv7.tar.gz` |

```sh
sudo apt install ./vanguard_0.2.0_amd64.deb            # or: dnf install / pacman -U
sudo usermod -aG webux alice                            # alice can now sign in with her Linux password + 2FA
# → https://<host>:9443
```

The package installs `/usr/local/bin/vanguard`, a hardened systemd unit (plus a SysV init script),
and `/etc/vanguard/config.yaml` (kept on upgrade). It creates a `vanguard` system user: the service
does not run as root, and `/var/lib/vanguard` (database, `secret.key`, TLS cert) is owner-only.
Run admin commands as that user; `vanguard admin` refuses to run as root against its data dir.
Removing the package keeps `/var/lib/vanguard`. It also installs `/etc/pam.d/vanguard` and creates
the `webux` group if it is missing.

With the `.tar.gz`: `sudo tar xzf vanguard-<ver>-linux-<arch>.tar.gz -C / && sudo sh /usr/local/share/vanguard/install.sh`.

### Building packages

```sh
./build-packages.sh 0.2.0          # UI + binaries + every package → build/packages/
./build-packages.sh 0.2.0 arm64    # one arch
```

Needs Go 1.25+, Node 20+, [fpm](https://fpm.readthedocs.io) (`gem install fpm`), `rpm` (for `.rpm`)
and `zstd` + `bsdtar`/`libarchive-tools` (for `.pkg.tar.zst`); missing tools skip that format.
Step by step: `make release` (binaries for amd64, arm64, armv7, 386 in `build/release/`), then
`make package` or `make package-arm64`. The binary is pure Go, so every arch builds from any host.

### Signing in with Linux accounts (PAM)

Like Webux, Vanguard checks passwords against the host itself, then adds what Webux lacks:

1. **PAM**: the password goes through `/etc/pam.d/vanguard` (auth + account stacks; falls back
   to `login` if that file is missing). The shipped file uses `pam_unix` and, if installed, `pam_sss`
   for SSSD/LDAP/AD users.
2. **Group**: the user must be in `pam.group` (default `webux`), primary or supplementary, looked up
   through NSS (`id -Gn`), so directory groups count too.
3. **2FA**: then the usual TOTP enrollment (first time) or code. PAM alone never grants access.

The first successful sign-in creates the operator (shown as **server** on the Operators page).
Removing someone from the group ends their open sessions within a minute and blocks new sign-ins;
disabling them on the Operators page blocks them regardless of PAM. Their password is changed
on the host (`passwd`), not in Vanguard. A local account with the same name takes precedence.

```yaml
pam:
  enabled: true
  service: vanguard      # /etc/pam.d/<service>
  group: webux           # required group
  admin_group: ""        # if set: its members are admins, the rest of `group` operators (re-synced each sign-in)
  default_role: admin    # role for new PAM users when admin_group is empty (Webux gives everyone full access)
```

Environment overrides: `VANGUARD_PAM_ENABLED`, `VANGUARD_PAM_SERVICE`, `VANGUARD_PAM_GROUP`,
`VANGUARD_PAM_ADMIN_GROUP`, `VANGUARD_PAM_DEFAULT_ROLE`.

The service still runs as the unprivileged `vanguard` user; the systemd unit grants it only
`CAP_DAC_READ_SEARCH` so `pam_unix` can read `/etc/shadow`. (Without systemd, the post-install
script adds `vanguard` to the `shadow` group where that group exists.)

**PAM vs static builds**, as in Webux: `make build-pam` / `make release-pam-<arch>` link libpam
(CGO; needs `libpam0g-dev` or `pam-devel`, plus a cross compiler and that arch's libpam for ARM,
see the Makefile) and are what the packages use when present. The PAM binaries need glibc 2.34+
(Ubuntu 22.04+, Debian 12+, RHEL 9+). The plain `make build` / `make release` binary is pure Go and checks
`/etc/shadow` directly (yescrypt, SHA-512/256, MD5, bcrypt) with the same group and 2FA rules, but
only covers local accounts: no SSSD/LDAP or custom PAM modules.

### Run from source

```sh
make build-pam                               # needs Go 1.25+, Node 20+, libpam0g-dev (or `make build`)
sudo mkdir -p /etc/vanguard && sudo cp config.example.yaml /etc/vanguard/config.yaml
sudo cp scripts/vanguard.pam /etc/pam.d/vanguard && sudo groupadd -f webux && sudo usermod -aG webux alice
sudo ./build/vanguard                                   # https://<host>:9443
```

Sign in, scan the QR code, save your recovery codes, then go to **Servers → Add server**:

1. Enter the node's Webux URL (e.g. `https://10.0.0.5:8989`) and click **Fetch certificate**.
2. Compare the fingerprint with the one on the node:
   `openssl x509 -in /var/lib/webux/webux.crt -noout -fingerprint -sha256`
3. Paste the node's Webux API token (today: its `bypass_token`, see below).

### Adding many servers

1. **Credentials → Add credential**: paste the token your servers share (sent as `X-Webux-Token`;
   works for Webux's bypass token and `wxt_…` service tokens).
2. **Bulk Add → Network discovery**: enter ranges like `10.0.0.0/24, 10.0.1.10-10.0.1.40`. Discovery only
   does a TLS handshake and loads the login page; no token is sent.
   Or **Import CSV / Excel**: a header row with an `address` (or url / ip / host) column, plus optional
   `name`, `port` (default 8989), `tags`, `notes`, `fingerprint`. If `fingerprint` is given, it must match.
3. Tick the servers, choose the credential, confirm you trust the listed certificates, and enroll.

A shared token is only as safe as the least-trusted server holding it: anything presenting a
certificate you accept during bulk enrollment receives it. Prefer importing fingerprints from your
config management, and rotate the credential if any server is compromised.

### Admin CLI (run on the Vanguard host, as the user that owns the data dir: `sudo -u vanguard …` for packages)

```
vanguard admin create    -username NAME [-role admin|operator]
vanguard admin password  -username NAME     # reset a password, ends their sessions
vanguard admin reset-2fa -username NAME     # lost authenticator: re-enroll at next sign-in
```

### Development

```sh
make dev                    # backend on https://localhost:9443 with ./data
cd web && npm run dev       # Vite on :5173, proxies /api to the backend
make test                   # go test ./... + svelte-check
```


## Connect (sign-in handoff)

**Connect ↗** on a server card opens that server's Webux in a new tab, signed in. It needs
Webux with sign-in handoff (`POST /api/auth/handoff`), and the server's credential in
Vanguard must be its **SSO bypass token**: Webux only issues sign-in links to bypass-token
callers.

1. Vanguard (admin operators only) asks the node, with the bypass token, for a one-time
   link for **your Vanguard username**.
2. Your browser opens `https://node:8989/auth/handoff?code=…`. The code works once, for
   60 seconds, and is held only in Webux's memory as a hash.
3. Webux sets its normal 24-hour session cookie and opens the dashboard.

Who you are on the node: Webux sees your Vanguard username (e.g. `alice`), not `sso`, so
its audit log and header show you. Webux's terminal runs as the Linux user of that name if
it exists on the node; if not, it falls back to Webux's own process user (root on a
packaged install), exactly as it does for the bypass token today. If the node sets
`allowed_users`, your name must be in it. Both Vanguard and Webux audit every handoff.
Your browser must trust (or have accepted) the node's certificate.

Connect can also land on a given page (`POST /api/nodes/{id}/connect {"next":"#/files?path=/etc"}`);
the Control panel uses this for the sections that continue in the node's own Webux.

## Control panel

**Control** on a server card (admins only) opens a side panel that uses that server's
Webux pages from inside Vanguard. Your browser only ever talks to Vanguard; Vanguard calls
the node over its pinned TLS connection with the node's credential, **acting as you**.

| Section | In the panel | Continues in the node's Webux (new tab, signed in) |
|---|---|---|
| Services | search, start/stop, restart, enable/disable, view logs | full journal (Logs page ↗) |
| Disks | disks, volume groups, mounts | browse usage, extend volumes |
| Users | users & groups, create, lock/unlock, delete | |
| Logs | | whole section |
| Ports & Sockets | all/TCP/UDP, search | migration template |
| Interfaces | interfaces with live bandwidth, bring up/down, routes | |
| Firewall | rules, add/delete rule, enable/disable | |
| Service Map | services, connections | topology |
| Containers | containers and images, start/stop/restart, logs, run | |
| Databases | detected instances, MySQL/MariaDB security checks | connect and query |
| Webservers, Packages, Cron | same as Webux | |
| Files | top-level listing | opening any folder |
| Ansible, Puppet, Migration | | whole section |
| Terminal | floating window: minimize, maximize, hide, restore; keeps running while you browse Vanguard | |

How it works:

- Calls go to `/api/nodes/{id}/remote/<webux api path>`. Vanguard forwards only an
  allow-list of Webux API calls (`internal/nodes/remote.go`): nothing in Webux's settings,
  auth, AI, file editing, database queries, process kills, or Ansible/Puppet runs.
- Vanguard sends the node's token plus `X-Webux-Act-As: <your username>`. A Webux with
  this support treats the call as you: its audit log shows `user=<you> via=bypass
  actor=vanguard:<you>`, and the terminal starts as your Linux user (falling back to
  Webux's own user if no such account exists, as with Connect). Each operator gets their
  own Webux session cookie per node.
- The terminal is a WebSocket (`/api/nodes/{id}/terminal`, same-origin only) bridged to the
  node's `/ws/terminal`. Vanguard refuses to open it on a Webux that doesn't confirm
  `X-Webux-Acting-As`, so an older Webux can't silently hand you its own (root) shell. It
  closes when your Vanguard session ends.
- Every change made from the panel (any non-GET call) and every terminal opened is in
  Vanguard's audit log as `node.remote` / `node.terminal`.
- Needs Webux with `X-Webux-Act-As` (webux PR "act as operator") for correct attribution
  and the terminal; reads and actions work against older Webux, attributed to `sso`.

## Saved discovery jobs

On **Bulk Add → Network discovery**, *Save as job* stores an address range and ports as a named job. Jobs rerun every
6 hours by default (Settings → Network discovery: 15 minutes to 7 days, or never). Each run is anonymous like a manual
scan (TLS handshake + login page only, no token sent) and nothing is enrolled automatically: the jobs table shows how
many Webux servers each run found and how many are not enrolled yet, and *Review* loads them into the usual enroll
table. Runs, pauses and edits are in the audit log.

## Two-factor providers (Okta / Google)

Settings → Two-factor authentication chooses how operators finish signing in after the password / PAM check:

- **Authenticator app** (default): Vanguard's own TOTP + recovery codes.
- **Okta** or **Google**: OpenID Connect authorization code flow with PKCE and nonce. Register a web app at the
  provider with the redirect URI shown on the page (`https://<vanguard>/api/auth/oidc/callback`), then paste the client
  ID and secret (stored encrypted with `secret.key`). Okta is sent `prompt=login` so its MFA policy applies each time.
  For Google you can require a Workspace domain (`hd`).

Each operator is linked to an IdP email on the Operators page, or gets `username@<default domain>`. The ID token's
verified email must match. Operators with no linked email keep using authenticator codes, so switching providers never
locks anyone out; operators who are linked can't fall back to TOTP. The IdP callback only parks the result; the browser
that holds the password-stage session cookie must then claim it, so a code from another browser can't upgrade a session.
If the provider breaks, run `vanguard admin local-2fa` on the host to go back to authenticator codes.

## Security design

| Area | Choice |
|---|---|
| Host accounts | PAM auth + account stacks (locked/expired accounts refused), then group membership, then 2FA; group re-checked every minute for open sessions |
| Local passwords | argon2id (m=64 MiB, t=3, p=2), min 12 chars; constant-time check, dummy hash for unknown users |
| Brute force | 10 login attempts / IP / 15 min; account locked 15 min after 5 bad passwords; one generic error message |
| 2FA | RFC 6238 TOTP (SHA-1, 6 digits, 30 s, ±1 step), replay-protected (each step accepted once); 5 wrong codes end the pending sign-in |
| Recovery | 10 single-use codes, stored as SHA-256; regenerating needs a current TOTP code |
| Sessions | random 256-bit opaque token in `__Host-vanguard_session` (HttpOnly, Secure, SameSite=Strict); only its hash is stored; new token issued after 2FA; 30 min idle / 12 h absolute |
| CSRF | every non-GET request needs `X-Requested-With: vanguard` and a same-origin `Origin` |
| Headers | strict CSP, HSTS, `frame-ancestors 'none'`, nosniff, no-referrer |
| Secrets at rest | TOTP seeds and node tokens sealed with AES-256-GCM; key in `data_dir/secret.key` (0600), separate from the DB |
| Node TLS | certificate pinned by SHA-256 fingerprint at enrollment; a mismatch marks the node `error` and sends nothing |
| Audit | every sign-in step, enrollment, node and operator change, with operator, IP and outcome |

## How Vanguard talks to Webux today, and its limits

Vanguard authenticates to each node with Webux's `X-Webux-Token` bypass token. That
token is root-equivalent on the node, which is why it is encrypted at rest and only admins
can enroll nodes. Vanguard keeps the `webux_session` cookie Webux returns, so polling reuses
one Webux session instead of creating a new session row per request.

Planned Webux-side changes (separate PR to `webux`): a scoped, hashed Vanguard API token
that Webux audits as `vanguard:<operator>`, and a `GET /api/version` endpoint.

## Roadmap

1. Webux: scoped Vanguard token + version endpoint.
2. Bulk actions across selected/tagged nodes (restart service, apt/dnf upgrade, run Puppet/Ansible, push health checks), each needing a fresh 2FA code.
3. Live fleet view via each node's `/ws` event hub.
4. WebAuthn / passkeys as a second factor.

## License

AGPL-3.0, same as Webux.
