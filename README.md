# webux-vanguard

Command and control for managing two or more [Webux](https://github.com/brendan4linux/webux) installs centrally.

Vanguard is a single Go binary with an embedded Svelte 5 UI, built on the same
stack and design system as Webux (chi, SQLite, IBM Plex, midnight-blue/emerald
tokens copied from `webux/web/src/app.css`), so it looks and feels native.

## Status: v0.1 scaffold

What works today:

- **Operator accounts** separate from Unix/Webux users, with `admin` and `operator` roles.
- **Mandatory TOTP 2FA**: every operator enrols an authenticator app at first sign-in
  (QR code or setup key), and gets 10 single-use recovery codes.
- **Server inventory**: enrol Webux nodes by URL, pinned TLS certificate fingerprint and
  API token. Vanguard polls each node's `/api/system/info` and `/api/system/stats` and shows
  a fleet overview (status, CPU/memory/disk, tags, filter).
- **Shared credentials**: store one Webux token (e.g. a fleet-wide SSO bypass token) once,
  use it for many servers, and rotate it in one place.
- **Bulk add**: scan IPv4 ranges (up to a /22) for Webux servers, or import a CSV/XLSX list,
  review each certificate, and enrol them all with a shared credential.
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
sudo -u vanguard vanguard admin create -username alice  # first admin; prompts for a password
# → https://<host>:9443
```

The package installs `/usr/local/bin/vanguard`, a hardened systemd unit (plus a SysV init script),
and `/etc/vanguard/config.yaml` (kept on upgrade). It creates a `vanguard` system user: the service
does not run as root, and `/var/lib/vanguard` (database, `secret.key`, TLS cert) is owner-only.
Run admin commands as that user; `vanguard admin` refuses to run as root against its data dir.
Removing the package keeps `/var/lib/vanguard`.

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

### Run from source

```sh
make build                                   # needs Go 1.25+ and Node 20+
sudo mkdir -p /etc/vanguard && sudo cp config.example.yaml /etc/vanguard/config.yaml
sudo ./build/vanguard admin create -username alice      # first admin; prompts for a password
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
3. Tick the servers, choose the credential, confirm you trust the listed certificates, and enrol.

A shared token is only as safe as the least-trusted server holding it: anything presenting a
certificate you accept during bulk enrolment receives it. Prefer importing fingerprints from your
config management, and rotate the credential if any server is compromised.

### Admin CLI (run on the Vanguard host, as the user that owns the data dir: `sudo -u vanguard …` for packages)

```
vanguard admin create    -username NAME [-role admin|operator]
vanguard admin password  -username NAME     # reset a password, ends their sessions
vanguard admin reset-2fa -username NAME     # lost authenticator: re-enrol at next sign-in
```

### Development

```sh
make dev                    # backend on https://localhost:9443 with ./data
cd web && npm run dev       # Vite on :5173, proxies /api to the backend
make test                   # go test ./... + svelte-check
```

## Security design

| Area | Choice |
|---|---|
| Passwords | argon2id (m=64 MiB, t=3, p=2), min 12 chars; constant-time check, dummy hash for unknown users |
| Brute force | 10 login attempts / IP / 15 min; account locked 15 min after 5 bad passwords; one generic error message |
| 2FA | RFC 6238 TOTP (SHA-1, 6 digits, 30 s, ±1 step), replay-protected (each step accepted once); 5 wrong codes end the pending sign-in |
| Recovery | 10 single-use codes, stored as SHA-256; regenerating needs a current TOTP code |
| Sessions | random 256-bit opaque token in `__Host-vanguard_session` (HttpOnly, Secure, SameSite=Strict); only its hash is stored; new token issued after 2FA; 30 min idle / 12 h absolute |
| CSRF | every non-GET request needs `X-Requested-With: vanguard` and a same-origin `Origin` |
| Headers | strict CSP, HSTS, `frame-ancestors 'none'`, nosniff, no-referrer |
| Secrets at rest | TOTP seeds and node tokens sealed with AES-256-GCM; key in `data_dir/secret.key` (0600), separate from the DB |
| Node TLS | certificate pinned by SHA-256 fingerprint at enrolment; a mismatch marks the node `error` and sends nothing |
| Audit | every sign-in step, enrolment, node and operator change, with operator, IP and outcome |

## How Vanguard talks to Webux today, and its limits

Vanguard authenticates to each node with Webux's `X-Webux-Token` bypass token. That
token is root-equivalent on the node, which is why it is encrypted at rest and only admins
can enrol nodes. Vanguard keeps the `webux_session` cookie Webux returns, so polling reuses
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
