# Server deployment

This document is the operator guide for running `cmdb-server` in production. It
covers a single-node Linux deployment. The server is not a clustered or
high-availability product: one `cmdb-server` process owns one database through
one `cmdb-rpc` child.

For a single linear install walkthrough, start with
[`installation.md`](installation.md). This document is the detailed reference for
the server-specific parts.

> **Status:** v0.8.4 ships server-only DEB/RPM/TGZ packages and a server-only
> container image, with hardened startup, `/healthz` and `/readyz`, graceful
> shutdown, admin-only encrypted online backup/restore endpoints, and bundled
> downloadable Linux/Windows agent archives.
> It does not yet ship a separate flags/config file or scheduled backups. The
> samples below cover the packaged unit, container, and remaining operational
> gaps. Validate them on your target distribution before go-live.

## What is installed

A normal Linux package built with the defaults installs:

```text
/usr/bin/cmdb                 desktop client
/usr/bin/cmdb-server          Go HTTP/auth server
/usr/bin/cmdb-rpc             C stdio bridge used by the server
/usr/share/cmdb-lite/web/     index.html, app.js, style.css
/usr/share/cmdb-lite/agent/   downloadable Linux/Windows agent archives
```

All must come from the same release. The server auto-detects `cmdb-rpc` next to
its executable, the web assets under `../share/cmdb-lite/web`, and the agent
archives under `../share/cmdb-lite/agent`. Override them with `--rpc`,
`--web-dir`, and `--agent-dir` only when necessary.

Flatpak and Windows packages contain only the desktop client. A Windows desktop
client can connect to a Linux server with `CMDB_SERVER_URL`; Windows server
support is not implemented.

## Container deployment

A server-only production image is published as
`ghcr.io/rogerbergling/cmdb-lite-server`. It includes `nmap`, health/readiness
endpoints, a read-only non-root runtime, and a Compose example with a secret
file and external TLS proxy. See
[`../packaging/docker/server/README.md`](../packaging/docker/server/README.md).

The same single-node rules apply: one replica, one local volume, no NFS/SMB,
use admin **Backup**/**Restore** or stop before copying the database pair, and
terminate TLS outside the container.

## Install the server-only package

v0.7.0 added server-only Linux packages that omit the desktop client and
GTK/WebKit dependencies:

```bash
# Debian/Ubuntu
sudo apt install ./cmdb-lite-server_0.8.4_amd64.deb

# Fedora
sudo dnf install ./cmdb-lite-server-0.8.4-*.rpm
```

Check the installed server build with:

```bash
cmdb-server --version
```

The package installs the systemd unit at
`/usr/lib/systemd/system/cmdb-server.service`, the passphrase example at
`/usr/share/doc/cmdb-lite/server.env.example`, and creates the `cmdb` service
user plus `/var/lib/cmdb-lite` (mode `0700`). It does not create the passphrase
file, create the database, or start the service automatically. Follow the
first-start procedure below.

Do not install the desktop+server package and the server-only package on the
same host: they share `cmdb-server`, `cmdb-rpc`, web assets, and the systemd
unit.

## Roles and prerequisites

- A dedicated, unprivileged service account, for example `cmdb`.
- A root-owned environment file for the database passphrase, or an interactive
  start for the first validation.
- A private state directory such as `/var/lib/cmdb-lite`, owned by `cmdb:cmdb`
  and mode `0700`.
- HAProxy, nginx, or a VPN ingress that terminates TLS. `cmdb-server` has no TLS
  listener.
- Accurate system time, for example `chrony` or `systemd-timesyncd`. TOTP accepts
  only one 30-second step of clock skew.
- `nmap` on the server if network discovery will be used. Unprivileged
  `-sT`/`-sV` works; `-O` requires root and is normally unavailable to the
  service account.

Do not expose the HTTP listener directly to the internet.

## File permissions

The C core sets the database and sidecar to `0600` after opening, but the
process umask still matters for newly created WAL/SHM files and backups. Run the
service with `UMask=0077` and keep the parent directory `0700`.

```bash
sudo install -d -o cmdb -g cmdb -m 0700 /var/lib/cmdb-lite
sudo install -d -o root -g root -m 0700 /etc/cmdb-lite
sudo install -o root -g root -m 0600 /dev/null /etc/cmdb-lite/server.env
```

`/etc/cmdb-lite/server.env` contains the database passphrase:

```bash
CMDB_DB_PASSPHRASE='replace-with-a-long-random-phrase'
# First-visit theme: dark, light or system. A saved preference wins.
APP_THEME=dark

# Public CVE feed sync interval. Default 6h; 0 disables automatic sync and the
# manual Sync now action; enabled range 1h-168h. HTTPS GETs only; no inventory
# upload. See docs/vulnerabilities.md for the feed host allowlist.
CMDB_CVE_SYNC_INTERVAL=6h

# Passkeys. Update both values if your public HTTPS hostname differs. The RP ID
# is the hostname only, without a scheme or port. Comment both out to disable
# passkeys.
CMDB_WEBAUTHN_RP_ID=cmdb.bergling.net
CMDB_WEBAUTHN_ORIGIN=https://cmdb.bergling.net
```

The packaged service passes `CMDB_CVE_SYNC_INTERVAL`, `CMDB_WEBAUTHN_RP_ID`,
and `CMDB_WEBAUTHN_ORIGIN` through to `cmdb-server`. Set
`CMDB_CVE_SYNC_INTERVAL=0` when outbound feed egress is not allowed. Passkeys
are disabled while the WebAuthn values are empty.

Keep the file root-owned and mode `0600`; systemd reads it as root and passes
the variable to the service. Never put the passphrase in a shell profile,
command line, repository, or CI variable.
The server unsets `CMDB_DB_PASSPHRASE` after reading it. A systemd credential or
root-only key file is a future improvement.

## systemd sample

This unit is hardened for a server that does not need `nmap -O` or elevated
capabilities. If you need active OS detection, do not run the whole service as
root; use a separate privileged scanner workflow instead.

```ini
[Unit]
Description=cmdb-lite authenticated CMDB server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cmdb
Group=cmdb
WorkingDirectory=/var/lib/cmdb-lite
StateDirectory=cmdb-lite
StateDirectoryMode=0700
UMask=0077
EnvironmentFile=/etc/cmdb-lite/server.env
Environment=CMDB_CVE_SYNC_INTERVAL=6h
ExecStart=/usr/bin/cmdb-server \
  --db /var/lib/cmdb-lite/inventory.cmdb \
  --listen 127.0.0.1:8080 \
  --proxy 127.0.0.1/32 \
  --session-idle 30m \
  --session-absolute 12h \
  --cve-sync-interval "${CMDB_CVE_SYNC_INTERVAL}"
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/cmdb-lite
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
LimitNOFILE=8192
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

`StateDirectory` creates `/var/lib/cmdb-lite` with the configured ownership and
mode. Adjust the path and proxy CIDR for your host. If HAProxy runs on a
different host, replace `127.0.0.1/32` with the proxy address or network and
update `ReadWritePaths` if you change the database path. Validate the unit with
`systemd-analyze verify` on the target host.

There is no `ExecReload`; restarting the service logs every user out because
sessions are memory-only. The C core checkpoints the WAL when the child exits.

## Application agent reporting

`cmdb-server` accepts endpoint-agent reports on two dedicated paths:

```text
POST /api/v1/agent/enroll   one-time enrollment token in the JSON body
POST /api/v1/agent/report   Authorization: Bearer <per-host token>
```

These are the only machine-facing endpoints. They do not use user sessions,
cookies, or CSRF tokens, and they are not part of the generic RPC allowlist.
Agents should reach the server through the same TLS proxy as users:

- publish only the HTTPS proxy to agent networks;
- keep the plain HTTP listener on loopback/private;
- set `X-Forwarded-Proto` and append `X-Forwarded-For` at the proxy;
- add the proxy CIDR to `--proxy` so enrollment rate limits and
  `last_seen_ip` use the real client address;
- allow request bodies up to 32 MiB for `/api/v1/agent/report` (the server
  rejects larger reports); enrollment requests are limited to 64 KiB.

Retention is controlled at server start:

| Flag | Default | Purpose |
|---|---|---|
| `--agent-interval` | `24h` | Interval advertised to newly enrolled agents (15m–168h). |
| `--agent-retention-days` | `365` | Delete report/event history older than this. |
| `--agent-reports-per-host` | `90` | Keep at most this many reports per host. |
| `--cve-sync-interval` | `6h` | Public CVE feed sync interval (`0` disables; 1h–168h). |
| `--backup-dir` | `<db dir>/backups` | Directory for pre-restore safety backup pairs created by admin Restore (mode `0700`, newest five retained). |
| `--agent-dir` | `<prefix>/share/cmdb-lite/agent` | Directory containing downloadable agent archives (Docker: `/opt/cmdb/agent`); also accepts `CMDB_AGENT_DIR`. |

The server applies both retention bounds on every report. Current application
rows and the `agents` record remain after a token is revoked. Administrators
can delete the host record from **Applications**, which removes its current
software and report/event history but leaves linked CIs and audit entries
intact. Revoke first, then delete when decommissioning a host.

Create enrollment tokens in the **Applications** tab as an administrator. The
plaintext token is shown once. The server stores only its hash, along with the
per-host token hash. Revoke a host token from the same view; the agent receives
HTTP 401 on its next report.

### RPC bridge recovery

`cmdb-server` supervises one `cmdb-rpc` child. If the child exits unexpectedly,
the next RPC call detects the dead pipe, starts a replacement child, reopens the
configured database path with the server passphrase, and retries the request
that was not delivered to the old child. Idempotent auth-state saves
(`auth.state.set`) are also retried after a delivery failure. Other requests
that were already delivered return their original error so callers (including
agents) can retry; they are not blindly replayed. Login and API traffic recover
on the next attempt without restarting the server. If reconnecting or reopening
fails, the server logs the error and keeps returning failures; restart the
service and inspect the database/log. The Go server retains the database
passphrase in memory to reopen the bridge.

### In-app agent downloads

The server package and container image bundle
`cmdb-lite-agent-linux-amd64.tar.gz` (binary, systemd unit, example config, and
`install.sh`) and `cmdb-lite-agent-windows-amd64.zip` (binary). Administrators
see a **Download cmdb-agent** card in **Applications** with each file's size and
SHA-256 checksum:

```text
GET /api/v1/agent/downloads
GET /api/v1/agent/download/linux-amd64
GET /api/v1/agent/download/windows-amd64
```

Both endpoints require a ready administrator session; metadata lists only the
bundled files and download responses set `Content-Disposition: attachment`. The
server scans `${agent-dir}` at startup and hides the card when no archives are
present. Archive files are static and built from the same version/commit as the
server; replacing them requires restarting the server. Use `--agent-dir` or
`CMDB_AGENT_DIR` for a custom directory, and ensure it is readable by the
unprivileged `cmdb`/container user but not writable by untrusted users.

Configure HAProxy or any intervening proxy not to log the `Authorization`
request header or request bodies. Agent reports carry the per-host bearer token
in that header, while enrollment tokens are carried in the JSON request body.
The server itself does not log either value.

The first-run setup token and user MFA remain mandatory before any administrator
can create an agent token. An agent cannot enroll while the server has no
administrator.

## Vulnerability feed sync and reports

`cmdb-server` pulls public vulnerability feeds over HTTPS for the platforms it
finds among active linked agents and for complete CI product mappings. It does
not upload inventory or agent data; requests are `GET`s for the fixed public
feed URLs documented in [`vulnerabilities.md`](vulnerabilities.md). The
following outbound HTTPS hosts must be reachable when sync is enabled:

- `security-metadata.canonical.com` (Ubuntu OVAL)
- `ubuntu.com` (Ubuntu per-CVE vendor status)
- `www.debian.org` (Debian OVAL)
- `security-tracker.debian.org` (Kali / Debian Security Tracker JSON)
- `osv-vulnerabilities.storage.googleapis.com` (Red Hat, AlmaLinux, Rocky Linux,
  SUSE, and openSUSE OSV archives)
- `api.osv.dev` (OSV.dev CVE enrichment)
- `dl.fedoraproject.org` (Fedora repomd and updateinfo)
- `github.com` and its release asset redirect host
  `release-assets.githubusercontent.com` (NVD CVE JSON via fkie-cad releases)
- `raw.githubusercontent.com` (CVE List V5 and CISA-ADP records)
- `api.github.com` (GitHub Advisory Database lookups)
- `euvdservices.enisa.europa.eu` (ENISA EUVD mapping and lookups)
- `www.cisa.gov` (CISA KEV enrichment)
- `epss.cyentia.com` (FIRST EPSS enrichment)

The sync worker runs immediately when the server starts and then every
`--cve-sync-interval` (default `6h`). Set `--cve-sync-interval=0` to disable
automatic sync and the manual action. Incomplete or failed syncs record the
error in `cve_sources` and keep previously imported matches. Product mapping
uses a full `CVE-all.json.xz` baseline on first sync, mapping changes, recovery
from errors, or after six days, and `CVE-modified.json.xz` in between when the
mapping fingerprint is unchanged; see
[`vulnerabilities.md`](vulnerabilities.md#nvd-product-matching-and-sync-strategy).
The NVD pass also matches Windows agent OS builds and curated uninstall
registry applications (machine-wide HKLM and loaded per-user HKEY_USERS hives)
recognized Flatpak/Snap applications, common Docker container images against
the same CPE feed, and packages scanned inside containers against each
container's distro feed (including Alpine OSV). Language probes inside running
containers and imported CycloneDX/SPDX SBOM components are matched against the
public OSV language archives for PyPI, npm, RubyGems, Packagist, Go, crates.io,
Maven, and NuGet. After
feed matching, the server runs bounded per-CVE enrichment for active matches
from CVE List V5/CISA-ADP, OSV.dev, GitHub Advisory Database, and ENISA EUVD,
caching outcomes in `cve_enrichment` for seven days, then refreshes Ubuntu CVE
vendor statuses for active Ubuntu matches. Every sync pass finishes by
auto-reopening expired `accepted_risk` matches and capturing a
`cve_posture_history` snapshot; only CVE IDs and public lookups leave the
server; no inventory or CMDB data is sent. GitHub's unauthenticated API rate
limit can defer pending lookups to a later sync.

Large feed imports are normalized into bounded NDJSON chunks (at most 500
records or about 512 KiB each) that share one observation timestamp. Each
chunk is imported in its own savepoint; intermediate chunks update advisories,
enrichments, and matches without resolving stale rows. Only the final chunk
resolves active matches whose `last_seen_at` is older than the shared timestamp
(restricted to the changed CVEs for incremental NVD product syncs). Between
chunks, background `cve-sync` RPC calls yield the database bridge to waiting
interactive requests, so login, pages, and API calls remain responsive while a
large feed is importing. If a sync fails before the final chunk, stale-match
resolution does not run and previously imported matches remain active.

Authenticated users with the normal ready session can call the vulnerability
RPC methods (`cve.assessments_list`, `cve.sources_list`, `cve.matches_list`,
`cve.matches_summary`, `cve.match_groups`, `cve.advisory_get`,
`cve.match_set_status`, `cve.set_cve_status`, `cve.match_events`,
`cve.history_list`, `cve.history_capture`, `cve.import_vex`, and
`sbom.import`) through the server RPC allowlist. The vulnerability UI requests
`cve.matches_summary` for global/filtered counts and `cve.match_groups` or
paged/filtered `cve.matches_list` results (at most 500-1,000 matches per page)
instead of loading every match at once. Ubuntu vendor-status sync uses the
internal `cve.vendor_matches_list` RPC with lightweight match rows, and posture
history computes aggregates directly in SQLite. CVE reports are capped at 5,000
active matches and return a validation error beyond that limit. Administrators can trigger a
manual sync from the **Vulnerabilities** tab; the `cve.sync_now` and
`cve.sync_state` calls are handled by the server without exposing the internal
feed import/export methods (`cve.import_file`, `cve.export_file`,
`cve.expire_risks`, `cve.vendor_matches_list`) to browsers. Internal sync calls
run `cve.expire_risks`
and `cve.history_capture` directly through the RPC bridge.

Reports are downloaded from `GET /api/v1/cve/report?format=pdf|csv|json`. The
route requires a ready authenticated session, generates the report inside a
private temporary directory, streams it with a fixed attachment filename, and
removes the temporary files. Reports are plaintext; see
[`export.md`](export.md) and [`vulnerabilities.md`](vulnerabilities.md).

## HAProxy sample

The packaged unit binds `127.0.0.1:8080` for a same-host TLS proxy. If you need
direct access from a private LAN without a proxy, change `--listen` to the
server's private IP and add that network to your firewall; this sends passwords
and session cookies over plain HTTP. Prefer HAProxy/VPN with TLS even on a
private network.

The server needs the proxy to set `X-Forwarded-Proto` so the session cookie is
marked `Secure`, and to append the client address to `X-Forwarded-For` so rate
limiting sees the real client. Add the proxy address/CIDR to `--proxy`.

```haproxy
global
  log /dev/log local0
  maxconn 2048

defaults
  mode http
  option httplog
  option forwardfor
  timeout connect 5s
  timeout client 1m
  timeout server 5m

frontend cmdb_https
  bind :443 ssl crt /etc/haproxy/certs/cmdb.pem alpn h2,http/1.1
  http-request set-header X-Forwarded-Proto https
  # Add VPN/source restrictions here if the service is not VPN-only.
  default_backend cmdb_server

backend cmdb_server
  mode http
  http-reuse never
  server cmdb1 127.0.0.1:8080 check inter 5s fall 3 rise 2
```

Notes:

- `option forwardfor` appends the client address; the server uses the rightmost
  entry. Do not let untrusted clients reach the backend directly.
- `http-request set-header X-Forwarded-Proto https` is required for Secure
  cookies when TLS terminates at HAProxy.
- Keep the backend on loopback or a private interface. Firewall port 8080 from
  everything except the proxy.
- Add HSTS, TLS policy, and access controls at the proxy. The server does not set
  HSTS itself.
- Use `GET /healthz` for an HTTP liveness check and `GET /readyz` for
  readiness. Both are unauthenticated and return only `{"ok":true}`.
- Long imports and scans are serialized with all other API requests. Keep proxy
  server timeouts generous enough for legitimate large imports.

## First start and accounts

1. Create the encrypted database once as the service user. This prompts for the
   passphrase and refuses to overwrite an existing database:

   ```bash
   sudo -u cmdb /usr/bin/cmdb-server \
     --db /var/lib/cmdb-lite/inventory.cmdb \
     --create-db
   ```

2. Start the service while the database has no users.
3. Read the one-time setup token from the journal:

   ```bash
   sudo journalctl -u cmdb-server -n 20 --no-pager
   ```

   The setup token is printed on every start while no users exist. Restrict
   journal access during this window.

4. Open `https://your-host/login`, enter the token, and create the first
   administrator.
5. Create normal accounts from the **Users** page.
6. Enroll TOTP and generate recovery codes from **Security** for every
   administrator. Store recovery codes offline, separately from the database
   passphrase.

Current account gaps:

- The Users page can create administrator or non-admin accounts and delete
  accounts, but there is no role change after creation. It prevents deleting the
  signed-in account or the last enabled administrator. This deployment uses one
  administrator; document and test a break-glass procedure for a lost password,
  lost TOTP device, and exhausted recovery codes.
- TOTP and at least one unused recovery code are mandatory before inventory
  access. The security page guides enrollment and blocks the inventory until
  both are complete.
- Passkeys are optional. When `CMDB_WEBAUTHN_RP_ID` and
  `CMDB_WEBAUTHN_ORIGIN` are configured, users can add up to ten passkeys from
  **Security** and use one after their password instead of a TOTP code. TOTP
  remains mandatory and available as a fallback.
- Admin-created and admin-reset passwords are temporary and force a change at
  first login. The administrator knows the temporary password until the user
  replaces it.
- There is no role change, active-session list, or forced session revocation UI.
  Deleting a user, disabling a user, resetting a password, or resetting MFA
  revokes that user's sessions.
- Sessions are memory-only. Restarting the service logs everyone out.
- There is no RBAC beyond the admin flag. All non-admin accounts can edit the
  full inventory.

## Break-glass account reset

This deployment has one administrator. If the password, TOTP device, and all
recovery codes are lost, the only safe recovery path is an offline auth-state
reset using the database passphrase. This preserves inventory and audit data but
deletes all accounts, TOTP secrets, passkeys, and recovery-code hashes.

```bash
sudo systemctl stop cmdb-server
# Run interactively so the server prompts for the passphrase. Do not put the
# passphrase on the command line.
sudo -u cmdb /usr/bin/cmdb-server \
  --db /var/lib/cmdb-lite/inventory.cmdb --reset-auth
sudo systemctl start cmdb-server
sudo journalctl -u cmdb-server -n 20 --no-pager
```

If you must run non-interactively, use `systemd-run --wait --pipe` with
`--property=EnvironmentFile=/etc/cmdb-lite/server.env` and `--uid=cmdb`; do not
expand the passphrase into the command line.

The command does not start the HTTP listener. It clears `auth.state`, writes a
`reset-auth-state` audit entry with actor `break-glass`, and exits. On the next
start the server prints a new first-run setup token. The new administrator must
repeat TOTP enrollment and recovery-code generation; any previous passkeys are
gone.

Protect the database passphrase accordingly: anyone who can run this command can
take over the inventory. Test the procedure on a copy before relying on it, and
store recovery codes offline separately from the passphrase.

## Backup and restore

Administrators with a ready MFA/recovery session and CSRF token have online
Backup and Restore actions in the top bar:

- `POST /api/v1/backup` calls the internal `db.backup_to` RPC (SQLite online
  backup API) and streams an encrypted `cmdb-lite-backup-<timestamp>.zip`
  containing `inventory.cmdb` and `inventory.cmdb.meta`. The snapshot is
  consistent while the server is open and includes `auth.state`, inventory,
  first-class container/artifact records, and agent history.
- `POST /api/v1/restore` accepts an encrypted backup zip (maximum upload 512
  MiB, expanded database limit 1 GiB). It extracts only
  `inventory.cmdb`/`inventory.cmdb.meta`, validates the backup with the
  server's configured passphrase (`--backup-dir` receives a
  `pre-restore-<timestamp>-<random>.cmdb` safety pair; the newest five are
  retained), atomically replaces the live database, reloads auth state, and
  revokes all sessions. The UI then sends the operator to the login page.
  Invalid archives, wrong passphrases, unexpected zip entries, and active scans
  are rejected without replacing the current database.

Online restore requires the backup to use the server's configured passphrase.
Keep the backup zip and passphrase separate, copy the latest backup off-host
on a schedule, and test restores on a separate server/path before relying on
them. Safety backups and the database stay encrypted; `--backup-dir` should be
on the protected state volume with mode `0700`.

A stopped-service copy remains available for maintenance or if the server
cannot start:

```bash
sudo systemctl stop cmdb-server
sudo install -d -m 0700 /var/backups/cmdb-lite
sudo cp -a /var/lib/cmdb-lite/inventory.cmdb \
           /var/lib/cmdb-lite/inventory.cmdb.meta \
           /var/backups/cmdb-lite/
sudo systemctl start cmdb-server
```

The pair includes `auth.state` inside the encrypted database: accounts, Argon2id
hashes, TOTP secrets, recovery-code hashes, and passkey public keys. Sessions are
not included. Never copy a live database with `cp`; use **Backup**, a
stop/copy/start window, or a WAL-consistent filesystem snapshot.

## Upgrade and rollback

1. Stop the service.
2. Back up the `.cmdb` and `.meta` pair.
3. Install the new package.
4. Start the service and watch the journal.
5. Log in, verify inventory and relationships, and run **Audit verify**.
6. Keep the previous package and backup until validation is complete.

The schema is currently version 15. Schema migrations are performed by the C core
on open and create a pre-migration backup next to the database before migrating;
the server logs the `db.open` result. Schema v9 added the vulnerability tables
and agent source-package metadata, schema v10 added CI product match tables,
schema v11 added advisory enrichment fields, the `cve_enrichment` cache, and
seeded CPE fields, schema v12 added product-match `fixed_version` values,
schema v13 added `vendor_wont_fix`, rebuilt match status constraints preserving
history, and added CVE-level bulk triage dispositions, schema v14 added
`accepted_risk` plus owner/justification/mitigation/expiry and vendor-status
metadata, rebuilt match/disposition tables preserving rows and history, and
added `cve_posture_history` and `cve_vex_statements`; v0.8.0 added schema v15
first-class container/artifact records, online backup/restore, and in-app agent
downloads, v0.8.1 added `cmdb-rpc` child restart/reopen recovery, v0.8.2
chunked CVE feed imports and prioritized interactive RPC calls between chunks,
v0.8.3 paginates/summarizes vulnerability lists, uses lightweight vendor-status
and history queries so large match sets stay within `cmdb-rpc` memory, and adds
a configurable Compose memory cap (`CMDB_MEM_LIMIT`), and v0.8.4 adds
active/actionable vulnerability counts to the Containers page, with no schema
change. Upgrade agents for
Flatpak/Snap, per-user Windows, optional Docker container/image/package-scan and
running-container language coverage (including virtualenvs/Go/Maven/.NET/Rust
manifest probes), and CI-linked SBOM imports. Restarting the server invalidates
all sessions.
Rollback means restoring the database pair and the previous package; never open
a migrated database with an older binary.

## Monitoring, logs, and availability

- The server logs to stderr, normally captured by journald. There is no
  structured request log or access log by default.
- Authentication and inventory changes are in the encrypted `audit_log` table,
  not in the system log. Export or forward audit events if policy requires it.
- The server logs `cmdb-rpc: request ... failed: ...; restarting RPC child` when
  the C bridge exits and is replaced. If reconnect fails, inspect that log and
  restart the service.
- Use `GET /healthz` for liveness and `GET /readyz` for readiness at the proxy
  or monitoring system. They do not include inventory data.
- There is no metrics endpoint, request ID, or tracing.
- One server process handles one database. API requests are serialized; a long
  import, scan start, or audit verification can block other users. There is no
  horizontal scaling or active/active deployment.
- The session and rate-limit maps are in memory and are not capped. A restart
  clears rate limits and sessions.
- The database is a single SQLite file. Do not place it on NFS, SMB, or a shared
  volume. Do not run two server processes against it.

## Capacity notes

- Login password verification uses Argon2id with 64 MiB and two lanes.
- The database passphrase uses Argon2id through libsodium with 256 MiB.
- `auth.state` is capped at 1 MiB. Each user consumes one Argon2id password hash
  plus up to ten recovery-code hashes. Plan the account count accordingly.
- The audit log grows without automatic retention.
- Imports are capped at 20 MiB / 10,000 rows. SBOM imports are capped at 32 MiB
  / 20,000 components. API/RPC requests are capped at 64 MiB. Encrypted backup
  zip uploads are capped at 512 MiB (expanded database 1 GiB); pre-restore
  safety pairs accumulate only under `--backup-dir` and are pruned to five.
- Graph traversal is capped at 500 nodes, 5 levels, and 5,000 edges.
- A CVE feed sync parses OVAL/OSV/XML/JSON data in the `cmdb-server` process; a
  full Ubuntu OVAL sync can use several hundred MiB of transient memory, a Kali
  tracker fetch reads roughly 100 MB of JSON, OSV SUSE/openSUSE archives are
  about 51 MB/23 MB compressed, the EUVD mapping dump is about 13 MB, and the
  full NVD baseline is about 121 MB compressed (about 3.5 GB decompressed,
  streamed). Language OSV archives are downloaded only when a matching
  container-language or SBOM target exists: npm is about 225 MB compressed,
  PyPI about 39 MB, Maven about 11 MB, Packagist about 12 MB, Go about 13 MB,
  RubyGems about 5.5 MB, crates.io about 4 MB, and NuGet about 3 MB. The default
  8 GiB Compose memory limit (`CMDB_MEM_LIMIT` in `.env`) provides headroom for
  normal use; raise it and allow more time for the first full NVD product sync
  or first sync of large language archives on a constrained host.
- Feed downloads have per-response limits (128 MiB for OVAL/OSV/Linux archives,
  600 MiB for language OSV archives, 160 MiB for the Kali tracker JSON and full
  NVD feed, 16 MiB for the NVD modified feed, 64 MiB for Fedora updateinfo and
  EPSS, 1 MiB for Fedora repomd, 32 MiB for the EUVD mapping dump, 16 MiB for
  each EUVD per-CVE lookup, and 16 MiB for KEV) and a 20-minute sync-run
  deadline (15-minute HTTP client timeout).
  Per-CVE enrichment lookups are bounded and cached;
  GitHub's unauthenticated API rate limit can defer pending lookups to a later
  sync.

## Hardening checklist

- [ ] Dedicated service account; no shell; no root.
- [ ] `/var/lib/cmdb-lite` mode `0700`; process `UMask=0077`.
- [ ] Root-only passphrase file or interactive start.
- [ ] Service bound to loopback or a private interface.
- [ ] TLS termination at HAProxy/VPN; HTTP port firewalled.
- [ ] `--proxy` includes the exact proxy address/CIDR.
- [ ] Proxy sets `X-Forwarded-Proto: https` and appends `X-Forwarded-For`.
- [ ] System time synchronized; TOTP skew monitored.
- [ ] One administrator with a documented, tested break-glass procedure (or a
      second administrator if you change the decision).
- [ ] TOTP and recovery codes enrolled for every administrator.
- [ ] Recovery codes stored offline; database passphrase stored separately.
- [ ] Backup and restore drill completed, including login and audit verification.
- [ ] Server upgrade and rollback drill completed.
- [ ] Journald retention and access restricted; setup token not shipped off-host.
- [ ] Firewall and VPN access reviewed; no direct internet exposure.
- [ ] Dependency and Go vulnerability scanning in the release process.
- [ ] Load and failure testing with expected user and inventory counts.
- [x] Application health/readiness monitoring uses `/healthz` and `/readyz`.
- [ ] Verify the packaged unit with `systemd-analyze verify` on the target host.
