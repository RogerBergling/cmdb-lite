# Application inventory agent

> **Status: released in v0.7.0; current release v0.8.4.** The agent reports installed
> application inventory to a `cmdb-server` and stores current software plus a
> bounded change history in the encrypted database.

For the complete server-to-agent walkthrough, including first-run setup and TLS,
see [`installation.md`](installation.md). This document is the detailed
reference for the agent itself.

## Purpose

`cmdb-agent` is an unattended service for Windows and Linux hosts. It collects
installed applications and reports them to one `cmdb-server`. Administrators see
managed hosts, current software, and an added/removed/updated timeline in the
**Applications** tab.

The agent is intentionally read-only on the host. It does not accept remote
commands, install or remove software, read application data, or collect files,
passwords, tokens, command lines, or user documents.

## Supported platforms

| Platform | Collector | Package |
|---|---|---|
| Windows 11, Windows Server 2019 and later | 64-bit and 32-bit uninstall registry views (`HKLM`) plus loaded per-user `HKEY_USERS` hives; optional Docker CLI | MSI and portable ZIP |
| Ubuntu, Kali, Debian family | `/var/lib/dpkg/status` installed stanzas, plus Flatpak/Snap and optional Docker CLI | DEB, TGZ |
| Fedora | `rpm -qa` with a fixed query format, plus Flatpak/Snap and optional Docker CLI | RPM, TGZ |

CI builds x86_64 artifacts. Windows Store/Appx packages, running processes,
installed services, and packages inside scratch/distroless images that have no
package database, no running language runtime, and no imported SBOM are not
collected. Per-user Windows uninstall entries are collected from loaded
`HKEY_USERS` registry hives; an application installed for an unloaded user hive
is not visible until that user signs in and the hive is loaded.

Docker collection is best-effort: the agent runs `docker ps --all --no-trunc
--format '{{json .}}'` when `docker` is on `PATH`; when the daemon is stopped or
the unprivileged agent cannot access the socket, Docker entries are skipped
without making the report partial. Rootless Docker or deliberate read access to
the Docker socket enables it. Granting socket access is root-equivalent on many
hosts. For each container, the agent reads `/etc/os-release` (or
`/usr/lib/os-release`, falling back to known image repository/tag identities)
and scans the container's own package database and supported language
dependencies. OS package access uses read-only `docker cp` where possible:
- Debian/Ubuntu: `/var/lib/dpkg/status`, with `/var/lib/dpkg/status.d` archive
  extraction as a fallback for distroless Debian images.
- Alpine: `/lib/apk/db/installed`.
- Fedora/RHEL/AlmaLinux/Rocky/SUSE/openSUSE: fixed read-only `docker exec
  <container> rpm -qa --qf ...` while the container is running; for stopped RPM
  containers the agent copies `/var/lib/rpm/rpmdb.sqlite` (or
  `/usr/lib/sysimage/rpm/rpmdb.sqlite`) through `docker cp` into a temporary
  directory and queries it with host `rpm --dbpath` when host `rpm` is
  available.
- Unknown OS images try dpkg, apk, then RPM fallbacks.

Running containers are also probed with fixed read-only `docker exec` scripts
for language dependencies (each probe is bounded to 10 seconds, 8 MiB output,
and 4,000 packages/source):
- Python: `python3 -c`, `python -c`, `/opt/venv/bin/python -c`, or
  `/venv/bin/python -c` enumerating `importlib.metadata`; the script also
  scans common virtualenv `site-packages` paths (cwd and common app roots with
  `.venv`/`venv`/direct `lib/python*/site-packages` or `Lib/site-packages`).
- Node.js: `node -e` scanning the working directory, `/app`, `/usr/src/app`,
  `/opt/app`, `/var/www/html`, nested `node_modules` (depth limit 2), and the
  global Node `lib/node_modules` for `package.json` name/version pairs.
- Ruby: `ruby -e` enumerating `Gem::Specification`.
- PHP: `php -r` reading `vendor/composer/installed.json` under common app roots.
- Go/Java/.NET/Rust manifest/file probe (running containers): a fixed-argv
  `find` under common app roots (`/app`, `/opt`, `/srv`, `/workspace`,
  `/usr/src`, `/var/www`, `/usr/local`, `/home`, max depth 4, pruning
  `node_modules`/`.git`/`.venv`/`venv`/`site-packages`) discovers bounded
  `go.mod`, `vendor/modules.txt`, `Cargo.lock`, `*.deps.json`, and `*.jar`
  files. Each file is copied with bounded read-only `docker cp` (manifest up to
  4 MiB, `.deps.json` 8 MiB, JAR 128 MiB) and parsed: Go require/vendor module
  versions, Cargo.lock packages, .NET deps libraries (excluding `runtimepack.*`),
  and Maven `pom.properties` plus nested `BOOT-INF/lib`/`WEB-INF/lib` JAR
  dependencies in fat JARs.

A container's packages are tagged with that container's OS identity and matched
against its distro's feeds (not the host's). Language entries use sources
`docker-pypi`, `docker-npm`, `docker-rubygems`, `docker-packagist`,
`docker-golang`, `docker-cargo`, `docker-maven`, and `docker-nuget` and match
the corresponding OSV language ecosystems. Language probes require the
container to be running; interpreter probes require the corresponding runtime,
and Go/Java/.NET/Rust probes require discoverable manifest/JAR/deps/lock files
(they do not extract binary build-info). Packages in scratch/distroless images
without those files can be supplied through SBOM import in the server UI. Up to
128 containers are scanned per report with a 60-second collection budget,
12,000 total language entries per container, and malformed or unreadable files
are skipped. Package scanning uses the container layer state at report time, so
updates performed inside a container appear on the next report.

## Data collected

Each report contains host facts and an application list:

- host: display name, hostname, machine ID (`/etc/machine-id` or Windows
  `MachineGuid`), OS family/name/version, architecture, agent version, primary
  IP address, serial number where readable, logical CPU count, total memory,
  and kernel/build version;
- application: stable source key, name, version, publisher, source (`deb`,
  `rpm`, `windows`, `flatpak`, `snap`, or `docker`), architecture, install date
  where available, install location where available, and size in KiB. Linux
  packages also report the source package and source version (`source_package`,
  `source_version`); dpkg reports the `Source` field when present and otherwise
  falls back to the binary package name and version. Flatpak entries use the
  application ID as `source_package` with branch/arch/origin/installation
  metadata; Snap entries use the snap name/version, publisher, and tracking
  channel. Docker metadata entries use key `docker:<container name>`, display
  `<image repo> (<container name>)`, `source_package` set to the normalized
  image repository (for example `nginx` or `grafana/grafana`), `source_version`
  set to the image tag/version label, and `source_version`/`version` derived
  from numeric tags or OCI labels. Numeric image tags feed the NVD image match;
  images tagged only `latest`/non-numeric or referenced only by digest remain
  visible in Applications but are not NVD image-matched. Metadata entries use a
  structured `docker-meta:` JSON `install_location` carrying container ID,
  image ID/digest, state/status, compose project/service/working directory/
  config files, Kubernetes namespace/pod/container/UID, and selected labels.
  The server uses this to maintain first-class schema v15 `containers` records
  and immutable `container_events` history, separate from `agent_apps`.

  Container package entries use `source` values `docker-deb`, `docker-apk`,
  `docker-rpm`, `docker-pypi`, `docker-npm`, `docker-rubygems`,
  `docker-packagist`, `docker-golang`, `docker-cargo`, `docker-maven`, or
  `docker-nuget`, with name/version from the container package database or
  language metadata and a `docker-pkg:` JSON `install_location` carrying the
  container name, image reference, container OS ID/version/codename, and
  architecture. Keys include the container name followed by the package key
  (for example `docker:web:deb:openssl:amd64` or
  `docker:web:pypi:requests:2.19.0`), so the agent report history tracks package
  upgrades per container. The server strips the `docker-` prefix and groups
  entries per container to match against that container's distro feed or the
  OSV language ecosystem feed; results stay linked to the host agent's CI and
  show the container name in findings and reports. The server can also create
  synthetic `os_family='sbom'` agents from imported CycloneDX/SPDX files; they
  appear in **Applications** marked **SBOM import** and use the same report and
  history tables.

Linux serial numbers come from DMI (`/sys/class/dmi/id/product_serial`). Many
distributions restrict that file to root, so an unprivileged agent may report no
serial number. Windows reads `SystemSerialNumber` from the BIOS registry key.
IP collection selects the address used for the default route, falling back to
the first non-loopback interface.

Linux package keys are `deb:<package>:<architecture>` and
`rpm:<name>:<architecture>`. Windows keys are
`win:<architecture>:<uninstall-subkey>`, so a version upgrade updates the same
record instead of creating a duplicate. Windows updates, hotfixes, system
components, and child update entries are filtered out.

The source-package fields added in schema v9 support Debian OVAL and Kali
Debian-tracker matching in the server's **Vulnerabilities** tab. Update agents
on Debian-family and Kali hosts so the next report carries the dpkg `Source`
package and source version; older reports remain usable with a binary-package
fallback. Windows hosts are also assessed by the server's NVD CPE matching using
the existing OS name/build and uninstall-registry facts; no new agent fields are
required, and only the documented curated Windows application catalog is
matched. See [`vulnerabilities.md`](vulnerabilities.md).

Reports are limited to 20,000 applications and 32 MiB per request. Application
fields are bounded, and control/Unicode format characters are removed or
rejected before storage.

## Architecture

```text
cmdb-agent (Windows service or systemd)
  collector ──► bounded report JSON
       │
       │ HTTPS + Bearer per-host token
       ▼
cmdb-server (Go)
  /api/v1/agent/enroll  (one-time enrollment token)
  /api/v1/agent/report  (per-host token)
       │ JSON lines over stdio
       ▼
cmdb-rpc ──► C core ──► SQLCipher database
  agents · agent_reports · agent_apps · agent_app_events
```

The server exposes no generic RPC method to agents. Enrollment and reporting use
dedicated handlers; the C core authenticates the token and performs the diff and
retention in one transaction.

## Enrollment and installation

Agents require server mode. A desktop-local database has no listener, although a
copy of a server database can still be opened locally to inspect agent data.

1. Sign in to `cmdb-server` as an administrator.
2. Open **Applications** and choose **Enrollment token**.
3. Create a token. It is shown once, expires after one hour, and enrolls one
   host.
4. Download the matching agent archive from the **Download cmdb-agent** card
   (or install a GitHub release package), then run the enrollment command on
   the host.

The agent exchanges the one-time enrollment token for a unique per-host token.
The server stores only the token hash. Re-enrolling the same machine ID rotates
the token and preserves the existing host record, current software, history, and
CI link.

If the machine ID already belongs to an agent record, the server updates that
record and `cmdb-agent enroll` prints a warning. This usually means the host was
cloned from another server or a golden image. Generate a unique
`/etc/machine-id` before re-enrolling; otherwise separate servers overwrite each
other under **Applications**.

### Download from the server UI

When the server includes bundled agent archives, the **Applications** tab shows
a **Download cmdb-agent** card to administrators. Each item displays the file
name, size, server version, and SHA-256 checksum; verify the checksum after
downloading. The archives are served only to an authenticated administrator via
`GET /api/v1/agent/downloads` (metadata) and
`GET /api/v1/agent/download/linux-amd64` or
`GET /api/v1/agent/download/windows-amd64` (files).

- **Linux x86_64:** `cmdb-lite-agent-linux-amd64.tar.gz` contains
  `cmdb-agent`, `cmdb-agent.service`, `agent.json.example`, and `install.sh`.
  Extract it, run `sudo ./cmdb-lite-agent-linux-amd64/install.sh` to install the
  binary and systemd unit and create the `cmdb-agent` user/group, then enroll:

  ```bash
  sudo cmdb-agent enroll --server https://cmdb.example.internal --token <token>
  ```
- **Windows x64:** `cmdb-lite-agent-windows-amd64.zip` contains
  `cmdb-agent.exe`. Extract it and run the enrollment command from an elevated
  PowerShell:

  ```powershell
  .\cmdb-agent.exe enroll --server https://cmdb.example.internal --token <token>
  ```

The installed server package places the archives in
`/usr/share/cmdb-lite/agent/`; the production container image uses
`/opt/cmdb/agent/`. Override the directory with `--agent-dir` or
`CMDB_AGENT_DIR`; if it is empty or missing, the UI hides the card. These
archives are built from the same version/commit as the server.

### Linux

Install the packaged service, then enroll as root:

```bash
sudo apt install ./cmdb-lite-agent_0.8.4_amd64.deb
# or: sudo dnf install ./cmdb-lite-agent-0.8.4-*.rpm

sudo cmdb-agent enroll \
  --server https://cmdb.example.internal \
  --token <one-time-token>
```

The `enroll` command writes `/etc/cmdb-lite-agent/agent.json`
(`root:cmdb-agent`, mode `0640`), enables the packaged
`cmdb-agent.service`, and starts it. Use `--no-start` to write the configuration
without starting the service. A private CA can be supplied with
`--ca-file /etc/pki/...`.

The service runs as the unprivileged `cmdb-agent` user with an empty capability
set, `NoNewPrivileges`, a read-only system view, and a restricted address
family list. It reads the local package database and sends HTTPS requests.

The DEB/RPM post-install scripts create the `cmdb-agent` user/group and the
`/etc/cmdb-lite-agent` directory. If you deploy the TGZ manually, create the
same user/group before running `enroll` as root; otherwise the configuration
cannot be made readable by the service.

### Unattended DEB rollout

`apt`/`dpkg` do not pass arbitrary flags to Debian maintainer scripts, so a DEB
cannot accept `--server`/`--token` directly. Use the DEB-only helper instead:

```bash
sudo ./install-agent.sh \
  --server https://cmdb.example.internal \
  --token-file /root/cmdb-agent-token
```

The helper:

1. resolves a release (or accepts `--version`/`--deb`),
2. downloads `cmdb-lite-agent_<version>_amd64.deb`,
3. verifies it against the release `SHA256SUMS`,
4. installs it with `apt-get`,
5. runs `cmdb-agent enroll` with the supplied server, token, and optional
   `--ca-file`.

Use `--no-start` to write the configuration without starting the service. Only
amd64 DEB packages are supported. Pass the token with `--token-file` rather
than `--token` to keep it out of shell history. The helper is kept at
`packaging/agent/install-agent.sh` and is included in release assets.

### Windows

Install the MSI and enroll from an elevated prompt:

```powershell
msiexec /i .\cmdb-lite-agent-0.8.4-windows-x64.msi
& "C:\Program Files\cmdb-lite-agent\cmdb-agent.exe" enroll `
  --server https://cmdb.example.internal `
  --token <one-time-token>
```

The MSI adds the install directory to the system `PATH`; open a new elevated
prompt before using the short `cmdb-agent.exe` command.

The command writes `%ProgramData%\cmdb-lite\agent.json` with an ACL restricted to
`SYSTEM` and `Administrators`, creates the `cmdb-agent` Windows service, and
starts it. The service runs as `LocalSystem` because it reads the machine-wide
uninstall registry and loaded per-user `HKEY_USERS` hives.

For automated deployment, the MSI also accepts public properties:

```powershell
msiexec /i .\cmdb-lite-agent-0.8.4-windows-x64.msi /qn `
  SERVER_URL="https://cmdb.example.internal" `
  ENROLLMENT_TOKEN="<one-time-token>"
```

MSI properties can appear in installation logs. Use a short-lived one-time token
and revoke it if the log is retained. For high-security deployments, install
without properties and run the installed `cmdb-agent.exe enroll` interactively
instead.

The MSI stops a running agent during an upgrade, replaces the signed binary, and
restarts the service without re-enrolling. Uninstall stops and removes the
service and deletes `%ProgramData%\cmdb-lite\agent.json` on a full uninstall.

### Portable archive

The Windows ZIP and Linux TGZ contain `cmdb-agent` without a service
registration. Use them for testing or for configuration management that owns
service registration itself.

## Service behaviour

- A report is sent immediately on service start.
- The server advertises a reporting interval (default 24 hours); the agent
  applies ±10% jitter and stores the interval in its configuration.
- Failed reports retry after 5 minutes, doubling to a maximum of 60 minutes.
- Revoked tokens return HTTP 401. The service logs the failure and keeps
  retrying at the capped interval; re-enroll the host with a new token.
- The agent logs to the systemd journal or the Windows event log through the
  service manager. Tokens are never logged.

## Server API

Unauthenticated agent endpoints are deliberately narrow:

| Method | Path | Authentication |
|---|---|---|
| `POST` | `/api/v1/agent/enroll` | one-time enrollment token in the JSON body |
| `POST` | `/api/v1/agent/report` | `Authorization: Bearer <per-host-token>` |

The enrollment token and per-host token are 256-bit random values, hex encoded.
Only their BLAKE2b-256 hashes are stored. The server rate-limits enrollment and
reporting, rejects oversized bodies, validates every field, and returns generic
authentication errors.

TLS is required for non-loopback URLs. Terminate TLS at HAProxy/VPN as described
in [`server.md`](server.md). The agent verifies the system trust store and can
append a private CA bundle with `--ca-file`. Plain HTTP is accepted only for
`localhost`/loopback development.

Administrators manage enrollment and agent records through the existing
authenticated RPC path:

| RPC method | Admin | Purpose |
|---|---|---|
| `agents.token_create` | yes | Create a one-time enrollment token. |
| `agents.token_list` | yes | List token metadata, never plaintext tokens. |
| `agents.token_revoke` | yes | Revoke an unused enrollment token. |
| `agents.token_clear` | yes | Remove used, expired, and revoked token history; active tokens are kept. |
| `agents.list` | no | List managed hosts. |
| `agents.get` | no | Host detail and current applications. |
| `agents.history` | no | Reports and application change events. |
| `agents.apps_search` | no | Search current applications across active hosts. |
| `agents.link_ci` | no | Link or unlink a CI. |
| `agents.fill_ci` | no | Copy the latest host facts into the linked CI. One-shot, no sync. |
| `agents.revoke` | yes | Revoke a host token. |
| `agents.delete` | yes | Delete a host and cascade its software, reports, and events. |
| `agents.prune` | yes | Apply retention immediately. |

## History and retention

The database keeps:

- the current application row for each host and application key;
- one compact metadata row per report (counts and collector warnings);
- append-only events for applications that were added, removed, or updated;
- stable first-seen and last-seen timestamps for each current application.

Defaults are **365 days** and **90 reports per host**. The server applies these
values on every report; change them with `--agent-retention-days` and
`--agent-reports-per-host`. Current application rows are not deleted; only old
report and event history is pruned.

The **Applications** tab shows the host list, current software with search,
linked/suggested CI, the change timeline, and the report list. The **Containers**
tab shows first-class container records reported by Docker hosts (container ID,
image repo/tag/digest, state, OS, compose/Kubernetes metadata, app count,
active/actionable vulnerability count linking to the filtered Vulnerabilities
view, optional owner CI, and expandable history). Imported SBOM records appear under
**Imported artifacts** in the Vulnerabilities tab. **Fill CI from
agent** copies the latest host facts into the linked CI's matching attributes
(hostname, IP address, serial number, OS version, CPU cores, memory, kernel
version, and architecture where the CI type declares them). It is a one-time
update: it does not create a sync, does not touch relationships or other CI
fields, and leaves attributes without a matching agent value unchanged. Removing an
application from a host generates a `removed` event and removes it from current
software; reinstalling it generates a new `added` event. Reports that could not
read the complete package database are marked **partial** and do not remove
applications that were absent from that report.

## Security notes

- The agent is a read-only collector. On Linux it executes only `rpm -qa`,
  `flatpak list`, `snap list`, optional `docker ps --all --no-trunc --format
  '{{json .}}'`, read-only `docker cp ... -` file extraction (including
  temporary RPM database copies), and fixed `docker exec` probes with fixed argv
  for running containers: `rpm -qa --qf ...`, Python `importlib.metadata`
  (including common virtualenv site-packages), Node `package.json`/`node_modules`,
  Ruby `Gem::Specification`, PHP Composer `installed.json`, and fixed `find`
  discovery plus bounded `docker cp` of Go/Java/.NET/Rust manifest/JAR/deps/lock
  files. On Windows it reads registry keys directly and may run the
  same fixed Docker CLI queries. It never invokes a shell inside a container and
  accepts no remote commands. Docker access is optional and skipped when the
  socket is unavailable or permission is denied; do not grant Docker socket
  access unless the operational risk is accepted. A compromised/malicious
  container image can influence executable probes (`rpm`, `python3`/`python`,
  `node`, `ruby`, `php`, `find`) executed in its namespace; the probes are
  bounded and read-only by script/argv but run code from the container image,
  and copied JAR/deps/lock/manifest files are untrusted input parsed with size
  and count bounds. Use trusted images
  or avoid granting the agent Docker access on untrusted multi-tenant hosts.
- XML/CSV readers are not involved. Package data is parsed with bounded loops
  and field limits.
- Report data is untrusted input. The server validates sizes and characters; the
  C core also validates and rejects duplicate keys.
- The agent token is scoped only to reporting for one host. It cannot read the
  CMDB, create CIs, start scans, or change other hosts.
- A stolen agent token can only poison that host's own reported inventory. It
  cannot modify unrelated CIs or read server data.
- Agent reports are self-asserted. The server does not prove that a host has the
  software it claims. Protect host integrity and the agent configuration.
- The Windows config ACL and the Linux `0640 root:cmdb-agent` mode protect the
  token from ordinary users. Root/Administrator or malware on the host can read
  it, as with any local service credential.
- An agent token does not expire automatically; revoke it when decommissioning a
  host. Re-enrollment rotates the token. Administrators can delete the host
  record from **Applications**; linked CIs and audit entries remain.
- Application names and versions are displayed as text; the UI never interprets
  them as HTML.

## Troubleshooting

| Symptom | Check |
|---|---|
| `enroll` returns 401 | Token expired, already used, or revoked. Create a new token. |
| `enroll` returns 503 | The server has no administrator yet; complete first-run setup. |
| TLS certificate error | Install the internal CA in the OS trust store or pass `--ca-file`. |
| Service does not start on Linux | `/etc/cmdb-lite-agent/agent.json` must exist; check `systemctl status cmdb-agent`. |
| No applications on Fedora | `rpm -qa` must work for the `cmdb-agent` user and the RPM database must be healthy. |
| Missing Flatpak/Snap apps | Confirm `flatpak`/`snap` CLI tools are on `PATH` and their user/system installations are readable by the agent. |
| Missing Docker containers | Confirm `docker` is on the agent's `PATH` and the agent service user can reach the Docker daemon (rootless context or deliberate socket access). Metadata covers all containers (`docker ps --all`); Debian/Alpine/status.d package scans work on stopped containers via `docker cp`; RPM scans work while running with `rpm`, or for stopped containers when host `rpm` is available and the RPM database is SQLite. Language probes need a running container with Python, Node, Ruby, or PHP installed or discoverable Go/Maven/.NET/Rust manifest/JAR/deps/lock files. Without those (for example scratch/distroless images), use SBOM import in the server UI. |
| No applications on Windows | Machine-wide and loaded per-user uninstall entries are collected; Store/Appx packages and unloaded user hives are not enumerated. |
| Host status is Stale | No report for more than 48 hours. Check service status and network access. |
| History is missing | Retention defaults to 365 days / 90 reports; adjust the server flags. |
| Download cmdb-agent card is hidden | Sign in as an administrator, confirm `/usr/share/cmdb-lite/agent/` (or the Docker `/opt/cmdb/agent/`) contains the archives, or set `--agent-dir`/`CMDB_AGENT_DIR`. |

## Packages and artifacts

| Artifact | Contents |
|---|---|
| `cmdb-lite-agent_<version>_amd64.deb` | `/usr/bin/cmdb-agent`, systemd unit, docs; post-install user/group setup. |
| `cmdb-lite-agent-<version>-*.rpm` | Same layout for Fedora. |
| `cmdb-lite-agent-<version>-linux-x86_64.tar.gz` | Binary, unit, docs; no package scripts. |
| `cmdb-lite-agent-<version>-windows-x64.zip` | `cmdb-agent.exe` and docs; no service registration. |
| `cmdb-lite-agent-<version>-windows-x64.msi` | Per-machine installer with optional `SERVER_URL`/`ENROLLMENT_TOKEN` enrollment. |
| `cmdb-lite-agent-linux-amd64.tar.gz` | Server-hosted Linux archive: binary, systemd unit, example config, and `install.sh`. |
| `cmdb-lite-agent-windows-amd64.zip` | Server-hosted Windows archive with `cmdb-agent.exe`. |
| `install-agent.sh` | DEB-only unattended install/enroll helper; verifies `SHA256SUMS`. |

Upgrading the agent package replaces the binary and unit. The Linux package
scripts stop the service before replacing the files and restart it after the
upgrade when `/etc/cmdb-lite-agent/agent.json` exists; enrollment is not
repeated. The configuration and server-side history are unchanged. Uninstalling
the Linux package disables and stops the service; the configuration is removed
on Debian purge and RPM erase.
