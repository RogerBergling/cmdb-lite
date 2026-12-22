# Upgrading cmdb-lite

Your inventory lives in the encrypted `.cmdb` database you chose. Upgrading the
application must never replace, move, or delete that file. This document
describes the safe procedure for each platform and what to do if something goes
wrong.

## Before you upgrade

1. **Close the application** or use **Lock**. The database must not be open in
   another process.
2. **Back up the database and its sidecar together:**

   ```bash
   cp inventory.cmdb inventory.cmdb.meta /path/to/backup/
   ```

   On Windows:

   ```powershell
   Copy-Item inventory.cmdb, inventory.cmdb.meta D:\backup\
   ```

   The `.meta` file contains the Argon2id salt and KDF parameters. A database
   without its matching `.meta` file cannot be opened. Back up both files in the
   same operation. If the database uses SQLite WAL files (`-wal`, `-shm`), make
   the copy while the application is locked; a stopped application checkpoints
   the WAL.
3. **Verify the download** against the release's `SHA256SUMS`:

   ```bash
   sha256sum -c SHA256SUMS
   ```

   On Windows with PowerShell:

   ```powershell
   Get-FileHash .\cmdb-lite-windows-x64.zip -Algorithm SHA256
   ```

4. Read the release notes. If a release changes the database schema, the notes
   will say so explicitly. Schema migrations are applied when the database is
   opened.

## Database compatibility

The current source tree uses schema version 15. A v14 database opens with a
migration that adds first-class container records/history (`containers`,
`container_events`) and imported SBOM artifact records/history (`artifacts`,
`artifact_events`) plus indexes and CI-delete triggers, preserving all existing
rows. A v13 database first receives v14, which rebuilds `cve_matches`,
`cve_product_matches`, and `cve_dispositions` to add the `accepted_risk` status
plus owner/justification/mitigation/expiry and vendor-status metadata columns,
preserves match rows, dispositions, and match-event history, and creates the
`cve_posture_history` and `cve_vex_statements` tables, then v15. A v12 database
first receives v13, which rebuilds
`cve_matches` and `cve_product_matches` with the `vendor_wont_fix` status in
their constraints while preserving all match rows and event history and creates
`cve_dispositions` for CVE-level bulk triage inheritance, then v14/v15. A v11
database first receives v12, which adds `fixed_version` to
`cve_product_matches` so existing NVD product findings show derived fixed
versions after the next full NVD sync, and then v13/v14/v15. A v10 database first
receives v11, which adds advisory enrichment columns (`cwe_json`, `ssvc_json`,
`aliases_json`, `euvd_id`, `enrichment_json`) to `cve_advisories`, creates the
`cve_enrichment` lookup cache table, and seeds optional `cpe`, `cpe_vendor`,
`cpe_product`, and `cpe_version` fields on the Router, Switch, and Firewall CI
types, then v12/v13/v14/v15. A v9 database first receives the v10 migration (CI product match tables
`cve_product_matches` and `cve_product_match_events`) and then
v11/v12/v13/v14/v15. A v8 database receives v9 first; v9 adds the vulnerability
assessment tables (`cve_sources`, `cve_advisories`, `cve_matches`, and
`cve_match_events`) and the agent `source_package` and `source_version` columns.
Existing inventory, relationships, diagrams, scan, authentication, agent, IP
plan, CVE, disposition, history, and audit data is preserved. A pre-migration
backup is created and its path is shown after opening.

Existing agent application rows receive empty `source_package` and
`source_version` values when upgrading from v8 or earlier. Update `cmdb-agent`
and let hosts report again so Debian and Kali source-package matching has the
dpkg `Source` values; until then existing rows fall back to the binary package
name and version. Product match tables, advisory enrichment fields, and NVD
derived fixed versions are populated by the next sync runs. Existing
`cve_advisories` rows receive default JSON values (`[]` for arrays and `{}` for
objects) and an empty EUVD ID, and existing Router/Switch/Firewall types receive
optional CPE fields; no custom fields or values are overwritten. Existing v13
matches and dispositions receive empty owner/justification/mitigation/expiry and
vendor-status fields; the next sync fills vendor statuses and history captures
posture snapshots. Update agents to collect Flatpak/Snap, per-user Windows, and
optional Docker container/image/package-scan entries plus running-container
language probes (including virtualenvs and bounded Go/Maven/.NET/Rust manifest,
JAR, deps, and lock-file probes). CycloneDX/SPDX SBOM imports use the existing
agent/report tables plus the
schema v15 `artifacts`/`artifact_events` records; imported SBOM inventory,
synthetic agents, container records, and artifact history are included in
normal backups. Existing v14 databases receive the v15 tables on first open.

A v7 database first receives the v8 migration, then v9, v10, v11, v12, v13,
v14, and v15 (v15 adds container/artifact records and history; v14 adds
accepted-risk metadata, vendor statuses, posture history, and VEX statements;
v13 adds `vendor_wont_fix`, rebuilds match constraints, and adds
`cve_dispositions`; v12 adds `cve_product_matches.fixed_version`; v11 adds the
advisory enrichment columns, `cve_enrichment`, and seeded CPE fields; v10 adds
`cve_product_matches` and `cve_product_match_events`; v9 adds the vulnerability
tables and agent source-package fields). Schema v8 adds multi-port IP service
records (`ip_address_ports`) and an optional network CI link on subnets. The v8
migration copies each existing non-zero IP `port` value into the new
`ip_address_ports` table and clears the legacy column.

A v6 database first receives the v7 IP planner tables, then v8–v15. A v5
database also receives the v6 agent host-fact migration. The v6 migration adds
the agent IP address, serial number, CPU, memory, and kernel fields, and adds a
`kernel_version` attribute to the seeded Linux Server, Windows Server, and
Virtual Machine types.

v0.8.0 added schema v15 first-class container/artifact records, online server
backup/restore, and in-app agent downloads; a v0.7.3 database (schema v14)
migrates in place with a pre-migration backup. v0.8.1 added automatic
`cmdb-rpc` child restart/reopen recovery and agent package upgrade service
restarts, v0.8.2 chunks large CVE feed imports and gives interactive RPC
requests priority between chunks so login and API traffic stays responsive,
v0.8.3 paginates/summarizes vulnerability views, switches vendor-status and
history queries to lightweight data so large match sets no longer exhaust
`cmdb-rpc` memory, and adds a configurable Compose memory cap via
`CMDB_MEM_LIMIT`, and v0.8.4 adds active/actionable vulnerability counts to the
Containers page (click to open the filtered Vulnerabilities view), all with no
schema change. Update host agents to the v0.8.4 build to collect structured
Docker metadata, container OS/language packages, and the expanded language
probes.

v0.7.3 did not change the schema; a v0.7.0, v0.7.1, or v0.7.2 database opens
without migration. v0.7.0 migrated the schema from version 4 to version 5. It
added the application inventory agent tables (`agents`,
`agent_enrollment_tokens`, `agent_reports`, `agent_apps`, and
`agent_app_events`). Existing inventory, relationships,
diagrams, scans, authentication state, and audit rows are preserved. The
database passphrase is unchanged. A pre-migration backup is created and its path
is shown after opening.

Server-mode accounts, TOTP secrets, and recovery-code hashes remain JSON in the
existing `app_meta` table under `auth.state`; agent credentials use the new typed
tables. If you start using `cmdb-server`, the first admin account is separate
from the database passphrase and is created through a one-time setup token.
Backups already include `auth.state` and the agent tables; no additional
authentication file is needed. Opening a server-managed database in local
desktop mode bypasses application logins.

Existing databases open on schema v15. Do not open the upgraded database with an
older application; restore the pre-upgrade backup pair to roll back.

v0.6.0 migrates the schema from version 3 to version 4. It adds relationship
impact classes, new management/monitoring/provider relationship types, and the
seeded `Service` CI type. Existing relationships receive their relationship
type's default impact.

Review existing `supports`, `connects_to`, and `member_of` relationships after
the upgrade. They default to `informational`; if one of them represents a real
runtime dependency, change its impact to `availability` or `degraded`.

v0.5.0 stayed on schema version 3. v0.4.0 introduced the managed
`ci_categories` table and converted existing free-text CI type category labels
into category records with stable IDs. v0.3.0 added the persisted scan-staging
tables.

Before migrating, the application creates an automatic backup next to the
database and reports the backup path. The migration itself is transactional and
runs when the database is opened.

After a migration, do not open the same file with an older application. Restore
the pre-upgrade backup if you need to roll back.

## Automatic pre-migration backup

When a future release needs a schema migration, opening the database first
creates a backup next to it:

```text
inventory.cmdb.pre-v4-20261111T101500Z.cmdb
inventory.cmdb.pre-v4-20261111T101500Z.cmdb.meta
```

The application reports the exact path after opening. If the backup cannot be
created, the migration is refused. The backup remains encrypted and opens with
the same passphrase.

For future releases:

- Schema changes are forward migrations. A newer application can open an older
  database and upgrades it in place.
- Backward compatibility is not guaranteed. After a newer application has
  migrated a database, do not open the same file with an older application.
  Restore the pre-upgrade backup instead.
- The database remains encrypted throughout the upgrade. Migration does not
  create a plaintext copy.

## Debian / Ubuntu (`.deb`)

```bash
# Stop any running instance, then install the new package over the old one.
sudo apt install ./cmdb-lite_0.8.4_amd64.deb
```

`apt` replaces `/usr/bin/cmdb`, `/usr/bin/cmdb-server`, `/usr/bin/cmdb-rpc`, and
the server web assets under `/usr/share/cmdb-lite/web`. It leaves your database
untouched. Your database is not in `/usr`; it is the file you selected, or the
server-owned path such as `/var/lib/cmdb-lite/inventory.cmdb`. The published
`.deb` is built on Ubuntu 24.04 and uses the `t64` package names; Debian 12,
Ubuntu 22.04, and older releases should use the Flatpak or build from source.

Verify:

```bash
cmdb --version 2>/dev/null || true
```

The desktop application does not currently print a version to the terminal, so
check the package version instead:

```bash
dpkg -s cmdb-lite | grep '^Version:'
```

## Fedora / RHEL (`.rpm`)

```bash
sudo dnf upgrade ./cmdb-lite-0.8.4-1.x86_64.rpm
```

or, if the RPM is in a repository:

```bash
sudo dnf upgrade cmdb-lite
```

The RPM replaces the desktop executable, `cmdb-server`, `cmdb-rpc`, desktop
entry, icon, server web assets, and documentation. It does not touch your
database. Verify with:

```bash
rpm -q cmdb-lite
```

The released RPM is built on current Fedora. RHEL compatibility is not tested;
build from source if the RPM does not install.

## Portable Linux tarball

The portable archive contains `cmdb`, `cmdb-server`, `cmdb-rpc`, and the server
web assets. Keep the old binaries until the new ones start successfully:

```bash
tar -xzf cmdb-lite-0.8.4-linux-x86_64.tar.gz
./cmdb-lite-0.8.4-linux-x86_64/bin/cmdb
```

The database is opened from the path you choose in the application or from the
server's configured path. File paths are absolute, so moving the binaries does
not move the database.

## Flatpak

```bash
flatpak install --user ./cmdb-lite.flatpak
```

Reinstalling a newer bundle upgrades the application. The database remains in
your home directory and is not modified. See [`flatpak.md`](flatpak.md).

## Server mode

Download an administrator **Backup** zip before upgrading, and stop
`cmdb-server` before replacing the package or database files. The server keeps
the database open through `cmdb-rpc`; installing over a running process does not
close it cleanly.

Recommended order:

1. Download an admin **Backup** zip (or stop the service and copy the `.cmdb`
   and `.meta` files to a backup location).
2. Install the new package (which replaces the desktop client, server, bridge,
   and web assets together).
3. Start the service and inspect the journal.
4. Log in, verify inventory and relationships, and run **Audit verify**.

Restarting the server logs every user out because sessions are memory-only. A
schema migration creates a pre-migration backup next to the database and the
server logs the `db.open` result; keep that backup. Roll back by restoring
the database pair and reinstalling the previous package. Do not open a migrated
database with an older binary.

Administrators can use the server-mode **Backup** and **Restore** actions while
the service is running: Backup downloads an encrypted zip of the `.cmdb` +
`.meta` pair; Restore validates the zip with the configured passphrase, keeps a
pre-restore safety backup in `--backup-dir`, replaces the database, and revokes
sessions. Do not copy the live database files by hand while the service is
running. See [`server.md`](server.md) for the full runbook.

## Windows ZIP (portable)

1. Unzip the new `cmdb-lite-windows-x64.zip` to a new folder.
2. Run `cmdb-lite-windows-x64\bin\cmdb.exe`.
3. Open the same `.cmdb` file.

You can keep the old and new folders side by side during validation. The
executable does not store the database next to itself.

## Windows MSI

```powershell
msiexec /i .\cmdb-lite-0.8.4-windows-x64.msi
```

The per-machine MSI upgrades the installed executable and Start Menu shortcut.
It does not include or remove your database. Administrator elevation is
required.

To uninstall:

```powershell
msiexec /x .\cmdb-lite-0.8.4-windows-x64.msi
```

Uninstalling removes the application only. Back up your database first if you
also intend to remove the folder that contains it.

## Rolling back

If the new version fails to start or cannot open the database:

1. Do not delete the upgraded database.
2. Keep the error message and the application version.
3. Restore the pre-upgrade `.cmdb` and `.meta` pair from your backup.
4. Reinstall the previous application version from GitHub Releases.

```bash
cp /path/to/backup/inventory.cmdb /path/to/backup/inventory.cmdb.meta .
```

If the database was opened by a newer schema version, the older application may
refuse it. Restoring both files from the backup is the reliable rollback.

## Verify after upgrading

1. Open the database with the master passphrase.
2. Check the inventory count and a few recent CIs.
3. Open **Relationships** and **Dependency Map**.
4. For a scanner release, choose a small target such as a single test host and
   run a scan with **Discovery**. Confirm that nmap is available.
5. Run **Audit verify** to confirm the audit hash chain is intact.

If any step fails, stop using the upgraded database, preserve a copy, and
restore the backup before retrying.

## Upgrading multiple machines

Each desktop-local installation has its own database. Server mode centralizes one
database behind one server process for multiple users; it is not a shared-file
mode. Do not place the same database on a shared drive for simultaneous use.
Copy a database only while the application or server is stopped, and copy the
`.meta` file with it. Server administrators can instead use online **Backup**
and **Restore**; there is no multi-writer coordination.
