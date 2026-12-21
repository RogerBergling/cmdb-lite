# Backups and restore

`cmdb-lite` stores everything in one encrypted `.cmdb` database plus a
`<database>.meta` sidecar. A usable backup is always the **pair**. The `.meta`
file contains the Argon2id salt and KDF parameters; without it the database
cannot be opened.

## In-app backup

1. Unlock the database.
2. Press **Backup** in the top bar.
3. Choose a new path ending in `.cmdb`.
4. The application writes the database and `<backup>.meta` sidecar.

The backup uses SQLite's online backup API, so it is consistent while the
database is open and includes committed WAL content. The copy remains encrypted
with the same master passphrase. The application refuses to overwrite an
existing `.cmdb` or `.meta` file.

The derived SQLCipher key is kept in process memory while the database is open
so backup does not ask for the passphrase again. It is zeroized on close and is
never written to disk.

Server-mode accounts, TOTP secrets, and recovery-code hashes live in the same
encrypted database under the `app_meta` key `auth.state`. Application inventory,
agent credentials (as hashes), report history, and change events live in the
agent tables. Schema v7 added the IP planner subnets and address assignments,
schema v8 added multi-port IP records and the optional network CI link,
schema v9 added vulnerability assessment tables and agent source package
fields, schema v10 added CI product match tables, schema v11 added advisory
enrichment fields, the `cve_enrichment` lookup cache, and seeded CPE fields,
schema v12 added product-match `fixed_version` values, schema v13 added
`vendor_wont_fix` status support and CVE-level bulk triage dispositions, and
schema v14 added accepted-risk metadata, vendor/VEX statuses, posture history
snapshots, and VEX statements, and schema v15 adds first-class container records
(`containers`/`container_events`) and imported SBOM artifact records
(`artifacts`/`artifact_events`). A database backup therefore includes
authentication state, agent identity, current software (including Flatpak/Snap,
Docker container/image metadata, scanned container packages and language
dependencies, synthetic SBOM import agents/components, and per-user Windows
apps), first-class container/artifact metadata and history, agent/SBOM change
history, planned IP addresses, ports, network links, vulnerability
matches/status history, risk/triage/vendor metadata, posture history, product
matches, bulk triage dispositions, VEX statements, and advisory enrichment
data. Restore tests must include login, TOTP, recovery-code validation, the
Applications view, the IP Planner, and the Vulnerabilities view. Sessions are memory-only and are not part of a backup;
restarting the server logs everyone out.

Opening a server-managed database in local desktop mode bypasses application
logins. The database passphrase is the only gate in that mode.

## Manual backup while the application is closed

If the application is locked or closed, copying the files is also safe:

```bash
cp inventory.cmdb inventory.cmdb.meta /path/to/backup/
```

Do not copy a live database while it is open if you are not using the in-app
backup. Use **Backup** instead.

## Server mode

`cmdb-server` exposes authenticated administrator-only online backup and restore
endpoints and UI actions (ordinary authenticated users cannot call them):

- **Backup:** `POST /api/v1/backup` (requires an admin session, CSRF token, and
  a ready MFA/recovery state) runs `db.backup_to` in the C core using SQLite's
  online backup API, then streams a single encrypted zip containing
  `inventory.cmdb` and `inventory.cmdb.meta`. The backup remains encrypted with
  the current database passphrase. Keep the zip and passphrase separate.
- **Restore:** `POST /api/v1/restore` accepts an encrypted backup zip up to 512
  MB (expanded database limit 1 GiB), validates the extracted pair with the
  server's configured database passphrase, writes a pre-restore safety pair to
  `--backup-dir` (default `<database dir>/backups`, retaining the newest five
  `pre-restore-*.cmdb` pairs), atomically replaces the live database, reloads
  auth state from the restored database, and revokes all sessions. The browser
  then returns to the login page. Invalid zips, unexpected entries, wrong
  passphrases, active scans, or missing files are rejected and leave the current
  database open.

Keep `--backup-dir` on the encrypted database's protected volume (mode `0700`).
Safety backups are encrypted and contain `auth.state`; apply the same retention
and off-host copy policy as manual backups. A server restore requires the backup
to be readable with the server's configured passphrase; backups created with a
different passphrase must be restored offline to a separate database.

Stopping the service also ends all sessions. For offline maintenance or
rollback, stop `cmdb-server`, copy the `.cmdb` and matching `.meta` pair
together, then restart. Keep the state directory `0700` and run the service with
`UMask=0077` so newly created WAL/SHM files are not group/world-readable.

## Restore

### In-app restore to a new path

1. On the unlock screen, choose **Restore a backup to a new database…**.
2. Select the backup `.cmdb` file. Its `.meta` sidecar must be next to it.
3. Choose a **new** destination path that does not exist.
4. Confirm the restore.
5. Enter the passphrase that was active when the backup was created.

The in-app restore copies the database and creates the matching `.meta` sidecar.
It never overwrites an existing database. To replace a database, restore to a
new path first, verify it, and then switch to it.

The **Audit** tab can verify the restored chain.

### Manual restore

1. Close `cmdb-lite`.
2. Keep the current database and `.meta` somewhere safe.
3. Copy the backup pair back to the path you want to use:

   ```bash
   cp /path/to/backup/inventory.cmdb .
   cp /path/to/backup/inventory.cmdb.meta .
   ```

4. Start `cmdb-lite`, choose **Open database**, and enter the passphrase.
5. Run **Audit verify** and inspect a few CIs.

If the backup was created with a different passphrase, the current passphrase
will not open it. Use the passphrase that was active when the backup was taken.

## Backup policy for the production rollout

Desktop-local mode provides **manual in-app backup** and **automatic
pre-migration backup**. Server mode provides admin-triggered online encrypted
zip backup/restore and pre-restore safety backups. Neither mode provides
configured automatic or scheduled backups yet.

The planned go-live requirement is configurable backup policy:

- manual backup remains available;
- automatic backup on a configurable interval;
- optional backup on application lock/exit;
- configurable destination directory;
- retention count or age;
- last-run status and failure visibility;
- restore verification instructions.

Until that is implemented, use the manual **Backup** action (desktop file
dialog or server admin zip download) and an external scheduler or file-copy
procedure. Do not describe the current release as having scheduled backups.

## What is not included

- Passphrase recovery. A lost passphrase cannot be recovered.
- Passphrase rotation. It is a future milestone; changing the passphrase
  requires a migration tool.
- Configurable automatic/scheduled backups. Current backups are manual/on
  demand plus automatic pre-migration and pre-restore safety backups.
- A plaintext export of the database. Exports such as `.drawio` are intentionally
  plaintext files chosen by the user.

## Verification

- A backup is not a substitute for testing a restore.
- Keep at least one backup off the machine.
- Backups remain encrypted; protect the passphrase separately.
- Store backups on media that is not world-writable.
