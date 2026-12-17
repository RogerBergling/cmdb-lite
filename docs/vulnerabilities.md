# Vulnerability assessment

The **Vulnerabilities** tab matches software installed on agent-managed hosts
against public vulnerability feeds and shows every configuration item in the
inventory, including the ones that cannot be assessed yet.

`cmdb-server` pulls and processes the public feeds. Inventory, agent reports,
and CMDB data are never uploaded to a feed provider. Each sync only sends HTTPS
`GET` requests for public feed files.

## Sources

| Feed | URL | Use |
|---|---|---|
| Ubuntu Canonical OVAL CVE definitions | `https://security-metadata.canonical.com/oval/com.ubuntu.<codename>.cve.oval.xml.bz2` | Package version matching for Ubuntu releases (for example `noble` for 24.04). |
| Debian OVAL definitions | `https://www.debian.org/security/oval/oval-definitions-<codename>.xml.bz2` | Source-package version matching for Debian 10–13 (`buster`, `bullseye`, `bookworm`, `trixie`). |
| Red Hat OSV static archive | `https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip` | RPM matching for Red Hat Enterprise Linux 8, 9, and 10 packages. |
| CISA Known Exploited Vulnerabilities | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Enrichment flag (`KEV`) for matched CVEs. |
| FIRST EPSS | `https://epss.cyentia.com/epss_scores-current.csv.gz` | Enrichment score (`EPSS`) for matched CVEs. |

Distribution security trackers are the primary matching sources instead of
NVD because they describe the fixed package versions shipped for a specific
distribution release, including backported fixes.

The CISA KEV and FIRST EPSS feeds are enrichment only. They do not create
matches by themselves.

## Phase 1 scope and coverage

Phase 1 matches package inventory reported by `cmdb-agent`:

| Agent platform | Matching | Notes |
|---|---|---|
| Ubuntu 14.04–26.10 releases listed in the server codename map | DEB binary packages | Compares installed DEB versions with the OVAL fixed version. |
| Debian 10, 11, 12, and 13 | DEB source packages | Uses the dpkg `Source` package and source version. |
| Red Hat Enterprise Linux 8, 9, and 10 | RPM binary packages | Uses Red Hat OSV ecosystems for the matching major release. |
| Fedora, Kali, Windows, and all other platforms | Not supported | Appear as **Unassessed** until a supported feed and matching rule is added. |

Generic CI product/version attributes are not matched in this phase. A CI with
no active linked agent, no reported package inventory, an unsupported platform,
no synchronized feed for its platform, or a failed latest feed sync with no
active matches is shown as **Unassessed** with the reason. Assessed CIs with no
matching CVEs are shown as **No matches**.

All CIs appear in the default **By CI** view. Matches from agents that are not
linked to a CI appear under **Unlinked agent matches** and in the **By CVE**
view.

Debian source-package matching requires the updated agent that reports the
dpkg `Source` package and version (`source_package` and `source_version`).
Older reports use the binary package name and version as a fallback and can
miss or approximate Debian source-package matches until the agent sends a new
report.

## Matching behavior

- **Ubuntu OVAL:** collects `dpkginfo_test` package checks and compares the
  installed binary package version against the OVAL fixed version using Debian
  version ordering. A package at or above the fixed version is not matched.
- **Debian OVAL:** uses the OVAL source package (`product`) and fixed version
  against the agent's reported source package and source version. A package at
  or above the fixed version is not matched.
- **Red Hat OSV:** reads records from the Red Hat OSV archive, keeps affected
  entries in the `Red Hat:enterprise_linux:<major>` ecosystems, and evaluates
  RPM version ranges against the installed RPM version.
- **No fixed version:** a matching vulnerability range without a fixed version
  produces a match with an empty fixed version and medium confidence instead of
  a fabricated fixed package version.
- **Confidence:** version-backed matches use `high`; ranges without a fixed
  version use `medium`.
- **Severity and scores:** CVSS v3 vectors are scored when a numeric score is not
  provided. Severity is derived from the CVSS score where a score is available;
  Debian OVAL records without CVSS data remain `unknown`.
- **KEV and EPSS:** applied to matched advisories by CVE ID. KEV is shown as a
  badge; EPSS is shown as a percentage.
- **Deduplication:** a match is uniquely identified by CVE, source, agent, and
  application key. The same CVE affecting multiple packages on a host appears as
  separate package matches.

Matching uses package versions from agent reports at the time of the latest
report. Ephemeral containers, Snap/Flatpak applications, kernel module internals,
and software installed outside the package database are not part of Phase 1.
The feeds are upstream data; review source advisories and evidence before making
critical remediation decisions.

## Viewing and triage

Open the **Vulnerabilities** tab:

- **By CI** is the default. Every CI appears with its assessment badge, linked
  agent metadata, and matching CVEs. Unassessed CIs show the reason.
- **By CVE** groups active matches by CVE with severity, CVSS, KEV, EPSS,
  affected hosts, and status counts.
- Filters cover free-text search (CI, host, CVE, package), severity, match
  status, and CI assessment.
- Open a CVE from either view to see the advisory description, CVSS vector,
  references, affected package matches, evidence, and status controls.
- **Sources** shows each feed's status, last sync time, advisory and match
  counts, duration, and last error.
- Administrators can click **Sync now** in server mode. The button is hidden
  or disabled when automatic sync is disabled on the server.

Match statuses are:

| Status | Meaning |
|---|---|
| `open` | Newly imported or reopened match needing triage. |
| `acknowledged` | Reviewed and accepted as a real finding. |
| `false_positive` | Reviewed and rejected as a false positive. |
| `ignored` | Reviewed and intentionally deferred or ignored. |
| `resolved` | No longer matched, or marked resolved by an analyst. |

Every manual status change is recorded in the `audit_log` and in the match
history (`cve_match_events`). History is available from the History button on
each match in the CVE detail dialog. Automatic sync transitions are also
recorded as history:

- `imported`: a new match is created with status `open`.
- `resolved`: a previously active match disappears from a successful feed sync;
  open or acknowledged matches become `resolved`.
- `reopened`: a resolved match reappears and is reset to `open`.
- `reappeared`: an inactive match with another status becomes active again.

A failed feed sync records the source error but keeps the previously imported
matches. Stale-match resolution only runs after a successful sync.

## Schedule and operation

`cmdb-server` syncs feeds on startup and then every `--cve-sync-interval`
(default `6h`). The interval accepts `1h` through `168h`; `0` disables automatic
sync and the manual action. The packaged systemd service and the server/demo
container entrypoints expose this as `CMDB_CVE_SYNC_INTERVAL` in their
environment files. The server fetches feeds sequentially with HTTPS and bounded
request sizes, writes a temporary mode-0600 NDJSON file, imports it into the
encrypted database in one savepoint, and deletes the temporary file.

Feed sync failures are logged and shown in the Sources table. The next scheduled
run or an administrator **Sync now** retries the feed; there is no exponential
backoff in Phase 1.

There is no OpenPGP signature verification or incremental conditional fetch in
Phase 1. Transport security relies on HTTPS. Treat feed availability as external
and test the deployment's egress policy before enabling scheduled sync in a
restricted network.

A full Ubuntu OVAL sync parses the distribution XML in memory and can use
several hundred MiB of transient memory while matching. The default 1 GiB
container limit is sufficient, but avoid running the sync alongside other
memory-heavy jobs on a constrained host and allow headroom if the container
limit is lowered.

## Reports

The Vulnerabilities tab exports the current assessment as PDF, CSV, or JSON:

- **PDF:** a simple landscape A4 table with CI, assessment, CVE, severity, CVSS,
  KEV, package, installed and fixed versions, and status.
- **CSV:** one row per active match plus one row for each no-match or unassessed
  CI. Cells beginning with spreadsheet formula characters are neutralized.
- **JSON:** summary counts, feed source status, all CIs with assessment and
  agent metadata, and all active matches with advisory/package fields.

In desktop-local mode the report is saved through the normal file dialog. In
server mode authenticated users download it from
`GET /api/v1/cve/report?format=pdf|csv|json`. Reports are plaintext; store and
delete them according to data-handling policy. Exports are audited with the
format used.

## Relevant database tables

Schema v9 adds the vulnerability tables and the agent source-package columns.
See [`data-model.md`](data-model.md) for the full schema:
`cve_sources`, `cve_advisories`, `cve_matches`, `cve_match_events`, and
`agent_apps.source_package` / `agent_apps.source_version`.

## Validation

`tests/test_cve.c` covers NDJSON import, status/audit/history transitions,
coverage assessment, CSV/JSON/PDF exports, PDF pagination, and error handling.
`tests/test_api.c` covers the CVE API and export methods. Server Go tests cover
Debian/RPM version ordering, CVSS v3 scoring, OVAL/OSV parser fixtures, target
detection, and report route validation.

Optional live Go tests are skipped unless the environment variables are set:

```bash
CMDB_TEST_OVAL_FILE=/path/to/oval.xml.bz2 CMDB_TEST_OVAL_KIND=ubuntu \
  go test -run TestLiveOVALParse -v ./server
CMDB_TEST_OSV_FILE=/path/to/redhat-all.zip \
  go test -run TestLiveRedHatOSV -v ./server
CMDB_TEST_LIVE_CVE=1 go test -run TestLiveCVEFeeds -v ./server
```

The live tests fetch public feeds from the internet; they are not part of the
default offline test suite.

## Security boundaries

- Only authenticated server sessions can call the CVE read/status RPC methods.
- `cve.import_file` and `cve.export_file` are internal server-only RPC methods
  and are not in the browser allowlist.
- The report download route requires a ready authenticated session and writes
  temporary reports inside a private server temporary directory.
- Feed URLs are fixed HTTPS URLs in `cmdb-server`; no user-supplied URL is
  fetched.
- CVE descriptions, references, package names, and evidence are bounded and
  rendered as text in the UI. External reference links are only rendered for
  `http://` and `https://` URLs.
