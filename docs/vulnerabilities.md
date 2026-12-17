# Vulnerability assessment

The **Vulnerabilities** tab matches software installed on agent-managed hosts
and product/version attributes on configuration items (CIs) against public
vulnerability feeds. It shows every CI in the inventory, including the ones
that cannot be assessed yet.

`cmdb-server` pulls and processes the public feeds. Inventory, agent reports,
and CMDB data are never uploaded to a feed provider. Each sync only sends HTTPS
`GET` requests for public feed files.

## Sources

| Feed | Source ID / kind | URL | Use |
|---|---|---|---|
| Ubuntu Canonical OVAL CVE definitions | `ubuntu:<major.minor>` / `ubuntu-oval` | `https://security-metadata.canonical.com/oval/com.ubuntu.<codename>.cve.oval.xml.bz2` | Binary package version matching for Ubuntu releases (for example `noble` for 24.04). |
| Debian OVAL definitions | `debian:<codename>` / `debian-oval` | `https://www.debian.org/security/oval/oval-definitions-<codename>.xml.bz2` | Source-package version matching for Debian 10–13 (`buster`, `bullseye`, `bookworm`, `trixie`). |
| Red Hat OSV static archive | `redhat:<major>` / `redhat-osv` | `https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip` | RPM matching for Red Hat Enterprise Linux 8, 9, and 10 packages. |
| Kali Linux (Debian Security Tracker approximation) | `kali:rolling` / `debian-tracker-kali` | `https://security-tracker.debian.org/tracker/data/json` | Source-package matching for Kali Linux Rolling using Debian testing (`forky`) as an upstream approximation. |
| Fedora updateinfo | `fedora:<major>` / `fedora-updateinfo` | `https://dl.fedoraproject.org/pub/fedora/linux/updates/<major>/Everything/x86_64/repodata/repomd.xml` | RPM binary package matching for Fedora stable security updates; the server follows the repomd `updateinfo` link to its `.xml.zst` file. |
| NIST NVD CPE product matching | `nvd-cpe` / `nvd-cpe` | `https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz` (baseline) and `.../CVE-modified.json.xz` (incremental) | CPE vendor/product/version range matching for CIs with product mapping attributes. |
| CISA Known Exploited Vulnerabilities | `cisa-kev` / `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Enrichment flag (`KEV`) for matched CVEs. |
| FIRST EPSS | `first-epss` / `epss` | `https://epss.cyentia.com/epss_scores-current.csv.gz` | Enrichment score (`EPSS`) for matched CVEs. |

Distribution security trackers are the primary host-package matching sources
instead of NVD because they describe the fixed package versions shipped for a
specific distribution release, including backported fixes. NVD is used only
for CI product/version mapping through its public CVE 2.0 JSON data, mirrored
by the community `fkie-cad/nvd-json-data-feeds` GitHub releases. No NVD API key
or per-CI NVD API query is used.

The CISA KEV and FIRST EPSS feeds are enrichment only. They do not create
matches by themselves.

### Kali and Fedora approximations

- **Kali Linux** mostly tracks Debian testing. The `kali:rolling` source reads
  the Debian Security Tracker JSON and evaluates the `forky` (Debian testing)
  suite. Kali-specific packages, rebuilds, and patches can differ from Debian,
  so treat these matches as an upstream approximation and confirm against the
  Kali advisory or package changelog before remediation decisions.
- **Fedora** reads the stable `updateinfo` repository metadata, keeps updates
  of type `security`, extracts CVE IDs from update titles, summaries,
  descriptions, and references, and compares installed RPM versions with the
  fixed non-source package NVRs (`epoch:version-release`). The repository path
  uses `Everything/x86_64`, while the updateinfo document describes packages for
  all architectures; matches are by package name.

## Phase 1 scope and coverage

Phase 1 matches package inventory reported by `cmdb-agent` and mapped CI
product attributes:

| Target | Matching | Notes |
|---|---|---|
| Ubuntu 14.04–26.10 releases listed in the server codename map | DEB binary packages | Compares installed DEB versions with the OVAL fixed version. |
| Debian 10, 11, 12, and 13 | DEB source packages | Uses the dpkg `Source` package and source version. |
| Red Hat Enterprise Linux 8, 9, and 10 | RPM binary packages | Uses Red Hat OSV ecosystems for the matching major release. |
| Kali Linux Rolling | DEB source packages | Uses the Debian Security Tracker `forky` suite approximation with the dpkg `Source` package and source version. |
| Fedora Linux with a numeric major release | RPM binary packages | Uses stable Fedora security `updateinfo` package NVRs. |
| Any CI with complete product mapping attributes | NVD CPE product matching | Uses `nvd-cpe`; no agent is required. |
| Windows and all other platforms without a product mapping | Not supported | Appear as **Unassessed** until a supported feed/mapping or matching rule is available. |

A CI with no active linked agent, no reported package inventory, an
unsupported platform, no synchronized feed for its platform, or a failed latest
feed sync with no active matches is shown as **Unassessed** with the reason.
Assessed CIs with no matching CVEs are shown as **No matches**. A CI can have
both agent package matches and product mapping matches; it is **Affected** if
either produces an active match.

All CIs appear in the default **By CI** view. Matches from agents that are not
linked to a CI appear under **Unlinked agent matches** and in the **By CVE**
view.

Debian and Kali source-package matching require the updated agent that reports
the dpkg `Source` package and version (`source_package` and `source_version`).
Older reports use the binary package name and version as a fallback and can
miss or approximate source-package matches until the agent sends a new report.

## CI product/version mapping

A CI is mapped to an NVD product from its attributes (attribute keys are
matched case-insensitively). Mapping is optional and works for any CI type.

| Mapping field | Attribute priority (first non-empty wins) |
|---|---|
| Vendor | `cpe_vendor`, vendor parsed from `cpe`, `vendor` |
| Product | `cpe_product`, product parsed from `cpe`, `product`, `model`, `engine`, `technology` |
| Version | `cpe_version`, version parsed from `cpe`, `version`, `firmware` |

- `cpe` is a CPE 2.3 formatted string such as
  `cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*`. A wildcard version
  (`*` or `-`) in the CPE string is treated as absent so the separate version
  attribute can supply it.
- For example, a firewall CI with `vendor=Acme Networks`, `model=Edge 1000`,
  and `firmware=v1.2.3` maps to vendor `acme_networks`, product `edge_1000`, and
  version `1.2.3`.
- Vendor and product are normalized to lowercase CPE-style slugs: letters,
  digits, `.`, `-`, and `+` are kept; runs of other characters become a single
  `_` and trailing `_` is removed. Version values have a leading `v` or `V`
  stripped when followed by a digit.
- A mapping is complete only when vendor, product, and version are all present.
  If any mapping attribute is set but a required part is missing, the CI cannot
  be product-assessed and reports
  `Product mapping requires vendor, product, and version` unless an agent
  assessment covers it.

### NVD product matching and sync strategy

- Only NVD `cpeMatch` entries with `vulnerable: true` are considered. The
  match compares the CPE vendor and product (fields 3 and 4 of the criteria)
  and evaluates the mapped version against the criteria version and any
  `versionStartIncluding`, `versionStartExcluding`, `versionEndIncluding`, or
  `versionEndExcluding` bounds using CPE version ordering.
- An exact criteria version must equal the mapped version (`high` confidence).
  Version ranges use `high` confidence with the range recorded in evidence. A
  wildcard criteria version with no range matches any mapped version at
  `medium` confidence. A criteria version of `-` (not applicable) does not
  match. Product matches leave `fixed_version` empty because NVD CPE data does
  not name a fixed release.
- Matching is intentionally a conservative approximation of NVD
  configurations: it uses vendor, product, and version only, ignores the CPE
  `part` and other attributes, and treats all vulnerable `cpeMatch` nodes as a
  union rather than evaluating Boolean `AND`/`OR`/`negate` configuration logic.
  Review the stored CPE criteria and evidence before acting on a product match.
- The server records a fingerprint of all complete CI mappings in
  `cve_sources.checksum` for `nvd-cpe` (instead of a downloaded archive hash).
  It downloads the full `CVE-all.json.xz` baseline when there is no previous
  `ok` state, the mapping fingerprint changed, the prior `nvd-cpe` status was
  not `ok`, or the last successful sync is older than 6 days. Otherwise it
  downloads only `CVE-modified.json.xz`.
- Incremental sync resolves stale `nvd-cpe` matches only for CVEs present in the
  modified feed (the import carries a CVE scope list). Matches for CVEs not in
  that feed remain active. A full sync resolves every active `nvd-cpe` match
  that is not produced by the new full result.
- When no CI has a complete product mapping, the NVD download is skipped. If a
  prior `nvd-cpe` source exists, an empty successful result clears its active
  product matches (recording normal resolved history).
- A failed NVD fetch or parse records an error on `nvd-cpe` and keeps the
  previous matches. The next sync performs a full download.
- Product matches are stored in separate `cve_product_matches` and
  `cve_product_match_events` tables (schema v10), not as synthetic agents.
  They are merged into the same By CI/By CVE views, status workflow, audit
  history, and reports as agent package matches.

The full NVD baseline is about 121 MB compressed and roughly 3.5 GB
decompressed. The server fetches the compressed download into memory and
streams it through xz/JSON parsing, so a first full sync can take a minute or
more and needs headroom inside the 1 GiB default container limit. The
incremental feed is roughly 2.2 MB compressed and normally completes quickly.

## Matching behavior

- **Ubuntu OVAL:** collects `dpkginfo_test` package checks and compares the
  installed binary package version against the OVAL fixed version using Debian
  version ordering. A package at or above the fixed version is not matched.
- **Debian OVAL:** uses the OVAL source package (`product`) and fixed version
  against the agent's reported source package and source version. A package at
  or above the fixed version is not matched.
- **Kali (Debian Security Tracker):** reads the tracker JSON for the `forky`
  suite. A package is matched when the `forky` entry is `resolved` with a
  concrete fixed version below the installed source version, or when the entry
  is `open` (matched with medium confidence and no fixed version). Entries with
  fixed version `0`, `undetermined` entries, and other statuses are skipped.
- **Fedora updateinfo:** keeps stable `type="security"` updates, extracts CVE
  IDs from update titles, summaries, descriptions, and references, and matches
  installed RPM binary packages strictly below the fixed NVR from non-source
  packages. Installed/fixed comparison uses RPM version ordering including
  epoch, version, and release.
- **Red Hat OSV:** reads records from the Red Hat OSV archive, keeps affected
  entries in the `Red Hat:enterprise_linux:<major>` ecosystems, and evaluates
  RPM version ranges against the installed RPM version.
- **NVD product mapping:** see the rules above; it compares mapped product
  vendor/product/version against vulnerable CPE criteria and ranges.
- **No fixed version:** a matching vulnerability without a fixed version
  produces a match with an empty fixed version and medium confidence instead of
  a fabricated fixed package version.
- **Confidence:** version-backed matches use `high`; ranges or open entries
  without a fixed version use `medium`.
- **Severity and scores:** CVSS v3 vectors are scored when a numeric score is
  not provided. Severity is derived from the CVSS score where a score is
  available; Debian/Kali tracker records without CVSS data map recognized
  tracker urgency values (`critical`/`urgent`, `high`/`important`,
  `medium`/`moderate`, `low`/`negligible`/`unimportant`) and otherwise remain
  `unknown`.
- **KEV and EPSS:** applied to matched advisories by CVE ID. KEV is shown as a
  badge; EPSS is shown as a percentage.
- **Deduplication:** an agent package match is uniquely identified by CVE,
  source, agent, and application key. A product match is uniquely identified by
  CVE, source, CI, and normalized product key. The same CVE affecting multiple
  packages or products appears as separate match entries.

Matching uses package versions from agent reports at the time of the latest
report and CI attributes at sync time. Ephemeral containers, Snap/Flatpak
applications, kernel module internals, and software installed outside the
package database are not part of agent matching. The feeds are upstream data;
review source advisories and evidence before making critical remediation
decisions.

## Viewing and triage

Open the **Vulnerabilities** tab:

- **By CI** is the default. Every CI appears with its assessment badge, linked
  agent metadata or product mapping, and matching CVEs. Product-only CIs show
  the normalized `vendor/product version` mapping. Unassessed CIs show the
  reason.
- **By CVE** groups active matches by CVE with severity, CVSS, KEV, EPSS,
  affected hosts/CI, and status counts.
- Filters cover free-text search (CI, host, vendor, CVE, product/package, CPE),
  severity, match status, and CI assessment.
- Open a CVE from either view to see the advisory description, CVSS vector,
  references, package or product matches, vendor/CPE evidence, and status
  controls.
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
history (`cve_match_events` for agent matches, `cve_product_match_events` for
product matches; the unified history API merges both). History is available
from the History button on each match in the CVE detail dialog. Automatic sync
transitions are also recorded as history:

- `imported`: a new match is created with status `open`.
- `resolved`: a previously active match disappears from a successful feed sync,
  or is outside an incremental scope; open or acknowledged matches become
  `resolved`.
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
encrypted database in one savepoint, and deletes the temporary file. The NVD
product sync runs at the end of each sync pass, after supported distribution
feeds, and also runs when there are no supported agent targets but complete
product mappings exist.

Feed sync failures are logged and shown in the Sources table. The next scheduled
run or an administrator **Sync now** retries the feed; there is no exponential
backoff.

There is no OpenPGP signature verification or conditional fetch for the
distribution feeds in Phase 1; NVD product sync alone chooses between its full
and modified feeds using the mapping fingerprint and six-day refresh rule.
Transport security relies on HTTPS. Redirects are followed only when they stay
on HTTPS (at most five). Treat feed availability as external and test the
deployment's egress policy before enabling scheduled sync in a restricted
network.

A full Ubuntu OVAL sync parses the distribution XML in memory and can use
several hundred MiB of transient memory while matching. The full NVD baseline
download is about 121 MB compressed and streams roughly 3.5 GB decompressed.
The default 1 GiB container limit is sufficient for normal use, but avoid
running the sync alongside other memory-heavy jobs on a constrained host and
allow headroom if the container limit is lowered.

### Egress hosts

Allow outbound HTTPS `GET` to these fixed public hosts when feed sync is
enabled (or set `--cve-sync-interval=0` / `CMDB_CVE_SYNC_INTERVAL=0`):

- `security-metadata.canonical.com`
- `www.debian.org`
- `security-tracker.debian.org`
- `osv-vulnerabilities.storage.googleapis.com`
- `dl.fedoraproject.org`
- `github.com` and its release asset redirect host
  `release-assets.githubusercontent.com`
- `www.cisa.gov`
- `epss.cyentia.com`

Only public feed files are fetched; no inventory or CMDB data is uploaded.

## Reports

The Vulnerabilities tab exports the current assessment as PDF, CSV, or JSON:

- **PDF:** a simple landscape A4 table with CI, assessment, CVE, severity,
  CVSS, KEV, product/package, installed/mapped version, fixed version, and
  status.
- **CSV:** one row per active match (agent or product) plus one row for each
  no-match or unassessed CI. Columns include `vendor` and `cpe` alongside
  package, source package, fixed version, severity, enrichment, and evidence
  fields. Cells beginning with spreadsheet formula characters are neutralized.
- **JSON:** summary counts, feed source status, all CIs with assessment,
  reason, product mapping, and agent metadata, and all active matches with
  advisory/package/vendor/CPE fields.

In desktop-local mode the report is saved through the normal file dialog. In
server mode authenticated users download it from
`GET /api/v1/cve/report?format=pdf|csv|json`. Reports are plaintext; store and
delete them according to data-handling policy. Exports are audited with the
format used.

## Relevant database tables

Schema v10 is current. Schema v9 added the vulnerability tables and the agent
source-package columns; schema v10 adds the CI product match tables:

- `cve_sources`, `cve_advisories`, `cve_matches`, `cve_match_events`
- `cve_product_matches`, `cve_product_match_events`
- `agent_apps.source_package` / `agent_apps.source_version`

See [`data-model.md`](data-model.md) for the full schema.

## Validation

`tests/test_cve.c` covers NDJSON import, status/audit/history transitions,
coverage assessment, product mapping attributes, product match import and
incremental/full stale resolution, CSV/JSON/PDF exports, PDF pagination, and
error handling. `tests/test_api.c` covers the CVE API and export methods. Server
Go tests cover Debian/RPM/CPE version ordering, CVSS scoring, OVAL/OSV/Fedora/
Kali/NVD parser and matching fixtures, target detection, product mapping
normalization and fingerprinting, and report route validation.

Optional live Go tests are skipped unless the environment variables are set:

```bash
CMDB_TEST_OVAL_FILE=/path/to/oval.xml.bz2 CMDB_TEST_OVAL_KIND=ubuntu \
  go test -run TestLiveOVALParse -v ./server
CMDB_TEST_OSV_FILE=/path/to/redhat-all.zip \
  go test -run TestLiveRedHatOSV -v ./server
CMDB_TEST_LIVE_CVE=1 go test -run TestLiveCVEFeeds -v ./server
CMDB_TEST_FEDORA_UPDATEINFO=/path/to/updateinfo.xml.zst \
  CMDB_TEST_KALI_TRACKER=/path/to/debian-tracker.json \
  CMDB_TEST_NVD_FEED=/path/to/CVE-modified.json.xz \
  go test -run TestOptionalLiveNewFeeds -v ./server
```

The live tests fetch or consume public feed files; they are not part of the
default offline test suite.

## Security boundaries

- Only authenticated server sessions can call the CVE read/status RPC methods.
- `cve.import_file` and `cve.export_file` are internal server-only RPC methods
  and are not in the browser allowlist.
- The report download route requires a ready authenticated session and writes
  temporary reports inside a private server temporary directory.
- Feed URLs are fixed HTTPS URLs in `cmdb-server`; no user-supplied URL is
  fetched. Redirects must remain HTTPS and are limited to five hops.
- CVE descriptions, references, package/product names, CPE criteria, and
  evidence are bounded and rendered as text in the UI. External reference links
  are only rendered for `http://` and `https://` URLs.
