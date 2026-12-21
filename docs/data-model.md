# Data model

The database is a single SQLCipher file. All tables live in the same encrypted
file. Schema version 15 is created and migrated by `src/core/schema.c`.

Schema v15 adds first-class container inventory/history (`containers`,
`container_events`) and imported SBOM artifact records/history (`artifacts`,
`artifact_events`), plus indexes and CI-delete triggers for owner links.
Schema v14 adds the `accepted_risk` match status and triage metadata columns
(`owner`, `justification`, `mitigation`, `expires_at`) plus vendor-status columns
(`vendor_status`, `vendor_status_source`, `vendor_status_note`) to agent and
product matches and dispositions, rebuilds those tables while preserving rows,
dispositions, and event history, and adds `cve_posture_history` and
`cve_vex_statements`. Schema v13 adds the `vendor_wont_fix` match status,
rebuilds `cve_matches`/`cve_product_matches` status constraints while preserving
rows and event history, adds `cve_dispositions` for CVE-level bulk triage, and
makes non-actionable statuses produce the `handled` CI assessment. Schema v12 added
`fixed_version` to `cve_product_matches` for NVD-derived fixed versions. Schema
v11 added advisory enrichment columns (`cwe_json`, `ssvc_json`, `aliases_json`,
`euvd_id`, `enrichment_json`), the `cve_enrichment` lookup cache table, and
seeded `cpe`, `cpe_vendor`, `cpe_product`, and `cpe_version` fields on Router,
Switch, and Firewall CI types. Schema v10 added CI product matching
tables (`cve_product_matches` and `cve_product_match_events`). Schema v9 added
vulnerability assessment tables
(`cve_sources`, `cve_advisories`, `cve_matches`, and `cve_match_events`) and the
agent `source_package` and `source_version` columns for Debian/Kali
source-package matching. Schema v8 added multi-port IP service records and an
optional network CI link on subnets. Schema v7 added the IP planner tables
(`ip_subnets` and `ip_addresses`). Schema v6 added host facts to the agent
record and a `kernel_version` field to the seeded compute CI types. Schema v5
added the application-inventory agent tables. Schema v4 added the relationship
impact fields, the Service CI type, and the managed category tables.
Authentication state is still a JSON document in `app_meta`, not a typed table
set.

## `app_meta`

Key/value application metadata stored inside the encrypted database.

| Key | Meaning |
|---|---|
| `schema_version` | Integer schema version; currently `15`. |
| `created_at` | Database creation timestamp (UTC). |
| `app_version` | Application version that created/updated the schema. |
| `ui.theme` | Optional `system`, `light`, or `dark` preference. |

The KDF salt and parameters are stored in the sidecar `.meta` file, not in this
table. They are not secret, but the database cannot be opened without them.

## `ci_categories`

Managed grouping for CI types.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `name` | TEXT | Unique, case-insensitive. |
| `description` | TEXT | Free text. |
| `color` | TEXT | Optional display colour. |
| `sort_order` | INTEGER | Ordering in the type list. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Seeded categories: Compute, Network, Applications, Services, and Other.

## `ci_types`

User-defined CI types assigned to a managed category.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `name` | TEXT | Unique, case-insensitive. |
| `description` | TEXT | Free text. |
| `icon` | TEXT | Optional icon key for the UI. |
| `color` | TEXT | Optional display colour. |
| `category` | TEXT | Category UUID, or empty for uncategorised. The column name is retained for compatibility; it references `ci_categories.id`. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

The application seeds editable examples: Linux Server, Windows Server, Virtual
Machine, Router, Switch, Firewall, Web Application, Database, Business Service,
Cloud Service, Network, Other, and Service. The `Service` type represents a
technical function such as DNS, SMTP, or NTP and has fields for service type,
endpoint, port, protocol, availability mode, and scope.

## `ci_type_fields`

Custom field definitions belonging to a CI type.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `type_id` | TEXT | FK to `ci_types.id`, cascade delete. |
| `field_key` | TEXT | `[a-z][a-z0-9_]{0,63}`; unique per type, case-insensitive. |
| `label` | TEXT | Display label. |
| `field_type` | TEXT | `text`, `number`, `date`, `boolean`, `url`, or `select`. |
| `required` | INTEGER | `0` or `1`. |
| `options_json` | TEXT | JSON array of select options. |
| `sort_order` | INTEGER | UI ordering. |

## `cis`

Configuration items.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `name` | TEXT | Required, maximum 255 bytes. Not unique; name resolution requires uniqueness. |
| `type_id` | TEXT | FK to `ci_types.id`, restrict delete while in use. |
| `description` | TEXT | Maximum 4,095 bytes. |
| `environment` | TEXT | Free text. |
| `status` | TEXT | Free text. |
| `business_service` | TEXT | Free text. |
| `technical_owner` | TEXT | Free text. |
| `support_team` | TEXT | Free text. |
| `criticality` | TEXT | Free text. |
| `hosting_location` | TEXT | Free text. |
| `external_id` | TEXT | Optional; unique when non-empty. Used for idempotent imports. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Indexes: case-insensitive name, type, and a partial unique index on
`external_id`.

`Dependencies` is not a column. It is derived from `relationships`.

## `ci_attributes`

Custom attribute values.

| Column | Type | Notes |
|---|---|---|
| `ci_id` | TEXT | FK to `cis.id`, cascade delete. |
| `field_key` | TEXT | Case-insensitive key. |
| `value` | TEXT | Maximum 4,095 bytes. |

Primary key: `(ci_id, field_key)`. Attribute keys do not have to be declared in
`ci_type_fields`; this allows imports to preserve extra data and lets the UI
surface it under **Additional attributes**.

## `relationship_types`

Typed edges.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `name` | TEXT | Unique, case-insensitive. |
| `inverse_name` | TEXT | Display name for the inverse direction. |
| `description` | TEXT | Human-readable meaning. |
| `color` | TEXT | Optional display colour. |
| `default_impact` | TEXT | Default impact class for new relationships of this type. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Seeded types: `runs_on`, `uses`, `hosted_in`, `supports`, `depends_on`,
`connects_to`, `member_of`, `manages`, `monitors`, and `provided_by`.
See [`dependencies.md`](dependencies.md) for the impact defaults and semantics.

## `relationships`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `source_id` | TEXT | FK to `cis.id`, cascade delete. |
| `target_id` | TEXT | FK to `cis.id`, cascade delete. |
| `type_id` | TEXT | FK to `relationship_types.id`, restrict delete. |
| `description` | TEXT | Maximum 1,023 bytes. |
| `impact` | TEXT | `availability`, `degraded`, `management`, `monitoring`, or `informational`. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Constraints:

- `UNIQUE(source_id, target_id, type_id)`.
- `CHECK(source_id <> target_id)`.

Indexes on source and target for graph traversal.

## `diagrams`

Persisted `.drawio`-compatible diagrams.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `name` | TEXT | Diagram name. |
| `drawio_xml` | TEXT | `.drawio` XML (`mxfile` / `mxGraphModel` / `mxCell`). |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

The embedded editor stores diagrams here. Edges in the diagram point at CIs by
UUID and may carry a relationship type; connecting nodes creates a real row in
`relationships`.

## Authentication state

Server-mode accounts do **not** add a schema version. Schema v15 keeps the same
`auth.state` JSON document in the existing `app_meta` table (schema v9 added
vulnerability tables and source-package columns, schema v10 added product match
tables, schema v11 added advisory enrichment and lookup caching, schema v12
added product fixed versions, schema v13 added bulk triage dispositions and
additional match statuses, schema v14 added accepted-risk metadata, vendor
statuses, posture history, and VEX/CSAF statements, and schema v15 adds
container/artifact records):

| Key | Contents |
|---|---|
| `auth.state` | Versioned JSON with users, Argon2id password hashes, TOTP secrets/last step, and recovery-code hashes. |
| `ui.theme` | Existing local UI preference. |

Sessions and CSRF tokens are kept in server memory only and are not written to
the database. They are lost on restart. The document, login flows, TOTP,
recovery-code rules, admin flow, and backup implications are documented in
[`authentication.md`](authentication.md).

Keeping `auth.state` in `app_meta` means a normal encrypted database backup
includes accounts and MFA material. There is no separate authentication file to
back up.

## `scan_jobs` and `discovered_assets`

Persisted network-discovery staging.

| `scan_jobs` column | Notes |
|---|---|
| `id` | UUID primary key. |
| `target`, `ports` | Validated scan scope. |
| `method` | `nmap`. |
| `command` | Exact command line shown to the operator. |
| `service_detection`, `os_detection` | Requested flags. |
| `status` | `running`, `completed`, `failed`, `cancelled`, `interrupted`. |
| `started_at`, `finished_at` | ISO 8601 UTC. |
| `host_count`, `truncated` | Result bounds. |
| `error` | Failure detail. |
| `created_at` | Job creation timestamp. |

| `discovered_assets` column | Notes |
|---|---|
| `id` | UUID primary key. |
| `scan_job_id` | FK to `scan_jobs.id`, cascade delete. |
| `ip_address`, `hostname`, `mac_address`, `vendor` | Discovered identity. |
| `os_guess`, `services` | nmap-derived details. |
| `open_ports`, `port_count`, `ports_truncated` | Open-port summary. |
| `review_status` | `pending`, `created`, `merged`, or `ignored`. |
| `matched_ci_id` | CI chosen for a merge/create result, or empty. |
| `created_at` | Staging timestamp. |

Matching suggestions are computed at read time from `ci_attributes` and
`cis.name`; they are not persisted, so they always reflect the current
inventory.

## Application inventory

Schema v5 added five tables for the endpoint agent. They store machine identity,
hashed credentials, report metadata, current software, and append-only change
events.

### `agents`

One row per enrolled host.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `display_name`, `hostname` | TEXT | Operator-facing host identity. |
| `machine_id` | TEXT | OS machine ID; unique when non-empty, used for re-enrollment. |
| `os_family`, `os_name`, `os_version`, `architecture` | TEXT | Host facts from the last enrollment/report. |
| `agent_version` | TEXT | Last reported agent version. |
| `token_hash` | TEXT | BLAKE2b-256 of the per-host token; empty after revocation. |
| `token_prefix` | TEXT | Display prefix only. |
| `status` | TEXT | `active` or `revoked`. |
| `enrolled_at` | TEXT | ISO 8601 UTC. |
| `last_report_at`, `last_seen_ip` | TEXT | Latest successful report metadata. |
| `ip_address` | TEXT | Primary IP address reported by the agent, if available. |
| `serial_number` | TEXT | Hardware serial number where readable. |
| `cpu_cores`, `memory_mb` | INTEGER | Logical CPU count and total memory in MiB. |
| `kernel_version` | TEXT | Linux kernel release or Windows NT build. |
| `ci_id` | TEXT | Optional linked CI; cleared by a trigger when the CI is deleted. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Synthetic SBOM import agents reuse this table with `os_family='sbom'`, no token
hash/prefix, and a deterministic `sbom:<hash>` `machine_id` derived from the CI
and artifact key. They are created/updated by `sbom.import`, linked to the
selected CI, and appear in Applications marked **SBOM import**. Re-importing the
same CI + artifact updates the same agent and history; no schema migration is
required.

### `agent_enrollment_tokens`

Short-lived one-time tokens created by an administrator.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `token_hash` | TEXT | BLAKE2b-256 hash; unique. Plaintext is shown once. |
| `token_prefix` | TEXT | Display prefix only. |
| `label` | TEXT | Optional operator label. |
| `created_by` | TEXT | Authenticated actor. |
| `created_at`, `expires_at` | TEXT | ISO 8601 UTC. |
| `used_at`, `revoked_at` | TEXT | Empty while unused/active. |

### `agent_reports`

Compact metadata for each accepted report, not a copy of the full payload.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `agent_id` | TEXT | FK to `agents.id`, cascade delete. |
| `collected_at`, `received_at` | TEXT | ISO 8601 UTC. |
| `app_count`, `added_count`, `removed_count`, `updated_count` | INTEGER | Diff summary. |
| `complete` | INTEGER | `1` when the collector completed; partial reports do not mark missing apps as removed. |
| `collector_errors` | TEXT | Bounded collector warnings. |

### `agent_apps`

Current application state per host.

| Column | Type | Notes |
|---|---|---|
| `agent_id` | TEXT | FK to `agents.id`, cascade delete. |
| `app_key` | TEXT | Stable source key such as `deb:bash:amd64`. |
| `name`, `version`, `publisher`, `source`, `architecture` | TEXT | Display metadata. |
| `source_package`, `source_version` | TEXT | Linux source package and version where available (from dpkg `Source`; fallback to package name/version). Schema v9. |
| `install_date`, `install_location` | TEXT | Optional. |
| `size_kb` | INTEGER | Reported size; `0` when unknown. |
| `first_seen_at`, `last_seen_at` | TEXT | First and latest observation. |
| `last_report_id` | TEXT | Report that last confirmed the row. |
| `removed_at` | TEXT | Empty while installed; set when absent from a report. |

Primary key: `(agent_id, app_key)`. Reinstalling the same key clears
`removed_at` and creates a new `added` event. Docker container package rows use
`sources` `docker-deb`, `docker-apk`, `docker-rpm`, `docker-pypi`, `docker-npm`,
`docker-rubygems`, `docker-packagist`, `docker-golang`, `docker-cargo`,
`docker-maven`, or `docker-nuget` and a `docker-pkg:` JSON
`install_location` carrying container name, image, container OS identity, and
architecture; the server normalizes them to per-container `deb`/`apk`/`rpm` or
language targets while keeping host-linked matches and container-scoped keys.
Synthetic SBOM agent rows use `source` values `pypi`, `npm`, `rubygems`,
`packagist`, `golang`, `cargo`, `maven`, `nuget`, `deb`, `apk`, `rpm`, or
generic `sbom`, with keys such as `sbom:pypi:requests` (long keys are hashed)
and `install_location` recording the original `sbom:<purl>` where available.
Component versions are stored in `version`/`source_version`; a version change on
the same package source/name updates the row and records an `updated` event.

### `agent_app_events`

Append-only change timeline.

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER | Auto-increment primary key. |
| `agent_id` | TEXT | FK to `agents.id`, cascade delete. |
| `report_id` | TEXT | FK to `agent_reports.id`, cascade delete. |
| `app_key` | TEXT | Stable application key. |
| `event_type` | TEXT | `added`, `removed`, or `updated`. |
| `name` | TEXT | Application name at the time of the event. |
| `old_version`, `new_version` | TEXT | Convenience fields for the UI. |
| `detail` | TEXT | JSON field-level old/new values for updates. |
| `occurred_at` | TEXT | ISO 8601 UTC. |

Retention deletes old `agent_reports` rows and cascades to their events. Current
`agent_apps` rows are retained. Defaults are 365 days and 90 reports per host;
the server flags `--agent-retention-days` and `--agent-reports-per-host` control
the bounds.

## First-class container and artifact records (schema v15)

### `containers`

Current container/image record reported per host/agent. A container is uniquely
identified by `(agent_id, container_name)` and is updated from the agent's
`docker-meta:` metadata and `docker-pkg:` package metadata; legacy agents with
only `source='docker'` metadata still create a basic record.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `agent_id` | TEXT | FK to `agents.id`, cascade delete. |
| `container_name` | TEXT | Docker container name (without leading `/`). |
| `container_id` | TEXT | Docker container ID. |
| `image_ref`, `image_repo`, `image_tag` | TEXT | Image reference and normalized repository/tag. |
| `image_id`, `image_digest` | TEXT | Docker image ID and `sha256:` digest when provided. |
| `state`, `status` | TEXT | Docker state (`running`, `exited`, etc.) and human status text. |
| `os_id`, `os_name`, `os_version`, `codename`, `architecture` | TEXT | Container OS identity from `/etc/os-release`, known image fallback, or package metadata. |
| `publisher` | TEXT | Image vendor/label or repository publisher. |
| `compose_project`, `compose_service`, `compose_workdir`, `compose_config` | TEXT | Docker Compose labels. |
| `k8s_namespace`, `k8s_pod`, `k8s_container`, `k8s_uid` | TEXT | Kubernetes container/pod labels. |
| `labels_json` | TEXT | Selected Compose/Kubernetes labels as JSON (bounded). |
| `owner_ci_id` | TEXT | Optional owner CI separate from the host agent's CI; cleared by trigger when the CI is deleted. |
| `snapshot_hash` | TEXT | Digest of metadata fields used to detect `updated` events. |
| `first_seen_at`, `last_seen_at`, `removed_at` | TEXT | ISO 8601 UTC lifecycle. |
| `last_report_id` | TEXT | Last report confirming the container. |

Partial reports do not remove missing containers. A complete report without a
container marks `removed_at` and records a `removed` event; reappearance clears
`removed_at` and records `added` while preserving the row ID, first-seen time,
and owner CI.

### `container_events`

Append-only `added`, `updated`, or `removed` history for `containers`, keyed to
the container (cascade delete), with reporting `agent_id`, optional `report_id`,
bounded `detail` JSON snapshot, and `occurred_at`. Exposed through
`containers.events`.

### `artifacts`

One record per imported CycloneDX/SPDX SBOM, uniquely keyed by
`(ci_id, artifact_key)`: synthetic `agent_id`, CI, format, spec version,
content checksum, component and skipped counts, first/last import timestamps,
and `removed_at`. Re-import updates the same record. `artifact_events` stores
each `imported` or `updated` event with counts and checksum; counts are exposed
through `artifacts.list` and events through `artifacts.events`.

### Container/artifact APIs

`containers.list` accepts query, agent, CI (host or owner), state, removed, and
paging filters; `containers.link_ci` assigns/clears the owner CI;
`containers.events` returns history. `artifacts.list` filters by query, CI,
agent, and removed; `artifacts.events` returns import history.

## IP planner

Schema v7 added subnets and planned addresses. Schema v8 added multi-port
service records and an optional network CI link on each subnet. The planner
stores intent, not live network state: it does not scan, ping, or lease
addresses.

### `ip_subnets`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `name` | TEXT | Operator-facing subnet name. |
| `cidr` | TEXT | Normalised IPv4 or IPv6 network and prefix; unique. Host bits are cleared. |
| `gateway` | TEXT | Optional gateway; it must belong to the subnet. |
| `vlan` | TEXT | Optional VLAN or segment label. |
| `description` | TEXT | Free text. |
| `network_ci_id` | TEXT | Optional CI representing this network. Cleared by a trigger when the CI is deleted. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Deleting a subnet cascades to its `ip_addresses` rows. A subnet's CIDR cannot be
changed if the new network would exclude an existing planned address or range.
When an IP is assigned to a CI, the subnet's `network_ci_id` causes a
`connects_to` relationship to be created between the assigned CI and the network
CI if it does not already exist.

### `ip_addresses`

One row for a single address or an inclusive range. A range is represented by
`address` plus a non-empty `range_end`; a single address leaves `range_end`
empty. Multiple service ports are stored in `ip_address_ports`, so one IP
assignment remains one row and one assigned-IP count.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `subnet_id` | TEXT | FK to `ip_subnets.id`, cascade delete. |
| `address` | TEXT | Canonical start address; unique per subnet. |
| `range_end` | TEXT | Inclusive end address, or empty for one address. |
| `assignment` | TEXT | `dhcp` (dynamic pool), `reservation` (DHCP reservation), or `static` (hard-set). |
| `ci_id` | TEXT | Optional linked CI; cleared by a trigger when the CI is deleted. |
| `port` | INTEGER | Legacy single-port column migrated into `ip_address_ports`; new writes use `0`. |
| `hostname` | TEXT | Optional host or service name. |
| `description` | TEXT | Free text. |
| `created_at`, `updated_at` | TEXT | ISO 8601 UTC. |

### `ip_address_ports`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `ip_address_id` | TEXT | FK to `ip_addresses.id`, cascade delete. |
| `port` | INTEGER | 1–65535, unique per IP address. |
| `created_at` | TEXT | ISO 8601 UTC. |

The core validates IPv4/IPv6 syntax, address family, subnet containment, range
ordering, assignment values, ports, and CI links. Addresses and ranges are
ordered numerically in the UI. Overlap between a dynamic pool and a reservation
or static address is allowed, because a DHCP reservation normally sits inside or
next to its pool; duplicate start addresses are rejected.

The IP calculator is client-side only. It uses JavaScript `BigInt` for exact
IPv6 arithmetic and never sends addresses to the database or network. IPv4
input accepts `/24`, `/255.255.255.0`, or `10.0.0.0 255.255.255.0`; dotted
masks must have contiguous one bits.

## Vulnerability assessment

Schema v14 introduced and schema v15 retains normalized vulnerability feeds,
advisories, package and product matches, match history, advisory enrichment, NVD product fixed
versions, CVE-level triage dispositions, accepted-risk metadata, vendor/VEX
statuses, and posture history snapshots in the same encrypted database.
Windows OS/application matches are stored in `cve_matches` with
`package_source='windows'` and source `nvd-cpe`. See
[`vulnerabilities.md`](vulnerabilities.md) for sources, matching, coverage,
enrichment, and status workflow.

### `cve_sources`

Latest status for each normalized feed source.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | Primary key, for example `ubuntu:24.04`, `debian:bookworm`, `redhat:9`, `almalinux:9`, `rocky:9`, `suse:15.3`, `opensuse:15.6`, `kali:rolling`, `fedora:45`, `nvd-cpe`, `cve-list`, `cisa-vulnrichment`, `osv-dev`, `github-advisory`, `euvd`, `ubuntu-cve`, `cisa-kev`, `first-epss`. |
| `name`, `kind`, `url` | TEXT | Display metadata, source kind (`ubuntu-oval`, `debian-oval`, `redhat-osv`, `almalinux-osv`, `rocky-osv`, `suse-osv`, `opensuse-osv`, `debian-tracker-kali`, `fedora-updateinfo`, `nvd-cpe`, `cvelist-v5`, `cisa-vulnrichment`, `osv-api`, `github-advisory`, `euvd`, `ubuntu-cve-status`, `kev`, `epss`), and public HTTPS feed URL. |
| `status` | TEXT | `ok`, `error`, or an initial value until synced. |
| `last_error` | TEXT | Bounded failure detail from the latest sync. |
| `last_sync_at`, `last_modified` | TEXT | Sync timestamp and upstream `Last-Modified` when supplied. |
| `checksum` | TEXT | SHA-256 of downloaded archive data where computed. For `nvd-cpe`, this stores the matcher-versioned SHA-256 fingerprint of the complete CI product mapping and Windows OS/application mapping sets used to decide full versus incremental sync. For enrichment sources, `advisory_count` is the number of advisory enrichments applied in the latest pass. |
| `advisory_count`, `match_count`, `duration_ms` | INTEGER | Latest sync counts and runtime. |
| `updated_at` | TEXT | ISO 8601 UTC. |

### `cve_advisories`

One normalized advisory row per CVE ID, enriched with KEV and EPSS where
available.

| Column | Type | Notes |
|---|---|---|
| `cve_id` | TEXT | Primary key. |
| `title`, `description` | TEXT | Bounded display text. |
| `severity` | TEXT | `critical`, `high`, `medium`, `low`, or `unknown`. |
| `cvss_score`, `cvss_vector` | REAL, TEXT | CVSS v3 base score/vector when available. |
| `published`, `modified` | TEXT | Upstream timestamps. |
| `kev` | INTEGER | `0` or `1` from CISA KEV. |
| `epss` | REAL | FIRST EPSS probability, `0` when unavailable. |
| `references_json` | TEXT | JSON array of bounded references; merged from all advisory sources. |
| `cwe_json` | TEXT | JSON array of CWE IDs (schema v11), merged from CVE List/CISA-ADP/GitHub/OSV enrichment. |
| `ssvc_json` | TEXT | JSON object of CISA SSVC decision points (`exploitation`, `automatable`, `technical_impact`, version/timestamp), default `{}`. |
| `aliases_json` | TEXT | JSON array of alternate identifiers such as GHSA/PYSEC aliases, default `[]`. |
| `euvd_id` | TEXT | ENISA EUVD identifier when mapped, empty otherwise. |
| `enrichment_json` | TEXT | JSON object retaining provenance (`sources`) and extra bounded metadata such as CISA CPEs/KEV ADP data, EUVD assigner/products, OSV and GitHub details. |
| `source_id` | TEXT | Feed source that most recently updated the advisory. |
| `updated_at` | TEXT | ISO 8601 UTC. |

### `cve_matches`

Candidate package matches for an agent. Active matches are current findings;
inactive matches preserve history.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `cve_id` | TEXT | FK to `cve_advisories.cve_id`, cascade delete. |
| `source_id` | TEXT | Feed source that produced the match (`ubuntu:*`, `debian:*`, `alpine:*`, `fedora:*`, `redhat:*`, `almalinux:*`, `rocky:*`, `suse:*`, `opensuse:*`, `kali:rolling`, `osv:<language>` for language/SBOM ecosystem matches, `nvd-cpe`, etc.). |
| `agent_id` | TEXT | FK to `agents.id`, cascade delete. |
| `app_key` | TEXT | Application key from the agent report. |
| `package_name`, `package_version` | TEXT | Installed package matched. |
| `package_source` | TEXT | `deb`, `rpm`, `apk` (Alpine container packages), `pypi`, `npm`, `rubygems`, `packagist`, `golang`, `cargo`, `maven`, `nuget` (container language / imported SBOM ecosystem matches), `windows` (Windows OS/application NVD CPE matches), `flatpak`, `snap`, `docker` (Docker container/image NVD CPE matches), or `cpe` for product-match rows from `cve_product_matches`. |
| `source_package` | TEXT | Debian/Kali source package where applicable. |
| `fixed_version` | TEXT | Derived fixed version; for NVD CPE matches this uses `versionEndExcluding` (or `> versionEndIncluding`), empty when NVD/other sources do not list one. |
| `confidence` | TEXT | `high` or `medium`. |
| `evidence` | TEXT | Human-readable version comparison or range evidence. |
| `status` | TEXT | `open`, `acknowledged`, `accepted_risk`, `vendor_wont_fix`, `false_positive`, `ignored`, or `resolved`. Non-actionable statuses (`accepted_risk`, `vendor_wont_fix`, `false_positive`, `ignored`, `resolved`) do not keep a CI in the Affected assessment. |
| `active` | INTEGER | `1` while present in the latest successful sync. |
| `note` | TEXT | Analyst note from the latest status change. |
| `owner`, `justification`, `mitigation`, `expires_at` | TEXT | Schema v14 accepted-risk metadata; expiry auto-reopens the match to `open`. |
| `vendor_status`, `vendor_status_source`, `vendor_status_note` | TEXT | Schema v14 vendor/VEX status metadata (`fixed`, `no_fix_yet`, `will_not_fix`, `not_affected`, `under_investigation`, `affected`, `unknown`), source (`ubuntu-cve`, feed ID, CI, or `vex:<name>`), and bounded note. |
| `first_seen_at`, `last_seen_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Unique key: `(cve_id, source_id, agent_id, app_key)`.

Schema v14 match rows also carry `owner`, `justification`, `mitigation`, and
`expires_at` for accepted-risk triage, plus `vendor_status`
(`fixed`, `no_fix_yet`, `will_not_fix`, `not_affected`, `under_investigation`,
`affected`, or `unknown`), `vendor_status_source`, and `vendor_status_note`.
The `accepted_risk` status is non-actionable, requires owner/justification/expiry
on write, and auto-reopens to `open` after `expires_at`; fixed-version arrival
reopens `vendor_wont_fix`, `accepted_risk`, and `ignored` matches and clears the
inherited disposition.

### `cve_match_events`

Append-only status and lifecycle history for each agent match.

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER | Auto-increment primary key. |
| `match_id` | TEXT | FK to `cve_matches.id`, cascade delete. |
| `ts` | TEXT | ISO 8601 UTC. |
| `actor` | TEXT | `system:cve-sync` or the authenticated username. |
| `old_status`, `new_status` | TEXT | Status transition. |
| `note` | TEXT | Optional analyst note. |
| `event_type` | TEXT | `imported`, `status`, `resolved`, `reopened`, `reappeared`, or `expired`. |

### `cve_product_matches`

CI product/version matches from NVD CPE data (schema v10). Active matches are
current findings; inactive matches preserve history. Product matches are not
linked to an agent.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `cve_id` | TEXT | FK to `cve_advisories.cve_id`, cascade delete. |
| `source_id` | TEXT | Feed source that produced the match (normally `nvd-cpe`). |
| `ci_id` | TEXT | FK to `cis.id`, cascade delete. |
| `product_key` | TEXT | Normalized `vendor:product:version` mapping key. |
| `product_vendor`, `product_name`, `product_version` | TEXT | Normalized mapped product fields. |
| `cpe_criteria` | TEXT | Bounded NVD CPE criteria string that matched. |
| `fixed_version` | TEXT | NVD-derived fixed version (schema v12): `versionEndExcluding`, `> versionEndIncluding`, or empty when the criteria provide no boundary. |
| `confidence` | TEXT | `high` for exact/range criteria, `medium` for unbounded wildcard matches. |
| `evidence` | TEXT | CPE criteria, range detail, and mapped version evidence. |
| `status` | TEXT | `open`, `acknowledged`, `accepted_risk`, `vendor_wont_fix`, `false_positive`, `ignored`, or `resolved`. Non-actionable statuses do not keep a CI in the Affected assessment. |
| `active` | INTEGER | `1` while present in the latest successful sync or incremental scope result. |
| `note` | TEXT | Analyst note from the latest status change. |
| `owner`, `justification`, `mitigation`, `expires_at` | TEXT | Schema v14 accepted-risk metadata copied from dispositions or analyst updates. |
| `vendor_status`, `vendor_status_source`, `vendor_status_note` | TEXT | Schema v14 vendor/VEX status metadata. |
| `first_seen_at`, `last_seen_at`, `updated_at` | TEXT | ISO 8601 UTC. |

Unique key: `(cve_id, source_id, ci_id, product_key)`.

### `cve_product_match_events`

Append-only status and lifecycle history for each product match; the match
history API merges these rows with `cve_match_events`.

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER | Auto-increment primary key. |
| `match_id` | TEXT | FK to `cve_product_matches.id`, cascade delete. |
| `ts` | TEXT | ISO 8601 UTC. |
| `actor` | TEXT | `system:cve-sync` or the authenticated username. |
| `old_status`, `new_status` | TEXT | Status transition. |
| `note` | TEXT | Optional analyst note. |
| `event_type` | TEXT | `imported`, `status`, `resolved`, `reopened`, `reappeared`, or `expired`. |

### `cve_dispositions`

CVE-level bulk triage disposition (schema v13, extended in schema v14) written
by the bulk CVE status action. Newly imported matches and reopened resolved
matches inherit this status, note, and accepted-risk metadata, so marking a
permanently unfixed CVE as `vendor_wont_fix` or accepting its risk applies to
future hosts as well as current ones. Setting the bulk status to `open` deletes
the row.

| Column | Type | Notes |
|---|---|---|
| `cve_id` | TEXT | Primary key; FK to `cve_advisories.cve_id`, cascade delete. |
| `status` | TEXT | Analyst disposition inherited by new matches (`accepted_risk`, `vendor_wont_fix`, `acknowledged`, `false_positive`, `ignored`, or `resolved`; `open` rows are not stored). |
| `note` | TEXT | Bounded analyst note copied into inherited matches and history. |
| `owner`, `justification`, `mitigation`, `expires_at` | TEXT | Schema v14 accepted-risk metadata copied to inherited matches; `expires_at` is `YYYY-MM-DD` and required when status is `accepted_risk`. |
| `actor` | TEXT | Actor that last applied the bulk disposition. |
| `updated_at` | TEXT | ISO 8601 UTC. |

### `cve_enrichment`

Per-CVE enrichment lookup cache (schema v11). It lets the server avoid
re-fetching unchanged per-CVE data on every sync while retrying stale or
previously failed lookups.

| Column | Type | Notes |
|---|---|---|
| `cve_id` | TEXT | FK to `cve_advisories.cve_id`, cascade delete; part of the primary key. |
| `source_id` | TEXT | Enrichment source ID (`cve-list`, `cisa-vulnrichment`, `osv-dev`, `github-advisory`, `euvd`); part of the primary key. |
| `status` | TEXT | `ok` when data was found/applied, or `not_found` when the public source had no record. |
| `fetched_at` | TEXT | ISO 8601 UTC lookup timestamp; rows older than 7 days are refreshed for active matched CVEs. |

### `cve_posture_history`

Append-only vulnerability posture snapshots (schema v14), captured after each
server feed sync and on demand. The UI renders the latest 200 snapshots as a
trend chart and table so operators can see actionable findings, handled
findings, affected/handled CIs, KEV, risk counts, and total risk score improve
after patching or triage.

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER | Auto-increment primary key. |
| `captured_at` | TEXT | ISO 8601 UTC capture time. |
| `trigger` | TEXT | Bounded trigger label (`sync`, `manual`, `import`, etc.). |
| `total_cis`, `affected_cis`, `handled_cis`, `no_matches_cis`, `unassessed_cis` | INTEGER | CI assessment counts at capture time. |
| `active_matches`, `actionable_matches`, `handled_matches` | INTEGER | Active match counts split by actionable (`open`/`acknowledged`) versus non-actionable statuses. |
| `critical_matches`, `high_matches`, `medium_matches`, `low_matches`, `unknown_matches` | INTEGER | Active match severity counts. |
| `kev_matches` | INTEGER | Active matches with KEV set. |
| `critical_risk_matches`, `high_risk_matches` | INTEGER | Actionable matches in the critical/high risk bands. |
| `risk_score` | INTEGER | Sum of computed risk scores for actionable active matches. |

Index: `captured_at`.

### `cve_vex_statements`

Imported OpenVEX and CSAF VEX statements (schema v14) retained for provenance.
When a statement matches active agent/product matches for its CVE, the match's
vendor-status columns are updated with `vendor_status_source` set to
`vex:<source_name>`.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT | UUID primary key. |
| `cve_id` | TEXT | CVE identifier from the statement. |
| `source_name`, `document_id` | TEXT | Import source label and document identifier. |
| `product_id` | TEXT | Product identifier or matched product string (`*` for all). |
| `status` | TEXT | Normalized OpenVEX/CSAF status (`not_affected`, `affected`, `fixed`, `under_investigation`). |
| `justification`, `action_statement`, `timestamp` | TEXT | Statement metadata. |
| `imported_at` | TEXT | ISO 8601 UTC import time. |

Unique key: `(cve_id, source_name, document_id, product_id, status)`; re-import
updates statement metadata and re-applies vendor status to active matches.
Index: `cve_id`.

## `audit_log`

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER | Auto-increment primary key. |
| `ts` | TEXT | ISO 8601 UTC. |
| `actor` | TEXT | `local` in desktop-local mode; the authenticated username in server mode. |
| `action` | TEXT | `create`, `update`, `delete`, `import`, `export`, ... |
| `entity_type` | TEXT | `ci`, `ci_type`, `ci_type_field`, `relationship`, ... |
| `entity_id` | TEXT | Entity UUID or empty. |
| `detail` | TEXT | JSON or compact detail. |
| `prev_hash` | TEXT | Previous row hash, or 64 zeroes. |
| `hash` | TEXT | BLAKE2b-256 of the chained row content. |

The chain is verified by `cmdb_audit_verify`. See
[`security.md`](security.md).

## Entity relationships

```text
ci_categories 1 ─── n ci_types
ci_types 1 ─── n ci_type_fields
ci_types 1 ─── n cis
cis     1 ─── n ci_attributes
cis     n ─── n cis            (through relationships)
cis     1 ─── n diagrams       (editor nodes/edges reference CIs)
scan_jobs 1 ─── n discovered_assets
agents  1 ─── n agent_reports
agents  1 ─── n agent_apps
agents  1 ─── n agent_app_events
agent_reports 1 ─── n agent_app_events
agents  n ─── 1 cis             (optional link)
ip_subnets 1 ─── n ip_addresses
ip_subnets n ─── 1 cis         (optional network CI)
ip_addresses 1 ─── n ip_address_ports
ip_addresses n ─── 1 cis       (optional assignment)
agents  1 ─── n cve_matches
cve_advisories 1 ─── n cve_matches
cve_matches 1 ─── n cve_match_events
cve_sources 1 ─── n cve_matches
cis     1 ─── n cve_product_matches
cve_advisories 1 ─── n cve_product_matches
cve_product_matches 1 ─── n cve_product_match_events
cve_sources 1 ─── n cve_product_matches
cve_advisories 1 ─── 0..1 cve_dispositions
cve_advisories 1 ─── n cve_enrichment
cve_posture_history (snapshots, independent)
cve_vex_statements (imported VEX/CSAF provenance, keyed by CVE/status)
```

## Multi-user architecture

The schema is deliberately server-friendly:

- UUID primary keys rather than auto-increment IDs for domain objects.
- An audit log with actor and entity fields.
- A clear API boundary (`src/core/api.c`) between the UI and persistence.
- A Go `cmdb-server` that owns the encrypted SQLite database and exposes the
  JSON API over HTTP.

Server mode provides application login, TOTP, recovery codes, and per-user audit
actors. All accounts still have the same inventory privileges; only account and
credential management is restricted to administrators. Role-based access control
and per-CI permissions remain future work.

Multi-user access to a shared encrypted SQLite file is **not** supported. SQLite's
locking is not a substitute for a server, and sharing a passphrase across users
destroys individual accountability.
