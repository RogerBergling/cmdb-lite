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
| Ubuntu CVE vendor statuses | `ubuntu-cve` / `ubuntu-cve-status` | `https://ubuntu.com/security/cves/<CVE>.json` | Per-CVE package/release vendor status for active Ubuntu matches (`released` → `fixed`, `not-affected`/`DNE` → `not_affected`, `needs-triage` → `under_investigation`, `ignored` → `will_not_fix`, `deferred` → `no_fix_yet`). |
| Debian OVAL definitions | `debian:<codename>` / `debian-oval` | `https://www.debian.org/security/oval/oval-definitions-<codename>.xml.bz2` | Source-package version matching for Debian 10–13 (`buster`, `bullseye`, `bookworm`, `trixie`). |
| Alpine OSV archive | `alpine:<major>.<minor>` / `alpine-osv` | `https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip` | APK matching for Alpine Linux containers/releases using OSV `Alpine:v<major>.<minor>` records and APK version ordering. |
| PyPI OSV archive | `osv:pypi` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` | Python dependency matching using OSV `PyPI` records, normalized package names, and approximate PEP 440 version ordering. |
| npm OSV archive | `osv:npm` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip` | Node.js/npm dependency matching using OSV `npm` records, scoped package names, and SemVer ordering. |
| RubyGems OSV archive | `osv:rubygems` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/RubyGems/all.zip` | Ruby dependency matching using OSV `RubyGems` records and loose release ordering. |
| Packagist OSV archive | `osv:packagist` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip` | PHP Composer dependency matching using OSV `Packagist` records and SemVer ordering. |
| Go OSV archive | `osv:golang` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip` | Go module matching using OSV `Go` records, module paths, and SemVer ordering. |
| crates.io OSV archive | `osv:cargo` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip` | Rust dependency matching using OSV `crates.io` records and SemVer ordering. |
| Maven OSV archive | `osv:maven` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip` | Java dependency matching using OSV `Maven` records, `group:artifact` names, and loose release ordering. |
| NuGet OSV archive | `osv:nuget` / `osvlang` | `https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip` | .NET dependency matching using OSV `NuGet` records and SemVer ordering. |
| Red Hat OSV static archive | `redhat:<major>` / `redhat-osv` | `https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip` | RPM matching for Red Hat Enterprise Linux 8, 9, and 10 packages. |
| AlmaLinux OSV archive | `almalinux:<major>` / `almalinux-osv` | `https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip` | RPM matching for AlmaLinux 8, 9, and 10. |
| Rocky Linux OSV archive | `rocky:<major>` / `rocky-osv` | `https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip` | RPM matching for Rocky Linux 8, 9, and 10. |
| SUSE Linux Enterprise OSV archive | `suse:<major>.<sp>` / `suse-osv` | `https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip` | RPM matching for SUSE Linux Enterprise Server/Desktop releases using the OSV ecosystem and binary package versions. |
| openSUSE OSV archive | `opensuse:<major>.<minor>` or `opensuse:tumbleweed` / `opensuse-osv` | `https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip` | RPM matching for openSUSE Leap and Tumbleweed. |
| Kali Linux (Debian Security Tracker approximation) | `kali:rolling` / `debian-tracker-kali` | `https://security-tracker.debian.org/tracker/data/json` | Source-package matching for Kali Linux Rolling using Debian testing (`forky`) as an upstream approximation. |
| Fedora updateinfo | `fedora:<major>` / `fedora-updateinfo` | `https://dl.fedoraproject.org/pub/fedora/linux/updates/<major>/Everything/x86_64/repodata/repomd.xml` | RPM binary package matching for Fedora stable security updates; the server follows the repomd `updateinfo` link to its `.xml.zst` file. |
| NIST NVD CPE product matching | `nvd-cpe` / `nvd-cpe` | `https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz` (baseline) and `.../CVE-modified.json.xz` (incremental) | CPE vendor/product/version range matching for CIs with product mapping attributes. |
| CVE Program CVE List V5 | `cve-list` / `cvelist-v5` | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<group>/<CVE>.json` | Official CVE Record v5 CNA metadata for active matched CVEs (title, description, CVSS, CWE, references, dates). |
| CISA Vulnrichment (CISA-ADP) | `cisa-vulnrichment` / `cisa-vulnrichment` | `https://github.com/cisagov/vulnrichment` (consumed from CISA-ADP containers in CVE List V5 records, as CISA recommends) | SSVC decision points, CWE/CVSS enrichment, KEV metadata, and CISA CPEs for matched CVEs. |
| GitHub Advisory Database | `github-advisory` / `github-advisory` | `https://api.github.com/advisories/<GHSA>` | GHSA details (summary, description, severity, CVSS, CWE, references) for matched CVEs whose OSV record exposes a GHSA alias. |
| ENISA EU Vulnerability Database (EUVD) | `euvd` / `euvd` | `https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping` and `https://euvdservices.enisa.europa.eu/api/enisaid?id=<EUVD>` | EUVD ID, description, CVSS/EPSS, aliases, references, and product metadata for active matched CVEs. |
| CISA Known Exploited Vulnerabilities | `cisa-kev` / `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Enrichment flag (`KEV`) for matched CVEs. |
| FIRST EPSS | `first-epss` / `epss` | `https://epss.cyentia.com/epss_scores-current.csv.gz` | Enrichment score (`EPSS`) for matched CVEs. |

Distribution security trackers are the primary host-package matching sources
instead of NVD because they describe the fixed package versions shipped for a
specific distribution release, including backported fixes. NVD is used only
for CI product/version mapping through its public CVE 2.0 JSON data, mirrored
by the community `fkie-cad/nvd-json-data-feeds` GitHub releases. No NVD API key
or per-CI NVD API query is used.

The CISA KEV and FIRST EPSS feeds are enrichment only. They do not create
matches by themselves. CVE List V5, CISA Vulnrichment, GitHub Advisory
Database, and EUVD are advisory enrichment sources keyed by CVE ID; they do
not create package or product matches by themselves.

Ubuntu vendor statuses are fetched per CVE for active `ubuntu:*` matches, cached
in `cve_enrichment` for seven days, and stored on each match with source
`ubuntu-cve` and a human-readable note including the Ubuntu release codename,
source/binary package, raw status, and fixed version or reason when supplied.
OVAL re-imports preserve Ubuntu/VEX provider statuses; new or re-imported
Ubuntu matches refresh from the next status pass.

OpenVEX and CSAF VEX JSON documents can be imported from the **Import VEX/CSAF**
button in the Vulnerabilities tab (limit 8 MB, parsed in memory, no network
request). CycloneDX/SPDX SBOMs use the separate **Import SBOM** panel described
below. Statements are stored in `cve_vex_statements` with provenance, and
matching active agent or product matches for the CVE receive the normalized
vendor status (`not_affected`, `affected`, `fixed`, or `under_investigation`)
with source `vex:<source_name>`. Re-importing the same document updates
statement metadata and re-applies status to current matches.

CVE List V5, GitHub Advisory, and EUVD enrichment use bounded per-CVE lookups
for CVEs already discovered as active matches from the package/CPE feeds rather
than downloading multi-hundred-megabyte full CVE corpora. Requests contain only
CVE identifiers and no inventory, CI, host, or CMDB identifiers. GitHub's
unauthenticated public API is rate limited; lookups that fail or hit a limit
remain pending and are retried on the next sync.

### Kali, Fedora, and OSV approximations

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
- **OSV.dev Linux archives:** AlmaLinux, Rocky Linux, SUSE, and openSUSE records
  are matched by OSV ecosystem and package names using RPM version ordering.
  SUSE/openSUSE records with `ecosystem_specific.binaries` are matched against
  the installed binary package names and their per-binary fixed versions.
  SUSE matching covers the base Server/Desktop release and `-LTSS` suffix
  variants; SUSE module/container-specific ecosystems are not included.
  AlmaLinux and Rocky Linux CVE IDs come from OSV `upstream`, `related`, and
  `aliases` metadata. OSV archive availability and update cadence depend on the
  upstream OSV.dev storage bucket.
- **Language ecosystems:** container language probes and imported SBOM
  components are matched against the public OSV archives for `PyPI`, `npm`,
  `RubyGems`, `Packagist`, `Go`, `crates.io`, `Maven`, and `NuGet` (target
  source IDs `osv:<ecosystem>`, kind `osvlang`). Package names are normalized
  per ecosystem (PyPI PEP 503 lowercasing/hyphen runs, npm scopes, Maven
  `group:artifact`, RubyGems case-insensitive names, and source-package aliases
  where present). Versions use SemVer ordering for npm/Go/crates.io/NuGet/
  Packagist and loose release ordering for PyPI/RubyGems/Maven; these are
  bounded approximations rather than full language package-manager resolvers.
  `fixed`/`last_affected` events produce installed/fixed evidence, while open
  ranges without a fixed event match with medium confidence and an empty fixed
  version. As with other OSV sources, a record only creates findings when it
  maps to at least one CVE ID through `upstream`, `related`, `aliases`, or its
  own `CVE-*` ID; GHSA/GO/PYSEC-only records without a CVE alias are skipped.
  The npm archive is about 225 MB compressed; language archives have a 600 MiB
  response cap while other OSV archives retain their existing caps.

## SBOM import

The **Import SBOM** panel accepts CycloneDX JSON and SPDX JSON documents up to
32 MB (20,000 components). Select a CI and optionally an artifact key, then
choose the JSON file. The importer validates and parses the document in the C
core, creates or updates a synthetic active agent named for the artifact with
`os_family='sbom'`, links it to the selected CI, stores current components plus
report/event history, and returns format, component, added, removed, updated,
and skipped counts. The same CI + artifact reuses the same synthetic agent;
different artifacts or CIs create separate synthetic agents. Each import also
updates a first-class `artifacts` record with format/spec version, content
checksum, component/skipped counts, import count, and append-only
`artifact_events` history, shown in the **Imported artifacts** card in the
Vulnerabilities tab and available through `artifacts.list`/`artifacts.events`.
A synthetic agent is marked **SBOM import** in the Applications tab and can be
deleted like any other agent; revoking it blocks further imports of that
artifact until deleted.

Language PURLs feed the OSV language targets (`osv:pypi`, `osv:npm`,
`osv:rubygems`, `osv:packagist`, `osv:golang`, `osv:cargo`, `osv:maven`,
`osv:nuget`). `deb`/`apk`/`rpm` PURLs store OS package entries and use an
inferred distro for the normal distro feed when available. Other PURL types and
components without a PURL are stored as generic `sbom` inventory only and are
not matched. CPE-only SBOM components are not mapped. After import, trigger or
wait for a feed sync so new components are matched and appear in the normal
vulnerability workflow and reports. A synthetic SBOM agent assesses as **No
matches** only when every recognized language/distro feed used by its components
has a successful sync; missing/error feeds, unsupported distro OS components, or
generic-only SBOMs remain **Unassessed** with the reason shown.

## Phase 1 scope and coverage

Phase 1 matches package inventory reported by `cmdb-agent` and mapped CI
product attributes:

| Target | Matching | Notes |
|---|---|---|
| Ubuntu 14.04–26.10 releases listed in the server codename map | DEB binary packages | Compares installed DEB versions with the OVAL fixed version. |
| Debian 10, 11, 12, and 13 | DEB source packages | Uses the dpkg `Source` package and source version. |
| Red Hat Enterprise Linux 8, 9, and 10 | RPM binary packages | Uses Red Hat OSV ecosystems for the matching major release. |
| AlmaLinux 8, 9, and 10 | RPM binary packages | Uses OSV `AlmaLinux:<major>` records and RPM version ranges. |
| Rocky Linux 8, 9, and 10 | RPM binary packages | Uses OSV `Rocky Linux:<major>` records and RPM version ranges. |
| SUSE Linux Enterprise Server/Desktop with a parsed SP level | RPM binary packages | Uses OSV `SUSE:Linux Enterprise Server <version> SP<level>` or `SUSE:Linux Enterprise Desktop <version> SP<level>` records and per-binary versions when present. |
| openSUSE Leap and Tumbleweed | RPM binary packages | Uses OSV `openSUSE:Leap <major>.<minor>` or `openSUSE:Tumbleweed` records. |
| Kali Linux Rolling | DEB source packages | Uses the Debian Security Tracker `forky` suite approximation with the dpkg `Source` package and source version. |
| Fedora Linux with a numeric major release | RPM binary packages | Uses stable Fedora security `updateinfo` package NVRs. |
| Any CI with complete product mapping attributes | NVD CPE product matching | Uses `nvd-cpe` plus the CPE aliases below; no agent is required. |
| Windows 10/11 and Windows Server 2016–2025 agents | Windows OS build + curated machine-wide and per-user uninstall-registry application catalog | Uses the same `nvd-cpe` feed for OS build thresholds and mapped installed applications collected from HKLM and loaded HKEY_USERS hives. |
| Flatpak and Snap applications on Linux agents | Agent app inventory + curated NVD CPE application catalog | Reports application ID, name, version, branch, architecture, origin, and installation as `flatpak`/`snap` sources; recognized desktop apps map to NVD CPE vendor/product/version (for example Firefox, Chrome, Edge, VLC, LibreOffice, Wireshark, Git). |
| Docker containers/images on agent hosts | Docker CLI inventory + deep container scan + curated NVD CPE image catalog | Collects all local containers (`docker ps --all`) when the agent can reach the daemon. Each container's `/etc/os-release` (or `/usr/lib/os-release`, with known-image fallback) sets its OS identity. OS packages are read from the container's own package database: dpkg `/var/lib/dpkg/status` with `/var/lib/dpkg/status.d` archive fallback for distroless Debian images (`docker cp`), Alpine `/lib/apk/db/installed` (`docker cp`), and RPM distributions via fixed read-only `docker exec rpm -qa --qf ...` for running containers plus a host-`rpm` fallback that copies the stopped container's `rpmdb.sqlite` from `/var/lib/rpm` or `/usr/lib/sysimage/rpm`; unknown OS images try dpkg, apk, then RPM. Packages match that container OS's feed: Ubuntu/Debian OVAL, Alpine OSV, Fedora updateinfo, Red Hat/AlmaLinux/Rocky/SUSE/openSUSE OSV. Running containers are also probed with fixed read-only `docker exec` scripts for language dependencies: Python (`importlib.metadata`, including common virtualenv site-packages), Node (`package.json`/`node_modules`), Ruby (`Gem::Specification`), and PHP Composer (`vendor/composer/installed.json`), capped at 4,000 packages/source, 8 MiB output, 10 seconds per interpreter probe, and 12,000 total entries per container. A fixed-argv `find` plus bounded read-only `docker cp`/parsing also discovers Go (`go.mod`, `vendor/modules.txt`), Rust (`Cargo.lock`), .NET (`*.deps.json`), and Maven JAR/pom/nested lib dependencies in running containers. Those language entries match the OSV language ecosystem feeds for their container. Image repository and numeric tag/OCI version additionally map common server images (nginx, Apache HTTP Server, PostgreSQL, MySQL, MariaDB, Redis, MongoDB, Memcached, RabbitMQ, Node.js, Python, Go, PHP, WordPress, Nextcloud, Grafana, Prometheus, Elasticsearch/Kibana/Logstash, Traefik, Caddy, HAProxy, Vault, Consul, MinIO, Jenkins, Gitea, Ghost, InfluxDB, Keycloak, SonarQube, Portainer, Pi-hole, Synapse, Vaultwarden) to NVD CPE data. Container findings remain linked to the host CI and include the container name. `latest`/digest-only/unrecognized images stay visible in Applications but are not NVD image-matched. Scratch/distroless containers without a readable package database, a running language runtime probe, or an imported SBOM remain unassessed. |
| Imported CycloneDX/SPDX SBOM artifacts | SBOM import PURL extraction + language/OS feeds | Imported via **Import SBOM** or `sbom.import`, associated with a CI and optional artifact key, stored as a synthetic `os_family='sbom'` agent with normal report/history diffing and a schema v15 `artifacts` record with checksum/import history. PURL language components match PyPI/npm/RubyGems/Packagist/Go/crates.io/Maven/NuGet OSV feeds; `deb`/`apk`/`rpm` PURLs match the inferred distro feed when a distro is identifiable. Generic components are inventory-only; CPE-only components are not matched. Up to 32 MB and 20,000 components. |
| Cloud, SaaS, and appliance/firmware CIs | CI product mapping attributes | Any CI type (including Firewall, Router, Switch, Cloud Service, or Business Service) with complete vendor/product/version or CPE/firmware attributes is matched against NVD CPE data. |
| Other platforms without a product mapping | Not supported | Appear as **Unassessed** until a supported feed/mapping or matching rule is available. |

A CI with no active linked agent, no reported package inventory, an
unsupported platform, no synchronized feed for its platform, or a failed latest
feed sync with no active matches is shown as **Unassessed** with the reason.
Assessed CIs with no matching CVEs are shown as **No matches**. A CI can have
both agent package matches and product mapping matches; it is **Affected** if
at least one active match has an actionable status (`open` or `acknowledged`).
It is **Handled** when all active matches have a terminal non-actionable status
(`accepted_risk`, `vendor_wont_fix`, `false_positive`, `ignored`, or `resolved`).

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

### CPE alias catalog

Curated aliases map common vendor/model spellings to the CPE vendor and product
names used by NVD criteria. Explicit `cpe`, `cpe_vendor`, and `cpe_product`
attributes are treated as canonical and are not rewritten.

| CI attribute values (normalized slugs) | Resolved CPE vendor / product |
|---|---|
| Vendor `Ubiquiti`, `Ubiquiti Networks`, `Ubiquiti Inc`, or `UniFi`; product/model `UniFi UDM Dream Machine`, `UniFi UDM`, `UDM`, `UniFi Dream Machine`, or `Dream Machine` | `ui` / `unifi_dream_machine_firmware` |
| Same Ubiquiti vendor aliases; product/model `UniFi Dream Machine Pro`, `UDM Pro`, or `UniFi UDM Pro` | `ui` / `unifi_dream_machine_pro_firmware` |
| Same Ubiquiti vendor aliases; product/model `UniFi Dream Machine Pro Max`, `UDM Pro Max` | `ui` / `unifi_dream_machine_pro_max_firmware` |
| Same Ubiquiti vendor aliases; product/model `UniFi Dream Machine Beast`, `UDM Beast` | `ui` / `unifi_dream_machine_beast_firmware` |
| Same Ubiquiti vendor aliases; product/model `UniFi Dream Machine Special Edition`, `UDM SE` | `ui` / `unifi_dream_machine_special_edition_firmware` |
| Vendor `Deciso`, `Deciso Systems`, or misspelling `OpenSense`; product/model `OPNsense`, `OpenSense`, or `OPNsense Firewall` | `opnsense` / `opnsense` |

For example, a firewall CI with `vendor=Ubiquiti Networks`,
`model=UniFi UDM Dream Machine`, and `firmware=5.1.11` resolves to
`ui/unifi_dream_machine_firmware 5.1.11` and matches NVD criteria using that CPE
vendor/product. Similarly, `vendor=Deciso`, `model=OPNsense`, and
`version=24.7.1` resolves to `opnsense/opnsense 24.7.1`. The seeded Router,
Switch, and Firewall CI types include optional `cpe`, `cpe_vendor`,
`cpe_product`, and `cpe_version` fields for explicit CPE entry.

### Windows host matching

Windows agents are matched in the same NVD CPE pass as CI product mappings; no
additional OS-specific feed or agent schema change is required. Existing
Windows agent reports already include the OS family/name/version, kernel/build
version, architecture, and uninstall-registry applications.

- **Operating system:** the server maps the reported build and UBR to an NVD
  Windows CPE product and version `10.0.<build>.<UBR>`. Recognized products are
  Windows Server 2025, Server 2022, Server 2022 23H2, Server 2019, and Server
  2016; Windows 11 25H2, 24H2, 23H2, 22H2, and 21H2; and Windows 10 22H2, 21H2,
  21H1, 20H2, 2004, 1909, 1903, 1809, 1803, 1709, 1703, 1607, 1511, and 1507.
  NVD build ranges such as `versionEndExcluding: 10.0.20348.3148` determine
  vulnerability and produce that build as the fixed version.
- **Installed applications:** uninstall-registry entries with source `windows`
  are mapped only when they match the curated catalog below. This avoids
  guessing from arbitrary display names. Each app is compared against NVD CPE
  version ranges; Windows-only CPE `target_sw` filters (for example `windows`
  versus `android`) and matching `target_hw` architecture filters are applied
  to avoid cross-platform false positives.
- **Windows matches:** OS and application matches are stored in `cve_matches`
  with `package_source='windows'` and `source_id='nvd-cpe'`. OS matches use
  `app_key='winos:<product>'`; application matches retain the agent's
  `win:<arch>:<subkey>` key. The canonical CPE `vendor/product` is stored in
  `source_package` and the full NVD criteria/range evidence is stored in
  `evidence`. Matches from Windows agents that are linked to CIs appear in the
  normal By CI view; unlinked Windows agents appear under **Unlinked agent
  matches**.
- **Curated application catalog:** Google Chrome (`google/chrome`), Mozilla
  Firefox (`mozilla/firefox`), Thunderbird (`mozilla/thunderbird`), Microsoft
  Edge (`microsoft/edge_chromium`), 7-Zip (`7-zip/7-zip` and legacy
  `igor_pavlov/7-zip`), WinRAR (`rarlab/winrar`), Notepad++
  (`notepad++/notepad++`), PuTTY (`putty/putty`), VLC media player
  (`videolan/vlc_media_player`), Wireshark (`wireshark/wireshark`), WinSCP
  (`winscp/winscp`), Python (`python/python`), Node.js (`nodejs/node.js`), Git
  (`git-scm/git` and legacy `git/git`), LibreOffice
  (`libreoffice/libreoffice`), Adobe Acrobat Reader DC/Reader
  (`adobe/acrobat_reader_dc`, `adobe/acrobat_reader`), TeamViewer
  (`teamviewer/teamviewer`), AnyDesk (`anydesk/anydesk`), Microsoft SQL Server
  2016/2017/2019/2022 (`microsoft/sql_server_<year>`), Microsoft Visual Studio
  Code (`microsoft/visual_studio_code`), Apache HTTP Server
  (`apache/http_server`), PostgreSQL (`postgresql/postgresql`), MySQL Server
  (`oracle/mysql_server`), and Zoom (`zoom/zoom`).
- **Scope limits:** machine-wide HKLM uninstall entries and per-user entries
  from loaded HKEY_USERS hives are collected; Windows Store/Appx packages,
  running processes, services, and system components are not enumerated.
  Windows hotfix/KB installation is not enumerated; OS assessment uses the
  reported build/UBR against NVD build ranges instead. Applications outside the
  curated catalog remain visible in **Applications** but do not create
  synthetic NVD matches, and product-like NVD matches remain an aid rather
  than a guarantee. The same curated application catalog is also consulted for
  recognized Flatpak and Snap applications reported by Linux agents, Docker
  container images/packages and running-container language dependencies
  reported by agents with optional Docker access, and imported CycloneDX/SPDX
  SBOM artifacts linked to a CI. Container matching uses each container's
  `/etc/os-release`, package database, and language runtime probes, so upgrades
  made inside a container are reflected on the next report; image-level NVD
  matching uses repository/tag/OCI metadata and numeric tags with curated image
  mappings. SBOM import maps PURL ecosystems and stores generic components for
  inventory. Scratch/distroless containers without a readable package database,
  a language runtime, or an imported SBOM remain unassessed; CPE-only SBOM
  components and OS SBOM packages without an inferable distro are not
  feed-matched. Language scanning requires a running container and the
  interpreter (`python3`/`python`, `node`, `ruby`, or `php`) inside it.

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
  match. When criteria provide `versionEndExcluding`, that boundary is stored
  as `fixed_version` (the first non-vulnerable version). If only
  `versionEndIncluding` is provided, `> <version>` is stored; exact-version-only
  entries have no derived NVD fixed version and the UI labels them `Not
  specified by NVD`. The same fixed-version derivation applies to product
  matches and Windows OS/application matches.
- Matching is intentionally a conservative approximation of NVD
  configurations: it uses vendor, product, and version only, ignores the CPE
  `part` and other attributes, and treats all vulnerable `cpeMatch` nodes as a
  union rather than evaluating Boolean `AND`/`OR`/`negate` configuration logic.
  Review the stored CPE criteria and evidence before acting on a product match.
- The server records a matcher-versioned fingerprint of all complete CI
  product mappings and Windows OS/application candidate mappings in
  `cve_sources.checksum` for `nvd-cpe` (instead of a downloaded archive hash).
  It downloads the full `CVE-all.json.xz` baseline when there is no previous
  `ok` state, the mapping fingerprint changed, the prior `nvd-cpe` status was
  not `ok`, or the last successful sync is older than 6 days. Otherwise it
  downloads only `CVE-modified.json.xz`.
- Incremental sync resolves stale `nvd-cpe` matches only for CVEs present in the
  modified feed (the import carries a CVE scope list). Matches for CVEs not in
  that feed remain active. A full sync resolves every active `nvd-cpe` match
  that is not produced by the new full result.
- When there are no complete CI product mappings and no Windows agent mappings,
  the NVD download is skipped. If a prior `nvd-cpe` source exists, an empty
  successful result clears its active product and Windows agent matches
  (recording normal resolved history).
- A failed NVD fetch or parse records an error on `nvd-cpe` and keeps the
  previous matches. The next sync performs a full download.
- Product matches are stored in separate `cve_product_matches` and
  `cve_product_match_events` tables (schema v10; schema v12 adds
  `fixed_version`), not as synthetic agents. Windows OS/application matches use
  the normal `cve_matches` table. Both are merged into the same By CI/By CVE
  views, status workflow, audit history, and reports as other agent matches.

The full NVD baseline is about 121 MB compressed and roughly 3.5 GB
decompressed. The server fetches the compressed download into memory and
streams it through xz/JSON parsing, so a first full sync can take a minute or
more and needs headroom inside the default 8 GiB container limit
(`CMDB_MEM_LIMIT` in Compose). The incremental feed is roughly 2.2 MB
compressed and normally completes quickly.

## Advisory enrichment

After package and product matches are imported, the server enriches active
matched CVEs from public open sources. Each source group processes up to 100
pending CVEs per sync and caches outcomes in `cve_enrichment` for 7 days
(`status=ok` or `status=not_found`). New or stale active CVEs are eligible;
transient network or API errors are logged, left pending, and retried on the
next sync. This keeps first-run and incremental work bounded for the target
inventory size while still converging to full coverage.

- **CVE List V5 + CISA Vulnrichment:** each active CVE record is fetched from
  the official CVEProject `cvelistV5` repository path derived from its CVE ID.
  The CNA container supplies official title, description, CVSS, CWE, and
  references. The CISA-ADP container supplies SSVC decision points
  (`exploitation`, `automatable`, `technical_impact`, version/timestamp),
  CISA CWE/CVSS/CPE data, and KEV metadata. CISA recommends consuming its
  Vulnrichment through the live CVE corpus rather than forking the separate
  enrichment repository, so `cisa-vulnrichment` is sourced from those ADP
  containers.
- **OSV.dev API + GitHub Advisory Database:** `osv-dev` fetches the public
  aggregated OSV record for each active CVE to supply summary, details, CWE
  IDs, aliases, references, and modified metadata. GHSA aliases found in that
  record are used to fetch the corresponding GitHub Advisory Database record
  from GitHub's public keyless `/advisories/<GHSA>` API for summary,
  description, severity, CVSS, CWE, and references. GitHub's unauthenticated
  API is rate limited; failed/limited lookups remain pending for a later sync.
- **ENISA EUVD:** the server downloads the public EUVD CVE mapping dump and
  looks up only active matched CVEs that have a mapping. Each lookup supplies
  EUVD ID, description, CVSS base score/vector, aliases, references, and
  product metadata. EUVD's EPSS and assigner metadata are retained in
  enrichment details; FIRST EPSS remains the scoring source for the EPSS
  column.
- **Merge behavior:** enrichment never overwrites explicit distro package
  evidence or analyst status. Official CVE List titles are applied; OSV
  summaries can improve a generic title; longer descriptions fill missing or
  shorter summary text; missing severity/CVSS/dates are filled; CWEs, aliases,
  SSVC fields, EUVD ID, and references are merged with deduplication and
  bounded lengths. Provenance (`sources`) and extra metadata (CISA CPEs, EUVD
  assigner, GitHub type/reviewed state, OSV IDs) are stored in
  `cve_advisories.enrichment_json`. Re-importing the same enrichment is
  idempotent.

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
- **Additional OSV Linux archives:** collects CVE IDs from OSV `id`, `upstream`,
  `related`, and `aliases`, filters by the exact AlmaLinux/Rocky major,
  SUSE Server/Desktop ecosystem (including `-LTSS`), or openSUSE Leap/Tumbleweed
  ecosystem, and evaluates RPM ranges. When a SUSE/openSUSE affected entry has
  `ecosystem_specific.binaries`, binary package versions and fixed versions
  take precedence over the source package range. Alpine uses the exact
  `Alpine:v<major>.<minor>` ecosystem and APK version ordering.
- **Container deep scan:** running containers are probed with fixed read-only
  `docker exec` scripts (Python including common venvs, Node, Ruby, PHP
  Composer) plus fixed `find`/bounded `docker cp` manifest/JAR/deps/lock probes
  for Go, Maven, .NET, and Rust; stopped containers use read-only `docker cp`
  package database extraction where supported; RPM containers try fixed
  `docker exec rpm` while running and a host-`rpm` copied-database fallback for
  stopped containers when the host has RPM available. Language findings use
  synthetic per-container targets with `package_source` equal to the language
  ecosystem source (`pypi`, `npm`, `rubygems`, `packagist`, `golang`, `cargo`,
  `maven`, `nuget`), `source_id='osv:<source>'`, and container-scoped app keys.
  Container findings remain linked to the host agent and CI. First-class
  container records (`containers`/`container_events`) track ID, digest,
  state/status, OS, compose/Kubernetes metadata, owner CI, and change history;
  legacy host-linked findings are unchanged.
- **SBOM PURL components:** imported CycloneDX/SPDX components map PURL types to
  language sources or `deb`/`apk`/`rpm` OS sources as described above and are
  matched only by the synthetic `os_family='sbom'` agent's target split. Generic
  `sbom` components are inventory-only. OSV language matching uses normalized
  package names and version comparators for the ecosystem; fixed versions come
  from OSV fixed events and open-ended ranges store no fixed version with
  medium confidence. SBOM and container language matches feed the same match
  uniqueness key, triage, risk, history, assessment, and export pipelines as
  other package matches.
- **NVD product mapping:** see the rules above; it compares mapped CI product
  or Windows agent OS/application vendor/product/version against vulnerable CPE
  criteria and ranges, including the curated CPE aliases for Ubiquiti UniFi
  UDM/Dream Machine devices and OPNsense. Windows matching also honors
  Windows/non-Windows `target_sw` and architecture `target_hw` criteria.
- **Fixed versions:** a matching vulnerability without a fixed version is
  stored with an empty `fixed_version` and is never given a fabricated version.
  The UI shows `Not specified by NVD` for NVD/CPE matches without a derivable
  boundary and `No fixed release listed` for other sources; the raw field stays
  empty in CSV/JSON when no fixed release exists.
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

Matching uses package versions, desktop/Flatpak/Snap application inventory,
Docker container/image metadata plus OS packages and language dependencies
scanned inside containers, and imported SBOM components from agent reports at
the time of the latest report and CI attributes at sync time. Container findings
use the container's OS/release, APK/DPKG/RPM package databases, and language
runtime probes; SBOM findings use imported PURL components and report history;
kernel module internals and software outside the collected package
databases/desktop/Docker/SBOM inventory are not part of agent matching; cloud,
SaaS, and firmware products with complete CI mapping attributes are covered
through NVD CPE product matching. The feeds are upstream data; review source
advisories and evidence before making critical remediation decisions.

## Risk-based prioritization

Every active match receives a deterministic risk score from advisory severity
and CI context so remediation queues prioritize business-critical exposure:

- base = `round(cvss_score * 7)` (when CVSS is absent, severity maps to
  critical 9.5, high 8.0, medium 5.5, low 2.5, unknown 4.0);
- CISA KEV adds 15; EPSS adds `round(epss * 10)`;
- CI criticality adds 10 (critical), 7 (high), 4 (medium/moderate), or 1 (low);
- CI environment adds 5 for production (`prod`) or 2 for staging/preprod/UAT;
- exposure adds 5 when the CI has an `exposure`, `internet_facing`,
  `internet_exposed`, or `publicly_exposed` attribute containing internet,
  public, external, WAN, `true`, or `yes`, or 3 for DMZ/partner/third-party.

Scores are clamped to 0–100 and grouped into bands: **critical** ≥ 85, **high**
≥ 65, **medium** ≥ 40, and **low** below 40. Match lists sort active actionable
findings first by risk score, then CVSS, CVE ID, and CI/host name. The UI adds
a risk badge (`band score` with CI context in its tooltip), By CVE groups sort
by highest match risk, summary cards count actionable critical/high-risk
matches, and CSV/JSON/PDF reports include the score and band.

## Viewing and triage

Open the **Vulnerabilities** tab:

- **By CI** is the default. Every CI appears with its assessment badge, linked
  agent metadata or product mapping, and matching CVEs. Product-only CIs show
  the normalized `vendor/product version` mapping. Unassessed CIs show the
  reason. Each CI match table includes a **CI / server** column with the CI
  name, CI type, agent/host metadata, and hostname when available. CI cards are
  collapsible and default collapsed so the server list stays compact; click a
  CI header or use **Expand all**/**Collapse all** to show or hide its findings.
  The Fixed column shows the derived fix or `Not specified by NVD` /
  `No fixed release listed` when the source has no fixed release. Tables also
  show **Risk** (`band score` with CI criticality/environment/service/exposure)
  and **Vendor status** (`Fix available`, `No fix yet`, `Will not fix`,
  `Not affected`, `Under investigation`, `Affected`, or `Unknown`) with source
  and note tooltips. Summary cards count **Affected** (red), **Handled**
  (green/no action needed), and actionable **Critical / high risk** matches.
- **By CVE** groups active matches by CVE with severity, CVSS, KEV, EPSS,
  highest risk, affected hosts/CI, and status counts, sorted by top match risk.
- **Posture history** shows the latest snapshots captured after feed syncs and
  manual **Capture snapshot** actions as a trend chart (actionable matches,
  handled matches, affected CIs) plus a table of affected/handled CIs,
  actionable/handled matches, critical/high-risk match counts, KEV count, and
  total actionable risk score. Compare snapshots over time to confirm patching
  and triage reduce exposure.
- Filters cover free-text search (CI, host, vendor, CVE, product/package, CPE,
  CWE, aliases, EUVD ID, status labels), severity, match status, and CI
  assessment (`Affected`, `Handled`, `No matches`, `Unassessed`).
- Open a CVE from either view to see the advisory description, CVSS vector,
  CWE badges, SSVC decision points, aliases (for example GHSA), EUVD ID,
  enrichment provenance, references, package or product matches, vendor/CPE
  evidence, and status controls. Each affected-host/finding card in the dialog
  is collapsible (with **Expand all**/**Collapse all**) so large host lists stay
  scannable. The **Bulk triage for this CVE** panel applies one status, note,
  and optional accepted-risk metadata to every active host match for the CVE in
  a single action; it defaults to **Vendor won't fix**, which is the intended
  workflow when a distribution or vendor has no fix and every host would
  otherwise remain Affected. Selecting **Accepted risk** requires a risk owner,
  justification, and expiry date, and records mitigation optionally.
- **Sources** shows each feed's status, last sync time, advisory and match
  counts, duration, and last error.
- Administrators can click **Sync now** in server mode. The button is hidden
  or disabled when automatic sync is disabled on the server.

Match statuses are:

| Status | Meaning |
|---|---|
| `open` | Newly imported or reopened match needing triage. |
| `acknowledged` | Reviewed and accepted as a real finding. |
| `accepted_risk` | Reviewed and formally accepted with owner, justification, optional mitigation, and required expiry date. Non-actionable; auto-reopens to `open` after expiry unless a fix or other disposition supersedes it. |
| `vendor_wont_fix` | Vendor/distribution will not release or backport a fix, or the package is permanently unfixed. Marks the CI **Handled** when no other actionable matches remain. |
| `false_positive` | Reviewed and rejected as a false positive. |
| `ignored` | Reviewed and intentionally deferred or ignored. |
| `resolved` | No longer matched, or marked resolved by an analyst. |

`accepted_risk`, `vendor_wont_fix`, `false_positive`, `ignored`, and `resolved`
are non-actionable statuses for CI assessment. `open` and `acknowledged` keep a
CI **Affected**. This lets a critical CVE with no vendor fix or a formally
accepted risk leave the actionable/red queue without hiding its CVSS severity,
evidence, status history, or report presence. Fixed-version appearance reopens
matches marked `vendor_wont_fix`, `accepted_risk`, or `ignored` and clears the
inherited CVE disposition so patching progress is reflected automatically.

Every manual status change is recorded in the `audit_log` and in the match
history (`cve_match_events` for agent matches, `cve_product_match_events` for
product matches; the unified history API merges both). History is available
from the History button on each match in the CVE detail dialog. The bulk CVE
action calls the RPC method `cve.set_cve_status` (`{cve_id, status, note,
owner?, justification?, mitigation?, expires_at?}`), updates all active agent
and product matches for that CVE, records one `status` event per match plus a
CVE-level `update-status-bulk` audit entry, and stores a CVE disposition in
`cve_dispositions` for any non-`open` status. Newly imported matches for that
CVE inherit the stored disposition, note, and accepted-risk metadata; setting
the bulk status to `open` clears the disposition. Per-match overrides remain
available. `cve.match_set_status` and `cve.set_cve_status` validate
`accepted_risk` metadata, and server sync runs `cve.expire_risks` before
capturing posture history.

Automatic sync transitions are also recorded as history:

- `imported`: a new match is created with status `open`, or with the stored CVE
  disposition status/note when the CVE has one.
- `resolved`: a previously active match disappears from a successful feed sync,
  or is outside an incremental scope; open or acknowledged matches become
  `resolved`.
- `reopened`: a resolved match reappears and is reset to `open`, or to the
  stored CVE disposition when present.
- `reappeared`: an inactive match with another status becomes active again.
- `expired`: an `accepted_risk` match passed its `expires_at` date and was
  auto-reopened to `open` with metadata cleared.
- `reopened` on fixed-version arrival: a `vendor_wont_fix`, `accepted_risk`, or
  `ignored` match reopens to `open` with note `Fixed version published: ...` and
  inherits no stale accepted-risk metadata.

A failed feed sync records the source error but keeps the previously imported
matches. Stale-match resolution only runs after a successful sync. Each server
sync pass ends with the Ubuntu vendor-status pass, accepted-risk expiry, and a
posture history capture; desktop-local users can capture snapshots manually.

## Schedule and operation

`cmdb-server` syncs feeds on startup and then every `--cve-sync-interval`
(default `6h`). The interval accepts `1h` through `168h`; `0` disables automatic
sync and the manual action. The packaged systemd service and the server/demo
container entrypoints expose this as `CMDB_CVE_SYNC_INTERVAL` in their
environment files. The server fetches feeds sequentially with HTTPS and bounded
request sizes, writes temporary mode-0600 NDJSON chunks (at most 500 records or
about 512 KiB each), imports each chunk into the encrypted database in its own
savepoint, and deletes each temporary file. Chunks share an observation
timestamp; intermediate chunks do not resolve stale matches, and only the final
chunk resolves active matches not observed since that timestamp (scoped to the
changed CVEs for incremental NVD product syncs). Between chunks the background
sync yields the RPC bridge to interactive requests so login, pages, and API
calls stay responsive during large imports. The vulnerability UI requests
summary counts and grouped or paged match results (200 matches per page) from
SQLite instead of materializing every match, Ubuntu vendor-status sync reads
only the lightweight match fields it needs, and posture history uses aggregate
queries, so tens of thousands of matches no longer exhaust the `cmdb-rpc`
process. CVE reports are limited to 5,000 active matches and return a
validation error for larger datasets. The NVD
product/Windows sync runs at the end of each sync pass, after supported
distribution feeds, and also runs when there are no supported distribution
agent targets but Windows agents or complete CI product mappings exist. The
enrichment pass then runs for active matched CVEs from CVE List V5/CISA-ADP,
OSV.dev/GitHub Advisory, and EUVD, followed by Ubuntu CVE vendor-status refresh
for active Ubuntu matches, accepted-risk expiry, and a posture history snapshot
(also on every sync attempt, including failed feed runs).

Feed sync and enrichment failures are logged and shown in the Sources table.
The next scheduled run or an administrator **Sync now** retries the feed and
pending enrichment CVEs; there is no exponential backoff. GitHub API and
per-CVE lookup failures are left pending rather than replacing previously
imported data.

There is no OpenPGP signature verification, and distribution/OSV archives are
downloaded in full each sync. NVD product sync chooses between its full and
modified feeds using the mapping fingerprint and six-day refresh rule, while
per-CVE enrichment uses a seven-day `cve_enrichment` cache and skips entries
that are still fresh. Transport security relies on HTTPS. Redirects are
followed only when they stay on HTTPS (at most five). Treat feed availability
as external and test the deployment's egress policy before enabling scheduled
sync in a restricted network.

A full Ubuntu OVAL sync parses the distribution XML in memory and can use
several hundred MiB of transient memory while matching. The full NVD baseline
download is about 121 MB compressed and streams roughly 3.5 GB decompressed.
The OSV SUSE and openSUSE archives are about 51 MB and 23 MB compressed, the
EUVD mapping dump about 13 MB, and per-CVE enrichment payloads are bounded
(EUVD lookups up to 16 MiB; OSV/GitHub lookups up to 4 MiB; CVE List and Ubuntu
lookups up to 2 MiB). The default 8 GiB Compose container limit
(`CMDB_MEM_LIMIT`) provides generous headroom for normal use, but avoid running
the sync alongside other memory-heavy jobs on a constrained host and allow
headroom if the container limit is lowered.

### Egress hosts

Allow outbound HTTPS `GET` to these fixed public hosts when feed sync is
enabled (or set `--cve-sync-interval=0` / `CMDB_CVE_SYNC_INTERVAL=0`):

- `security-metadata.canonical.com`
- `ubuntu.com` (per-CVE Ubuntu vendor-status JSON)
- `www.debian.org`
- `security-tracker.debian.org`
- `osv-vulnerabilities.storage.googleapis.com`
- `api.osv.dev`
- `dl.fedoraproject.org`
- `github.com` and its release asset redirect host
  `release-assets.githubusercontent.com`
- `raw.githubusercontent.com` (CVE List V5 and CISA-ADP records)
- `api.github.com` (GitHub Advisory Database per-GHSA lookups)
- `euvdservices.enisa.europa.eu` (EUVD mapping and lookups)
- `www.cisa.gov`
- `epss.cyentia.com`

Only public feed files and per-CVE enrichment lookups are fetched; no
inventory or CMDB data is uploaded.

## Reports

The Vulnerabilities tab exports the current assessment as PDF, CSV, or JSON:

- **PDF:** a simple landscape A4 table with CI, assessment, CVE, severity,
  CVSS, KEV, product/package, container name (for Docker container findings),
  installed/mapped version, fixed version, status, and risk band/score.
- **CSV:** one row per active match (agent or product) plus one row for each
  no-match or unassessed CI, and handled CIs with their matches. Columns include
  `vendor`, `cpe`, `cwe`, `aliases`, `euvd_id`, fixed version, severity,
  enrichment, evidence, plus schema v14 columns `risk_score`, `risk_band`,
  `ci_criticality`, `ci_environment`, `ci_business_service`, `ci_exposure`,
  `owner`, `justification`, `mitigation`, `expires_at`, `vendor_status`,
  `vendor_status_source`, `vendor_status_note`, and `container`. Cells beginning with
  spreadsheet formula characters are neutralized.
- **JSON:** summary counts (including `handled_ci_count`), feed source status,
  all CIs with assessment, reason, product mapping, and agent metadata, and all
  active matches with advisory/package/vendor/CPE/CWE/alias/SSVC/EUVD/
  fixed-version/enrichment plus risk, CI context, accepted-risk, and vendor/VEX
  status fields. Container package matches also include a `container` column
  derived from the scoped agent key; SBOM and container language matches use
  their normal package/agent fields and appear under the linked CI. Product,
  Windows, Flatpak/Snap, and Docker matches carry
  `fixed_version` when NVD provides a `versionEndExcluding`/
  `versionEndIncluding` boundary.

Reports include up to 5,000 active matches; larger datasets return a
validation error instead of exhausting `cmdb-rpc` memory. In desktop-local mode
the report is saved through the normal file dialog. In server mode
authenticated users download it from
`GET /api/v1/cve/report?format=pdf|csv|json`. Reports are plaintext; store and
delete them according to data-handling policy. Exports are audited with the
format used.

## First-class container and artifact records

Schema v15 introduces `containers`/`container_events` and
`artifacts`/`artifact_events` (see [`data-model.md`](data-model.md)). Agents send
structured `docker-meta:` metadata for each container; the C core syncs current
container records and event history inside agent report transactions, merging
`docker-pkg:` OS/package metadata and marking missing containers removed only on
complete reports. The **Containers** tab lists records with search, state and
removed filters, image/digest/OS/compose/Kubernetes columns, app counts, an
active-vulnerability count with actionable count (click it to open
**Vulnerabilities** filtered to `docker:<container name>`), inline history
(`containers.events`), and an optional owner CI assignment separate from the
host agent's CI (`containers.link_ci`). Deleting a CI clears container owner
links; deleting an agent cascades its containers/events. Imported SBOM artifacts
are first-class records shown in **Imported artifacts** and exposed through
`artifacts.list`/`artifacts.events`. CVE findings still attach to agents and
roll up through the host agent's linked CI; the Containers count is a rollup of
those active matches, while generic CSV/JSON exports do not yet include
container or artifact rows.

## Relevant database tables

Schema v15 is current. Schema v15 adds `containers`, `container_events`,
`artifacts`, and `artifact_events` plus CI-delete triggers/owner links. Schema
v9 added the vulnerability tables and agent
source-package columns; v10 added CI product match tables; v11 added advisory
enrichment columns (`cwe_json`, `ssvc_json`, `aliases_json`, `euvd_id`,
`enrichment_json`), the `cve_enrichment` cache table, and seeded CPE fields on
Router, Switch, and Firewall CI types; v12 added
`cve_product_matches.fixed_version` for NVD-derived fixed versions; v13 added
the `vendor_wont_fix` match status, rebuilt match constraints, and added
CVE-level bulk triage dispositions; v14 adds the `accepted_risk` status,
owner/justification/mitigation/expiry and vendor-status columns on both match
tables and dispositions, rebuilds those tables while preserving rows/events,
and adds `cve_posture_history` and `cve_vex_statements`. Windows
OS/application matching uses `cve_matches` with `package_source='windows'` and
`source_id='nvd-cpe'`; Flatpak/Snap/Docker NVD matches use their collected
source values. Container package matches use `package_source='deb'`, `'apk'`,
or `'rpm'` with container-scoped app keys and the corresponding distro
`source_id` (Ubuntu/Debian OVAL, Alpine OSV, Fedora updateinfo, Red Hat/Alma/
Rocky/SUSE/openSUSE OSV). Container language matches use `package_source` equal
to the language source and `source_id='osv:<source>'`. SBOM imports use the
normal `agents`/`agent_apps`/`agent_reports` tables with `os_family='sbom'` and
`package_source` values `pypi`, `npm`, `rubygems`, `packagist`, `golang`,
`cargo`, `maven`, `nuget`, `deb`, `apk`, `rpm`, or generic `sbom`.

- `cve_sources`, `cve_advisories`, `cve_matches`, `cve_match_events`
- `cve_product_matches` (including `fixed_version`, triage and vendor metadata), `cve_product_match_events`
- `cve_dispositions` (CVE-level bulk triage disposition and accepted-risk metadata inherited by new matches)
- `cve_enrichment` (per-CVE/source cache with `ok` or `not_found` status)
- `cve_posture_history` (posture snapshots for trend chart/table)
- `cve_vex_statements` (imported OpenVEX/CSAF statements and provenance)
- `containers`, `container_events` (first-class schema v15 container inventory/history)
- `artifacts`, `artifact_events` (first-class schema v15 SBOM artifact records/history)
- `agent_apps.source_package` / `agent_apps.source_version`

See [`data-model.md`](data-model.md) for the full schema.

## Validation

`tests/test_cve.c` covers NDJSON import, enrichment import/merge and cache
pending/staleness, status/audit/history transitions, coverage assessment,
product mapping attributes and CPE aliases (including UniFi UDM/Dream Machine
and OPNsense), product match import and incremental/full stale resolution,
chunked imports with shared stamps and stale cutoffs across agent and product
matches, paginated/filtered match queries, match summary and CVE group
aggregates, and lightweight vendor match lists,
risk scoring and sort order, accepted-risk validation/expiry auto-reopen,
fixed-version reopen and disposition clearing, posture history capture/trends,
OpenVEX/CSAF ingestion, CSV/JSON/PDF exports with schema v14 fields, PDF
pagination, real v13→v14 migration with preserved match rows/events/dispositions,
bulk `vendor_wont_fix` disposition/handled assessment and inheritance, and
error handling. `tests/test_sbom.c` covers CycloneDX and SPDX JSON imports, PURL ecosystem
mapping (language and OS), generic inventory components, dedupe/limits, CI and
artifact association, synthetic agent reuse and history diffs, distinct
artifact/CI identities, SBOM feed coverage and assessment/match workflow
(including Alpine APK distro inference), audit events, and validation errors.
`tests/test_containers.c` covers first-class container metadata sync, image
digest/state/compose/Kubernetes fields, app counts, partial/complete removal,
reappearance/ownership preservation, CI-delete owner clearing, agent cascade,
and artifact/import-history records. `tests/test_api.c` covers the CVE, SBOM,
container, and artifact APIs plus `db.backup_to`/`db.restore_online`; server
`backup_test.go` covers zip extraction limits and auth requirements. Server Go
tests cover Debian/RPM/APK/CPE version ordering, CVSS scoring,
OVAL/OSV/Fedora/Kali/NVD/CVE List/EUVD/GitHub parser and matching fixtures, OSV
ecosystem targets (Alpine, AlmaLinux, Rocky Linux, SUSE, openSUSE), OSV language
targets and archive matching (PyPI, npm, RubyGems, Packagist, Go, crates.io,
Maven, NuGet) with package/version normalization and SemVer/loose comparators,
SBOM target splitting, Ubuntu CVE vendor-status mapping, Flatpak/Snap/Docker NVD
app mappings, Docker container package and language target grouping (including
Go/crates.io/Maven/NuGet container sources), per-container OS matching, Windows
OS/application NVD CPE mapping and fixed-version tests, target detection,
product mapping normalization/aliases/fingerprinting, and report route
validation. Agent Go tests cover Flatpak/Snap/Docker parsers, container
OS-release/APK/archive parsing, language probe JSON/dedupe/caps, Python venv
probe script/parsers for Go mod/vendor, Cargo.lock, .NET deps.json, and Maven
fat-JAR pom properties, `/var/lib/dpkg/status.d`, unknown-OS and stopped-RPM
fallbacks, dpkg/RPM/APK parsers, user-hive filtering, config permissions,
enrollment/report contract, and token validation.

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
CMDB_TEST_NVD_FEED=/path/to/CVE-all.json.xz \
  go test -run TestLiveWindowsNVD -v ./server
```

The live tests fetch or consume public feed files; they are not part of the
default offline test suite.

## Security boundaries

- Only authenticated server sessions can call the CVE read/status and
  `sbom.import` RPC methods; SBOM imports are bounded and written through
  prepared statements into the encrypted database.
- `cve.import_file`, `cve.export_file`, and `cve.vendor_matches_list` are
  internal server-only RPC methods and are not in the browser allowlist.
- The report download route requires a ready authenticated session and writes
  temporary reports inside a private server temporary directory.
- Feed URLs are fixed HTTPS URLs in `cmdb-server`; no user-supplied URL is
  fetched. Redirects must remain HTTPS and are limited to five hops.
- Per-CVE enrichment lookups only send CVE IDs already matched from public
  feeds and keep no CI, host, or inventory identifiers; results are cached and
  bounded.
- CVE descriptions, references, package/product names, CPE criteria, and
  evidence are bounded and rendered as text in the UI. External reference links
  are only rendered for `http://` and `https://` URLs.
