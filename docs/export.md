# Exporting data

The **Export** button on the Inventory screen, the **Export** button on the IP
Planner screen, and the PDF/CSV/JSON buttons in **Vulnerabilities** write a
plaintext report outside the encrypted database. In server mode the
Vulnerabilities buttons download the report through the authenticated server
endpoint instead of opening a local file dialog.

## Formats

| Format | Contents |
|---|---|
| CI inventory — CSV | All CIs, standard fields, and a `custom.<key>` column for every attribute key in the database. |
| Relationships — CSV | `source_ci,relationship_type,target_ci,description,impact`. |
| Full snapshot — JSON | CIs with attributes, relationships, timestamps, and the full IP plan. |
| IP plan — CSV | One row per subnet/address or range with gateway, VLAN, network CI, assignment mode, CI, ports, hostname, and description. |
| IP plan — JSON | Nested subnets with addresses, port arrays, and CI links. |
| Vulnerability report — PDF | Simple landscape A4 table: CI, assessment, CVE, severity, CVSS, KEV, product/package, container, installed/mapped, fixed version, status, and risk band/score. |
| Vulnerability report — CSV | One row per active agent or product match plus no-match/unassessed coverage rows and handled CIs with their matches, including `vendor`, `cpe`, `cwe`, `aliases`, `euvd_id`, derived `fixed_version`, `container`, risk/CI-context columns, accepted-risk metadata, and vendor-status columns for package, product, Windows, Docker/container, and Flatpak/Snap matches. |
| Vulnerability report — JSON | Summary counts (including handled CIs), feed/source status, all CIs with assessment, product mapping, and agent metadata, and all active matches with advisory/package/vendor/CPE/CWE/alias/SSVC/EUVD/fixed-version/enrichment plus risk, CI context, accepted-risk, and vendor/VEX status details. |
| HIBP Linux hosts — CSV | Linux CIs in the column layout used by HIBP host import. See [`hibp.md`](hibp.md). |

Vulnerability reports cover every CI and the current active matches, including
raw match statuses such as `accepted_risk` and `vendor_wont_fix`, vendor/VEX
status metadata, accepted-risk ownership/expiry, risk scores/bands, and CI
assessments such as `handled`; see [`vulnerabilities.md`](vulnerabilities.md) for matching scope and
fields. In
server mode the report route is
`GET /api/v1/cve/report?format=pdf|csv|json` and requires an authenticated
session. Server exports create a temporary report in a private temporary
directory, stream it as an attachment, and delete it.

CI and relationship CSV exports are import-compatible. The CI export includes
`ci_id` and `ci_type`; re-importing with the `update` duplicate policy can update
existing records. The relationship export uses CI names, matching the
relationship import format. IP plan and vulnerability CSV/JSON files are
reports, not import formats.

## Security

Exports are plaintext snapshots. Treat them like a printed CMDB: store them in a
protected location and delete them when no longer needed. The application audits
each export with the format and path (server vulnerability reports audit the
format without exposing the temporary path).

CSV cells beginning with `=`, `+`, `-`, or `@` are prefixed with a single quote
so spreadsheet programs do not treat them as formulas. The prefix is part of the
exported text; use the JSON export when you need a byte-exact round trip.

## Limits

The export walks the database in pages of 200 CIs/relationships. It is intended
for reporting and transfer, not for streaming very large datasets. For estates
beyond tens of thousands of CIs, add a database-side export writer with a
configured batch size.
