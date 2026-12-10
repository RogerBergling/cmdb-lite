# Exporting data

The **Export** button on the Inventory screen and the **Export** button on the
IP Planner screen write a plaintext file outside the encrypted database.

## Formats

| Format | Contents |
|---|---|
| CI inventory — CSV | All CIs, standard fields, and a `custom.<key>` column for every attribute key in the database. |
| Relationships — CSV | `source_ci,relationship_type,target_ci,description,impact`. |
| Full snapshot — JSON | CIs with attributes, relationships, timestamps, and the full IP plan. |
| IP plan — CSV | One row per subnet/address or range with gateway, VLAN, network CI, assignment mode, CI, ports, hostname, and description. |
| IP plan — JSON | Nested subnets with addresses, port arrays, and CI links. |
| HIBP Linux hosts — CSV | Linux CIs in the column layout used by HIBP host import. See [`hibp.md`](hibp.md). |

CI and relationship CSV exports are import-compatible. The CI export includes
`ci_id` and `ci_type`; re-importing with the `update` duplicate policy can update
existing records. The relationship export uses CI names, matching the
relationship import format. IP plan CSV/JSON files are reports, not import
formats.

## Security

Exports are plaintext snapshots. Treat them like a printed CMDB: store them in a
protected location and delete them when no longer needed. The application audits
each export with the format and path.

CSV cells beginning with `=`, `+`, `-`, or `@` are prefixed with a single quote
so spreadsheet programs do not treat them as formulas. The prefix is part of the
exported text; use the JSON export when you need a byte-exact round trip.

## Limits

The export walks the database in pages of 200 CIs/relationships. It is intended
for reporting and transfer, not for streaming very large datasets. For estates
beyond tens of thousands of CIs, add a database-side export writer with a
configured batch size.
