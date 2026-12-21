#include "cmdb/schema.h"

#include "cmdb/crypto.h"
#include "cmdb/types.h"
#include "cmdb/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef CMDB_VERSION
#define CMDB_VERSION "0.0.0"
#endif

static const char schema_sql[] =
  "CREATE TABLE IF NOT EXISTS app_meta (\n"
  "  key TEXT PRIMARY KEY NOT NULL,\n"
  "  value TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS ci_categories (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL COLLATE NOCASE UNIQUE,\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  color TEXT NOT NULL DEFAULT '',\n"
  "  sort_order INTEGER NOT NULL DEFAULT 0,\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS ci_types (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL COLLATE NOCASE UNIQUE,\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  icon TEXT NOT NULL DEFAULT '',\n"
  "  color TEXT NOT NULL DEFAULT '',\n"
  "  category TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS ci_type_fields (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  type_id TEXT NOT NULL REFERENCES ci_types(id) ON DELETE CASCADE,\n"
  "  field_key TEXT NOT NULL COLLATE NOCASE,\n"
  "  label TEXT NOT NULL,\n"
  "  field_type TEXT NOT NULL CHECK (field_type IN "
  "('text','number','date','boolean','url','select')),\n"
  "  required INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0,1)),\n"
  "  options_json TEXT NOT NULL DEFAULT '[]',\n"
  "  sort_order INTEGER NOT NULL DEFAULT 0,\n"
  "  UNIQUE(type_id, field_key)\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS cis (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL,\n"
  "  type_id TEXT NOT NULL REFERENCES ci_types(id) ON DELETE RESTRICT,\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  environment TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT '',\n"
  "  business_service TEXT NOT NULL DEFAULT '',\n"
  "  technical_owner TEXT NOT NULL DEFAULT '',\n"
  "  support_team TEXT NOT NULL DEFAULT '',\n"
  "  criticality TEXT NOT NULL DEFAULT '',\n"
  "  hosting_location TEXT NOT NULL DEFAULT '',\n"
  "  external_id TEXT,\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE UNIQUE INDEX IF NOT EXISTS idx_cis_external_id\n"
  "  ON cis(external_id)\n"
  "  WHERE external_id IS NOT NULL AND external_id <> '';\n"
  "CREATE INDEX IF NOT EXISTS idx_cis_name ON cis(name COLLATE NOCASE);\n"
  "CREATE INDEX IF NOT EXISTS idx_cis_type ON cis(type_id);\n"
  "CREATE TABLE IF NOT EXISTS ci_attributes (\n"
  "  ci_id TEXT NOT NULL REFERENCES cis(id) ON DELETE CASCADE,\n"
  "  field_key TEXT NOT NULL COLLATE NOCASE,\n"
  "  value TEXT NOT NULL DEFAULT '',\n"
  "  PRIMARY KEY (ci_id, field_key)\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS relationship_types (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL COLLATE NOCASE UNIQUE,\n"
  "  inverse_name TEXT NOT NULL DEFAULT '',\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  color TEXT NOT NULL DEFAULT '',\n"
  "  default_impact TEXT NOT NULL DEFAULT 'availability',\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS relationships (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  source_id TEXT NOT NULL REFERENCES cis(id) ON DELETE CASCADE,\n"
  "  target_id TEXT NOT NULL REFERENCES cis(id) ON DELETE CASCADE,\n"
  "  type_id TEXT NOT NULL REFERENCES relationship_types(id) ON DELETE RESTRICT,\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  impact TEXT NOT NULL DEFAULT 'availability',\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL,\n"
  "  UNIQUE(source_id, target_id, type_id),\n"
  "  CHECK(source_id <> target_id)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_rel_source ON relationships(source_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_rel_target ON relationships(target_id);\n"
  "CREATE TABLE IF NOT EXISTS diagrams (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL,\n"
  "  drawio_xml TEXT NOT NULL,\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS audit_log (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  ts TEXT NOT NULL,\n"
  "  actor TEXT NOT NULL,\n"
  "  action TEXT NOT NULL,\n"
  "  entity_type TEXT NOT NULL,\n"
  "  entity_id TEXT NOT NULL DEFAULT '',\n"
  "  detail TEXT NOT NULL DEFAULT '',\n"
  "  prev_hash TEXT NOT NULL,\n"
  "  hash TEXT NOT NULL\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);\n";

static const char categories_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS ci_categories (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL COLLATE NOCASE UNIQUE,\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  color TEXT NOT NULL DEFAULT '',\n"
  "  sort_order INTEGER NOT NULL DEFAULT 0,\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n";

static const char scan_schema_sql[] =  "CREATE TABLE IF NOT EXISTS scan_jobs (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  target TEXT NOT NULL,\n"
  "  ports TEXT NOT NULL,\n"
  "  method TEXT NOT NULL DEFAULT 'nmap',\n"
  "  command TEXT NOT NULL DEFAULT '',\n"
  "  service_detection INTEGER NOT NULL DEFAULT 0,\n"
  "  os_detection INTEGER NOT NULL DEFAULT 0,\n"
  "  status TEXT NOT NULL DEFAULT 'running',\n"
  "  started_at TEXT NOT NULL,\n"
  "  finished_at TEXT NOT NULL DEFAULT '',\n"
  "  host_count INTEGER NOT NULL DEFAULT 0,\n"
  "  truncated INTEGER NOT NULL DEFAULT 0,\n"
  "  error TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at);\n"
  "CREATE TABLE IF NOT EXISTS discovered_assets (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  scan_job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,\n"
  "  ip_address TEXT NOT NULL,\n"
  "  hostname TEXT NOT NULL DEFAULT '',\n"
  "  mac_address TEXT NOT NULL DEFAULT '',\n"
  "  vendor TEXT NOT NULL DEFAULT '',\n"
  "  os_guess TEXT NOT NULL DEFAULT '',\n"
  "  services TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT '',\n"
  "  open_ports TEXT NOT NULL DEFAULT '',\n"
  "  port_count INTEGER NOT NULL DEFAULT 0,\n"
  "  ports_truncated INTEGER NOT NULL DEFAULT 0,\n"
  "  review_status TEXT NOT NULL DEFAULT 'pending',\n"
  "  matched_ci_id TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL,\n"
  "  UNIQUE(scan_job_id, ip_address)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_discovered_job\n"
  "  ON discovered_assets(scan_job_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_discovered_status\n"
  "  ON discovered_assets(review_status);\n";

static const char agents_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS agents (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  display_name TEXT NOT NULL DEFAULT '',\n"
  "  hostname TEXT NOT NULL DEFAULT '',\n"
  "  machine_id TEXT NOT NULL DEFAULT '',\n"
  "  os_family TEXT NOT NULL DEFAULT '',\n"
  "  os_name TEXT NOT NULL DEFAULT '',\n"
  "  os_version TEXT NOT NULL DEFAULT '',\n"
  "  architecture TEXT NOT NULL DEFAULT '',\n"
  "  agent_version TEXT NOT NULL DEFAULT '',\n"
  "  token_hash TEXT NOT NULL DEFAULT '',\n"
  "  token_prefix TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT 'active'\n"
  "    CHECK (status IN ('active','revoked')),\n"
  "  enrolled_at TEXT NOT NULL,\n"
  "  last_report_at TEXT NOT NULL DEFAULT '',\n"
  "  last_seen_ip TEXT NOT NULL DEFAULT '',\n"
  "  ip_address TEXT NOT NULL DEFAULT '',\n"
  "  serial_number TEXT NOT NULL DEFAULT '',\n"
  "  cpu_cores INTEGER NOT NULL DEFAULT 0,\n"
  "  memory_mb INTEGER NOT NULL DEFAULT 0,\n"
  "  kernel_version TEXT NOT NULL DEFAULT '',\n"
  "  ci_id TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_token_hash\n"
  "  ON agents(token_hash) WHERE token_hash <> '';\n"
  "CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_machine_id\n"
  "  ON agents(machine_id) WHERE machine_id <> '';\n"
  "CREATE INDEX IF NOT EXISTS idx_agents_status ON agents(status);\n"
  "CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  token_hash TEXT NOT NULL UNIQUE,\n"
  "  token_prefix TEXT NOT NULL DEFAULT '',\n"
  "  label TEXT NOT NULL DEFAULT '',\n"
  "  created_by TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL,\n"
  "  expires_at TEXT NOT NULL,\n"
  "  used_at TEXT NOT NULL DEFAULT '',\n"
  "  revoked_at TEXT NOT NULL DEFAULT ''\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_agent_tokens_created\n"
  "  ON agent_enrollment_tokens(created_at DESC);\n"
  "CREATE TABLE IF NOT EXISTS agent_reports (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
  "  collected_at TEXT NOT NULL,\n"
  "  received_at TEXT NOT NULL,\n"
  "  app_count INTEGER NOT NULL DEFAULT 0,\n"
  "  added_count INTEGER NOT NULL DEFAULT 0,\n"
  "  removed_count INTEGER NOT NULL DEFAULT 0,\n"
  "  updated_count INTEGER NOT NULL DEFAULT 0,\n"
  "  complete INTEGER NOT NULL DEFAULT 1 CHECK (complete IN (0,1)),\n"
  "  collector_errors TEXT NOT NULL DEFAULT ''\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_agent_reports_agent\n"
  "  ON agent_reports(agent_id, received_at DESC);\n"
  "CREATE TABLE IF NOT EXISTS agent_apps (\n"
  "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
  "  app_key TEXT NOT NULL,\n"
  "  name TEXT NOT NULL,\n"
  "  version TEXT NOT NULL DEFAULT '',\n"
  "  publisher TEXT NOT NULL DEFAULT '',\n"
  "  source TEXT NOT NULL DEFAULT '',\n"
  "  source_package TEXT NOT NULL DEFAULT '',\n"
  "  source_version TEXT NOT NULL DEFAULT '',\n"
  "  architecture TEXT NOT NULL DEFAULT '',\n"
  "  install_date TEXT NOT NULL DEFAULT '',\n"
  "  install_location TEXT NOT NULL DEFAULT '',\n"
  "  size_kb INTEGER NOT NULL DEFAULT 0,\n"
  "  first_seen_at TEXT NOT NULL,\n"
  "  last_seen_at TEXT NOT NULL,\n"
  "  last_report_id TEXT NOT NULL DEFAULT '',\n"
  "  removed_at TEXT NOT NULL DEFAULT '',\n"
  "  PRIMARY KEY (agent_id, app_key)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_agent_apps_current\n"
  "  ON agent_apps(agent_id, removed_at);\n"
  "CREATE TABLE IF NOT EXISTS agent_app_events (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
  "  report_id TEXT NOT NULL REFERENCES agent_reports(id) ON DELETE CASCADE,\n"
  "  app_key TEXT NOT NULL,\n"
  "  event_type TEXT NOT NULL\n"
  "    CHECK (event_type IN ('added','removed','updated')),\n"
  "  name TEXT NOT NULL DEFAULT '',\n"
  "  old_version TEXT NOT NULL DEFAULT '',\n"
  "  new_version TEXT NOT NULL DEFAULT '',\n"
  "  detail TEXT NOT NULL DEFAULT '',\n"
  "  occurred_at TEXT NOT NULL\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_agent_events_agent\n"
  "  ON agent_app_events(agent_id, occurred_at DESC);\n"
  "CREATE TRIGGER IF NOT EXISTS trg_agent_ci_delete\n"
  "AFTER DELETE ON cis\n"
  "BEGIN\n"
  "  UPDATE agents SET ci_id = '' WHERE ci_id = OLD.id;\n"
  "END;\n"
  "CREATE INDEX IF NOT EXISTS idx_ci_attributes_lookup\n"
  "  ON ci_attributes(field_key, value);\n";

static const char containers_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS containers (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
  "  container_name TEXT NOT NULL,\n"
  "  container_id TEXT NOT NULL DEFAULT '',\n"
  "  image_ref TEXT NOT NULL DEFAULT '',\n"
  "  image_repo TEXT NOT NULL DEFAULT '',\n"
  "  image_tag TEXT NOT NULL DEFAULT '',\n"
  "  image_id TEXT NOT NULL DEFAULT '',\n"
  "  image_digest TEXT NOT NULL DEFAULT '',\n"
  "  state TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT '',\n"
  "  os_id TEXT NOT NULL DEFAULT '',\n"
  "  os_name TEXT NOT NULL DEFAULT '',\n"
  "  os_version TEXT NOT NULL DEFAULT '',\n"
  "  codename TEXT NOT NULL DEFAULT '',\n"
  "  architecture TEXT NOT NULL DEFAULT '',\n"
  "  publisher TEXT NOT NULL DEFAULT '',\n"
  "  compose_project TEXT NOT NULL DEFAULT '',\n"
  "  compose_service TEXT NOT NULL DEFAULT '',\n"
  "  compose_workdir TEXT NOT NULL DEFAULT '',\n"
  "  compose_config TEXT NOT NULL DEFAULT '',\n"
  "  k8s_namespace TEXT NOT NULL DEFAULT '',\n"
  "  k8s_pod TEXT NOT NULL DEFAULT '',\n"
  "  k8s_container TEXT NOT NULL DEFAULT '',\n"
  "  k8s_uid TEXT NOT NULL DEFAULT '',\n"
  "  labels_json TEXT NOT NULL DEFAULT '',\n"
  "  owner_ci_id TEXT NOT NULL DEFAULT '',\n"
  "  snapshot_hash TEXT NOT NULL DEFAULT '',\n"
  "  first_seen_at TEXT NOT NULL,\n"
  "  last_seen_at TEXT NOT NULL,\n"
  "  last_report_id TEXT NOT NULL DEFAULT '',\n"
  "  removed_at TEXT NOT NULL DEFAULT '',\n"
  "  UNIQUE(agent_id, container_name)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_containers_agent\n"
  "  ON containers(agent_id, removed_at);\n"
  "CREATE INDEX IF NOT EXISTS idx_containers_owner_ci\n"
  "  ON containers(owner_ci_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_containers_state\n"
  "  ON containers(state);\n"
  "CREATE INDEX IF NOT EXISTS idx_containers_image_repo\n"
  "  ON containers(image_repo);\n"
  "CREATE TABLE IF NOT EXISTS container_events (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  container_id TEXT NOT NULL REFERENCES containers(id) ON DELETE CASCADE,\n"
  "  agent_id TEXT NOT NULL,\n"
  "  report_id TEXT NOT NULL DEFAULT '',\n"
  "  event_type TEXT NOT NULL\n"
  "    CHECK (event_type IN ('added','updated','removed')),\n"
  "  detail TEXT NOT NULL DEFAULT '',\n"
  "  occurred_at TEXT NOT NULL\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_container_events_container\n"
  "  ON container_events(container_id, occurred_at DESC, id DESC);\n"
  "CREATE INDEX IF NOT EXISTS idx_container_events_agent\n"
  "  ON container_events(agent_id, occurred_at DESC);\n"
  "CREATE TRIGGER IF NOT EXISTS trg_container_owner_ci_delete\n"
  "AFTER DELETE ON cis\n"
  "BEGIN\n"
  "  UPDATE containers SET owner_ci_id = '' WHERE owner_ci_id = OLD.id;\n"
  "END;\n"
  "CREATE TABLE IF NOT EXISTS artifacts (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
  "  ci_id TEXT NOT NULL DEFAULT '',\n"
  "  artifact_key TEXT NOT NULL,\n"
  "  format TEXT NOT NULL DEFAULT '',\n"
  "  spec_version TEXT NOT NULL DEFAULT '',\n"
  "  content_checksum TEXT NOT NULL DEFAULT '',\n"
  "  component_count INTEGER NOT NULL DEFAULT 0,\n"
  "  skipped_count INTEGER NOT NULL DEFAULT 0,\n"
  "  first_imported_at TEXT NOT NULL,\n"
  "  last_imported_at TEXT NOT NULL,\n"
  "  removed_at TEXT NOT NULL DEFAULT '',\n"
  "  UNIQUE(ci_id, artifact_key)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_artifacts_ci\n"
  "  ON artifacts(ci_id, removed_at);\n"
  "CREATE INDEX IF NOT EXISTS idx_artifacts_agent\n"
  "  ON artifacts(agent_id);\n"
  "CREATE TABLE IF NOT EXISTS artifact_events (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  artifact_id TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,\n"
  "  ci_id TEXT NOT NULL DEFAULT '',\n"
  "  event_type TEXT NOT NULL\n"
  "    CHECK (event_type IN ('imported','updated')),\n"
  "  format TEXT NOT NULL DEFAULT '',\n"
  "  spec_version TEXT NOT NULL DEFAULT '',\n"
  "  content_checksum TEXT NOT NULL DEFAULT '',\n"
  "  component_count INTEGER NOT NULL DEFAULT 0,\n"
  "  skipped_count INTEGER NOT NULL DEFAULT 0,\n"
  "  detail TEXT NOT NULL DEFAULT '',\n"
  "  occurred_at TEXT NOT NULL\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_artifact_events_artifact\n"
  "  ON artifact_events(artifact_id, occurred_at DESC, id DESC);\n"
  "CREATE TRIGGER IF NOT EXISTS trg_artifact_ci_delete\n"
  "AFTER DELETE ON cis\n"
  "BEGIN\n"
  "  UPDATE artifacts SET ci_id = '' WHERE ci_id = OLD.id;\n"
  "END;\n";

static const char ipam_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS ip_subnets (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL,\n"
  "  cidr TEXT NOT NULL COLLATE NOCASE UNIQUE,\n"
  "  gateway TEXT NOT NULL DEFAULT '',\n"
  "  vlan TEXT NOT NULL DEFAULT '',\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  network_ci_id TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS ip_addresses (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  subnet_id TEXT NOT NULL REFERENCES ip_subnets(id) ON DELETE CASCADE,\n"
  "  address TEXT NOT NULL COLLATE NOCASE,\n"
  "  range_end TEXT NOT NULL DEFAULT '',\n"
  "  assignment TEXT NOT NULL DEFAULT 'dhcp'\n"
  "    CHECK (assignment IN ('dhcp','reservation','static')),\n"
  "  ci_id TEXT NOT NULL DEFAULT '',\n"
  "  port INTEGER NOT NULL DEFAULT 0\n"
  "    CHECK (port BETWEEN 0 AND 65535),\n"
  "  hostname TEXT NOT NULL DEFAULT '',\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  created_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL,\n"
  "  UNIQUE(subnet_id, address)\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS ip_address_ports (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  ip_address_id TEXT NOT NULL REFERENCES ip_addresses(id) ON DELETE CASCADE,\n"
  "  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),\n"
  "  created_at TEXT NOT NULL,\n"
  "  UNIQUE(ip_address_id, port)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_ip_addresses_subnet\n"
  "  ON ip_addresses(subnet_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_ip_addresses_ci\n"
  "  ON ip_addresses(ci_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_ip_address_ports_ip\n"
  "  ON ip_address_ports(ip_address_id, port);\n"
  "CREATE TRIGGER IF NOT EXISTS trg_ip_address_ci_delete\n"
  "AFTER DELETE ON cis\n"
  "BEGIN\n"
  "  UPDATE ip_addresses SET ci_id = '' WHERE ci_id = OLD.id;\n"
  "END;\n"
  "CREATE TRIGGER IF NOT EXISTS trg_ip_subnet_ci_delete\n"
  "AFTER DELETE ON cis\n"
  "BEGIN\n"
  "  UPDATE ip_subnets SET network_ci_id = '' WHERE network_ci_id = OLD.id;\n"
  "END;\n";

static const char cve_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS cve_sources (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  name TEXT NOT NULL DEFAULT '',\n"
  "  kind TEXT NOT NULL DEFAULT '',\n"
  "  url TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT 'never',\n"
  "  last_error TEXT NOT NULL DEFAULT '',\n"
  "  last_sync_at TEXT NOT NULL DEFAULT '',\n"
  "  last_modified TEXT NOT NULL DEFAULT '',\n"
  "  checksum TEXT NOT NULL DEFAULT '',\n"
  "  advisory_count INTEGER NOT NULL DEFAULT 0,\n"
  "  match_count INTEGER NOT NULL DEFAULT 0,\n"
  "  duration_ms INTEGER NOT NULL DEFAULT 0,\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS cve_advisories (\n"
  "  cve_id TEXT PRIMARY KEY NOT NULL,\n"
  "  title TEXT NOT NULL DEFAULT '',\n"
  "  description TEXT NOT NULL DEFAULT '',\n"
  "  severity TEXT NOT NULL DEFAULT 'unknown',\n"
  "  cvss_score REAL NOT NULL DEFAULT 0,\n"
  "  cvss_vector TEXT NOT NULL DEFAULT '',\n"
  "  published TEXT NOT NULL DEFAULT '',\n"
  "  modified TEXT NOT NULL DEFAULT '',\n"
  "  kev INTEGER NOT NULL DEFAULT 0 CHECK (kev IN (0,1)),\n"
  "  epss REAL NOT NULL DEFAULT 0,\n"
  "  references_json TEXT NOT NULL DEFAULT '[]',\n"
  "  cwe_json TEXT NOT NULL DEFAULT '[]',\n"
  "  ssvc_json TEXT NOT NULL DEFAULT '{}',\n"
  "  aliases_json TEXT NOT NULL DEFAULT '[]',\n"
  "  euvd_id TEXT NOT NULL DEFAULT '',\n"
  "  enrichment_json TEXT NOT NULL DEFAULT '{}',\n"
  "  source_id TEXT NOT NULL DEFAULT '',\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n"
  "CREATE TABLE IF NOT EXISTS cve_matches (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
  "  source_id TEXT NOT NULL DEFAULT '',\n"
  "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
  "  app_key TEXT NOT NULL,\n"
  "  package_name TEXT NOT NULL DEFAULT '',\n"
  "  package_version TEXT NOT NULL DEFAULT '',\n"
  "  package_source TEXT NOT NULL DEFAULT '',\n"
  "  source_package TEXT NOT NULL DEFAULT '',\n"
  "  fixed_version TEXT NOT NULL DEFAULT '',\n"
  "  confidence TEXT NOT NULL DEFAULT 'high',\n"
  "  evidence TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT 'open'\n"
  "    CHECK (status IN ('open','acknowledged','accepted_risk','vendor_wont_fix','false_positive','ignored','resolved')),\n"
  "  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),\n"
  "  note TEXT NOT NULL DEFAULT '',\n"
  "  owner TEXT NOT NULL DEFAULT '',\n"
  "  justification TEXT NOT NULL DEFAULT '',\n"
  "  mitigation TEXT NOT NULL DEFAULT '',\n"
  "  expires_at TEXT NOT NULL DEFAULT '',\n"
  "  vendor_status TEXT NOT NULL DEFAULT '',\n"
  "  vendor_status_source TEXT NOT NULL DEFAULT '',\n"
  "  vendor_status_note TEXT NOT NULL DEFAULT '',\n"
  "  first_seen_at TEXT NOT NULL,\n"
  "  last_seen_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL,\n"
  "  UNIQUE(cve_id, source_id, agent_id, app_key)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_matches_agent\n"
  "  ON cve_matches(agent_id, active);\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_matches_cve\n"
  "  ON cve_matches(cve_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_matches_source\n"
  "  ON cve_matches(source_id);\n"
  "CREATE TABLE IF NOT EXISTS cve_match_events (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  match_id TEXT NOT NULL REFERENCES cve_matches(id) ON DELETE CASCADE,\n"
  "  ts TEXT NOT NULL,\n"
  "  actor TEXT NOT NULL DEFAULT '',\n"
  "  old_status TEXT NOT NULL DEFAULT '',\n"
  "  new_status TEXT NOT NULL DEFAULT '',\n"
  "  note TEXT NOT NULL DEFAULT '',\n"
  "  event_type TEXT NOT NULL DEFAULT ''\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_match_events_match\n"
  "  ON cve_match_events(match_id, id);\n";

static const char cve_enrichment_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS cve_enrichment (\n"
  "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
  "  source_id TEXT NOT NULL,\n"
  "  status TEXT NOT NULL DEFAULT 'ok'\n"
  "    CHECK (status IN ('ok','not_found')),\n"
  "  fetched_at TEXT NOT NULL,\n"
  "  PRIMARY KEY (cve_id, source_id)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_enrichment_source\n"
  "  ON cve_enrichment(source_id, fetched_at);\n";

static const char cve_product_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS cve_product_matches (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
  "  source_id TEXT NOT NULL DEFAULT '',\n"
  "  ci_id TEXT NOT NULL REFERENCES cis(id) ON DELETE CASCADE,\n"
  "  product_key TEXT NOT NULL,\n"
  "  product_vendor TEXT NOT NULL DEFAULT '',\n"
  "  product_name TEXT NOT NULL DEFAULT '',\n"
  "  product_version TEXT NOT NULL DEFAULT '',\n"
  "  cpe_criteria TEXT NOT NULL DEFAULT '',\n"
  "  fixed_version TEXT NOT NULL DEFAULT '',\n"
  "  confidence TEXT NOT NULL DEFAULT 'medium',\n"
  "  evidence TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT 'open'\n"
  "    CHECK (status IN ('open','acknowledged','accepted_risk','vendor_wont_fix','false_positive','ignored','resolved')),\n"
  "  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),\n"
  "  note TEXT NOT NULL DEFAULT '',\n"
  "  owner TEXT NOT NULL DEFAULT '',\n"
  "  justification TEXT NOT NULL DEFAULT '',\n"
  "  mitigation TEXT NOT NULL DEFAULT '',\n"
  "  expires_at TEXT NOT NULL DEFAULT '',\n"
  "  vendor_status TEXT NOT NULL DEFAULT '',\n"
  "  vendor_status_source TEXT NOT NULL DEFAULT '',\n"
  "  vendor_status_note TEXT NOT NULL DEFAULT '',\n"
  "  first_seen_at TEXT NOT NULL,\n"
  "  last_seen_at TEXT NOT NULL,\n"
  "  updated_at TEXT NOT NULL,\n"
  "  UNIQUE(cve_id, source_id, ci_id, product_key)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_ci\n"
  "  ON cve_product_matches(ci_id, active);\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_cve\n"
  "  ON cve_product_matches(cve_id);\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_source\n"
  "  ON cve_product_matches(source_id);\n"
  "CREATE TABLE IF NOT EXISTS cve_product_match_events (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  match_id TEXT NOT NULL REFERENCES cve_product_matches(id) ON DELETE CASCADE,\n"
  "  ts TEXT NOT NULL,\n"
  "  actor TEXT NOT NULL DEFAULT '',\n"
  "  old_status TEXT NOT NULL DEFAULT '',\n"
  "  new_status TEXT NOT NULL DEFAULT '',\n"
  "  note TEXT NOT NULL DEFAULT '',\n"
  "  event_type TEXT NOT NULL DEFAULT ''\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_product_events_match\n"
  "  ON cve_product_match_events(match_id, id);\n";

static const char cve_disposition_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS cve_dispositions (\n"
  "  cve_id TEXT PRIMARY KEY NOT NULL\n"
  "    REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
  "  status TEXT NOT NULL DEFAULT 'open'\n"
  "    CHECK (status IN ('open','acknowledged','accepted_risk','vendor_wont_fix','false_positive','ignored','resolved')),\n"
  "  note TEXT NOT NULL DEFAULT '',\n"
  "  owner TEXT NOT NULL DEFAULT '',\n"
  "  justification TEXT NOT NULL DEFAULT '',\n"
  "  mitigation TEXT NOT NULL DEFAULT '',\n"
  "  expires_at TEXT NOT NULL DEFAULT '',\n"
  "  actor TEXT NOT NULL DEFAULT '',\n"
  "  updated_at TEXT NOT NULL\n"
  ");\n";

static const char cve_posture_history_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS cve_posture_history (\n"
  "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
  "  captured_at TEXT NOT NULL,\n"
  "  trigger TEXT NOT NULL DEFAULT '',\n"
  "  total_cis INTEGER NOT NULL DEFAULT 0,\n"
  "  affected_cis INTEGER NOT NULL DEFAULT 0,\n"
  "  handled_cis INTEGER NOT NULL DEFAULT 0,\n"
  "  no_matches_cis INTEGER NOT NULL DEFAULT 0,\n"
  "  unassessed_cis INTEGER NOT NULL DEFAULT 0,\n"
  "  active_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  actionable_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  handled_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  critical_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  high_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  medium_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  low_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  unknown_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  kev_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  critical_risk_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  high_risk_matches INTEGER NOT NULL DEFAULT 0,\n"
  "  risk_score INTEGER NOT NULL DEFAULT 0\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_posture_history_captured\n"
  "  ON cve_posture_history(captured_at);\n";

static const char cve_vex_schema_sql[] =
  "CREATE TABLE IF NOT EXISTS cve_vex_statements (\n"
  "  id TEXT PRIMARY KEY NOT NULL,\n"
  "  cve_id TEXT NOT NULL DEFAULT '',\n"
  "  source_name TEXT NOT NULL DEFAULT '',\n"
  "  document_id TEXT NOT NULL DEFAULT '',\n"
  "  product_id TEXT NOT NULL DEFAULT '',\n"
  "  status TEXT NOT NULL DEFAULT '',\n"
  "  justification TEXT NOT NULL DEFAULT '',\n"
  "  action_statement TEXT NOT NULL DEFAULT '',\n"
  "  timestamp TEXT NOT NULL DEFAULT '',\n"
  "  imported_at TEXT NOT NULL,\n"
  "  UNIQUE(cve_id, source_name, document_id, product_id, status)\n"
  ");\n"
  "CREATE INDEX IF NOT EXISTS idx_cve_vex_cve\n"
  "  ON cve_vex_statements(cve_id);\n";


typedef struct {
  const char *id;
  const char *name;
  const char *description;
  const char *color;
  int sort_order;
} seed_category_t;

typedef struct {
  const char *id;
  const char *name;
  const char *description;
  const char *icon;
  const char *color;
  const char *category;
} seed_type_t;

typedef struct {
  const char *type_id;
  const char *key;
  const char *label;
  const char *field_type;
  int required;
  int sort_order;
} seed_field_t;

typedef struct {
  const char *id;
  const char *name;
  const char *inverse;
  const char *description;
  const char *color;
  const char *default_impact;
} seed_rel_type_t;

static const seed_category_t seed_categories[] = {
  {"c1111111-1111-4111-8111-111111111111", "Compute",
   "Physical and virtual compute resources", "#dae8fc", 10},
  {"c2222222-2222-4222-8222-222222222222", "Network",
   "Network devices and segments", "#d5e8d4", 20},
  {"c3333333-3333-4333-8333-333333333333", "Applications",
   "Applications and databases", "#fff2cc", 30},
  {"c4444444-4444-4444-8444-444444444444", "Services",
   "Business and cloud services", "#e6d0de", 40},
  {"c5555555-5555-4555-8555-555555555555", "Other",
   "Uncategorised and miscellaneous types", "#f5f5f5", 50}
};

static const seed_type_t seed_types[] = {
  {"11111111-1111-4111-8111-111111111111", "Linux Server",
   "Linux host or virtual machine", "server", "#dae8fc", "Compute"},
  {"22222222-2222-4222-8222-222222222222", "Windows Server",
   "Windows host or virtual machine", "server", "#dae8fc", "Compute"},
  {"33333333-3333-4333-8333-333333333333", "Virtual Machine",
   "Virtualised compute instance", "vm", "#e1d5e7", "Compute"},
  {"44444444-4444-4444-8444-444444444444", "Router",
   "Network router", "router", "#d5e8d4", "Network"},
  {"55555555-5555-4555-8555-555555555555", "Switch",
   "Network switch", "switch", "#d5e8d4", "Network"},
  {"66666666-6666-4666-8666-666666666666", "Firewall",
   "Network firewall", "firewall", "#f8cecc", "Network"},
  {"77777777-7777-4777-8777-777777777777", "Web Application",
   "Software application or service", "app", "#fff2cc", "Applications"},
  {"88888888-8888-4888-8888-888888888888", "Database",
   "Database service or instance", "database", "#ffe6cc", "Applications"},
  {"99999999-9999-4999-8999-999999999999", "Business Service",
   "Business-facing service", "service", "#e6d0de", "Services"},
  {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "Cloud Service",
   "Cloud platform or managed service", "cloud", "#b0e3e6", "Services"},
  {"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "Network",
   "Network segment or network service", "network", "#d5e8d4", "Network"},
  {"cccccccc-cccc-4ccc-8ccc-cccccccccccc", "Other",
   "Any other configuration item", "other", "#f5f5f5", "Other"},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "Service",
   "A technical service such as DNS, SMTP, or NTP, provided by one or more resources",
   "service", "#e6d0de", "Services"}
};

static const seed_field_t seed_fields[] = {
  {"11111111-1111-4111-8111-111111111111", "ip_address", "IP Address", "text", 0, 10},
  {"11111111-1111-4111-8111-111111111111", "serial_number", "Serial Number", "text", 0, 20},
  {"11111111-1111-4111-8111-111111111111", "os_version", "OS Version", "text", 0, 30},
  {"11111111-1111-4111-8111-111111111111", "hostname", "Hostname", "text", 0, 40},
  {"11111111-1111-4111-8111-111111111111", "cpu_cores", "CPU Cores", "number", 0, 50},
  {"11111111-1111-4111-8111-111111111111", "memory_gb", "Memory (GB)", "number", 0, 60},
  {"11111111-1111-4111-8111-111111111111", "kernel_version", "Kernel Version", "text", 0, 70},
  {"22222222-2222-4222-8222-222222222222", "ip_address", "IP Address", "text", 0, 10},
  {"22222222-2222-4222-8222-222222222222", "serial_number", "Serial Number", "text", 0, 20},
  {"22222222-2222-4222-8222-222222222222", "os_version", "OS Version", "text", 0, 30},
  {"22222222-2222-4222-8222-222222222222", "hostname", "Hostname", "text", 0, 40},
  {"22222222-2222-4222-8222-222222222222", "cpu_cores", "CPU Cores", "number", 0, 50},
  {"22222222-2222-4222-8222-222222222222", "memory_gb", "Memory (GB)", "number", 0, 60},
  {"22222222-2222-4222-8222-222222222222", "kernel_version", "Kernel Version", "text", 0, 70},
  {"33333333-3333-4333-8333-333333333333", "hypervisor", "Hypervisor", "text", 0, 10},
  {"33333333-3333-4333-8333-333333333333", "vcpu", "vCPU", "number", 0, 20},
  {"33333333-3333-4333-8333-333333333333", "memory_gb", "Memory (GB)", "number", 0, 30},
  {"33333333-3333-4333-8333-333333333333", "disk_gb", "Disk (GB)", "number", 0, 40},
  {"33333333-3333-4333-8333-333333333333", "ip_address", "IP Address", "text", 0, 50},
  {"33333333-3333-4333-8333-333333333333", "kernel_version", "Kernel Version", "text", 0, 60},
  {"33333333-3333-4333-8333-333333333333", "serial_number", "Serial Number", "text", 0, 60},
  {"44444444-4444-4444-8444-444444444444", "management_ip", "Management IP", "text", 0, 10},
  {"44444444-4444-4444-8444-444444444444", "vendor", "Vendor", "text", 0, 20},
  {"44444444-4444-4444-8444-444444444444", "model", "Model", "text", 0, 30},
  {"44444444-4444-4444-8444-444444444444", "serial_number", "Serial Number", "text", 0, 40},
  {"44444444-4444-4444-8444-444444444444", "firmware", "Firmware", "text", 0, 50},
  {"44444444-4444-4444-8444-444444444444", "cpe", "CPE 2.3", "text", 0, 60},
  {"44444444-4444-4444-8444-444444444444", "cpe_vendor", "CPE Vendor", "text", 0, 70},
  {"44444444-4444-4444-8444-444444444444", "cpe_product", "CPE Product", "text", 0, 80},
  {"44444444-4444-4444-8444-444444444444", "cpe_version", "CPE Version", "text", 0, 90},
  {"55555555-5555-4555-8555-555555555555", "management_ip", "Management IP", "text", 0, 10},
  {"55555555-5555-4555-8555-555555555555", "vendor", "Vendor", "text", 0, 20},
  {"55555555-5555-4555-8555-555555555555", "model", "Model", "text", 0, 30},
  {"55555555-5555-4555-8555-555555555555", "serial_number", "Serial Number", "text", 0, 40},
  {"55555555-5555-4555-8555-555555555555", "port_count", "Port Count", "number", 0, 50},
  {"55555555-5555-4555-8555-555555555555", "cpe", "CPE 2.3", "text", 0, 60},
  {"55555555-5555-4555-8555-555555555555", "cpe_vendor", "CPE Vendor", "text", 0, 70},
  {"55555555-5555-4555-8555-555555555555", "cpe_product", "CPE Product", "text", 0, 80},
  {"55555555-5555-4555-8555-555555555555", "cpe_version", "CPE Version", "text", 0, 90},
  {"66666666-6666-4666-8666-666666666666", "management_ip", "Management IP", "text", 0, 10},
  {"66666666-6666-4666-8666-666666666666", "vendor", "Vendor", "text", 0, 20},
  {"66666666-6666-4666-8666-666666666666", "model", "Model", "text", 0, 30},
  {"66666666-6666-4666-8666-666666666666", "serial_number", "Serial Number", "text", 0, 40},
  {"66666666-6666-4666-8666-666666666666", "ha_role", "HA Role", "text", 0, 50},
  {"66666666-6666-4666-8666-666666666666", "cpe", "CPE 2.3", "text", 0, 60},
  {"66666666-6666-4666-8666-666666666666", "cpe_vendor", "CPE Vendor", "text", 0, 70},
  {"66666666-6666-4666-8666-666666666666", "cpe_product", "CPE Product", "text", 0, 80},
  {"66666666-6666-4666-8666-666666666666", "cpe_version", "CPE Version", "text", 0, 90},
  {"77777777-7777-4777-8777-777777777777", "url", "URL", "url", 0, 10},
  {"77777777-7777-4777-8777-777777777777", "version", "Version", "text", 0, 20},
  {"77777777-7777-4777-8777-777777777777", "vendor", "Vendor", "text", 0, 30},
  {"77777777-7777-4777-8777-777777777777", "technology", "Technology", "text", 0, 40},
  {"77777777-7777-4777-8777-777777777777", "authentication", "Authentication", "text", 0, 50},
  {"88888888-8888-4888-8888-888888888888", "engine", "Engine", "text", 0, 10},
  {"88888888-8888-4888-8888-888888888888", "version", "Version", "text", 0, 20},
  {"88888888-8888-4888-8888-888888888888", "port", "Port", "number", 0, 30},
  {"88888888-8888-4888-8888-888888888888", "host", "Host", "text", 0, 40},
  {"88888888-8888-4888-8888-888888888888", "instance_name", "Instance Name", "text", 0, 50},
  {"99999999-9999-4999-8999-999999999999", "service_owner", "Service Owner", "text", 0, 10},
  {"99999999-9999-4999-8999-999999999999", "sla", "SLA", "text", 0, 20},
  {"99999999-9999-4999-8999-999999999999", "availability_target", "Availability Target", "text", 0, 30},
  {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "provider", "Provider", "text", 0, 10},
  {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "region", "Region", "text", 0, 20},
  {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "account_id", "Account ID", "text", 0, 30},
  {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "service_tier", "Service Tier", "text", 0, 40},
  {"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "cidr", "CIDR", "text", 0, 10},
  {"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "vlan", "VLAN", "text", 0, 20},
  {"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "gateway", "Gateway", "text", 0, 30},
  {"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "site", "Site", "text", 0, 40},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "service_type", "Service Type",
   "select", 0, 10},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "service_endpoint", "Endpoint",
   "text", 0, 20},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "service_port", "Port",
   "number", 0, 30},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "service_protocol", "Protocol",
   "select", 0, 40},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "availability_mode",
   "Availability Mode", "select", 0, 50},
  {"dddddddd-dddd-4ddd-8ddd-dddddddddddd", "service_scope", "Scope",
   "text", 0, 60}
};

static const seed_rel_type_t seed_rel_types[] = {
  {"d0000000-0000-4000-8000-000000000001", "runs_on", "hosts",
   "Application or service runs on a host", "#6c8ebf", "availability"},
  {"d0000000-0000-4000-8000-000000000002", "uses", "used_by",
   "Component uses another component", "#9673a6", "availability"},
  {"d0000000-0000-4000-8000-000000000003", "hosted_in", "hosts",
   "CI is hosted in a location or platform", "#82b366", "availability"},
  {"d0000000-0000-4000-8000-000000000004", "supports", "supported_by",
   "CI supports a business service", "#d79b00", "informational"},
  {"d0000000-0000-4000-8000-000000000005", "depends_on", "depended_on_by",
   "CI depends on another CI", "#b85450", "availability"},
  {"d0000000-0000-4000-8000-000000000006", "connects_to", "connects_to",
   "Network or physical connection", "#666666", "informational"},
  {"d0000000-0000-4000-8000-000000000007", "member_of", "contains",
   "CI is a member of a group or service", "#a680b8", "informational"},
  {"d0000000-0000-4000-8000-000000000008", "manages", "managed_by",
   "CI manages another CI; management plane only", "#6c8ebf", "management"},
  {"d0000000-0000-4000-8000-000000000009", "monitors", "monitored_by",
   "CI monitors another CI; observability only", "#9673a6", "monitoring"},
  {"d0000000-0000-4000-8000-00000000000a", "provided_by", "provides",
   "Service is provided by a resource", "#82b366", "availability"}
};

static const char *seed_field_options(const char *type_id, const char *key) {
  if (type_id != NULL && key != NULL &&
      strcmp(type_id, "dddddddd-dddd-4ddd-8ddd-dddddddddddd") == 0) {
    if (strcmp(key, "service_type") == 0) {
      return "[\"DNS\",\"SMTP\",\"NTP\",\"DHCP\",\"LDAP/AD\",\"vCenter\","
             "\"Monitoring\",\"Backup\",\"Other\"]";
    }
    if (strcmp(key, "service_protocol") == 0) {
      return "[\"TCP\",\"UDP\",\"TCP and UDP\",\"Other\"]";
    }
    if (strcmp(key, "availability_mode") == 0) {
      return "[\"Single\",\"Redundant\",\"Active/passive\",\"Active/active\"]";
    }
  }
  return "[]";
}

int cmdb_schema_create(cmdb_db_t *db, cmdb_error_t *err) {
  if (cmdb_db_exec(db, schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, scan_schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, agents_schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, ipam_schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, cve_schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, cve_enrichment_schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, cve_product_schema_sql, err) != 0 ||
      cmdb_db_exec(db, cve_posture_history_schema_sql, err) != 0 ||
      cmdb_db_exec(db, cve_vex_schema_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, cve_disposition_schema_sql, err) != 0) {
    return -1;
  }
  return cmdb_db_exec(db, containers_schema_sql, err);
}

static int schema_migrate_v10(cmdb_db_t *db, cmdb_error_t *err) {
  if (cmdb_db_exec(db, cve_product_schema_sql, err) != 0) {
    return -1;
  }
  return 0;
}

static int schema_table_column_exists(cmdb_db_t *db, const char *table,
                                      const char *column, int *exists,
                                      cmdb_error_t *err);

static int schema_migrate_v11_seed_cpe_fields(cmdb_db_t *db,
                                               cmdb_error_t *err) {
  static const char *types[] = {
    "44444444-4444-4444-8444-444444444444", /* Router */
    "55555555-5555-4555-8555-555555555555", /* Switch */
    "66666666-6666-4666-8666-666666666666"  /* Firewall */
  };
  static const struct {
    const char *key;
    const char *label;
    int sort_order;
  } fields[] = {
    {"cpe", "CPE 2.3", 60},
    {"cpe_vendor", "CPE Vendor", 70},
    {"cpe_product", "CPE Product", 80},
    {"cpe_version", "CPE Version", 90}
  };
  char now[21];
  size_t i;
  size_t j;

  cmdb_iso8601_now(now);
  for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
    for (j = 0; j < sizeof(fields) / sizeof(fields[0]); j++) {
      sqlite3_stmt *stmt = NULL;
      char uuid[37];
      int rc;
      if (sqlite3_prepare_v2(
            cmdb_db_sqlite(db),
            "SELECT 1 FROM ci_type_fields "
            "WHERE type_id = ? AND field_key = ? COLLATE NOCASE;",
            -1, &stmt, NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot prepare CPE field seed check");
        return -1;
      }
      sqlite3_bind_text(stmt, 1, types[i], -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, fields[j].key, -1, SQLITE_TRANSIENT);
      rc = sqlite3_step(stmt);
      sqlite3_finalize(stmt);
      if (rc == SQLITE_ROW) {
        continue;
      }
      if (rc != SQLITE_DONE) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot check seeded CPE field");
        return -1;
      }
      if (cmdb_random_uuid(uuid) != 0) {
        cmdb_error_set(err, CMDB_ERR_INTERNAL,
                       "Cannot generate CPE field ID");
        return -1;
      }
      if (sqlite3_prepare_v2(
            cmdb_db_sqlite(db),
            "INSERT OR IGNORE INTO ci_type_fields"
            "(id, type_id, field_key, label, field_type, required, "
            " options_json, sort_order) "
            "VALUES(?, ?, ?, ?, 'text', 0, '[]', ?);",
            -1, &stmt, NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot prepare CPE field seed insert");
        return -1;
      }
      sqlite3_bind_text(stmt, 1, uuid, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, types[i], -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 3, fields[j].key, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 4, fields[j].label, -1, SQLITE_TRANSIENT);
      sqlite3_bind_int(stmt, 5, fields[j].sort_order);
      rc = sqlite3_step(stmt);
      sqlite3_finalize(stmt);
      if (rc != SQLITE_DONE) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot seed CPE field");
        return -1;
      }
    }
  }
  (void)now;
  return 0;
}

static int schema_migrate_v11(cmdb_db_t *db, cmdb_error_t *err) {
  static const char *columns[] = {
    "cwe_json", "ssvc_json", "aliases_json", "euvd_id", "enrichment_json"
  };
  size_t i;

  for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++) {
    int exists = 0;
    char sql[256];
    if (schema_table_column_exists(db, "cve_advisories", columns[i],
                                   &exists, err) != 0) {
      return -1;
    }
    if (exists) {
      continue;
    }
    (void)snprintf(sql, sizeof(sql),
                   "ALTER TABLE cve_advisories ADD COLUMN %s TEXT NOT NULL "
                   "DEFAULT %s;",
                   columns[i],
                   strcmp(columns[i], "cwe_json") == 0 ||
                       strcmp(columns[i], "aliases_json") == 0
                     ? "'[]'"
                     : (strcmp(columns[i], "ssvc_json") == 0 ||
                        strcmp(columns[i], "enrichment_json") == 0
                          ? "'{}'"
                          : "''"));
    if (cmdb_db_exec(db, sql, err) != 0) {
      return -1;
    }
  }
  if (cmdb_db_exec(db, cve_enrichment_schema_sql, err) != 0) {
    return -1;
  }
  return schema_migrate_v11_seed_cpe_fields(db, err);
}

static int schema_migrate_v12(cmdb_db_t *db, cmdb_error_t *err) {
  int exists = 0;

  if (schema_table_column_exists(db, "cve_product_matches", "fixed_version",
                                 &exists, err) != 0) {
    return -1;
  }
  if (exists) {
    return 0;
  }
  return cmdb_db_exec(
    db,
    "ALTER TABLE cve_product_matches ADD COLUMN "
    "fixed_version TEXT NOT NULL DEFAULT '';",
    err);
}

static int schema_migrate_v13(cmdb_db_t *db, cmdb_error_t *err) {
  static const char rebuild_matches_sql[] =
    "DROP TABLE IF EXISTS cve_match_events_backup_v13;\n"
    "CREATE TABLE cve_match_events_backup_v13 AS\n"
    "  SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "  FROM cve_match_events;\n"
    "DELETE FROM cve_match_events;\n"
    "DROP TABLE IF EXISTS cve_matches_v13;\n"
    "CREATE TABLE cve_matches_v13 (\n"
    "  id TEXT PRIMARY KEY NOT NULL,\n"
    "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
    "  source_id TEXT NOT NULL DEFAULT '',\n"
    "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
    "  app_key TEXT NOT NULL,\n"
    "  package_name TEXT NOT NULL DEFAULT '',\n"
    "  package_version TEXT NOT NULL DEFAULT '',\n"
    "  package_source TEXT NOT NULL DEFAULT '',\n"
    "  source_package TEXT NOT NULL DEFAULT '',\n"
    "  fixed_version TEXT NOT NULL DEFAULT '',\n"
    "  confidence TEXT NOT NULL DEFAULT 'high',\n"
    "  evidence TEXT NOT NULL DEFAULT '',\n"
    "  status TEXT NOT NULL DEFAULT 'open'\n"
    "    CHECK (status IN ('open','acknowledged','vendor_wont_fix','false_positive','ignored','resolved')),\n"
    "  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),\n"
    "  note TEXT NOT NULL DEFAULT '',\n"
    "  first_seen_at TEXT NOT NULL,\n"
    "  last_seen_at TEXT NOT NULL,\n"
    "  updated_at TEXT NOT NULL,\n"
    "  UNIQUE(cve_id, source_id, agent_id, app_key)\n"
    ");\n"
    "INSERT INTO cve_matches_v13\n"
    "  (id, cve_id, source_id, agent_id, app_key, package_name,\n"
    "   package_version, package_source, source_package, fixed_version,\n"
    "   confidence, evidence, status, active, note, first_seen_at,\n"
    "   last_seen_at, updated_at)\n"
    "SELECT id, cve_id, source_id, agent_id, app_key, package_name,\n"
    "       package_version, package_source, source_package, fixed_version,\n"
    "       confidence, evidence, status, active, note, first_seen_at,\n"
    "       last_seen_at, updated_at\n"
    "FROM cve_matches;\n"
    "DROP TABLE cve_matches;\n"
    "ALTER TABLE cve_matches_v13 RENAME TO cve_matches;\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_matches_agent\n"
    "  ON cve_matches(agent_id, active);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_matches_cve\n"
    "  ON cve_matches(cve_id);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_matches_source\n"
    "  ON cve_matches(source_id);\n"
    "INSERT INTO cve_match_events\n"
    "  (id, match_id, ts, actor, old_status, new_status, note, event_type)\n"
    "SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "FROM cve_match_events_backup_v13;\n"
    "DROP TABLE cve_match_events_backup_v13;\n";
  static const char rebuild_products_sql[] =
    "DROP TABLE IF EXISTS cve_product_match_events_backup_v13;\n"
    "CREATE TABLE cve_product_match_events_backup_v13 AS\n"
    "  SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "  FROM cve_product_match_events;\n"
    "DELETE FROM cve_product_match_events;\n"
    "DROP TABLE IF EXISTS cve_product_matches_v13;\n"
    "CREATE TABLE cve_product_matches_v13 (\n"
    "  id TEXT PRIMARY KEY NOT NULL,\n"
    "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
    "  source_id TEXT NOT NULL DEFAULT '',\n"
    "  ci_id TEXT NOT NULL REFERENCES cis(id) ON DELETE CASCADE,\n"
    "  product_key TEXT NOT NULL,\n"
    "  product_vendor TEXT NOT NULL DEFAULT '',\n"
    "  product_name TEXT NOT NULL DEFAULT '',\n"
    "  product_version TEXT NOT NULL DEFAULT '',\n"
    "  cpe_criteria TEXT NOT NULL DEFAULT '',\n"
    "  fixed_version TEXT NOT NULL DEFAULT '',\n"
    "  confidence TEXT NOT NULL DEFAULT 'medium',\n"
    "  evidence TEXT NOT NULL DEFAULT '',\n"
    "  status TEXT NOT NULL DEFAULT 'open'\n"
    "    CHECK (status IN ('open','acknowledged','vendor_wont_fix','false_positive','ignored','resolved')),\n"
    "  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),\n"
    "  note TEXT NOT NULL DEFAULT '',\n"
    "  first_seen_at TEXT NOT NULL,\n"
    "  last_seen_at TEXT NOT NULL,\n"
    "  updated_at TEXT NOT NULL,\n"
    "  UNIQUE(cve_id, source_id, ci_id, product_key)\n"
    ");\n"
    "INSERT INTO cve_product_matches_v13\n"
    "  (id, cve_id, source_id, ci_id, product_key, product_vendor,\n"
    "   product_name, product_version, cpe_criteria, fixed_version,\n"
    "   confidence, evidence, status, active, note, first_seen_at,\n"
    "   last_seen_at, updated_at)\n"
    "SELECT id, cve_id, source_id, ci_id, product_key, product_vendor,\n"
    "       product_name, product_version, cpe_criteria, fixed_version,\n"
    "       confidence, evidence, status, active, note, first_seen_at,\n"
    "       last_seen_at, updated_at\n"
    "FROM cve_product_matches;\n"
    "DROP TABLE cve_product_matches;\n"
    "ALTER TABLE cve_product_matches_v13 RENAME TO cve_product_matches;\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_ci\n"
    "  ON cve_product_matches(ci_id, active);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_cve\n"
    "  ON cve_product_matches(cve_id);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_source\n"
    "  ON cve_product_matches(source_id);\n"
    "INSERT INTO cve_product_match_events\n"
    "  (id, match_id, ts, actor, old_status, new_status, note, event_type)\n"
    "SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "FROM cve_product_match_events_backup_v13;\n"
    "DROP TABLE cve_product_match_events_backup_v13;\n";

  if (cmdb_db_exec(db, rebuild_matches_sql, err) != 0 ||
      cmdb_db_exec(db, rebuild_products_sql, err) != 0) {
    return -1;
  }
  return cmdb_db_exec(db, cve_disposition_schema_sql, err);
}

static int schema_migrate_v14(cmdb_db_t *db, cmdb_error_t *err) {
  static const char rebuild_matches_sql[] =
    "DROP TABLE IF EXISTS cve_match_events_backup_v14;\n"
    "CREATE TABLE cve_match_events_backup_v14 AS\n"
    "  SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "  FROM cve_match_events;\n"
    "DELETE FROM cve_match_events;\n"
    "DROP TABLE IF EXISTS cve_matches_v14;\n"
    "CREATE TABLE cve_matches_v14 (\n"
    "  id TEXT PRIMARY KEY NOT NULL,\n"
    "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
    "  source_id TEXT NOT NULL DEFAULT '',\n"
    "  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,\n"
    "  app_key TEXT NOT NULL,\n"
    "  package_name TEXT NOT NULL DEFAULT '',\n"
    "  package_version TEXT NOT NULL DEFAULT '',\n"
    "  package_source TEXT NOT NULL DEFAULT '',\n"
    "  source_package TEXT NOT NULL DEFAULT '',\n"
    "  fixed_version TEXT NOT NULL DEFAULT '',\n"
    "  confidence TEXT NOT NULL DEFAULT 'high',\n"
    "  evidence TEXT NOT NULL DEFAULT '',\n"
    "  status TEXT NOT NULL DEFAULT 'open'\n"
    "    CHECK (status IN ('open','acknowledged','accepted_risk','vendor_wont_fix','false_positive','ignored','resolved')),\n"
    "  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),\n"
    "  note TEXT NOT NULL DEFAULT '',\n"
    "  owner TEXT NOT NULL DEFAULT '',\n"
    "  justification TEXT NOT NULL DEFAULT '',\n"
    "  mitigation TEXT NOT NULL DEFAULT '',\n"
    "  expires_at TEXT NOT NULL DEFAULT '',\n"
    "  vendor_status TEXT NOT NULL DEFAULT '',\n"
    "  vendor_status_source TEXT NOT NULL DEFAULT '',\n"
    "  vendor_status_note TEXT NOT NULL DEFAULT '',\n"
    "  first_seen_at TEXT NOT NULL,\n"
    "  last_seen_at TEXT NOT NULL,\n"
    "  updated_at TEXT NOT NULL,\n"
    "  UNIQUE(cve_id, source_id, agent_id, app_key)\n"
    ");\n"
    "INSERT INTO cve_matches_v14\n"
    "  (id, cve_id, source_id, agent_id, app_key, package_name,\n"
    "   package_version, package_source, source_package, fixed_version,\n"
    "   confidence, evidence, status, active, note, owner, justification,\n"
    "   mitigation, expires_at, vendor_status, vendor_status_source,\n"
    "   vendor_status_note, first_seen_at, last_seen_at, updated_at)\n"
    "SELECT id, cve_id, source_id, agent_id, app_key, package_name,\n"
    "       package_version, package_source, source_package, fixed_version,\n"
    "       confidence, evidence, status, active, note, '', '', '', '', '', '', '',\n"
    "       first_seen_at, last_seen_at, updated_at\n"
    "FROM cve_matches;\n"
    "DROP TABLE cve_matches;\n"
    "ALTER TABLE cve_matches_v14 RENAME TO cve_matches;\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_matches_agent\n"
    "  ON cve_matches(agent_id, active);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_matches_cve\n"
    "  ON cve_matches(cve_id);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_matches_source\n"
    "  ON cve_matches(source_id);\n"
    "INSERT INTO cve_match_events\n"
    "  (id, match_id, ts, actor, old_status, new_status, note, event_type)\n"
    "SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "FROM cve_match_events_backup_v14;\n"
    "DROP TABLE cve_match_events_backup_v14;\n";
  static const char rebuild_products_sql[] =
    "DROP TABLE IF EXISTS cve_product_match_events_backup_v14;\n"
    "CREATE TABLE cve_product_match_events_backup_v14 AS\n"
    "  SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "  FROM cve_product_match_events;\n"
    "DELETE FROM cve_product_match_events;\n"
    "DROP TABLE IF EXISTS cve_product_matches_v14;\n"
    "CREATE TABLE cve_product_matches_v14 (\n"
    "  id TEXT PRIMARY KEY NOT NULL,\n"
    "  cve_id TEXT NOT NULL REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
    "  source_id TEXT NOT NULL DEFAULT '',\n"
    "  ci_id TEXT NOT NULL REFERENCES cis(id) ON DELETE CASCADE,\n"
    "  product_key TEXT NOT NULL,\n"
    "  product_vendor TEXT NOT NULL DEFAULT '',\n"
    "  product_name TEXT NOT NULL DEFAULT '',\n"
    "  product_version TEXT NOT NULL DEFAULT '',\n"
    "  cpe_criteria TEXT NOT NULL DEFAULT '',\n"
    "  fixed_version TEXT NOT NULL DEFAULT '',\n"
    "  confidence TEXT NOT NULL DEFAULT 'medium',\n"
    "  evidence TEXT NOT NULL DEFAULT '',\n"
    "  status TEXT NOT NULL DEFAULT 'open'\n"
    "    CHECK (status IN ('open','acknowledged','accepted_risk','vendor_wont_fix','false_positive','ignored','resolved')),\n"
    "  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),\n"
    "  note TEXT NOT NULL DEFAULT '',\n"
    "  owner TEXT NOT NULL DEFAULT '',\n"
    "  justification TEXT NOT NULL DEFAULT '',\n"
    "  mitigation TEXT NOT NULL DEFAULT '',\n"
    "  expires_at TEXT NOT NULL DEFAULT '',\n"
    "  vendor_status TEXT NOT NULL DEFAULT '',\n"
    "  vendor_status_source TEXT NOT NULL DEFAULT '',\n"
    "  vendor_status_note TEXT NOT NULL DEFAULT '',\n"
    "  first_seen_at TEXT NOT NULL,\n"
    "  last_seen_at TEXT NOT NULL,\n"
    "  updated_at TEXT NOT NULL,\n"
    "  UNIQUE(cve_id, source_id, ci_id, product_key)\n"
    ");\n"
    "INSERT INTO cve_product_matches_v14\n"
    "  (id, cve_id, source_id, ci_id, product_key, product_vendor,\n"
    "   product_name, product_version, cpe_criteria, fixed_version,\n"
    "   confidence, evidence, status, active, note, owner, justification,\n"
    "   mitigation, expires_at, vendor_status, vendor_status_source,\n"
    "   vendor_status_note, first_seen_at, last_seen_at, updated_at)\n"
    "SELECT id, cve_id, source_id, ci_id, product_key, product_vendor,\n"
    "       product_name, product_version, cpe_criteria, fixed_version,\n"
    "       confidence, evidence, status, active, note, '', '', '', '', '', '', '',\n"
    "       first_seen_at, last_seen_at, updated_at\n"
    "FROM cve_product_matches;\n"
    "DROP TABLE cve_product_matches;\n"
    "ALTER TABLE cve_product_matches_v14 RENAME TO cve_product_matches;\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_ci\n"
    "  ON cve_product_matches(ci_id, active);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_cve\n"
    "  ON cve_product_matches(cve_id);\n"
    "CREATE INDEX IF NOT EXISTS idx_cve_product_matches_source\n"
    "  ON cve_product_matches(source_id);\n"
    "INSERT INTO cve_product_match_events\n"
    "  (id, match_id, ts, actor, old_status, new_status, note, event_type)\n"
    "SELECT id, match_id, ts, actor, old_status, new_status, note, event_type\n"
    "FROM cve_product_match_events_backup_v14;\n"
    "DROP TABLE cve_product_match_events_backup_v14;\n";
  static const char rebuild_dispositions_sql[] =
    "DROP TABLE IF EXISTS cve_dispositions_v14;\n"
    "ALTER TABLE cve_dispositions RENAME TO cve_dispositions_v14;\n"
    "CREATE TABLE cve_dispositions (\n"
    "  cve_id TEXT PRIMARY KEY NOT NULL\n"
    "    REFERENCES cve_advisories(cve_id) ON DELETE CASCADE,\n"
    "  status TEXT NOT NULL DEFAULT 'open'\n"
    "    CHECK (status IN ('open','acknowledged','accepted_risk','vendor_wont_fix','false_positive','ignored','resolved')),\n"
    "  note TEXT NOT NULL DEFAULT '',\n"
    "  owner TEXT NOT NULL DEFAULT '',\n"
    "  justification TEXT NOT NULL DEFAULT '',\n"
    "  mitigation TEXT NOT NULL DEFAULT '',\n"
    "  expires_at TEXT NOT NULL DEFAULT '',\n"
    "  actor TEXT NOT NULL DEFAULT '',\n"
    "  updated_at TEXT NOT NULL\n"
    ");\n"
    "INSERT INTO cve_dispositions\n"
    "  (cve_id, status, note, actor, updated_at, owner, justification,\n"
    "   mitigation, expires_at)\n"
    "SELECT cve_id, status, note, actor, updated_at, '', '', '', ''\n"
    "FROM cve_dispositions_v14;\n"
    "DROP TABLE cve_dispositions_v14;\n";

  if (cmdb_db_exec(db, rebuild_matches_sql, err) != 0 ||
      cmdb_db_exec(db, rebuild_products_sql, err) != 0 ||
      cmdb_db_exec(db, rebuild_dispositions_sql, err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(db, cve_posture_history_schema_sql, err) != 0 ||
      cmdb_db_exec(db, cve_vex_schema_sql, err) != 0) {
    return -1;
  }
  return 0;
}

int cmdb_schema_meta_set(cmdb_db_t *db, const char *key, const char *value,
                         cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || key == NULL || value == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid metadata key");
    return -1;
  }

  rc = sqlite3_prepare_v2(cmdb_db_sqlite(db),
                          "INSERT OR REPLACE INTO app_meta(key, value) "
                          "VALUES(?, ?);",
                          -1, &stmt, NULL);
  if (rc != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot write application metadata");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(cmdb_db_sqlite(db)));
    return -1;
  }

  sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, value, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);

  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot write application metadata");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(cmdb_db_sqlite(db)));
    return -1;
  }
  return 0;
}

int cmdb_schema_meta_get(cmdb_db_t *db, const char *key,
                         char *out, size_t out_size, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || key == NULL || out == NULL || out_size == 0) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid metadata key");
    return -1;
  }
  out[0] = '\0';

  rc = sqlite3_prepare_v2(cmdb_db_sqlite(db),
                          "SELECT value FROM app_meta WHERE key = ?;",
                          -1, &stmt, NULL);
  if (rc != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read application metadata");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(cmdb_db_sqlite(db)));
    return -1;
  }
  sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    const unsigned char *value = sqlite3_column_text(stmt, 0);
    if (cmdb_str_copy(out, out_size,
                      (const char *)(value != NULL ? value : (const unsigned char *)"")) != 0) {
      sqlite3_finalize(stmt);
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Metadata value is too long");
      return -1;
    }
    sqlite3_finalize(stmt);
    return 0;
  }
  sqlite3_finalize(stmt);
  if (rc == SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "Application metadata is missing");
    return -1;
  }
  cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read application metadata");
  cmdb_error_set_detail(err, "%s", sqlite3_errmsg(cmdb_db_sqlite(db)));
  return -1;
}

static int schema_migrate_categories(cmdb_db_t *db, const char *now,
                                     cmdb_error_t *err) {
  sqlite3_stmt *insert = NULL;
  sqlite3_stmt *select = NULL;
  sqlite3_stmt *find = NULL;
  sqlite3_stmt *update = NULL;
  char **names = NULL;
  size_t name_count = 0;
  size_t capacity = 0;
  size_t i;
  int rc;

  if (cmdb_db_exec(db, categories_schema_sql, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO ci_categories"
        "(id, name, description, color, sort_order, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?);",
        -1, &insert, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare category migration");
    return -1;
  }
  for (i = 0; i < sizeof(seed_categories) / sizeof(seed_categories[0]); i++) {
    sqlite3_reset(insert);
    sqlite3_clear_bindings(insert);
    sqlite3_bind_text(insert, 1, seed_categories[i].id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 2, seed_categories[i].name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 3, seed_categories[i].description, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 4, seed_categories[i].color, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int(insert, 5, seed_categories[i].sort_order);
    sqlite3_bind_text(insert, 6, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 7, now, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(insert);
    if (rc != SQLITE_DONE && rc != SQLITE_CONSTRAINT) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot seed categories");
      goto fail;
    }
  }

  /*
   * Collect the legacy names before updating ci_types. Updating the table
   * while iterating the DISTINCT cursor can make SQLite return the newly
   * written category IDs as if they were legacy names.
   */
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT DISTINCT category COLLATE NOCASE FROM ci_types "
        "WHERE category <> '';",
        -1, &select, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare category migration");
    goto fail;
  }
  while ((rc = sqlite3_step(select)) == SQLITE_ROW) {
    const char *name = (const char *)sqlite3_column_text(select, 0);
    if (name == NULL || name[0] == '\0') {
      continue;
    }
    if (name_count == capacity) {
      size_t next = capacity == 0 ? 8 : capacity * 2;
      names = cmdb_realloc(names, next * sizeof(*names));
      capacity = next;
    }
    names[name_count++] = cmdb_strdup(name);
  }
  sqlite3_finalize(select);
  select = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read legacy categories");
    goto fail;
  }

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id FROM ci_categories WHERE name = ? COLLATE NOCASE;",
        -1, &find, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE ci_types SET category = ? WHERE category = ? COLLATE NOCASE;",
        -1, &update, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare category migration");
    goto fail;
  }
  for (i = 0; i < name_count; i++) {
    char category_id[37];
    sqlite3_reset(find);
    sqlite3_clear_bindings(find);
    sqlite3_bind_text(find, 1, names[i], -1, SQLITE_TRANSIENT);
    if (sqlite3_step(find) == SQLITE_ROW) {
      (void)cmdb_str_copy(category_id, sizeof(category_id),
                          (const char *)sqlite3_column_text(find, 0));
    } else {
      if (cmdb_random_uuid(category_id) != 0) {
        cmdb_error_set(err, CMDB_ERR_INTERNAL,
                       "Cannot generate category ID");
        goto fail;
      }
      sqlite3_reset(insert);
      sqlite3_clear_bindings(insert);
      sqlite3_bind_text(insert, 1, category_id, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(insert, 2, names[i], -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(insert, 3, "Migrated category", -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(insert, 4, "", -1, SQLITE_TRANSIENT);
      sqlite3_bind_int(insert, 5, 100);
      sqlite3_bind_text(insert, 6, now, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(insert, 7, now, -1, SQLITE_TRANSIENT);
      if (sqlite3_step(insert) != SQLITE_DONE) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot migrate category");
        goto fail;
      }
    }
    sqlite3_reset(update);
    sqlite3_clear_bindings(update);
    sqlite3_bind_text(update, 1, category_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(update, 2, names[i], -1, SQLITE_TRANSIENT);
    if (sqlite3_step(update) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot migrate category values");
      goto fail;
    }
  }
  for (i = 0; i < name_count; i++) {
    free(names[i]);
  }
  free(names);
  sqlite3_finalize(insert);
  sqlite3_finalize(find);
  sqlite3_finalize(update);
  return 0;

fail:
  for (i = 0; i < name_count; i++) {
    free(names[i]);
  }
  free(names);
  if (insert != NULL) {
    sqlite3_finalize(insert);
  }
  if (select != NULL) {
    sqlite3_finalize(select);
  }
  if (find != NULL) {
    sqlite3_finalize(find);
  }
  if (update != NULL) {
    sqlite3_finalize(update);
  }
  return -1;
}

static const char *seed_category_id(const char *name);

static int schema_insert_rel_types_v4(cmdb_db_t *db, const char *now,
                                      cmdb_error_t *err) {
  sqlite3_stmt *insert = NULL;
  sqlite3_stmt *update = NULL;
  size_t i;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO relationship_types"
        "(id, name, inverse_name, description, color, default_impact, "
        "created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &insert, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare relationship type migration");
    return -1;
  }
  for (i = 0; i < sizeof(seed_rel_types) / sizeof(seed_rel_types[0]); i++) {
    sqlite3_reset(insert);
    sqlite3_clear_bindings(insert);
    sqlite3_bind_text(insert, 1, seed_rel_types[i].id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 2, seed_rel_types[i].name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 3, seed_rel_types[i].inverse, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 4, seed_rel_types[i].description, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 5, seed_rel_types[i].color, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 6, seed_rel_types[i].default_impact, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 7, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert, 8, now, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(insert) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot migrate relationship types");
      goto fail;
    }
  }
  sqlite3_finalize(insert);
  insert = NULL;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE relationship_types SET default_impact = ? "
        "WHERE name = ? COLLATE NOCASE;",
        -1, &update, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare relationship impact migration");
    return -1;
  }
  for (i = 0; i < sizeof(seed_rel_types) / sizeof(seed_rel_types[0]); i++) {
    sqlite3_reset(update);
    sqlite3_clear_bindings(update);
    sqlite3_bind_text(update, 1, seed_rel_types[i].default_impact, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(update, 2, seed_rel_types[i].name, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(update);
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot migrate relationship impacts");
      goto fail;
    }
  }
  sqlite3_finalize(update);
  return 0;

fail:
  if (insert != NULL) {
    sqlite3_finalize(insert);
  }
  if (update != NULL) {
    sqlite3_finalize(update);
  }
  return -1;
}

static int schema_migrate_service_type(cmdb_db_t *db, const char *now,
                                       cmdb_error_t *err) {
  sqlite3_stmt *insert_type = NULL;
  sqlite3_stmt *find_type = NULL;
  sqlite3_stmt *insert_field = NULL;
  char service_type_id[37];
  const seed_type_t *service = NULL;
  size_t i;
  int rc;

  for (i = 0; i < sizeof(seed_types) / sizeof(seed_types[0]); i++) {
    if (strcmp(seed_types[i].name, "Service") == 0) {
      service = &seed_types[i];
      break;
    }
  }
  if (service == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Service type seed is missing");
    return -1;
  }

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO ci_types"
        "(id, name, description, icon, color, category, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &insert_type, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare Service type migration");
    return -1;
  }
  sqlite3_bind_text(insert_type, 1, service->id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 2, service->name, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 3, service->description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 4, service->icon, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 5, service->color, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 6, seed_category_id(service->category), -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 7, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(insert_type, 8, now, -1, SQLITE_TRANSIENT);
  if (sqlite3_step(insert_type) != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot migrate the Service CI type");
    goto fail;
  }
  sqlite3_finalize(insert_type);
  insert_type = NULL;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id FROM ci_types WHERE name = 'Service' COLLATE NOCASE;",
        -1, &find_type, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read the Service CI type");
    return -1;
  }
  rc = sqlite3_step(find_type);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read the Service CI type");
    goto fail;
  }
  (void)cmdb_str_copy(service_type_id, sizeof(service_type_id),
                      (const char *)sqlite3_column_text(find_type, 0));
  sqlite3_finalize(find_type);
  find_type = NULL;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO ci_type_fields"
        "(id, type_id, field_key, label, field_type, required, options_json, "
        "sort_order) VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &insert_field, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare Service field migration");
    return -1;
  }
  for (i = 0; i < sizeof(seed_fields) / sizeof(seed_fields[0]); i++) {
    char field_id[37];
    if (strcmp(seed_fields[i].type_id, service->id) != 0) {
      continue;
    }
    if (cmdb_random_uuid(field_id) != 0) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate field ID");
      goto fail;
    }
    sqlite3_reset(insert_field);
    sqlite3_clear_bindings(insert_field);
    sqlite3_bind_text(insert_field, 1, field_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert_field, 2, service_type_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert_field, 3, seed_fields[i].key, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert_field, 4, seed_fields[i].label, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(insert_field, 5, seed_fields[i].field_type, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int(insert_field, 6, seed_fields[i].required);
    sqlite3_bind_text(insert_field, 7,
                      seed_field_options(seed_fields[i].type_id,
                                         seed_fields[i].key),
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(insert_field, 8, seed_fields[i].sort_order);
    if (sqlite3_step(insert_field) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot migrate Service fields");
      goto fail;
    }
  }
  sqlite3_finalize(insert_field);
  return 0;

fail:
  if (insert_type != NULL) {
    sqlite3_finalize(insert_type);
  }
  if (find_type != NULL) {
    sqlite3_finalize(find_type);
  }
  if (insert_field != NULL) {
    sqlite3_finalize(insert_field);
  }
  return -1;
}

static int schema_migrate_v4(cmdb_db_t *db, const char *now,
                             cmdb_error_t *err) {
  if (cmdb_db_exec(
        db,
        "ALTER TABLE relationship_types ADD COLUMN "
        "default_impact TEXT NOT NULL DEFAULT 'availability';",
        err) != 0 ||
      cmdb_db_exec(
        db,
        "ALTER TABLE relationships ADD COLUMN "
        "impact TEXT NOT NULL DEFAULT 'availability';",
        err) != 0) {
    return -1;
  }
  if (schema_insert_rel_types_v4(db, now, err) != 0) {
    return -1;
  }
  if (schema_migrate_service_type(db, now, err) != 0) {
    return -1;
  }
  return cmdb_db_exec(
    db,
    "UPDATE relationships SET impact = COALESCE("
    "(SELECT default_impact FROM relationship_types rt "
    " WHERE rt.id = relationships.type_id), 'availability');",
    err);
}

static int schema_table_column_exists(cmdb_db_t *db, const char *table,
                                      const char *name, int *exists,
                                      cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char sql[128];
  int rc;

  *exists = 0;
  (void)snprintf(sql, sizeof(sql), "PRAGMA table_info(%s);", table);
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot inspect the %s table", table);
    return -1;
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    const unsigned char *column = sqlite3_column_text(stmt, 1);
    if (column != NULL && strcmp((const char *)column, name) == 0) {
      *exists = 1;
      break;
    }
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot inspect the %s table", table);
    return -1;
  }
  return 0;
}

static int schema_migrate_v6(cmdb_db_t *db, cmdb_error_t *err) {
  static const struct {
    const char *name;
    const char *definition;
  } columns[] = {
    {"ip_address", "TEXT NOT NULL DEFAULT ''"},
    {"serial_number", "TEXT NOT NULL DEFAULT ''"},
    {"cpu_cores", "INTEGER NOT NULL DEFAULT 0"},
    {"memory_mb", "INTEGER NOT NULL DEFAULT 0"},
    {"kernel_version", "TEXT NOT NULL DEFAULT ''"},
  };
  static const char *compute_types[] = {
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "33333333-3333-4333-8333-333333333333",
  };
  sqlite3_stmt *stmt = NULL;
  size_t i;

  for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++) {
    int exists = 0;
    char sql[256];
    if (schema_table_column_exists(db, "agents", columns[i].name, &exists,
                                   err) != 0) {
      return -1;
    }
    if (exists) {
      continue;
    }
    (void)snprintf(sql, sizeof(sql), "ALTER TABLE agents ADD COLUMN %s %s;",
                   columns[i].name, columns[i].definition);
    if (cmdb_db_exec(db, sql, err) != 0) {
      return -1;
    }
  }

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO ci_type_fields"
        "(id, type_id, field_key, label, field_type, required, options_json, "
        " sort_order) "
        "SELECT ?, id, 'kernel_version', 'Kernel Version', 'text', 0, '[]', 70 "
        "FROM ci_types WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare agent kernel field migration");
    return -1;
  }
  for (i = 0; i < sizeof(compute_types) / sizeof(compute_types[0]); i++) {
    char field_id[37];
    if (cmdb_random_uuid(field_id) != 0) {
      sqlite3_finalize(stmt);
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate field ID");
      return -1;
    }
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
    sqlite3_bind_text(stmt, 1, field_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, compute_types[i], -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) != SQLITE_DONE) {
      sqlite3_finalize(stmt);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot migrate the kernel field");
      return -1;
    }
  }
  sqlite3_finalize(stmt);
  return 0;
}

static int schema_migrate_v8(cmdb_db_t *db, cmdb_error_t *err) {
  sqlite3_stmt *select_ports = NULL;
  sqlite3_stmt *insert_port = NULL;
  char now[21];
  int exists = 0;
  int rc;

  if (schema_table_column_exists(db, "ip_subnets", "network_ci_id", &exists,
                                 err) != 0) {
    return -1;
  }
  if (!exists &&
      cmdb_db_exec(db,
                   "ALTER TABLE ip_subnets ADD COLUMN "
                   "network_ci_id TEXT NOT NULL DEFAULT '';",
                   err) != 0) {
    return -1;
  }
  if (cmdb_db_exec(
        db,
        "CREATE TABLE IF NOT EXISTS ip_address_ports (\n"
        "  id TEXT PRIMARY KEY NOT NULL,\n"
        "  ip_address_id TEXT NOT NULL REFERENCES ip_addresses(id) "
        "ON DELETE CASCADE,\n"
        "  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),\n"
        "  created_at TEXT NOT NULL,\n"
        "  UNIQUE(ip_address_id, port)\n"
        ");\n"
        "CREATE INDEX IF NOT EXISTS idx_ip_address_ports_ip\n"
        "  ON ip_address_ports(ip_address_id, port);\n"
        "CREATE TRIGGER IF NOT EXISTS trg_ip_subnet_ci_delete\n"
        "AFTER DELETE ON cis\n"
        "BEGIN\n"
        "  UPDATE ip_subnets SET network_ci_id = '' WHERE network_ci_id = OLD.id;\n"
        "END;\n",
        err) != 0) {
    return -1;
  }
  cmdb_iso8601_now(now);
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, port FROM ip_addresses WHERE port > 0;", -1,
        &select_ports, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO ip_address_ports"
        "(id, ip_address_id, port, created_at) VALUES(?, ?, ?, ?);",
        -1, &insert_port, NULL) != SQLITE_OK) {
    sqlite3_finalize(select_ports);
    sqlite3_finalize(insert_port);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare port migration");
    return -1;
  }
  while ((rc = sqlite3_step(select_ports)) == SQLITE_ROW) {
    char port_id[37];
    const unsigned char *address_id = sqlite3_column_text(select_ports, 0);
    int port = sqlite3_column_int(select_ports, 1);
    if (cmdb_random_uuid(port_id) != 0) {
      sqlite3_finalize(select_ports);
      sqlite3_finalize(insert_port);
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate port ID");
      return -1;
    }
    sqlite3_reset(insert_port);
    sqlite3_clear_bindings(insert_port);
    sqlite3_bind_text(insert_port, 1, port_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insert_port, 2, (const char *)address_id, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int(insert_port, 3, port);
    sqlite3_bind_text(insert_port, 4, now, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(insert_port) != SQLITE_DONE) {
      sqlite3_finalize(select_ports);
      sqlite3_finalize(insert_port);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot migrate IP ports");
      return -1;
    }
  }
  sqlite3_finalize(select_ports);
  sqlite3_finalize(insert_port);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot migrate IP ports");
    return -1;
  }
  return cmdb_db_exec(db,
                      "UPDATE ip_addresses SET port = 0 WHERE port <> 0;",
                      err);
}

static int schema_migrate_v9(cmdb_db_t *db, cmdb_error_t *err) {
  static const char *columns[] = {"source_package", "source_version"};
  size_t i;

  for (i = 0; i < sizeof(columns) / sizeof(columns[0]); i++) {
    int exists = 0;
    char sql[256];
    if (schema_table_column_exists(db, "agent_apps", columns[i], &exists,
                                   err) != 0) {
      return -1;
    }
    if (exists) {
      continue;
    }
    (void)snprintf(sql, sizeof(sql),
                   "ALTER TABLE agent_apps ADD COLUMN %s TEXT NOT NULL "
                   "DEFAULT '';",
                   columns[i]);
    if (cmdb_db_exec(db, sql, err) != 0) {
      return -1;
    }
  }
  return cmdb_db_exec(db, cve_schema_sql, err);
}

static int schema_migrate_v15(cmdb_db_t *db, cmdb_error_t *err) {
  return cmdb_db_exec(db, containers_schema_sql, err);
}

int cmdb_schema_migrate(cmdb_db_t *db, cmdb_error_t *err) {
  char value[64];
  int version = 0;
  size_t i;

  if (cmdb_schema_meta_get(db, "schema_version", value, sizeof(value),
                           err) != 0) {
    return -1;
  }
  if (cmdb_parse_int(value, 0, 1000000, &version) != 0) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid schema version");
    return -1;
  }
  if (version == CMDB_SCHEMA_VERSION) {
    return 0;
  }
  if (version > CMDB_SCHEMA_VERSION || version < 1) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Unsupported database schema version");
    cmdb_error_set_detail(err, "found %d, expected %d",
                          version, CMDB_SCHEMA_VERSION);
    return -1;
  }
  if (cmdb_db_begin(db, err) != 0) {
    return -1;
  }
  if (version < 2) {
    if (cmdb_db_exec(db,
                     "ALTER TABLE ci_types ADD COLUMN "
                     "category TEXT NOT NULL DEFAULT '';",
                     err) != 0 ||
        cmdb_db_exec(db, scan_schema_sql, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
    for (i = 0; i < sizeof(seed_types) / sizeof(seed_types[0]); i++) {
      sqlite3_stmt *stmt = NULL;
      if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                             "UPDATE ci_types SET category = ? "
                             "WHERE id = ? AND category = '';",
                             -1, &stmt, NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot migrate CI type categories");
        (void)cmdb_db_rollback(db, NULL);
        return -1;
      }
      sqlite3_bind_text(stmt, 1, seed_types[i].category, -1,
                        SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, seed_types[i].id, -1, SQLITE_TRANSIENT);
      if (sqlite3_step(stmt) != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot migrate CI type categories");
        (void)cmdb_db_rollback(db, NULL);
        return -1;
      }
      sqlite3_finalize(stmt);
    }
  }
  if (version < 3) {
    char now[21];
    cmdb_iso8601_now(now);
    if (schema_migrate_categories(db, now, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 4) {
    char now[21];
    cmdb_iso8601_now(now);
    if (schema_migrate_v4(db, now, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 5) {
    if (cmdb_db_exec(db, agents_schema_sql, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 6) {
    if (schema_migrate_v6(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 7) {
    if (cmdb_db_exec(db, ipam_schema_sql, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 8) {
    if (schema_migrate_v8(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 9) {
    if (schema_migrate_v9(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 10) {
    if (schema_migrate_v10(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 11) {
    if (schema_migrate_v11(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 12) {
    if (schema_migrate_v12(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 13) {
    if (schema_migrate_v13(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 14) {
    if (schema_migrate_v14(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  if (version < 15) {
    if (schema_migrate_v15(db, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  {
    char next[32];
    (void)snprintf(next, sizeof(next), "%d", CMDB_SCHEMA_VERSION);
    if (cmdb_schema_meta_set(db, "schema_version", next, err) != 0) {
      (void)cmdb_db_rollback(db, NULL);
      return -1;
    }
  }
  return cmdb_db_commit(db, err);
}

int cmdb_schema_validate(cmdb_db_t *db, cmdb_error_t *err) {
  char value[64];
  int version = 0;

  if (cmdb_schema_meta_get(db, "schema_version", value, sizeof(value), err) != 0) {
    return -1;
  }
  if (cmdb_parse_int(value, 0, 1000000, &version) != 0) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid schema version");
    return -1;
  }
  if (version != CMDB_SCHEMA_VERSION) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Unsupported database schema version");
    cmdb_error_set_detail(err, "found %d, expected %d",
                          version, CMDB_SCHEMA_VERSION);
    return -1;
  }
  return 0;
}

static const char *seed_category_id(const char *name) {
  size_t i;
  for (i = 0; i < sizeof(seed_categories) / sizeof(seed_categories[0]); i++) {
    if (strcmp(seed_categories[i].name, name) == 0) {
      return seed_categories[i].id;
    }
  }
  return "";
}

int cmdb_schema_seed(cmdb_db_t *db, cmdb_error_t *err) {
  sqlite3 *handle;
  sqlite3_stmt *category_stmt = NULL;
  sqlite3_stmt *type_stmt = NULL;
  sqlite3_stmt *field_stmt = NULL;
  sqlite3_stmt *rel_stmt = NULL;
  char now[21];
  char uuid[37];
  size_t i;

  if (db == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid database");
    return -1;
  }
  handle = cmdb_db_sqlite(db);
  cmdb_iso8601_now(now);

  if (cmdb_db_begin(db, err) != 0) {
    return -1;
  }

  if (sqlite3_prepare_v2(handle,
                         "INSERT OR IGNORE INTO ci_categories"
                         "(id, name, description, color, sort_order, "
                         "created_at, updated_at) "
                         "VALUES(?, ?, ?, ?, ?, ?, ?);",
                         -1, &category_stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare category seed");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
    goto fail;
  }
  for (i = 0; i < sizeof(seed_categories) / sizeof(seed_categories[0]); i++) {
    sqlite3_reset(category_stmt);
    sqlite3_clear_bindings(category_stmt);
    sqlite3_bind_text(category_stmt, 1, seed_categories[i].id, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(category_stmt, 2, seed_categories[i].name, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(category_stmt, 3, seed_categories[i].description, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(category_stmt, 4, seed_categories[i].color, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int(category_stmt, 5, seed_categories[i].sort_order);
    sqlite3_bind_text(category_stmt, 6, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(category_stmt, 7, now, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(category_stmt) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot seed categories");
      cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
      goto fail;
    }
  }
  sqlite3_finalize(category_stmt);
  category_stmt = NULL;

  if (sqlite3_prepare_v2(handle,
                         "INSERT OR IGNORE INTO ci_types"
                         "(id, name, description, icon, color, category, "
                         "created_at, updated_at) "
                         "VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
                         -1, &type_stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare type seed");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
    goto fail;
  }

  for (i = 0; i < sizeof(seed_types) / sizeof(seed_types[0]); i++) {
    sqlite3_reset(type_stmt);
    sqlite3_clear_bindings(type_stmt);
    sqlite3_bind_text(type_stmt, 1, seed_types[i].id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 2, seed_types[i].name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 3, seed_types[i].description, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 4, seed_types[i].icon, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 5, seed_types[i].color, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 6, seed_category_id(seed_types[i].category),
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 7, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(type_stmt, 8, now, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(type_stmt) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot seed CI types");
      cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
      goto fail;
    }
  }

  if (sqlite3_prepare_v2(handle,
                         "INSERT OR IGNORE INTO ci_type_fields"
                         "(id, type_id, field_key, label, field_type, required, "
                         "options_json, sort_order) "
                         "VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
                         -1, &field_stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare field seed");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
    goto fail;
  }

  for (i = 0; i < sizeof(seed_fields) / sizeof(seed_fields[0]); i++) {
    if (cmdb_random_uuid(uuid) != 0) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate UUID");
      goto fail;
    }
    sqlite3_reset(field_stmt);
    sqlite3_clear_bindings(field_stmt);
    sqlite3_bind_text(field_stmt, 1, uuid, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(field_stmt, 2, seed_fields[i].type_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(field_stmt, 3, seed_fields[i].key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(field_stmt, 4, seed_fields[i].label, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(field_stmt, 5, seed_fields[i].field_type, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(field_stmt, 6, seed_fields[i].required);
    sqlite3_bind_text(field_stmt, 7,
                      seed_field_options(seed_fields[i].type_id,
                                         seed_fields[i].key),
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(field_stmt, 8, seed_fields[i].sort_order);
    if (sqlite3_step(field_stmt) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot seed CI type fields");
      cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
      goto fail;
    }
  }

  if (sqlite3_prepare_v2(handle,
                         "INSERT OR IGNORE INTO relationship_types"
                         "(id, name, inverse_name, description, color, "
                         "default_impact, created_at, updated_at) "
                         "VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
                         -1, &rel_stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare relationship seed");
    cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
    goto fail;
  }

  for (i = 0; i < sizeof(seed_rel_types) / sizeof(seed_rel_types[0]); i++) {
    sqlite3_reset(rel_stmt);
    sqlite3_clear_bindings(rel_stmt);
    sqlite3_bind_text(rel_stmt, 1, seed_rel_types[i].id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 2, seed_rel_types[i].name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 3, seed_rel_types[i].inverse, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 4, seed_rel_types[i].description, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 5, seed_rel_types[i].color, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 6, seed_rel_types[i].default_impact,
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 7, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(rel_stmt, 8, now, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(rel_stmt) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot seed relationship types");
      cmdb_error_set_detail(err, "%s", sqlite3_errmsg(handle));
      goto fail;
    }
  }

  sqlite3_finalize(category_stmt);
  sqlite3_finalize(type_stmt);
  sqlite3_finalize(field_stmt);
  sqlite3_finalize(rel_stmt);
  category_stmt = NULL;
  type_stmt = NULL;
  field_stmt = NULL;
  rel_stmt = NULL;

  {
    char version[32];
    (void)snprintf(version, sizeof(version), "%d", CMDB_SCHEMA_VERSION);
    if (cmdb_schema_meta_set(db, "schema_version", version, err) != 0 ||
        cmdb_schema_meta_set(db, "created_at", now, err) != 0 ||
        cmdb_schema_meta_set(db, "app_version", CMDB_VERSION, err) != 0) {
      goto fail;
    }
  }

  if (cmdb_db_commit(db, err) != 0) {
    return -1;
  }
  return 0;

fail:
  if (category_stmt != NULL) {
    sqlite3_finalize(category_stmt);
  }
  if (type_stmt != NULL) {
    sqlite3_finalize(type_stmt);
  }
  if (field_stmt != NULL) {
    sqlite3_finalize(field_stmt);
  }
  if (rel_stmt != NULL) {
    sqlite3_finalize(rel_stmt);
  }
  (void)cmdb_db_rollback(db, NULL);
  return -1;
}
