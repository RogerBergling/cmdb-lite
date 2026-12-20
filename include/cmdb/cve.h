#ifndef CMDB_CVE_H
#define CMDB_CVE_H

#include "cmdb/db.h"
#include "cmdb/error.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CMDB_CVE_ID_LEN 64
#define CMDB_CVE_SOURCE_ID_LEN 64
#define CMDB_CVE_SOURCE_NAME_LEN 128
#define CMDB_CVE_SOURCE_KIND_LEN 32
#define CMDB_CVE_URL_LEN 1024
#define CMDB_CVE_STATUS_LEN 32
#define CMDB_CVE_ERROR_LEN 512
#define CMDB_CVE_TIMESTAMP_LEN 32
#define CMDB_CVE_TITLE_LEN 512
#define CMDB_CVE_SEVERITY_LEN 16
#define CMDB_CVE_VECTOR_LEN 256
#define CMDB_CVE_CONFIDENCE_LEN 16
#define CMDB_CVE_PACKAGE_LEN 256
#define CMDB_CVE_VERSION_LEN 256
#define CMDB_CVE_EVIDENCE_LEN 1024
#define CMDB_CVE_NOTE_LEN 1024
#define CMDB_CVE_CPE_LEN 512
#define CMDB_CVE_CWE_LEN 2048
#define CMDB_CVE_ALIASES_LEN 4096
#define CMDB_CVE_SSVC_LEN 2048
#define CMDB_CVE_ENRICHMENT_LEN 8192

typedef struct {
  char id[CMDB_CVE_SOURCE_ID_LEN];
  char name[CMDB_CVE_SOURCE_NAME_LEN];
  char kind[CMDB_CVE_SOURCE_KIND_LEN];
  char url[CMDB_CVE_URL_LEN];
  char status[CMDB_CVE_STATUS_LEN];
  char last_error[CMDB_CVE_ERROR_LEN];
  char last_sync_at[CMDB_CVE_TIMESTAMP_LEN];
  char last_modified[CMDB_CVE_TIMESTAMP_LEN];
  char checksum[128];
  size_t advisory_count;
  size_t match_count;
  long long duration_ms;
  char updated_at[CMDB_CVE_TIMESTAMP_LEN];
} cmdb_cve_source_t;

typedef struct {
  char id[37];
  char cve_id[CMDB_CVE_ID_LEN];
  char title[CMDB_CVE_TITLE_LEN];
  char severity[CMDB_CVE_SEVERITY_LEN];
  double cvss_score;
  char cvss_vector[CMDB_CVE_VECTOR_LEN];
  char published[CMDB_CVE_TIMESTAMP_LEN];
  char modified[CMDB_CVE_TIMESTAMP_LEN];
  int kev;
  double epss;
  char source_id[CMDB_CVE_SOURCE_ID_LEN];
  char source_name[CMDB_CVE_SOURCE_NAME_LEN];
  char agent_id[37];
  char agent_display_name[256];
  char hostname[256];
  char ci_id[37];
  char ci_name[256];
  char ci_type_name[128];
  char app_key[256];
  char package_name[CMDB_CVE_PACKAGE_LEN];
  char package_version[CMDB_CVE_VERSION_LEN];
  char package_source[32];
  char source_package[CMDB_CVE_PACKAGE_LEN];
  char vendor[CMDB_CVE_PACKAGE_LEN];
  char cpe[CMDB_CVE_CPE_LEN];
  char cwe_json[CMDB_CVE_CWE_LEN];
  char aliases_json[CMDB_CVE_ALIASES_LEN];
  char ssvc_json[CMDB_CVE_SSVC_LEN];
  char euvd_id[CMDB_CVE_ID_LEN];
  char enrichment_json[CMDB_CVE_ENRICHMENT_LEN];
  char fixed_version[CMDB_CVE_VERSION_LEN];
  char confidence[CMDB_CVE_CONFIDENCE_LEN];
  char evidence[CMDB_CVE_EVIDENCE_LEN];
  char status[CMDB_CVE_STATUS_LEN];
  int active;
  char note[CMDB_CVE_NOTE_LEN];
  char first_seen_at[CMDB_CVE_TIMESTAMP_LEN];
  char last_seen_at[CMDB_CVE_TIMESTAMP_LEN];
  char updated_at[CMDB_CVE_TIMESTAMP_LEN];
} cmdb_cve_match_t;

typedef struct {
  char cve_id[CMDB_CVE_ID_LEN];
  char title[CMDB_CVE_TITLE_LEN];
  char *description;
  char severity[CMDB_CVE_SEVERITY_LEN];
  double cvss_score;
  char cvss_vector[CMDB_CVE_VECTOR_LEN];
  char published[CMDB_CVE_TIMESTAMP_LEN];
  char modified[CMDB_CVE_TIMESTAMP_LEN];
  int kev;
  double epss;
  char *references_json;
  char *cwe_json;
  char *ssvc_json;
  char *aliases_json;
  char euvd_id[CMDB_CVE_ID_LEN];
  char *enrichment_json;
  char source_id[CMDB_CVE_SOURCE_ID_LEN];
  char updated_at[CMDB_CVE_TIMESTAMP_LEN];
} cmdb_cve_advisory_t;

typedef struct {
  char cve_id[CMDB_CVE_ID_LEN];
  char status[16];
  char fetched_at[CMDB_CVE_TIMESTAMP_LEN];
} cmdb_cve_enrichment_pending_t;

typedef struct {
  long long id;
  char match_id[37];
  char ts[CMDB_CVE_TIMESTAMP_LEN];
  char actor[64];
  char old_status[CMDB_CVE_STATUS_LEN];
  char new_status[CMDB_CVE_STATUS_LEN];
  char note[CMDB_CVE_NOTE_LEN];
  char event_type[32];
} cmdb_cve_event_t;

/* Coverage of every CI in the inventory. assessment is one of
 * "affected", "handled", "no_matches", or "unassessed". */
typedef struct {
  char ci_id[37];
  char ci_name[256];
  char ci_type_name[128];
  char environment[64];
  char status[64];
  char assessment[16];
  char reason[256];
  char agent_id[37];
  char agent_display_name[256];
  char hostname[256];
  char os_name[128];
  char os_version[128];
  char last_report_at[21];
  size_t match_count;
  char product_mapping[384];
} cmdb_cve_ci_assessment_t;

/* Imports a normalized NDJSON feed produced by cmdb-server's CVE sync worker.
 * The path is server/local-controlled and is never exposed to the browser RPC
 * allowlist. */
int cmdb_cve_import_file(cmdb_db_t *db, const char *path, cmdb_error_t *err);

int cmdb_cve_sources_list(cmdb_db_t *db, cmdb_cve_source_t **out,
                          size_t *count, cmdb_error_t *err);
void cmdb_cve_sources_free(cmdb_cve_source_t *sources);

int cmdb_cve_matches_list(cmdb_db_t *db, int include_inactive,
                          cmdb_cve_match_t **out, size_t *count,
                          cmdb_error_t *err);
void cmdb_cve_matches_free(cmdb_cve_match_t *matches);

int cmdb_cve_advisory_get(cmdb_db_t *db, const char *cve_id,
                          cmdb_cve_advisory_t *out, cmdb_error_t *err);
void cmdb_cve_advisory_free(cmdb_cve_advisory_t *advisory);

int cmdb_cve_enrichment_pending(cmdb_db_t *db, const char *source_id,
                                const char *stale_before, size_t limit,
                                cmdb_cve_enrichment_pending_t **out,
                                size_t *count, cmdb_error_t *err);
void cmdb_cve_enrichment_pending_free(cmdb_cve_enrichment_pending_t *items);

int cmdb_cve_match_set_status(cmdb_db_t *db, const char *match_id,
                              const char *status, const char *note,
                              cmdb_error_t *err);
int cmdb_cve_set_cve_status(cmdb_db_t *db, const char *cve_id,
                            const char *status, const char *note,
                            size_t *updated, cmdb_error_t *err);
int cmdb_cve_match_events(cmdb_db_t *db, const char *match_id,
                          cmdb_cve_event_t **out, size_t *count,
                          cmdb_error_t *err);
void cmdb_cve_events_free(cmdb_cve_event_t *events);

int cmdb_cve_assessments_list(cmdb_db_t *db,
                              cmdb_cve_ci_assessment_t **out,
                              size_t *count, cmdb_error_t *err);
void cmdb_cve_assessments_free(cmdb_cve_ci_assessment_t *assessments);

#ifdef __cplusplus
}
#endif

#endif /* CMDB_CVE_H */
