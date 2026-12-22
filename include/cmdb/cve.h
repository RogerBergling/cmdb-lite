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
#define CMDB_CVE_OWNER_LEN 128
#define CMDB_CVE_TRIAGE_TEXT_LEN 1024
#define CMDB_CVE_DATE_LEN 16
#define CMDB_CVE_VENDOR_STATUS_LEN 32
#define CMDB_CVE_VENDOR_SOURCE_LEN 64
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
  char owner[CMDB_CVE_OWNER_LEN];
  char justification[CMDB_CVE_TRIAGE_TEXT_LEN];
  char mitigation[CMDB_CVE_TRIAGE_TEXT_LEN];
  char expires_at[CMDB_CVE_DATE_LEN];
  char vendor_status[CMDB_CVE_VENDOR_STATUS_LEN];
  char vendor_status_source[CMDB_CVE_VENDOR_SOURCE_LEN];
  char vendor_status_note[CMDB_CVE_NOTE_LEN];
  char criticality[32];
  char environment[64];
  char business_service[CMDB_CVE_PACKAGE_LEN];
  char exposure[64];
  int risk_score;
  char risk_band[16];
  char first_seen_at[CMDB_CVE_TIMESTAMP_LEN];
  char last_seen_at[CMDB_CVE_TIMESTAMP_LEN];
  char updated_at[CMDB_CVE_TIMESTAMP_LEN];
} cmdb_cve_match_t;

typedef struct {
  const char *status;
  const char *note;
  const char *owner;
  const char *justification;
  const char *mitigation;
  const char *expires_at;
} cmdb_cve_triage_t;

typedef struct {
  long long id;
  char captured_at[CMDB_CVE_TIMESTAMP_LEN];
  char trigger[32];
  size_t total_cis;
  size_t affected_cis;
  size_t handled_cis;
  size_t no_matches_cis;
  size_t unassessed_cis;
  size_t active_matches;
  size_t actionable_matches;
  size_t handled_matches;
  size_t critical_matches;
  size_t high_matches;
  size_t medium_matches;
  size_t low_matches;
  size_t unknown_matches;
  size_t kev_matches;
  size_t critical_risk_matches;
  size_t high_risk_matches;
  long long risk_score;
} cmdb_cve_history_t;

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
/* Chunked import support: resolve_stale=0 skips stale-match resolution for an
 * intermediate batch; stamp fixes the observation timestamp across a chunked
 * import; stale_before resolves active matches not observed since that stamp. */
int cmdb_cve_import_file_ex(cmdb_db_t *db, const char *path, int resolve_stale,
                            const char *stamp, const char *stale_before,
                            cmdb_error_t *err);

int cmdb_cve_sources_list(cmdb_db_t *db, cmdb_cve_source_t **out,
                          size_t *count, cmdb_error_t *err);
void cmdb_cve_sources_free(cmdb_cve_source_t *sources);

typedef struct {
  int include_inactive;
  int unlinked;
  const char *ci_id;
  const char *cve_id;
  const char *severity;
  const char *status;
  const char *query;
  size_t limit;
  size_t offset;
} cmdb_cve_match_filter_t;

typedef struct {
  char ci_id[37];
  size_t match_count;
} cmdb_cve_ci_match_count_t;

typedef struct {
  size_t active_matches;
  size_t kev_matches;
  size_t unlinked_matches;
  size_t high_risk_matches;
  size_t filtered_total;
  cmdb_cve_ci_match_count_t *by_ci;
  size_t by_ci_count;
} cmdb_cve_match_summary_t;

typedef struct {
  char cve_id[CMDB_CVE_ID_LEN];
  char title[CMDB_CVE_TITLE_LEN];
  char severity[CMDB_CVE_SEVERITY_LEN];
  double cvss_score;
  int kev;
  double epss;
  int risk_score;
  char risk_band[16];
  char top_status[CMDB_CVE_STATUS_LEN];
  int top_risk_score;
  char top_risk_band[16];
  char top_criticality[32];
  char top_environment[64];
  char top_business_service[CMDB_CVE_PACKAGE_LEN];
  char top_exposure[64];
  size_t match_count;
  size_t status_counts[8];
  size_t host_count;
  size_t host_stored;
  char hosts[8][256];
} cmdb_cve_match_group_t;

typedef struct {
  char id[37];
  char cve_id[CMDB_CVE_ID_LEN];
  char source_id[CMDB_CVE_SOURCE_ID_LEN];
  char package_name[CMDB_CVE_PACKAGE_LEN];
  char source_package[CMDB_CVE_PACKAGE_LEN];
  char vendor_status[CMDB_CVE_VENDOR_STATUS_LEN];
  char vendor_status_source[CMDB_CVE_VENDOR_SOURCE_LEN];
} cmdb_cve_vendor_match_t;

int cmdb_cve_matches_list(cmdb_db_t *db, int include_inactive,
                          cmdb_cve_match_t **out, size_t *count,
                          cmdb_error_t *err);
int cmdb_cve_matches_query(cmdb_db_t *db,
                           const cmdb_cve_match_filter_t *filter,
                           cmdb_cve_match_t **out, size_t *count,
                           size_t *total, cmdb_error_t *err);
int cmdb_cve_matches_summary(cmdb_db_t *db,
                             const cmdb_cve_match_filter_t *filter,
                             cmdb_cve_match_summary_t *out,
                             cmdb_error_t *err);
void cmdb_cve_matches_summary_free(cmdb_cve_match_summary_t *summary);
int cmdb_cve_match_groups(cmdb_db_t *db,
                          const cmdb_cve_match_filter_t *filter,
                          cmdb_cve_match_group_t **out, size_t *count,
                          size_t *total, cmdb_error_t *err);
void cmdb_cve_match_groups_free(cmdb_cve_match_group_t *groups);
int cmdb_cve_vendor_matches_list(cmdb_db_t *db, const char *source_prefix,
                                 cmdb_cve_vendor_match_t **out, size_t *count,
                                 cmdb_error_t *err);
void cmdb_cve_vendor_matches_free(cmdb_cve_vendor_match_t *matches);
void cmdb_cve_matches_free(cmdb_cve_match_t *matches);

int cmdb_cve_advisory_get(cmdb_db_t *db, const char *cve_id,
                          cmdb_cve_advisory_t *out, cmdb_error_t *err);
void cmdb_cve_advisory_free(cmdb_cve_advisory_t *advisory);

int cmdb_cve_enrichment_pending(cmdb_db_t *db, const char *source_id,
                                const char *stale_before, size_t limit,
                                cmdb_cve_enrichment_pending_t **out,
                                size_t *count, cmdb_error_t *err);
int cmdb_cve_enrichment_pending_filtered(cmdb_db_t *db, const char *source_id,
                                         const char *match_prefix,
                                         const char *stale_before,
                                         size_t limit,
                                         cmdb_cve_enrichment_pending_t **out,
                                         size_t *count, cmdb_error_t *err);
void cmdb_cve_enrichment_pending_free(cmdb_cve_enrichment_pending_t *items);

int cmdb_cve_match_set_status(cmdb_db_t *db, const char *match_id,
                              const char *status, const char *note,
                              cmdb_error_t *err);
int cmdb_cve_match_set_triage(cmdb_db_t *db, const char *match_id,
                              const cmdb_cve_triage_t *triage,
                              cmdb_error_t *err);
int cmdb_cve_set_cve_status(cmdb_db_t *db, const char *cve_id,
                            const char *status, const char *note,
                            size_t *updated, cmdb_error_t *err);
int cmdb_cve_set_cve_triage(cmdb_db_t *db, const char *cve_id,
                            const cmdb_cve_triage_t *triage,
                            size_t *updated, cmdb_error_t *err);
int cmdb_cve_expire_risks(cmdb_db_t *db, const char *today,
                          size_t *expired, cmdb_error_t *err);
int cmdb_cve_history_capture(cmdb_db_t *db, const char *trigger,
                             cmdb_error_t *err);
int cmdb_cve_history_list(cmdb_db_t *db, size_t limit,
                          cmdb_cve_history_t **out, size_t *count,
                          cmdb_error_t *err);
void cmdb_cve_history_free(cmdb_cve_history_t *items);
int cmdb_cve_import_vex(cmdb_db_t *db, const char *content,
                        const char *source_name, size_t *statements,
                        size_t *matches_updated, cmdb_error_t *err);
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
