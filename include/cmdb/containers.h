#ifndef CMDB_CONTAINERS_H
#define CMDB_CONTAINERS_H

#include "cmdb/agents.h"
#include "cmdb/db.h"
#include "cmdb/error.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CMDB_CONTAINER_NAME_LEN 256
#define CMDB_CONTAINER_ID_LEN 128
#define CMDB_CONTAINER_LABELS_LEN 2048

typedef struct {
  char id[37];
  char agent_id[37];
  char agent_display_name[256];
  char hostname[256];
  char ci_id[37];
  char ci_name[256];
  char owner_ci_id[37];
  char owner_ci_name[256];
  char container_name[CMDB_CONTAINER_NAME_LEN];
  char container_id[CMDB_CONTAINER_ID_LEN];
  char image_ref[256];
  char image_repo[256];
  char image_tag[128];
  char image_id[128];
  char image_digest[128];
  char state[32];
  char status[256];
  char os_id[32];
  char os_name[128];
  char os_version[128];
  char codename[64];
  char architecture[32];
  char publisher[256];
  char compose_project[256];
  char compose_service[256];
  char compose_workdir[512];
  char compose_config[512];
  char k8s_namespace[128];
  char k8s_pod[256];
  char k8s_container[256];
  char k8s_uid[128];
  char labels_json[CMDB_CONTAINER_LABELS_LEN];
  char first_seen_at[21];
  char last_seen_at[21];
  char removed_at[21];
  size_t app_count;
  size_t match_count;
  size_t actionable_match_count;
} cmdb_container_t;

typedef struct {
  char query[256];
  char agent_id[37];
  char ci_id[37];
  char state[32];
  int include_removed;
  size_t limit;
  size_t offset;
} cmdb_container_filter_t;

typedef struct {
  long long id;
  char container_id[37];
  char agent_id[37];
  char report_id[37];
  char event_type[16];
  char detail[1024];
  char occurred_at[21];
} cmdb_container_event_t;

typedef struct {
  char id[37];
  char agent_id[37];
  char agent_display_name[256];
  char ci_id[37];
  char ci_name[256];
  char artifact_key[256];
  char format[16];
  char spec_version[64];
  char content_checksum[65];
  size_t component_count;
  size_t skipped_count;
  size_t import_count;
  char first_imported_at[21];
  char last_imported_at[21];
  char removed_at[21];
} cmdb_artifact_t;

typedef struct {
  char query[256];
  char ci_id[37];
  char agent_id[37];
  int include_removed;
  size_t limit;
  size_t offset;
} cmdb_artifact_filter_t;

typedef struct {
  long long id;
  char artifact_id[37];
  char ci_id[37];
  char event_type[16];
  char format[16];
  char spec_version[64];
  char content_checksum[65];
  size_t component_count;
  size_t skipped_count;
  char detail[1024];
  char occurred_at[21];
} cmdb_artifact_event_t;

/* Synchronizes first-class container records from one agent report. Called
 * inside cmdb_agent_report's transaction. */
int cmdb_container_sync_report(cmdb_db_t *db, const char *agent_id,
                               const char *report_id, const char *now,
                               const cmdb_agent_app_t *apps, size_t app_count,
                               int complete, cmdb_error_t *err);

int cmdb_container_list(cmdb_db_t *db,
                        const cmdb_container_filter_t *filter,
                        cmdb_container_t **out, size_t *count, size_t *total,
                        cmdb_error_t *err);
void cmdb_containers_free(cmdb_container_t *items);
int cmdb_container_events(cmdb_db_t *db, const char *container_id,
                          cmdb_container_event_t **out, size_t *count,
                          cmdb_error_t *err);
void cmdb_container_events_free(cmdb_container_event_t *events);
int cmdb_container_link_ci(cmdb_db_t *db, const char *container_id,
                           const char *ci_id, cmdb_error_t *err);

int cmdb_artifact_record_import(cmdb_db_t *db, const char *agent_id,
                                const char *ci_id, const char *artifact_key,
                                const char *format, const char *spec_version,
                                const char *content_checksum,
                                size_t component_count, size_t skipped_count,
                                cmdb_error_t *err);
int cmdb_artifact_list(cmdb_db_t *db, const cmdb_artifact_filter_t *filter,
                       cmdb_artifact_t **out, size_t *count, size_t *total,
                       cmdb_error_t *err);
void cmdb_artifacts_free(cmdb_artifact_t *items);
int cmdb_artifact_events(cmdb_db_t *db, const char *artifact_id,
                         cmdb_artifact_event_t **out, size_t *count,
                         cmdb_error_t *err);
void cmdb_artifact_events_free(cmdb_artifact_event_t *events);

#ifdef __cplusplus
}
#endif

#endif /* CMDB_CONTAINERS_H */
