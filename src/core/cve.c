#include "cmdb/cve.h"

#include "cmdb/audit.h"
#include "cmdb/ci.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CVE_IMPORT_LINE_MAX (1024u * 1024u)
#define CVE_IMPORT_FIELD_MAX 65536u
#define CVE_SAVEPOINT "cve_write"

static const char *cve_json_str(cJSON *obj, const char *key) {
  cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
  if (item == NULL || !cJSON_IsString(item) || item->valuestring == NULL) {
    return "";
  }
  return item->valuestring;
}

static double cve_json_num(cJSON *obj, const char *key, double fallback) {
  cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
  if (item == NULL || !cJSON_IsNumber(item)) {
    return fallback;
  }
  return item->valuedouble;
}

static int cve_json_bool(cJSON *obj, const char *key, int fallback) {
  cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, key);
  if (item == NULL) {
    return fallback;
  }
  if (cJSON_IsBool(item)) {
    return cJSON_IsTrue(item) ? 1 : 0;
  }
  if (cJSON_IsNumber(item)) {
    return item->valueint != 0 ? 1 : 0;
  }
  return fallback;
}

static int cve_valid_text(const char *value, size_t max_len) {
  size_t len;
  if (value == NULL) {
    return 1;
  }
  len = strlen(value);
  if (len > max_len || !cmdb_utf8_valid(value, len)) {
    return 0;
  }
  return 1;
}

static int cve_valid_status(const char *status) {
  return status != NULL &&
         (strcmp(status, "open") == 0 ||
          strcmp(status, "acknowledged") == 0 ||
          strcmp(status, "accepted_risk") == 0 ||
          strcmp(status, "vendor_wont_fix") == 0 ||
          strcmp(status, "false_positive") == 0 ||
          strcmp(status, "ignored") == 0 ||
          strcmp(status, "resolved") == 0);
}

static int cve_status_reopens_on_fix(const char *status) {
  return status != NULL &&
         (strcmp(status, "vendor_wont_fix") == 0 ||
          strcmp(status, "accepted_risk") == 0 ||
          strcmp(status, "ignored") == 0);
}

static int cve_status_is_actionable(const char *status) {
  return status != NULL &&
         (strcmp(status, "open") == 0 || strcmp(status, "acknowledged") == 0);
}

static int cve_valid_vendor_status(const char *status) {
  return status != NULL &&
         (strcmp(status, "fixed") == 0 ||
          strcmp(status, "no_fix_yet") == 0 ||
          strcmp(status, "will_not_fix") == 0 ||
          strcmp(status, "not_affected") == 0 ||
          strcmp(status, "under_investigation") == 0 ||
          strcmp(status, "affected") == 0 ||
          strcmp(status, "unknown") == 0);
}

static const char *cve_text_or_empty(const char *value) {
  return value != NULL ? value : "";
}

static int cve_valid_date(const char *value) {
  int month;
  int day;
  size_t i;

  if (value == NULL || strlen(value) != 10 || value[4] != '-' ||
      value[7] != '-') {
    return 0;
  }
  for (i = 0; i < 10; i++) {
    if (i == 4 || i == 7) {
      continue;
    }
    if (value[i] < '0' || value[i] > '9') {
      return 0;
    }
  }
  month = (value[5] - '0') * 10 + (value[6] - '0');
  day = (value[8] - '0') * 10 + (value[9] - '0');
  if (month < 1 || month > 12 || day < 1) {
    return 0;
  }
  {
    static const int days_in_month[] = {0, 31, 28, 31, 30, 31, 30,
                                        31, 31, 30, 31, 30, 31};
    int year = (value[0] - '0') * 1000 + (value[1] - '0') * 100 +
               (value[2] - '0') * 10 + (value[3] - '0');
    int max_day = days_in_month[month];
    if (month == 2 &&
        ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0)) {
      max_day = 29;
    }
    return day <= max_day;
  }
}

static int cve_triage_valid(const cmdb_cve_triage_t *triage,
                            cmdb_error_t *err) {
  const char *status;
  const char *note;
  const char *owner;
  const char *justification;
  const char *mitigation;
  const char *expires_at;

  if (triage == NULL || !cve_valid_status(triage->status)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE match status");
    return 0;
  }
  status = triage->status;
  note = cve_text_or_empty(triage->note);
  owner = cve_text_or_empty(triage->owner);
  justification = cve_text_or_empty(triage->justification);
  mitigation = cve_text_or_empty(triage->mitigation);
  expires_at = cve_text_or_empty(triage->expires_at);
  if (!cve_valid_text(note, 1023) || !cve_valid_text(owner, 127) ||
      !cve_valid_text(justification, 1023) ||
      !cve_valid_text(mitigation, 1023) || !cve_valid_text(expires_at, 15)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE triage metadata");
    return 0;
  }
  if (expires_at[0] != '\0' && !cve_valid_date(expires_at)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Risk acceptance expiry date must be YYYY-MM-DD");
    return 0;
  }
  if (strcmp(status, "accepted_risk") == 0) {
    if (owner[0] == '\0' || justification[0] == '\0' ||
        expires_at[0] == '\0') {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "Accepted risk requires owner, justification, and "
                     "expiry date");
      return 0;
    }
  }
  return 1;
}

static int cve_merge_advisory_references(cmdb_db_t *db, const char *cve_id,
                                          cJSON *incoming,
                                          cmdb_error_t *err);

static int cve_audit_status(cmdb_db_t *db, const char *match_id,
                            const char *cve_id, const char *status,
                            const char *note, cmdb_error_t *err) {
  cJSON *detail = cJSON_CreateObject();
  char *json;
  int rc;

  if (detail == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create CVE audit detail");
    return -1;
  }
  cJSON_AddStringToObject(detail, "cve_id", cve_id);
  cJSON_AddStringToObject(detail, "status", status);
  cJSON_AddStringToObject(detail, "note", note != NULL ? note : "");
  json = cJSON_PrintUnformatted(detail);
  cJSON_Delete(detail);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create CVE audit detail");
    return -1;
  }
  rc = cmdb_audit_add(db, cmdb_audit_actor(), "update-status", "cve_match",
                      match_id, json, err);
  free(json);
  return rc;
}

static int cve_audit_triage(cmdb_db_t *db, const char *match_id,
                            const char *cve_id,
                            const cmdb_cve_triage_t *triage,
                            cmdb_error_t *err) {
  cJSON *detail = cJSON_CreateObject();
  char *json;
  int rc;

  if (detail == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create CVE audit detail");
    return -1;
  }
  cJSON_AddStringToObject(detail, "cve_id", cve_id);
  cJSON_AddStringToObject(detail, "status", triage->status);
  cJSON_AddStringToObject(detail, "note", cve_text_or_empty(triage->note));
  cJSON_AddStringToObject(detail, "owner", cve_text_or_empty(triage->owner));
  cJSON_AddStringToObject(detail, "justification",
                          cve_text_or_empty(triage->justification));
  cJSON_AddStringToObject(detail, "mitigation",
                          cve_text_or_empty(triage->mitigation));
  cJSON_AddStringToObject(detail, "expires_at",
                          cve_text_or_empty(triage->expires_at));
  json = cJSON_PrintUnformatted(detail);
  cJSON_Delete(detail);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create CVE audit detail");
    return -1;
  }
  rc = cmdb_audit_add(db, cmdb_audit_actor(), "update-status", "cve_match",
                      match_id, json, err);
  free(json);
  return rc;
}

static int cve_event_insert_impl(cmdb_db_t *db, int product,
                                 const char *match_id, const char *ts,
                                 const char *actor, const char *old_status,
                                 const char *new_status, const char *note,
                                 const char *event_type, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  const char *sql = product
    ? "INSERT INTO cve_product_match_events"
      "(match_id, ts, actor, old_status, new_status, note, event_type) "
      "VALUES(?, ?, ?, ?, ?, ?, ?);"
    : "INSERT INTO cve_match_events"
      "(match_id, ts, actor, old_status, new_status, note, event_type) "
      "VALUES(?, ?, ?, ?, ?, ?, ?);";
  int rc;

  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE match event");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, match_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, ts, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, actor != NULL ? actor : "", -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, old_status != NULL ? old_status : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, new_status != NULL ? new_status : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, note != NULL ? note : "", -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, event_type != NULL ? event_type : "", -1,
                    SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot write CVE match event");
    return -1;
  }
  return 0;
}

static int cve_event_insert(cmdb_db_t *db, const char *match_id,
                            const char *ts, const char *actor,
                            const char *old_status, const char *new_status,
                            const char *note, const char *event_type,
                            cmdb_error_t *err) {
  return cve_event_insert_impl(db, 0, match_id, ts, actor, old_status,
                               new_status, note, event_type, err);
}

static int cve_source_upsert(cmdb_db_t *db, cJSON *root, const char *now,
                             cmdb_error_t *err) {
  const char *source_id = cve_json_str(root, "source_id");
  const char *name = cve_json_str(root, "name");
  const char *kind = cve_json_str(root, "kind");
  const char *url = cve_json_str(root, "url");
  const char *status = cve_json_str(root, "status");
  const char *last_error = cve_json_str(root, "error");
  const char *synced_at = cve_json_str(root, "synced_at");
  const char *last_modified = cve_json_str(root, "last_modified");
  const char *checksum = cve_json_str(root, "checksum");
  double advisory_count = cve_json_num(root, "advisory_count", 0);
  double match_count = cve_json_num(root, "match_count", 0);
  double duration_ms = cve_json_num(root, "duration_ms", 0);
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (source_id[0] == '\0' || !cve_valid_text(source_id, 63) ||
      !cve_valid_text(name, 127) || !cve_valid_text(kind, 31) ||
      !cve_valid_text(url, 1023) || !cve_valid_text(status, 31) ||
      !cve_valid_text(last_error, 511) ||
      !cve_valid_text(synced_at, 31) ||
      !cve_valid_text(last_modified, 31) ||
      !cve_valid_text(checksum, 127)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE source metadata");
    return -1;
  }
  if (status[0] == '\0') {
    status = "error";
  }
  if (synced_at[0] == '\0') {
    synced_at = now;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO cve_sources"
        "(id, name, kind, url, status, last_error, last_sync_at, "
        " last_modified, checksum, advisory_count, match_count, "
        " duration_ms, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE source insert");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, source_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, kind, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, url, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, status, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, last_error, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, synced_at, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, last_modified, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, checksum, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot create CVE source");
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE cve_sources SET name = ?, kind = ?, url = ?, status = ?, "
        "last_error = ?, last_sync_at = ?, last_modified = ?, checksum = ?, "
        "advisory_count = ?, match_count = ?, duration_ms = ?, "
        "updated_at = ? WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE source update");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, kind, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, url, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, status, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, last_error, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, synced_at, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, last_modified, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, checksum, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 9, (sqlite3_int64)advisory_count);
  sqlite3_bind_int64(stmt, 10, (sqlite3_int64)match_count);
  sqlite3_bind_int64(stmt, 11, (sqlite3_int64)duration_ms);
  sqlite3_bind_text(stmt, 12, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 13, source_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot update CVE source");
    return -1;
  }
  return 0;
}

static int cve_advisory_upsert(cmdb_db_t *db, cJSON *root, const char *source_id,
                               const char *now, cmdb_error_t *err) {
  const char *cve_id = cve_json_str(root, "cve_id");
  const char *title = cve_json_str(root, "title");
  const char *description = cve_json_str(root, "description");
  const char *severity = cve_json_str(root, "severity");
  const char *cvss_vector = cve_json_str(root, "cvss_vector");
  const char *published = cve_json_str(root, "published");
  const char *modified = cve_json_str(root, "modified");
  const char *line_source = cve_json_str(root, "source_id");
  double cvss_score = cve_json_num(root, "cvss_score", 0);
  int kev = cve_json_bool(root, "kev", 0);
  double epss = cve_json_num(root, "epss", 0);
  cJSON *refs = cJSON_GetObjectItemCaseSensitive(root, "references");
  char *refs_json = NULL;
  const char *stored_refs = "[]";
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (line_source[0] != '\0') {
    source_id = line_source;
  }
  if (cve_id[0] == '\0' || !cve_valid_text(cve_id, 63) ||
      !cve_valid_text(title, 511) ||
      !cve_valid_text(description, CVE_IMPORT_FIELD_MAX) ||
      !cve_valid_text(severity, 15) ||
      !cve_valid_text(cvss_vector, 255) ||
      !cve_valid_text(published, 31) ||
      !cve_valid_text(modified, 31) ||
      !cve_valid_text(source_id, 63)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE advisory record");
    return -1;
  }
  if (severity[0] == '\0') {
    severity = "unknown";
  }
  if (refs != NULL && cJSON_IsArray(refs)) {
    refs_json = cJSON_PrintUnformatted(refs);
    if (refs_json == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot encode CVE references");
      return -1;
    }
    if (strlen(refs_json) > CVE_IMPORT_FIELD_MAX ||
        !cmdb_utf8_valid(refs_json, strlen(refs_json))) {
      free(refs_json);
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "CVE references are too long or invalid");
      return -1;
    }
    stored_refs = refs_json;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT OR IGNORE INTO cve_advisories"
        "(cve_id, title, description, severity, cvss_score, cvss_vector, "
        " published, modified, kev, epss, references_json, source_id, "
        " updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    free(refs_json);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE advisory insert");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, title, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, severity, -1, SQLITE_TRANSIENT);
  sqlite3_bind_double(stmt, 5, cvss_score);
  sqlite3_bind_text(stmt, 6, cvss_vector, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, published, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, modified, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(stmt, 9, kev);
  sqlite3_bind_double(stmt, 10, epss);
  sqlite3_bind_text(stmt, 11, stored_refs, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 12, source_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 13, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    free(refs_json);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot insert CVE advisory");
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE cve_advisories SET "
        "  title = CASE WHEN title <> '' AND title <> cve_id AND "
        "    enrichment_json LIKE '%\"cve-list\"%' "
        "    THEN title ELSE ? END, "
        "  description = CASE WHEN length(?) > length(description) "
        "    THEN ? ELSE description END, "
        "  severity = ?, cvss_score = ?, cvss_vector = ?, published = ?, "
        "  modified = ?, kev = ?, epss = ?, source_id = ?, updated_at = ? "
        "WHERE cve_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    free(refs_json);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE advisory update");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, title, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, severity, -1, SQLITE_TRANSIENT);
  sqlite3_bind_double(stmt, 5, cvss_score);
  sqlite3_bind_text(stmt, 6, cvss_vector, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, published, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, modified, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(stmt, 9, kev);
  sqlite3_bind_double(stmt, 10, epss);
  sqlite3_bind_text(stmt, 11, source_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 12, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 13, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(refs_json);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot update CVE advisory");
    return -1;
  }
  if (cve_merge_advisory_references(db, cve_id, refs, err) != 0) {
    free(refs_json);
    return -1;
  }
  free(refs_json);
  return 0;
}

static int cve_row_exists(cmdb_db_t *db, const char *sql, const char *id,
                          cmdb_error_t *err);

static char *cve_sql_dup_text(sqlite3_stmt *stmt, int column,
                              const char *fallback) {
  const char *text = (const char *)sqlite3_column_text(stmt, column);
  if (text == NULL) {
    text = fallback;
  }
  return cmdb_strdup(text);
}

static int cve_merge_string_array(const char *existing_json,
                                  cJSON *incoming, size_t max_items,
                                  size_t max_bytes, char **out,
                                  cmdb_error_t *err) {
  cJSON *array = NULL;
  cJSON *item;
  char *json;

  if (existing_json != NULL && existing_json[0] != '\0') {
    array = cJSON_Parse(existing_json);
  }
  if (array == NULL || !cJSON_IsArray(array)) {
    cJSON_Delete(array);
    array = cJSON_CreateArray();
  }
  if (array == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE enrichment array");
    return -1;
  }
  if (incoming != NULL && cJSON_IsArray(incoming)) {
    cJSON_ArrayForEach(item, incoming) {
      int duplicate = 0;
      cJSON *existing;
      cJSON *copy;
      if (!cJSON_IsString(item) || item->valuestring == NULL ||
          item->valuestring[0] == '\0') {
        continue;
      }
      cJSON_ArrayForEach(existing, array) {
        if (cJSON_IsString(existing) && existing->valuestring != NULL &&
            strcmp(existing->valuestring, item->valuestring) == 0) {
          duplicate = 1;
          break;
        }
      }
      if (duplicate) {
        continue;
      }
      copy = cJSON_CreateString(item->valuestring);
      if (copy != NULL && !cJSON_AddItemToArray(array, copy)) {
        cJSON_Delete(copy);
      }
    }
  }
  while (cJSON_GetArraySize(array) > (int)max_items) {
    cJSON_DeleteItemFromArray(array, cJSON_GetArraySize(array) - 1);
  }
  json = cJSON_PrintUnformatted(array);
  while (json != NULL && strlen(json) > max_bytes &&
         cJSON_GetArraySize(array) > 0) {
    cJSON_DeleteItemFromArray(array, cJSON_GetArraySize(array) - 1);
    free(json);
    json = cJSON_PrintUnformatted(array);
  }
  cJSON_Delete(array);
  if (json == NULL || strlen(json) > max_bytes ||
      !cmdb_utf8_valid(json, strlen(json))) {
    free(json);
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "CVE enrichment array is too long or invalid");
    return -1;
  }
  *out = json;
  return 0;
}

static int cve_merge_object_json(const char *existing_json, cJSON *incoming,
                                 const char *source_id, size_t max_bytes,
                                 char **out, cmdb_error_t *err) {
  cJSON *object = NULL;
  cJSON *child;
  char *json;

  if (existing_json != NULL && existing_json[0] != '\0') {
    object = cJSON_Parse(existing_json);
  }
  if (object == NULL || !cJSON_IsObject(object)) {
    cJSON_Delete(object);
    object = cJSON_CreateObject();
  }
  if (object == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE enrichment object");
    return -1;
  }
  if (incoming != NULL && cJSON_IsObject(incoming)) {
    cJSON_ArrayForEach(child, incoming) {
      cJSON *copy;
      if (child->string == NULL) {
        continue;
      }
      copy = cJSON_Duplicate(child, 1);
      if (copy == NULL) {
        continue;
      }
      if (cJSON_GetObjectItemCaseSensitive(object, child->string) != NULL) {
        if (!cJSON_ReplaceItemInObjectCaseSensitive(object, child->string,
                                                    copy)) {
          cJSON_Delete(copy);
        }
      } else if (!cJSON_AddItemToObject(object, child->string, copy)) {
        cJSON_Delete(copy);
      }
    }
  }
  if (source_id != NULL && source_id[0] != '\0') {
    cJSON *sources = cJSON_GetObjectItemCaseSensitive(object, "sources");
    if (sources == NULL || !cJSON_IsArray(sources)) {
      cJSON_DeleteItemFromObjectCaseSensitive(object, "sources");
      sources = cJSON_CreateArray();
      if (sources != NULL && !cJSON_AddItemToObject(object, "sources", sources)) {
        cJSON_Delete(sources);
        sources = NULL;
      }
    }
    if (sources != NULL && cJSON_IsArray(sources)) {
      int found = 0;
      cJSON *entry;
      cJSON_ArrayForEach(entry, sources) {
        if (cJSON_IsString(entry) && entry->valuestring != NULL &&
            strcmp(entry->valuestring, source_id) == 0) {
          found = 1;
          break;
        }
      }
      if (!found && cJSON_GetArraySize(sources) < 32) {
        cJSON *copy = cJSON_CreateString(source_id);
        if (copy != NULL && !cJSON_AddItemToArray(sources, copy)) {
          cJSON_Delete(copy);
        }
      }
    }
  }
  json = cJSON_PrintUnformatted(object);
  cJSON_Delete(object);
  if (json == NULL || strlen(json) > max_bytes ||
      !cmdb_utf8_valid(json, strlen(json))) {
    free(json);
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "CVE enrichment object is too long or invalid");
    return -1;
  }
  *out = json;
  return 0;
}

static int cve_merge_references(const char *existing_json, cJSON *incoming,
                                char **out, cmdb_error_t *err) {
  cJSON *array = NULL;
  cJSON *item;
  char *json;

  if (existing_json != NULL && existing_json[0] != '\0') {
    array = cJSON_Parse(existing_json);
  }
  if (array == NULL || !cJSON_IsArray(array)) {
    cJSON_Delete(array);
    array = cJSON_CreateArray();
  }
  if (array == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE reference array");
    return -1;
  }
  if (incoming != NULL && cJSON_IsArray(incoming)) {
    cJSON_ArrayForEach(item, incoming) {
      cJSON *url_item;
      cJSON *existing;
      int duplicate = 0;
      cJSON *copy;
      const char *url;
      if (!cJSON_IsObject(item)) {
        continue;
      }
      url_item = cJSON_GetObjectItemCaseSensitive(item, "url");
      if (url_item == NULL || !cJSON_IsString(url_item) ||
          url_item->valuestring == NULL || url_item->valuestring[0] == '\0' ||
          strlen(url_item->valuestring) > 1024) {
        continue;
      }
      url = url_item->valuestring;
      cJSON_ArrayForEach(existing, array) {
        cJSON *existing_url = cJSON_GetObjectItemCaseSensitive(existing, "url");
        if (existing_url != NULL && cJSON_IsString(existing_url) &&
            existing_url->valuestring != NULL &&
            strcmp(existing_url->valuestring, url) == 0) {
          duplicate = 1;
          break;
        }
      }
      if (duplicate || cJSON_GetArraySize(array) >= 50) {
        continue;
      }
      copy = cJSON_Duplicate(item, 1);
      if (copy != NULL && !cJSON_AddItemToArray(array, copy)) {
        cJSON_Delete(copy);
      }
    }
  }
  json = cJSON_PrintUnformatted(array);
  cJSON_Delete(array);
  if (json == NULL || strlen(json) > CVE_IMPORT_FIELD_MAX ||
      !cmdb_utf8_valid(json, strlen(json))) {
    free(json);
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "CVE reference list is too long or invalid");
    return -1;
  }
  *out = json;
  return 0;
}

static int cve_merge_advisory_references(cmdb_db_t *db, const char *cve_id,
                                          cJSON *incoming, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char *existing = NULL;
  char *merged = NULL;
  int rc;

  if (incoming == NULL || !cJSON_IsArray(incoming)) {
    return 0;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT references_json FROM cve_advisories WHERE cve_id = ?;", -1,
        &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE reference merge lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    existing = cve_sql_dup_text(stmt, 0, "[]");
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_ROW || existing == NULL) {
    free(existing);
    if (rc == SQLITE_DONE) {
      return 0;
    }
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE references for merge");
    return -1;
  }
  if (cve_merge_references(existing, incoming, &merged, err) != 0) {
    free(existing);
    return -1;
  }
  free(existing);
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE cve_advisories SET references_json = ? WHERE cve_id = ?;", -1,
        &stmt, NULL) != SQLITE_OK) {
    free(merged);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE reference merge update");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, merged, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  free(merged);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot update merged CVE references");
    return -1;
  }
  return 0;
}

static int cve_enrichment_cache_upsert(cmdb_db_t *db, const char *cve_id,
                                       const char *source_id,
                                       const char *status, const char *now,
                                       cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO cve_enrichment(cve_id, source_id, status, fetched_at) "
        "VALUES(?, ?, ?, ?) "
        "ON CONFLICT(cve_id, source_id) DO UPDATE SET "
        "  status = excluded.status, fetched_at = excluded.fetched_at;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE enrichment cache update");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, source_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, status, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot update CVE enrichment cache");
    return -1;
  }
  return 0;
}

static int cve_enrichment_upsert(cmdb_db_t *db, cJSON *root,
                                 const char *source_id, const char *now,
                                 cmdb_error_t *err) {
  const char *cve_id = cve_json_str(root, "cve_id");
  const char *status = cve_json_str(root, "status");
  const char *in_title = cve_json_str(root, "title");
  const char *in_description = cve_json_str(root, "description");
  const char *in_severity = cve_json_str(root, "severity");
  const char *in_vector = cve_json_str(root, "cvss_vector");
  const char *in_published = cve_json_str(root, "published");
  const char *in_modified = cve_json_str(root, "modified");
  const char *in_euvd_id = cve_json_str(root, "euvd_id");
  double in_score = cve_json_num(root, "cvss_score", 0);
  cJSON *in_refs = cJSON_GetObjectItemCaseSensitive(root, "references");
  cJSON *in_cwe = cJSON_GetObjectItemCaseSensitive(root, "cwe");
  cJSON *in_ssvc = cJSON_GetObjectItemCaseSensitive(root, "ssvc");
  cJSON *in_aliases = cJSON_GetObjectItemCaseSensitive(root, "aliases");
  cJSON *in_enrichment = cJSON_GetObjectItemCaseSensitive(root, "enrichment");
  sqlite3_stmt *stmt = NULL;
  int exists;
  int rc;
  char *e_title = NULL;
  char *e_description = NULL;
  char *e_severity = NULL;
  double e_score = 0;
  char *e_vector = NULL;
  char *e_published = NULL;
  char *e_modified = NULL;
  char *e_refs = NULL;
  char *e_cwe = NULL;
  char *e_ssvc = NULL;
  char *e_aliases = NULL;
  char *e_euvd = NULL;
  char *e_enrichment = NULL;
  char *m_title = NULL;
  char *m_description = NULL;
  char *m_severity = NULL;
  double m_score = 0;
  char *m_vector = NULL;
  char *m_published = NULL;
  char *m_modified = NULL;
  char *m_refs = NULL;
  char *m_cwe = NULL;
  char *m_ssvc = NULL;
  char *m_aliases = NULL;
  char *m_euvd = NULL;
  char *m_enrichment = NULL;
  const char *chosen_title;
  const char *chosen_description;
  const char *chosen_severity;
  const char *chosen_vector;
  const char *chosen_published;
  const char *chosen_modified;
  const char *chosen_euvd;

  if (cve_id[0] == '\0' || !cve_valid_text(cve_id, 63)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE enrichment record");
    return -1;
  }
  if (status[0] == '\0') {
    status = "ok";
  }
  if (strcmp(status, "ok") != 0 && strcmp(status, "not_found") != 0) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE enrichment status");
    return -1;
  }
  if (!cve_valid_text(in_title, 511) ||
      !cve_valid_text(in_description, CVE_IMPORT_FIELD_MAX) ||
      !cve_valid_text(in_severity, 15) ||
      !cve_valid_text(in_vector, 255) ||
      !cve_valid_text(in_published, 31) ||
      !cve_valid_text(in_modified, 31) ||
      !cve_valid_text(in_euvd_id, 63)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE enrichment field");
    return -1;
  }
  exists = cve_row_exists(db,
                          "SELECT 1 FROM cve_advisories WHERE cve_id = ?;",
                          cve_id, err);
  if (exists <= 0) {
    return exists == 0 ? 0 : -1;
  }
  if (strcmp(status, "not_found") == 0) {
    return cve_enrichment_cache_upsert(db, cve_id, source_id, status, now,
                                       err);
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT title, description, severity, cvss_score, cvss_vector, "
        "       published, modified, references_json, cwe_json, ssvc_json, "
        "       aliases_json, euvd_id, enrichment_json "
        "FROM cve_advisories WHERE cve_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE enrichment lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE advisory for enrichment");
    return -1;
  }
  e_title = cve_sql_dup_text(stmt, 0, "");
  e_description = cve_sql_dup_text(stmt, 1, "");
  e_severity = cve_sql_dup_text(stmt, 2, "unknown");
  e_score = sqlite3_column_double(stmt, 3);
  e_vector = cve_sql_dup_text(stmt, 4, "");
  e_published = cve_sql_dup_text(stmt, 5, "");
  e_modified = cve_sql_dup_text(stmt, 6, "");
  e_refs = cve_sql_dup_text(stmt, 7, "[]");
  e_cwe = cve_sql_dup_text(stmt, 8, "[]");
  e_ssvc = cve_sql_dup_text(stmt, 9, "{}");
  e_aliases = cve_sql_dup_text(stmt, 10, "[]");
  e_euvd = cve_sql_dup_text(stmt, 11, "");
  e_enrichment = cve_sql_dup_text(stmt, 12, "{}");
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (e_title == NULL || e_description == NULL || e_severity == NULL ||
      e_vector == NULL || e_published == NULL || e_modified == NULL ||
      e_refs == NULL || e_cwe == NULL || e_ssvc == NULL ||
      e_aliases == NULL || e_euvd == NULL || e_enrichment == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE enrichment merge");
    goto fail;
  }

  if (in_title[0] != '\0' &&
      (strcmp(source_id, "cve-list") == 0 || e_title[0] == '\0' ||
       strcmp(e_title, cve_id) == 0 ||
       (strcmp(source_id, "osv-dev") == 0 && strlen(e_title) >= 80 &&
        strlen(in_title) < strlen(e_title) && strlen(in_title) >= 8))) {
    chosen_title = in_title;
  } else {
    chosen_title = e_title;
  }
  chosen_description = in_description[0] != '\0' &&
                           strlen(in_description) > strlen(e_description)
                         ? in_description
                         : e_description;
  chosen_severity = (e_severity[0] == '\0' ||
                     strcmp(e_severity, "unknown") == 0) &&
                        in_severity[0] != '\0'
                      ? in_severity
                      : e_severity;
  m_score = e_score == 0 && in_score > 0 ? in_score : e_score;
  chosen_vector = e_vector[0] == '\0' && in_vector[0] != '\0'
                    ? in_vector
                    : e_vector;
  chosen_published = e_published[0] == '\0' && in_published[0] != '\0'
                       ? in_published
                       : e_published;
  chosen_modified = in_modified[0] != '\0' &&
                        (e_modified[0] == '\0' ||
                         strcmp(in_modified, e_modified) > 0)
                      ? in_modified
                      : e_modified;
  chosen_euvd = in_euvd_id[0] != '\0' ? in_euvd_id : e_euvd;

  m_title = cmdb_strdup(chosen_title != NULL ? chosen_title : "");
  m_description = cmdb_strdup(chosen_description != NULL ? chosen_description
                                                         : "");
  m_severity = cmdb_strdup(chosen_severity != NULL ? chosen_severity
                                                   : "unknown");
  m_vector = cmdb_strdup(chosen_vector != NULL ? chosen_vector : "");
  m_published = cmdb_strdup(chosen_published != NULL ? chosen_published : "");
  m_modified = cmdb_strdup(chosen_modified != NULL ? chosen_modified : "");
  m_euvd = cmdb_strdup(chosen_euvd != NULL ? chosen_euvd : "");
  if (m_title == NULL || m_description == NULL || m_severity == NULL ||
      m_vector == NULL || m_published == NULL || m_modified == NULL ||
      m_euvd == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate enriched CVE fields");
    goto fail;
  }
  if (cve_merge_references(e_refs, in_refs, &m_refs, err) != 0 ||
      cve_merge_string_array(e_cwe, in_cwe, 50, 4096, &m_cwe, err) != 0 ||
      cve_merge_string_array(e_aliases, in_aliases, 50, 8192, &m_aliases,
                             err) != 0 ||
      cve_merge_object_json(e_ssvc, in_ssvc, NULL, 4096, &m_ssvc, err) != 0 ||
      cve_merge_object_json(e_enrichment, in_enrichment, source_id, 16384,
                            &m_enrichment, err) != 0) {
    goto fail;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE cve_advisories SET title = ?, description = ?, "
        "  severity = ?, cvss_score = ?, cvss_vector = ?, published = ?, "
        "  modified = ?, references_json = ?, cwe_json = ?, ssvc_json = ?, "
        "  aliases_json = ?, euvd_id = ?, enrichment_json = ?, "
        "  updated_at = ? "
        "WHERE cve_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE enrichment update");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, m_title, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, m_description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, m_severity, -1, SQLITE_TRANSIENT);
  sqlite3_bind_double(stmt, 4, m_score);
  sqlite3_bind_text(stmt, 5, m_vector, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, m_published, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, m_modified, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, m_refs, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, m_cwe, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, m_ssvc, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 11, m_aliases, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 12, m_euvd, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 13, m_enrichment, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 14, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 15, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot update CVE advisory enrichment");
    goto fail;
  }
  if (cve_enrichment_cache_upsert(db, cve_id, source_id, "ok", now, err) != 0) {
    goto fail;
  }
  free(e_title);
  free(e_description);
  free(e_severity);
  free(e_vector);
  free(e_published);
  free(e_modified);
  free(e_refs);
  free(e_cwe);
  free(e_ssvc);
  free(e_aliases);
  free(e_euvd);
  free(e_enrichment);
  free(m_title);
  free(m_description);
  free(m_severity);
  free(m_vector);
  free(m_published);
  free(m_modified);
  free(m_refs);
  free(m_cwe);
  free(m_ssvc);
  free(m_aliases);
  free(m_euvd);
  free(m_enrichment);
  return 0;

fail:
  sqlite3_finalize(stmt);
  free(e_title);
  free(e_description);
  free(e_severity);
  free(e_vector);
  free(e_published);
  free(e_modified);
  free(e_refs);
  free(e_cwe);
  free(e_ssvc);
  free(e_aliases);
  free(e_euvd);
  free(e_enrichment);
  free(m_title);
  free(m_description);
  free(m_severity);
  free(m_vector);
  free(m_published);
  free(m_modified);
  free(m_refs);
  free(m_cwe);
  free(m_ssvc);
  free(m_aliases);
  free(m_euvd);
  free(m_enrichment);
  return -1;
}

static int cve_row_exists(cmdb_db_t *db, const char *sql, const char *id,
                          cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot validate CVE references");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc == SQLITE_ROW) {
    return 1;
  }
  if (rc == SQLITE_DONE) {
    return 0;
  }
  cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot validate CVE references");
  return -1;
}

typedef struct {
  char status[32];
  char note[CMDB_CVE_NOTE_LEN];
  char owner[CMDB_CVE_OWNER_LEN];
  char justification[CMDB_CVE_TRIAGE_TEXT_LEN];
  char mitigation[CMDB_CVE_TRIAGE_TEXT_LEN];
  char expires_at[CMDB_CVE_DATE_LEN];
} cve_disposition_row_t;

static int cve_disposition_lookup(cmdb_db_t *db, const char *cve_id,
                                  cve_disposition_row_t *out,
                                  cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  memset(out, 0, sizeof(*out));
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT status, note, owner, justification, mitigation, expires_at "
        "FROM cve_dispositions WHERE cve_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE disposition lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    (void)cmdb_str_copy(out->status, sizeof(out->status),
                        (const char *)sqlite3_column_text(stmt, 0));
    (void)cmdb_str_copy(out->note, sizeof(out->note),
                        (const char *)sqlite3_column_text(stmt, 1));
    (void)cmdb_str_copy(out->owner, sizeof(out->owner),
                        (const char *)sqlite3_column_text(stmt, 2));
    (void)cmdb_str_copy(out->justification, sizeof(out->justification),
                        (const char *)sqlite3_column_text(stmt, 3));
    (void)cmdb_str_copy(out->mitigation, sizeof(out->mitigation),
                        (const char *)sqlite3_column_text(stmt, 4));
    (void)cmdb_str_copy(out->expires_at, sizeof(out->expires_at),
                        (const char *)sqlite3_column_text(stmt, 5));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE disposition");
    return -1;
  }
  return 0;
}

static int cve_disposition_clear(cmdb_db_t *db, const char *cve_id,
                                 cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "DELETE FROM cve_dispositions WHERE cve_id = ?;", -1,
                         &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE disposition delete");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot clear CVE disposition");
    return -1;
  }
  return 0;
}

static int cve_match_upsert(cmdb_db_t *db, cJSON *root, const char *source_id,
                            const char *now, char out_id[37],
                            cmdb_error_t *err) {
  const char *cve_id = cve_json_str(root, "cve_id");
  const char *agent_id = cve_json_str(root, "agent_id");
  const char *app_key = cve_json_str(root, "app_key");
  const char *package_name = cve_json_str(root, "package_name");
  const char *package_version = cve_json_str(root, "package_version");
  const char *package_source = cve_json_str(root, "package_source");
  const char *source_package = cve_json_str(root, "source_package");
  const char *fixed_version = cve_json_str(root, "fixed_version");
  const char *confidence = cve_json_str(root, "confidence");
  const char *evidence = cve_json_str(root, "evidence");
  const char *feed_vendor_status = cve_json_str(root, "vendor_status");
  const char *feed_vendor_source = cve_json_str(root, "vendor_status_source");
  const char *feed_vendor_note = cve_json_str(root, "vendor_status_note");
  cve_disposition_row_t disposition;
  sqlite3_stmt *stmt = NULL;
  int exists;
  int rc;

  out_id[0] = '\0';
  if (cve_id[0] == '\0' || agent_id[0] == '\0' || app_key[0] == '\0' ||
      !cmdb_uuid_valid(agent_id)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE match record");
    return -1;
  }
  if (!cve_valid_text(cve_id, 63) || !cve_valid_text(app_key, 255) ||
      !cve_valid_text(package_name, 255) ||
      !cve_valid_text(package_version, 255) ||
      !cve_valid_text(package_source, 31) ||
      !cve_valid_text(source_package, 255) ||
      !cve_valid_text(fixed_version, 255) ||
      !cve_valid_text(confidence, 15) ||
      !cve_valid_text(evidence, 1023) ||
      !cve_valid_text(feed_vendor_status, 31) ||
      !cve_valid_text(feed_vendor_source, 63) ||
      !cve_valid_text(feed_vendor_note, 1023)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE match fields");
    return -1;
  }
  if (feed_vendor_status[0] == '\0') {
    feed_vendor_status = fixed_version[0] != '\0' ? "fixed" : "unknown";
  }
  if (feed_vendor_source[0] == '\0') {
    feed_vendor_source = source_id;
  }
  if (!cve_valid_vendor_status(feed_vendor_status)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE match vendor status");
    return -1;
  }
  exists = cve_row_exists(db,
                          "SELECT 1 FROM cve_advisories WHERE cve_id = ?;",
                          cve_id, err);
  if (exists <= 0) {
    if (exists == 0) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "CVE match references an unknown advisory");
    }
    return -1;
  }
  exists = cve_row_exists(db, "SELECT 1 FROM agents WHERE id = ?;",
                          agent_id, err);
  if (exists < 0) {
    return -1;
  }
  if (exists == 0) {
    /* The host may have been deleted after inventory was collected. */
    return 0;
  }
  if (cve_disposition_lookup(db, cve_id, &disposition, err) != 0) {
    return -1;
  }
  if (fixed_version[0] != '\0' && disposition.status[0] != '\0' &&
      cve_status_reopens_on_fix(disposition.status)) {
    if (cve_disposition_clear(db, cve_id, err) != 0) {
      return -1;
    }
    memset(&disposition, 0, sizeof(disposition));
  }
  if (confidence[0] == '\0') {
    confidence = "high";
  }

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, active, status, fixed_version, vendor_status, "
        "       vendor_status_source, vendor_status_note "
        "FROM cve_matches "
        "WHERE cve_id = ? AND source_id = ? AND agent_id = ? AND app_key = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE match lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, source_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, agent_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, app_key, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    char match_id[37];
    char status_copy[32];
    char old_fixed[CMDB_CVE_VERSION_LEN];
    char old_vendor_status[CMDB_CVE_VENDOR_STATUS_LEN] = "";
    char old_vendor_source[CMDB_CVE_VENDOR_SOURCE_LEN] = "";
    char old_vendor_note[CMDB_CVE_NOTE_LEN] = "";
    int old_active = sqlite3_column_int(stmt, 1);
    int preserve_vendor;
    const char *vendor_status;
    const char *vendor_source;
    const char *vendor_note;
    size_t source_len;

    cmdb_str_copy(match_id, sizeof(match_id),
                  (const char *)sqlite3_column_text(stmt, 0));
    cmdb_str_copy(status_copy, sizeof(status_copy),
                  (const char *)sqlite3_column_text(stmt, 2));
    cmdb_str_copy(old_fixed, sizeof(old_fixed),
                  (const char *)sqlite3_column_text(stmt, 3));
    (void)cmdb_str_copy(old_vendor_status, sizeof(old_vendor_status),
                        (const char *)sqlite3_column_text(stmt, 4));
    (void)cmdb_str_copy(old_vendor_source, sizeof(old_vendor_source),
                        (const char *)sqlite3_column_text(stmt, 5));
    (void)cmdb_str_copy(old_vendor_note, sizeof(old_vendor_note),
                        (const char *)sqlite3_column_text(stmt, 6));
    cmdb_str_copy(out_id, 37, match_id);
    sqlite3_finalize(stmt);
    stmt = NULL;
    source_len = strlen(old_vendor_source);
    preserve_vendor =
      strcmp(old_vendor_source, "ubuntu-cve") == 0 ||
      (source_len >= 4 && strncmp(old_vendor_source, "vex:", 4) == 0);
    vendor_status = preserve_vendor ? old_vendor_status : feed_vendor_status;
    vendor_source = preserve_vendor ? old_vendor_source : feed_vendor_source;
    vendor_note = preserve_vendor ? old_vendor_note : feed_vendor_note;
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "UPDATE cve_matches SET package_name = ?, package_version = ?, "
          "package_source = ?, source_package = ?, fixed_version = ?, "
          "confidence = ?, evidence = ?, vendor_status = ?, "
          "vendor_status_source = ?, vendor_status_note = ?, active = 1, "
          "last_seen_at = ?, updated_at = ? WHERE id = ?;",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE match update");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, package_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, package_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, package_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, source_package, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, fixed_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, confidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, evidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, vendor_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, vendor_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, vendor_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, match_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot update CVE match");
      return -1;
    }
    if (old_active == 1 && old_fixed[0] == '\0' &&
        fixed_version[0] != '\0' && cve_status_reopens_on_fix(status_copy)) {
      char event_note[CMDB_CVE_NOTE_LEN];
      (void)snprintf(event_note, sizeof(event_note),
                     "Fixed version published: %.900s", fixed_version);
      if (sqlite3_prepare_v2(
            cmdb_db_sqlite(db),
            "UPDATE cve_matches SET status = 'open', note = ?, owner = '', "
            "justification = '', mitigation = '', expires_at = '', "
            "updated_at = ? WHERE id = ?;",
            -1, &stmt, NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot prepare CVE match fix reopen");
        return -1;
      }
      sqlite3_bind_text(stmt, 1, event_note, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, now, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 3, match_id, -1, SQLITE_TRANSIENT);
      rc = sqlite3_step(stmt);
      sqlite3_finalize(stmt);
      stmt = NULL;
      if (rc != SQLITE_DONE) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot reopen CVE match for fixed version");
        return -1;
      }
      if (cve_event_insert(db, match_id, now, "system:cve-sync",
                           status_copy, "open", event_note, "reopened",
                           err) != 0) {
        return -1;
      }
      if (cve_disposition_clear(db, cve_id, err) != 0) {
        return -1;
      }
    } else if (old_active == 0) {
      if (strcmp(status_copy, "resolved") == 0) {
        const char *reopen_status =
          disposition.status[0] != '\0' ? disposition.status : "open";
        const char *reopen_note =
          disposition.status[0] != '\0' ? disposition.note : "";
        if (disposition.status[0] != '\0') {
          if (sqlite3_prepare_v2(
                cmdb_db_sqlite(db),
                "UPDATE cve_matches SET status = ?, note = ?, owner = ?, "
                "justification = ?, mitigation = ?, expires_at = ?, "
                "updated_at = ? WHERE id = ?;",
                -1, &stmt, NULL) != SQLITE_OK) {
            cmdb_error_set(err, CMDB_ERR_DATABASE,
                           "Cannot prepare CVE match reopen");
            return -1;
          }
          sqlite3_bind_text(stmt, 1, reopen_status, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 2, reopen_note, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 3, disposition.owner, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 4, disposition.justification, -1,
                            SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 5, disposition.mitigation, -1,
                            SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 6, disposition.expires_at, -1,
                            SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 7, now, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 8, match_id, -1, SQLITE_TRANSIENT);
        } else {
          if (sqlite3_prepare_v2(
                cmdb_db_sqlite(db),
                "UPDATE cve_matches SET status = 'open', note = '', "
                "owner = '', justification = '', mitigation = '', "
                "expires_at = '', updated_at = ? WHERE id = ?;",
                -1, &stmt, NULL) != SQLITE_OK) {
            cmdb_error_set(err, CMDB_ERR_DATABASE,
                           "Cannot prepare CVE match reopen");
            return -1;
          }
          sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 2, match_id, -1, SQLITE_TRANSIENT);
        }
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) {
          cmdb_error_set(err, CMDB_ERR_DATABASE,
                         "Cannot reopen CVE match");
          return -1;
        }
        if (cve_event_insert(db, match_id, now, "system:cve-sync",
                             "resolved", reopen_status, reopen_note,
                             "reopened", err) != 0) {
          return -1;
        }
      } else {
        if (cve_event_insert(db, match_id, now, "system:cve-sync",
                             status_copy, status_copy, "", "reappeared",
                             err) != 0) {
          return -1;
        }
      }
    }
    return 0;
  }
  if (rc != SQLITE_DONE) {
    sqlite3_finalize(stmt);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot lookup CVE match");
    return -1;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  {
    char id[37];
    const char *insert_status =
      disposition.status[0] != '\0' ? disposition.status : "open";
    const char *insert_note =
      disposition.status[0] != '\0' ? disposition.note : "";
    if (cmdb_random_uuid(id) != 0) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate CVE match ID");
      return -1;
    }
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "INSERT INTO cve_matches"
          "(id, cve_id, source_id, agent_id, app_key, package_name, "
          " package_version, package_source, source_package, fixed_version, "
          " confidence, evidence, status, active, note, owner, justification, "
          " mitigation, expires_at, vendor_status, vendor_status_source, "
          " vendor_status_note, first_seen_at, last_seen_at, updated_at) "
          "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, "
          "       ?, ?, ?, ?, ?);",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE match insert");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, cve_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, source_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, agent_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, app_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, package_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, package_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, package_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, source_package, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, fixed_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, confidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, evidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, insert_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 14, insert_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 15, disposition.owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, disposition.justification, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 17, disposition.mitigation, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 18, disposition.expires_at, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 19, feed_vendor_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 20, feed_vendor_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 21, feed_vendor_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 22, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 23, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 24, now, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot insert CVE match");
      return -1;
    }
    if (cve_event_insert(db, id, now, "system:cve-sync", "",
                         insert_status, insert_note, "imported", err) != 0) {
      return -1;
    }
    cmdb_str_copy(out_id, 37, id);
  }
  return 0;
}

static int cve_product_match_upsert(cmdb_db_t *db, cJSON *root,
                                    const char *source_id, const char *now,
                                    char out_id[37], cmdb_error_t *err) {
  const char *cve_id = cve_json_str(root, "cve_id");
  const char *ci_id = cve_json_str(root, "ci_id");
  const char *product_key = cve_json_str(root, "product_key");
  const char *product_vendor = cve_json_str(root, "product_vendor");
  const char *product_name = cve_json_str(root, "product_name");
  const char *product_version = cve_json_str(root, "product_version");
  const char *cpe_criteria = cve_json_str(root, "cpe_criteria");
  const char *fixed_version = cve_json_str(root, "fixed_version");
  const char *confidence = cve_json_str(root, "confidence");
  const char *evidence = cve_json_str(root, "evidence");
  const char *feed_vendor_status = cve_json_str(root, "vendor_status");
  const char *feed_vendor_source = cve_json_str(root, "vendor_status_source");
  const char *feed_vendor_note = cve_json_str(root, "vendor_status_note");
  cve_disposition_row_t disposition;
  sqlite3_stmt *stmt = NULL;
  int exists;
  int rc;

  out_id[0] = '\0';
  if (cve_id[0] == '\0' || ci_id[0] == '\0' || product_key[0] == '\0' ||
      !cmdb_uuid_valid(ci_id)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE product match record");
    return -1;
  }
  if (!cve_valid_text(cve_id, 63) || !cve_valid_text(product_key, 255) ||
      !cve_valid_text(product_vendor, 255) ||
      !cve_valid_text(product_name, 255) ||
      !cve_valid_text(product_version, 255) ||
      !cve_valid_text(cpe_criteria, 511) ||
      !cve_valid_text(fixed_version, 255) ||
      !cve_valid_text(confidence, 15) ||
      !cve_valid_text(evidence, 1023) ||
      !cve_valid_text(feed_vendor_status, 31) ||
      !cve_valid_text(feed_vendor_source, 63) ||
      !cve_valid_text(feed_vendor_note, 1023)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE product match fields");
    return -1;
  }
  if (feed_vendor_status[0] == '\0') {
    feed_vendor_status = fixed_version[0] != '\0' ? "fixed" : "unknown";
  }
  if (feed_vendor_source[0] == '\0') {
    feed_vendor_source = source_id;
  }
  if (!cve_valid_vendor_status(feed_vendor_status)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE product match vendor status");
    return -1;
  }
  exists = cve_row_exists(db,
                          "SELECT 1 FROM cve_advisories WHERE cve_id = ?;",
                          cve_id, err);
  if (exists <= 0) {
    if (exists == 0) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "CVE product match references an unknown advisory");
    }
    return -1;
  }
  exists = cve_row_exists(db, "SELECT 1 FROM cis WHERE id = ?;", ci_id, err);
  if (exists < 0) {
    return -1;
  }
  if (exists == 0) {
    return 0;
  }
  if (cve_disposition_lookup(db, cve_id, &disposition, err) != 0) {
    return -1;
  }
  if (fixed_version[0] != '\0' && disposition.status[0] != '\0' &&
      cve_status_reopens_on_fix(disposition.status)) {
    if (cve_disposition_clear(db, cve_id, err) != 0) {
      return -1;
    }
    memset(&disposition, 0, sizeof(disposition));
  }
  if (confidence[0] == '\0') {
    confidence = "medium";
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, active, status, fixed_version, vendor_status, "
        "       vendor_status_source, vendor_status_note "
        "FROM cve_product_matches "
        "WHERE cve_id = ? AND source_id = ? AND ci_id = ? AND product_key = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE product match lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, source_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, product_key, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    char match_id[37];
    char status_copy[32];
    char old_fixed[CMDB_CVE_VERSION_LEN];
    char old_vendor_status[CMDB_CVE_VENDOR_STATUS_LEN] = "";
    char old_vendor_source[CMDB_CVE_VENDOR_SOURCE_LEN] = "";
    char old_vendor_note[CMDB_CVE_NOTE_LEN] = "";
    int old_active = sqlite3_column_int(stmt, 1);
    int preserve_vendor;
    const char *vendor_status;
    const char *vendor_source;
    const char *vendor_note;
    size_t source_len;

    cmdb_str_copy(match_id, sizeof(match_id),
                  (const char *)sqlite3_column_text(stmt, 0));
    cmdb_str_copy(status_copy, sizeof(status_copy),
                  (const char *)sqlite3_column_text(stmt, 2));
    cmdb_str_copy(old_fixed, sizeof(old_fixed),
                  (const char *)sqlite3_column_text(stmt, 3));
    (void)cmdb_str_copy(old_vendor_status, sizeof(old_vendor_status),
                        (const char *)sqlite3_column_text(stmt, 4));
    (void)cmdb_str_copy(old_vendor_source, sizeof(old_vendor_source),
                        (const char *)sqlite3_column_text(stmt, 5));
    (void)cmdb_str_copy(old_vendor_note, sizeof(old_vendor_note),
                        (const char *)sqlite3_column_text(stmt, 6));
    cmdb_str_copy(out_id, 37, match_id);
    sqlite3_finalize(stmt);
    stmt = NULL;
    source_len = strlen(old_vendor_source);
    preserve_vendor =
      strcmp(old_vendor_source, "ubuntu-cve") == 0 ||
      (source_len >= 4 && strncmp(old_vendor_source, "vex:", 4) == 0);
    vendor_status = preserve_vendor ? old_vendor_status : feed_vendor_status;
    vendor_source = preserve_vendor ? old_vendor_source : feed_vendor_source;
    vendor_note = preserve_vendor ? old_vendor_note : feed_vendor_note;
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "UPDATE cve_product_matches SET product_vendor = ?, "
          "product_name = ?, product_version = ?, cpe_criteria = ?, "
          "fixed_version = ?, confidence = ?, evidence = ?, vendor_status = ?, "
          "vendor_status_source = ?, vendor_status_note = ?, active = 1, "
          "last_seen_at = ?, updated_at = ? WHERE id = ?;",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE product match update");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, product_vendor, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, product_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, product_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, cpe_criteria, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, fixed_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, confidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, evidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, vendor_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, vendor_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, vendor_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, match_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot update CVE product match");
      return -1;
    }
    if (old_active == 1 && old_fixed[0] == '\0' &&
        fixed_version[0] != '\0' && cve_status_reopens_on_fix(status_copy)) {
      char event_note[CMDB_CVE_NOTE_LEN];
      (void)snprintf(event_note, sizeof(event_note),
                     "Fixed version published: %.900s", fixed_version);
      if (sqlite3_prepare_v2(
            cmdb_db_sqlite(db),
            "UPDATE cve_product_matches SET status = 'open', note = ?, "
            "owner = '', justification = '', mitigation = '', "
            "expires_at = '', updated_at = ? WHERE id = ?;",
            -1, &stmt, NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot prepare CVE product match fix reopen");
        return -1;
      }
      sqlite3_bind_text(stmt, 1, event_note, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, now, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 3, match_id, -1, SQLITE_TRANSIENT);
      rc = sqlite3_step(stmt);
      sqlite3_finalize(stmt);
      stmt = NULL;
      if (rc != SQLITE_DONE) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot reopen CVE product match for fixed version");
        return -1;
      }
      if (cve_event_insert_impl(db, 1, match_id, now, "system:cve-sync",
                                status_copy, "open", event_note, "reopened",
                                err) != 0) {
        return -1;
      }
      if (cve_disposition_clear(db, cve_id, err) != 0) {
        return -1;
      }
    } else if (old_active == 0) {
      if (strcmp(status_copy, "resolved") == 0) {
        const char *reopen_status =
          disposition.status[0] != '\0' ? disposition.status : "open";
        const char *reopen_note =
          disposition.status[0] != '\0' ? disposition.note : "";
        if (disposition.status[0] != '\0') {
          if (sqlite3_prepare_v2(
                cmdb_db_sqlite(db),
                "UPDATE cve_product_matches SET status = ?, note = ?, "
                "owner = ?, justification = ?, mitigation = ?, expires_at = ?, "
                "updated_at = ? WHERE id = ?;",
                -1, &stmt, NULL) != SQLITE_OK) {
            cmdb_error_set(err, CMDB_ERR_DATABASE,
                           "Cannot prepare CVE product match reopen");
            return -1;
          }
          sqlite3_bind_text(stmt, 1, reopen_status, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 2, reopen_note, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 3, disposition.owner, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 4, disposition.justification, -1,
                            SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 5, disposition.mitigation, -1,
                            SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 6, disposition.expires_at, -1,
                            SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 7, now, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 8, match_id, -1, SQLITE_TRANSIENT);
        } else {
          if (sqlite3_prepare_v2(
                cmdb_db_sqlite(db),
                "UPDATE cve_product_matches SET status = 'open', note = '', "
                "owner = '', justification = '', mitigation = '', "
                "expires_at = '', updated_at = ? WHERE id = ?;",
                -1, &stmt, NULL) != SQLITE_OK) {
            cmdb_error_set(err, CMDB_ERR_DATABASE,
                           "Cannot prepare CVE product match reopen");
            return -1;
          }
          sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(stmt, 2, match_id, -1, SQLITE_TRANSIENT);
        }
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) {
          cmdb_error_set(err, CMDB_ERR_DATABASE,
                         "Cannot reopen CVE product match");
          return -1;
        }
        if (cve_event_insert_impl(db, 1, match_id, now, "system:cve-sync",
                                  "resolved", reopen_status, reopen_note,
                                  "reopened", err) != 0) {
          return -1;
        }
      } else if (cve_event_insert_impl(db, 1, match_id, now,
                                       "system:cve-sync", status_copy,
                                       status_copy, "", "reappeared",
                                       err) != 0) {
        return -1;
      }
    }
    return 0;
  }
  if (rc != SQLITE_DONE) {
    sqlite3_finalize(stmt);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot lookup CVE product match");
    return -1;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  {
    char id[37];
    const char *insert_status =
      disposition.status[0] != '\0' ? disposition.status : "open";
    const char *insert_note =
      disposition.status[0] != '\0' ? disposition.note : "";
    if (cmdb_random_uuid(id) != 0) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL,
                     "Cannot generate CVE product match ID");
      return -1;
    }
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "INSERT INTO cve_product_matches"
          "(id, cve_id, source_id, ci_id, product_key, product_vendor, "
          " product_name, product_version, cpe_criteria, fixed_version, "
          " confidence, evidence, status, active, note, owner, justification, "
          " mitigation, expires_at, vendor_status, vendor_status_source, "
          " vendor_status_note, first_seen_at, last_seen_at, updated_at) "
          "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, "
          "       ?, ?, ?, ?, ?);",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE product match insert");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, cve_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, source_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, ci_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, product_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, product_vendor, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, product_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, product_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, cpe_criteria, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, fixed_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, confidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, evidence, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, insert_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 14, insert_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 15, disposition.owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, disposition.justification, -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 17, disposition.mitigation, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 18, disposition.expires_at, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 19, feed_vendor_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 20, feed_vendor_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 21, feed_vendor_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 22, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 23, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 24, now, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot insert CVE product match");
      return -1;
    }
    if (cve_event_insert_impl(db, 1, id, now, "system:cve-sync", "",
                              insert_status, insert_note, "imported",
                              err) != 0) {
      return -1;
    }
    cmdb_str_copy(out_id, 37, id);
  }
  return 0;
}

static int cve_id_compare(const void *left, const void *right) {
  return strcmp((const char *)left, (const char *)right);
}

static int cve_resolve_stale_matches(cmdb_db_t *db, int product,
                                     const char *source_id,
                                     const char *now,
                                     char (*scope)[CMDB_CVE_ID_LEN],
                                     size_t scope_count, int use_scope,
                                     char (*seen)[37], size_t seen_count,
                                     const char *stale_before,
                                     cmdb_error_t *err) {
  sqlite3_stmt *select = NULL;
  sqlite3_stmt *update = NULL;
  const char *matches_table = product ? "cve_product_matches" : "cve_matches";
  int use_cutoff = stale_before != NULL && stale_before[0] != '\0';
  char select_sql[384];
  char update_sql[384];
  char (*stale_ids)[37] = NULL;
  char (*stale_status)[32] = NULL;
  size_t stale_count = 0;
  size_t stale_capacity = 0;
  size_t i;
  int rc;

  if (!use_cutoff && seen_count > 1) {
    qsort(seen, seen_count, sizeof(*seen), cve_id_compare);
  }
  if (use_scope && scope_count > 1) {
    qsort(scope, scope_count, sizeof(*scope), cve_id_compare);
  }
  if (use_cutoff) {
    (void)snprintf(select_sql, sizeof(select_sql),
                   "SELECT id, cve_id, status FROM %s "
                   "WHERE source_id = ? AND active = 1 AND last_seen_at < ?;",
                   matches_table);
  } else {
    (void)snprintf(select_sql, sizeof(select_sql),
                   "SELECT id, cve_id, status FROM %s "
                   "WHERE source_id = ? AND active = 1;",
                   matches_table);
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), select_sql, -1, &select,
                         NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE match refresh");
    return -1;
  }
  sqlite3_bind_text(select, 1, source_id, -1, SQLITE_TRANSIENT);
  if (use_cutoff) {
    sqlite3_bind_text(select, 2, stale_before, -1, SQLITE_TRANSIENT);
  }
  while ((rc = sqlite3_step(select)) == SQLITE_ROW) {
    char id[37];
    char cve_id[CMDB_CVE_ID_LEN];
    char status[32];
    cmdb_str_copy(id, sizeof(id),
                  (const char *)sqlite3_column_text(select, 0));
    cmdb_str_copy(cve_id, sizeof(cve_id),
                  (const char *)sqlite3_column_text(select, 1));
    if (use_scope &&
        (scope_count == 0 ||
         bsearch(cve_id, scope, scope_count, sizeof(*scope),
                 cve_id_compare) == NULL)) {
      continue;
    }
    if (!use_cutoff && seen_count > 0 &&
        bsearch(id, seen, seen_count, sizeof(*seen), cve_id_compare) != NULL) {
      continue;
    }
    cmdb_str_copy(status, sizeof(status),
                  (const char *)sqlite3_column_text(select, 2));
    if (stale_count == stale_capacity) {
      size_t next = stale_capacity == 0 ? 16 : stale_capacity * 2;
      stale_ids = cmdb_realloc(stale_ids, next * sizeof(*stale_ids));
      stale_status = cmdb_realloc(stale_status, next * sizeof(*stale_status));
      stale_capacity = next;
    }
    (void)cmdb_str_copy(stale_ids[stale_count], sizeof(*stale_ids), id);
    (void)cmdb_str_copy(stale_status[stale_count],
                        sizeof(*stale_status), status);
    stale_count++;
  }
  sqlite3_finalize(select);
  select = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read stale CVE matches");
    goto fail;
  }
  if (stale_count == 0) {
    return 0;
  }
  (void)snprintf(update_sql, sizeof(update_sql),
                 "UPDATE %s SET active = 0, "
                 "  status = CASE WHEN status IN ('open', 'acknowledged') "
                 "                THEN 'resolved' ELSE status END, "
                 "  updated_at = ? "
                 "WHERE id = ?;",
                 matches_table);
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), update_sql, -1, &update,
                         NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare stale CVE match update");
    goto fail;
  }
  for (i = 0; i < stale_count; i++) {
    int was_open = strcmp(stale_status[i], "open") == 0 ||
                   strcmp(stale_status[i], "acknowledged") == 0;
    sqlite3_reset(update);
    sqlite3_clear_bindings(update);
    sqlite3_bind_text(update, 1, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(update, 2, stale_ids[i], -1, SQLITE_TRANSIENT);
    if (sqlite3_step(update) != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot update stale CVE match");
      goto fail;
    }
    if (was_open &&
        cve_event_insert_impl(db, product, stale_ids[i], now,
                              "system:cve-sync", stale_status[i], "resolved",
                              "No longer matched", "resolved", err) != 0) {
      goto fail;
    }
  }
  sqlite3_finalize(update);
  free(stale_ids);
  free(stale_status);
  return 0;

fail:
  sqlite3_finalize(select);
  sqlite3_finalize(update);
  free(stale_ids);
  free(stale_status);
  return -1;
}

static int cve_vendor_status_upsert(cmdb_db_t *db, cJSON *root,
                                     const char *now, cmdb_error_t *err) {
  const char *match_id = cve_json_str(root, "match_id");
  const char *vendor_status = cve_json_str(root, "vendor_status");
  const char *vendor_source = cve_json_str(root, "vendor_status_source");
  const char *vendor_note = cve_json_str(root, "vendor_status_note");
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (match_id[0] == '\0' || !cmdb_uuid_valid(match_id) ||
      !cve_valid_vendor_status(vendor_status) ||
      !cve_valid_text(vendor_source, 63) ||
      !cve_valid_text(vendor_note, 1023)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE vendor status record");
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE cve_matches SET vendor_status = ?, "
        "vendor_status_source = ?, vendor_status_note = ? "
        "WHERE id = ? AND active = 1;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE vendor status update");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, vendor_status, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, vendor_source, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, vendor_note, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, match_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot update CVE match vendor status");
    return -1;
  }
  if (sqlite3_changes(cmdb_db_sqlite(db)) == 0) {
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "UPDATE cve_product_matches SET vendor_status = ?, "
          "vendor_status_source = ?, vendor_status_note = ? "
          "WHERE id = ? AND active = 1;",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE product vendor status update");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, vendor_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, vendor_source, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, vendor_note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, match_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot update CVE product vendor status");
      return -1;
    }
  }
  (void)now;
  return 0;
}

static int cve_cache_record_upsert(cmdb_db_t *db, cJSON *root,
                                   const char *source_id, const char *now,
                                   cmdb_error_t *err) {
  const char *cve_id = cve_json_str(root, "cve_id");
  const char *status = cve_json_str(root, "status");

  if (cve_id[0] == '\0' || !cve_valid_text(cve_id, 63) ||
      (strcmp(status, "ok") != 0 && strcmp(status, "not_found") != 0)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE enrichment cache record");
    return -1;
  }
  return cve_enrichment_cache_upsert(db, cve_id, source_id, status, now, err);
}

int cmdb_cve_import_file_ex(cmdb_db_t *db, const char *path,
                            int resolve_stale, const char *stamp,
                            const char *stale_before, cmdb_error_t *err) {
  FILE *file;
  char *line;
  char *source_id = NULL;
  char (*seen_ids)[37] = NULL;
  size_t seen_count = 0;
  size_t seen_capacity = 0;
  char (*scope_ids)[CMDB_CVE_ID_LEN] = NULL;
  size_t scope_count = 0;
  size_t scope_capacity = 0;
  int accept_records = 0;
  int incremental = 0;
  int meta_seen = 0;
  int rc = -1;
  char now[32];

  if (db == NULL || path == NULL || path[0] == '\0') {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE import arguments");
    return -1;
  }
  if (stamp != NULL && stamp[0] != '\0' && !cve_valid_text(stamp, 31)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE import timestamp");
    return -1;
  }
  if (stale_before != NULL && stale_before[0] != '\0' &&
      !cve_valid_text(stale_before, 31)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Invalid CVE import stale cutoff");
    return -1;
  }
  file = fopen(path, "rb");
  if (file == NULL) {
    cmdb_error_set(err, CMDB_ERR_IO, "Cannot open CVE feed file");
    return -1;
  }
  line = cmdb_malloc(CVE_IMPORT_LINE_MAX);
  if (line == NULL) {
    fclose(file);
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot allocate CVE feed buffer");
    return -1;
  }
  if (stamp != NULL && stamp[0] != '\0') {
    cmdb_str_copy(now, sizeof(now), stamp);
  } else {
    cmdb_iso8601_now(now);
  }
  if (cmdb_db_savepoint_begin(db, CVE_SAVEPOINT, err) != 0) {
    free(line);
    fclose(file);
    return -1;
  }
  while (fgets(line, (int)CVE_IMPORT_LINE_MAX, file) != NULL) {
    size_t len = strlen(line);
    cJSON *root;
    const char *type;
    if (len == CVE_IMPORT_LINE_MAX - 1 && line[len - 1] != '\n') {
      cmdb_error_set(err, CMDB_ERR_VALIDATION, "CVE feed line is too long");
      goto fail;
    }
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
      line[--len] = '\0';
    }
    if (len == 0) {
      continue;
    }
    root = cJSON_Parse(line);
    if (root == NULL) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "CVE feed contains invalid JSON");
      goto fail;
    }
    type = cve_json_str(root, "type");
    if (strcmp(type, "meta") == 0) {
      if (meta_seen) {
        cJSON_Delete(root);
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "CVE feed contains more than one meta record");
        goto fail;
      }
      if (cve_source_upsert(db, root, now, err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
      source_id = cmdb_strdup(cve_json_str(root, "source_id"));
      if (source_id == NULL) {
        cJSON_Delete(root);
        cmdb_error_set(err, CMDB_ERR_INTERNAL,
                       "Cannot allocate CVE source ID");
        goto fail;
      }
      accept_records =
        strcmp(cve_json_str(root, "status"), "ok") == 0 ? 1 : 0;
      incremental = cve_json_bool(root, "incremental", 0);
      meta_seen = 1;
    } else if (strcmp(type, "advisory") == 0) {
      if (!meta_seen || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (cve_advisory_upsert(db, root, source_id, now, err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
    } else if (strcmp(type, "enrichment") == 0) {
      if (!meta_seen || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (cve_enrichment_upsert(db, root, source_id, now, err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
    } else if (strcmp(type, "vendor_status") == 0) {
      if (!meta_seen || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (cve_vendor_status_upsert(db, root, now, err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
    } else if (strcmp(type, "cache") == 0) {
      if (!meta_seen || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (cve_cache_record_upsert(db, root, source_id, now, err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
    } else if (strcmp(type, "match") == 0) {
      char match_id[37];
      if (!meta_seen || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (cve_match_upsert(db, root, source_id, now, match_id, err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
      if (match_id[0] != '\0') {
        if (seen_count == seen_capacity) {
          size_t next = seen_capacity == 0 ? 64 : seen_capacity * 2;
          seen_ids = cmdb_realloc(seen_ids, next * sizeof(*seen_ids));
          seen_capacity = next;
        }
        (void)cmdb_str_copy(seen_ids[seen_count], 37, match_id);
        seen_count++;
      }
    } else if (strcmp(type, "product_match") == 0) {
      char match_id[37];
      if (!meta_seen || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (cve_product_match_upsert(db, root, source_id, now, match_id,
                                   err) != 0) {
        cJSON_Delete(root);
        goto fail;
      }
      if (match_id[0] != '\0') {
        if (seen_count == seen_capacity) {
          size_t next = seen_capacity == 0 ? 64 : seen_capacity * 2;
          seen_ids = cmdb_realloc(seen_ids, next * sizeof(*seen_ids));
          seen_capacity = next;
        }
        (void)cmdb_str_copy(seen_ids[seen_count], 37, match_id);
        seen_count++;
      }
    } else if (strcmp(type, "scope") == 0) {
      const char *scope_cve = cve_json_str(root, "cve_id");
      if (!meta_seen || !incremental || !accept_records) {
        cJSON_Delete(root);
        continue;
      }
      if (scope_cve[0] == '\0' || !cve_valid_text(scope_cve, 63)) {
        cJSON_Delete(root);
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "CVE incremental scope has an invalid CVE ID");
        goto fail;
      }
      if (scope_count == scope_capacity) {
        size_t next = scope_capacity == 0 ? 64 : scope_capacity * 2;
        scope_ids = cmdb_realloc(scope_ids, next * sizeof(*scope_ids));
        scope_capacity = next;
      }
      (void)cmdb_str_copy(scope_ids[scope_count], CMDB_CVE_ID_LEN,
                          scope_cve);
      scope_count++;
    } else {
      cJSON_Delete(root);
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "CVE feed contains an unknown record type");
      goto fail;
    }
    cJSON_Delete(root);
  }
  if (ferror(file)) {
    cmdb_error_set(err, CMDB_ERR_IO, "Cannot read CVE feed file");
    goto fail;
  }
  if (!meta_seen || source_id == NULL) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "CVE feed is missing a meta record");
    goto fail;
  }
  if (accept_records && resolve_stale) {
    int use_scope = incremental ? 1 : 0;
    if (cve_resolve_stale_matches(db, 0, source_id, now, scope_ids,
                                  scope_count, use_scope, seen_ids,
                                  seen_count, stale_before, err) != 0 ||
        cve_resolve_stale_matches(db, 1, source_id, now, scope_ids,
                                  scope_count, use_scope, seen_ids,
                                  seen_count, stale_before, err) != 0) {
      goto fail;
    }
  }
  if (cmdb_db_savepoint_release(db, CVE_SAVEPOINT, err) != 0) {
    goto fail;
  }
  rc = 0;
  goto out;

fail:
  (void)cmdb_db_savepoint_rollback(db, CVE_SAVEPOINT, NULL);
out:
  free(scope_ids);
  free(seen_ids);
  free(source_id);
  free(line);
  fclose(file);
  return rc;
}

int cmdb_cve_import_file(cmdb_db_t *db, const char *path, cmdb_error_t *err) {
  return cmdb_cve_import_file_ex(db, path, 1, NULL, NULL, err);
}

int cmdb_cve_sources_list(cmdb_db_t *db, cmdb_cve_source_t **out,
                          size_t *count, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_source_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  if (db == NULL || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE source list arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, name, kind, url, status, last_error, last_sync_at, "
        "       last_modified, checksum, advisory_count, match_count, "
        "       duration_ms, updated_at "
        "FROM cve_sources ORDER BY name COLLATE NOCASE, id;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE source list");
    return -1;
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_source_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 8 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    cmdb_str_copy(item->id, sizeof(item->id),
                  (const char *)sqlite3_column_text(stmt, 0));
    cmdb_str_copy(item->name, sizeof(item->name),
                  (const char *)sqlite3_column_text(stmt, 1));
    cmdb_str_copy(item->kind, sizeof(item->kind),
                  (const char *)sqlite3_column_text(stmt, 2));
    cmdb_str_copy(item->url, sizeof(item->url),
                  (const char *)sqlite3_column_text(stmt, 3));
    cmdb_str_copy(item->status, sizeof(item->status),
                  (const char *)sqlite3_column_text(stmt, 4));
    cmdb_str_copy(item->last_error, sizeof(item->last_error),
                  (const char *)sqlite3_column_text(stmt, 5));
    cmdb_str_copy(item->last_sync_at, sizeof(item->last_sync_at),
                  (const char *)sqlite3_column_text(stmt, 6));
    cmdb_str_copy(item->last_modified, sizeof(item->last_modified),
                  (const char *)sqlite3_column_text(stmt, 7));
    cmdb_str_copy(item->checksum, sizeof(item->checksum),
                  (const char *)sqlite3_column_text(stmt, 8));
    item->advisory_count = (size_t)sqlite3_column_int64(stmt, 9);
    item->match_count = (size_t)sqlite3_column_int64(stmt, 10);
    item->duration_ms = (long long)sqlite3_column_int64(stmt, 11);
    cmdb_str_copy(item->updated_at, sizeof(item->updated_at),
                  (const char *)sqlite3_column_text(stmt, 12));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE sources");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_cve_sources_free(cmdb_cve_source_t *sources) {
  free(sources);
}

static int cve_copy_sql_text(char *dst, size_t dst_size, sqlite3_stmt *stmt,
                             int column) {
  const char *text = (const char *)sqlite3_column_text(stmt, column);
  return cmdb_str_copy(dst, dst_size, text);
}

static void cve_risk_lower(char *dst, size_t dst_size, const char *src) {
  size_t used = 0;

  if (dst_size == 0) {
    return;
  }
  if (src == NULL) {
    dst[0] = '\0';
    return;
  }
  while (*src != '\0' && used + 1 < dst_size) {
    unsigned char c = (unsigned char)*src++;
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c - 'A' + 'a');
    }
    dst[used++] = (char)c;
  }
  dst[used] = '\0';
}

static int cve_risk_text_equal(const char *value, const char *expected) {
  size_t i = 0;

  if (value == NULL || expected == NULL) {
    return 0;
  }
  for (;;) {
    unsigned char a = (unsigned char)value[i];
    unsigned char b = (unsigned char)expected[i];
    if (a >= 'A' && a <= 'Z') {
      a = (unsigned char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = (unsigned char)(b - 'A' + 'a');
    }
    if (a != b) {
      return 0;
    }
    if (a == '\0') {
      return 1;
    }
    i++;
  }
}

static int cve_risk_text_contains(const char *value, const char *needle) {
  size_t needle_len;
  size_t i;
  size_t j;

  if (value == NULL || needle == NULL) {
    return 0;
  }
  needle_len = strlen(needle);
  if (needle_len == 0) {
    return 0;
  }
  for (i = 0; value[i] != '\0'; i++) {
    for (j = 0; j < needle_len && value[i + j] != '\0'; j++) {
      unsigned char a = (unsigned char)value[i + j];
      unsigned char b = (unsigned char)needle[j];
      if (a >= 'A' && a <= 'Z') {
        a = (unsigned char)(a - 'A' + 'a');
      }
      if (b >= 'A' && b <= 'Z') {
        b = (unsigned char)(b - 'A' + 'a');
      }
      if (a != b) {
        break;
      }
    }
    if (j == needle_len) {
      return 1;
    }
  }
  return 0;
}

static int cve_risk_score_values(const char *severity, double cvss_score,
                                 int kev, double epss,
                                 const char *criticality,
                                 const char *environment,
                                 const char *exposure) {
  double base = cvss_score;
  double probability = epss;
  int score;

  if (base <= 0) {
    if (cve_risk_text_equal(severity, "critical")) {
      base = 9.5;
    } else if (cve_risk_text_equal(severity, "high")) {
      base = 8.0;
    } else if (cve_risk_text_equal(severity, "medium")) {
      base = 5.5;
    } else if (cve_risk_text_equal(severity, "low")) {
      base = 2.5;
    } else {
      base = 4.0;
    }
  }
  if (base > 10.0) {
    base = 10.0;
  }
  if (base < 0) {
    base = 0;
  }
  score = (int)(base * 7.0 + 0.5);
  if (kev) {
    score += 15;
  }
  if (probability < 0) {
    probability = 0;
  }
  if (probability > 1) {
    probability = 1;
  }
  score += (int)(probability * 10.0 + 0.5);
  if (cve_risk_text_contains(criticality, "critical")) {
    score += 10;
  } else if (cve_risk_text_contains(criticality, "high")) {
    score += 7;
  } else if (cve_risk_text_contains(criticality, "medium") ||
             cve_risk_text_contains(criticality, "moderate")) {
    score += 4;
  } else if (cve_risk_text_contains(criticality, "low")) {
    score += 1;
  }
  if (cve_risk_text_contains(environment, "prod")) {
    score += 5;
  } else if (cve_risk_text_contains(environment, "stag") ||
             cve_risk_text_contains(environment, "preprod") ||
             cve_risk_text_contains(environment, "uat")) {
    score += 2;
  }
  if (cve_risk_text_contains(exposure, "internet") ||
      cve_risk_text_contains(exposure, "public") ||
      cve_risk_text_contains(exposure, "external") ||
      cve_risk_text_contains(exposure, "wan") ||
      cve_risk_text_equal(exposure, "true") ||
      cve_risk_text_equal(exposure, "yes")) {
    score += 5;
  } else if (cve_risk_text_contains(exposure, "dmz") ||
             cve_risk_text_contains(exposure, "partner") ||
             cve_risk_text_contains(exposure, "third")) {
    score += 3;
  }
  if (score < 0) {
    score = 0;
  }
  if (score > 100) {
    score = 100;
  }
  return score;
}

static void cve_risk_sql_function(sqlite3_context *context, int argc,
                                  sqlite3_value **argv) {
  const char *severity = "";
  const char *criticality = "";
  const char *environment = "";
  const char *exposure = "";
  double cvss_score = 0;
  double epss = 0;
  int kev = 0;

  if (argc >= 7) {
    const unsigned char *text = sqlite3_value_text(argv[0]);
    if (text != NULL) {
      severity = (const char *)text;
    }
    cvss_score = sqlite3_value_double(argv[1]);
    kev = sqlite3_value_int(argv[2]);
    epss = sqlite3_value_double(argv[3]);
    text = sqlite3_value_text(argv[4]);
    if (text != NULL) {
      criticality = (const char *)text;
    }
    text = sqlite3_value_text(argv[5]);
    if (text != NULL) {
      environment = (const char *)text;
    }
    text = sqlite3_value_text(argv[6]);
    if (text != NULL) {
      exposure = (const char *)text;
    }
  }
  sqlite3_result_int(context, cve_risk_score_values(
    severity, cvss_score, kev, epss, criticality, environment, exposure));
}

static void cve_risk_calculate(cmdb_cve_match_t *item) {
  int score;

  if (item == NULL) {
    return;
  }
  score = cve_risk_score_values(item->severity, item->cvss_score, item->kev,
                                item->epss, item->criticality,
                                item->environment, item->exposure);
  item->risk_score = score;
  if (score >= 85) {
    (void)cmdb_str_copy(item->risk_band, sizeof(item->risk_band), "critical");
  } else if (score >= 65) {
    (void)cmdb_str_copy(item->risk_band, sizeof(item->risk_band), "high");
  } else if (score >= 40) {
    (void)cmdb_str_copy(item->risk_band, sizeof(item->risk_band), "medium");
  } else {
    (void)cmdb_str_copy(item->risk_band, sizeof(item->risk_band), "low");
  }
}

static int cve_match_risk_compare(const void *left, const void *right) {
  const cmdb_cve_match_t *a = (const cmdb_cve_match_t *)left;
  const cmdb_cve_match_t *b = (const cmdb_cve_match_t *)right;
  int a_actionable = cve_status_is_actionable(a->status);
  int b_actionable = cve_status_is_actionable(b->status);
  int cmp;

  if (a->active != b->active) {
    return a->active ? -1 : 1;
  }
  if (a_actionable != b_actionable) {
    return a_actionable ? -1 : 1;
  }
  if (a->risk_score != b->risk_score) {
    return b->risk_score > a->risk_score ? 1 : -1;
  }
  if (a->cvss_score != b->cvss_score) {
    return b->cvss_score > a->cvss_score ? 1 : -1;
  }
  cmp = strcmp(a->cve_id, b->cve_id);
  if (cmp != 0) {
    return cmp;
  }
  {
    char left_name[256];
    char right_name[256];
    cve_risk_lower(left_name, sizeof(left_name), a->ci_name);
    cve_risk_lower(right_name, sizeof(right_name), b->ci_name);
    cmp = strcmp(left_name, right_name);
    if (cmp != 0) {
      return cmp;
    }
    cve_risk_lower(left_name, sizeof(left_name), a->agent_display_name);
    cve_risk_lower(right_name, sizeof(right_name), b->agent_display_name);
    cmp = strcmp(left_name, right_name);
  }
  return cmp;
}

static const char *const cve_match_status_names[7] = {
  "open", "acknowledged", "accepted_risk", "vendor_wont_fix",
  "false_positive", "ignored", "resolved"
};

static size_t cve_match_status_slot(const char *status) {
  size_t i;

  if (status != NULL) {
    for (i = 0; i < sizeof(cve_match_status_names) /
                      sizeof(cve_match_status_names[0]);
         i++) {
      if (strcmp(status, cve_match_status_names[i]) == 0) {
        return i;
      }
    }
  }
  return sizeof(cve_match_status_names) /
         sizeof(cve_match_status_names[0]);
}

static void cve_match_risk_band_text(int score, char *out, size_t out_size) {
  const char *band = "low";

  if (score >= 85) {
    band = "critical";
  } else if (score >= 65) {
    band = "high";
  } else if (score >= 40) {
    band = "medium";
  }
  (void)cmdb_str_copy(out, out_size, band);
}

#define CVE_MATCH_RISK_SCORE_SQL(q) \
  "cmdb_cve_risk_score(" q ".severity, " q ".cvss_score, " q ".kev, " \
  q ".epss, " q ".criticality, " q ".environment, " q ".exposure)"

#define CVE_MATCH_EXPOSURE_SUBQUERY \
  "(SELECT ca.value FROM ci_attributes ca " \
  "WHERE ca.ci_id = c.id AND lower(ca.field_key) IN " \
  "('exposure','internet_facing','internet_exposed'," \
  "'publicly_exposed') ORDER BY lower(ca.field_key) LIMIT 1)"

static int cve_register_risk_function(cmdb_db_t *db, cmdb_error_t *err) {
  if (sqlite3_create_function(cmdb_db_sqlite(db), "cmdb_cve_risk_score", 7,
                              SQLITE_UTF8 | SQLITE_DETERMINISTIC, NULL,
                              cve_risk_sql_function, NULL, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot register CVE risk scoring function");
    return -1;
  }
  return 0;
}

static void cve_match_append_search_term(cmdb_strbuf_t *sql, int *first,
                                         const char *expression) {
  if (*first) {
    *first = 0;
  } else {
    cmdb_strbuf_append(sql, " OR ");
  }
  cmdb_strbuf_appendf(sql,
                      "COALESCE(%s, '') LIKE :query ESCAPE '\\'",
                      expression);
}

static void cve_match_append_search(cmdb_strbuf_t *sql,
                                    const cmdb_cve_match_filter_t *filter,
                                    int product) {
  int first = 1;

  if (filter == NULL || filter->query == NULL || filter->query[0] == '\0') {
    return;
  }
  cmdb_strbuf_append(sql, " AND (");
  if (product) {
    cve_match_append_search_term(sql, &first, "pm.cve_id");
    cve_match_append_search_term(sql, &first, "a.title");
    cve_match_append_search_term(sql, &first, "c.name");
    cve_match_append_search_term(sql, &first, "t.name");
    cve_match_append_search_term(sql, &first, "pm.product_key");
    cve_match_append_search_term(sql, &first, "pm.product_name");
    cve_match_append_search_term(sql, &first, "pm.product_version");
    cve_match_append_search_term(sql, &first, "pm.product_vendor");
    cve_match_append_search_term(sql, &first, "pm.cpe_criteria");
    cve_match_append_search_term(sql, &first, "pm.fixed_version");
    cve_match_append_search_term(sql, &first, "pm.evidence");
    cve_match_append_search_term(sql, &first, "pm.source_id");
    cve_match_append_search_term(sql, &first, "s.name");
    cve_match_append_search_term(sql, &first, "pm.status");
    cve_match_append_search_term(sql, &first, "a.severity");
    cve_match_append_search_term(sql, &first, "pm.note");
    cve_match_append_search_term(sql, &first, "pm.owner");
    cve_match_append_search_term(sql, &first, "pm.justification");
    cve_match_append_search_term(sql, &first, "pm.mitigation");
    cve_match_append_search_term(sql, &first, "pm.expires_at");
    cve_match_append_search_term(sql, &first, "pm.vendor_status");
    cve_match_append_search_term(sql, &first, "pm.vendor_status_source");
    cve_match_append_search_term(sql, &first, "pm.vendor_status_note");
    cve_match_append_search_term(sql, &first, "c.criticality");
    cve_match_append_search_term(sql, &first, "c.environment");
    cve_match_append_search_term(sql, &first, "c.business_service");
    cve_match_append_search_term(sql, &first, "a.cwe_json");
    cve_match_append_search_term(sql, &first, "a.aliases_json");
    cve_match_append_search_term(sql, &first, "a.euvd_id");
    cmdb_strbuf_append(sql, " OR ");
    cmdb_strbuf_appendf(sql, "COALESCE(%s, '') LIKE :query ESCAPE '\\'",
                        CVE_MATCH_EXPOSURE_SUBQUERY);
  } else {
    cve_match_append_search_term(sql, &first, "m.cve_id");
    cve_match_append_search_term(sql, &first, "a.title");
    cve_match_append_search_term(sql, &first, "c.name");
    cve_match_append_search_term(sql, &first, "t.name");
    cve_match_append_search_term(sql, &first, "ag.display_name");
    cve_match_append_search_term(sql, &first, "ag.hostname");
    cve_match_append_search_term(sql, &first, "m.package_name");
    cve_match_append_search_term(sql, &first, "m.package_version");
    cve_match_append_search_term(sql, &first, "m.package_source");
    cve_match_append_search_term(sql, &first, "m.source_package");
    cve_match_append_search_term(sql, &first, "m.app_key");
    cve_match_append_search_term(sql, &first, "m.fixed_version");
    cve_match_append_search_term(sql, &first, "m.evidence");
    cve_match_append_search_term(sql, &first, "m.source_id");
    cve_match_append_search_term(sql, &first, "s.name");
    cve_match_append_search_term(sql, &first, "m.status");
    cve_match_append_search_term(sql, &first, "a.severity");
    cve_match_append_search_term(sql, &first, "m.note");
    cve_match_append_search_term(sql, &first, "m.owner");
    cve_match_append_search_term(sql, &first, "m.justification");
    cve_match_append_search_term(sql, &first, "m.mitigation");
    cve_match_append_search_term(sql, &first, "m.expires_at");
    cve_match_append_search_term(sql, &first, "m.vendor_status");
    cve_match_append_search_term(sql, &first, "m.vendor_status_source");
    cve_match_append_search_term(sql, &first, "m.vendor_status_note");
    cve_match_append_search_term(sql, &first, "c.criticality");
    cve_match_append_search_term(sql, &first, "c.environment");
    cve_match_append_search_term(sql, &first, "c.business_service");
    cve_match_append_search_term(sql, &first, "a.cwe_json");
    cve_match_append_search_term(sql, &first, "a.aliases_json");
    cve_match_append_search_term(sql, &first, "a.euvd_id");
    cmdb_strbuf_append(sql, " OR ");
    cmdb_strbuf_appendf(sql, "COALESCE(%s, '') LIKE :query ESCAPE '\\'",
                        CVE_MATCH_EXPOSURE_SUBQUERY);
  }
  cmdb_strbuf_append(sql, ")");
}

static void cve_match_append_branch_filters(cmdb_strbuf_t *sql,
                                            const cmdb_cve_match_filter_t *filter,
                                            int product) {
  const char *table = product ? "pm" : "m";

  if (filter != NULL && filter->include_inactive) {
    cmdb_strbuf_append(sql, " WHERE 1 = 1");
  } else {
    cmdb_strbuf_appendf(sql, " WHERE %s.active = 1", table);
  }
  if (filter == NULL) {
    return;
  }
  if (filter->cve_id != NULL && filter->cve_id[0] != '\0') {
    cmdb_strbuf_appendf(sql, " AND %s.cve_id = :cve_id", table);
  }
  if (product) {
    if (filter->ci_id != NULL && filter->ci_id[0] != '\0') {
      cmdb_strbuf_append(sql, " AND pm.ci_id = :ci_id");
    }
    if (filter->unlinked) {
      cmdb_strbuf_append(sql,
                         " AND (pm.ci_id IS NULL OR pm.ci_id = '')");
    }
  } else {
    if (filter->ci_id != NULL && filter->ci_id[0] != '\0') {
      cmdb_strbuf_append(sql, " AND ag.ci_id = :ci_id");
    }
    if (filter->unlinked) {
      cmdb_strbuf_append(sql,
                         " AND (ag.ci_id IS NULL OR ag.ci_id = '')");
    }
  }
  if (filter->severity != NULL && filter->severity[0] != '\0') {
    cmdb_strbuf_append(
      sql, " AND lower(COALESCE(a.severity, '')) = lower(:severity)");
  }
  if (filter->status != NULL && filter->status[0] != '\0') {
    cmdb_strbuf_appendf(sql, " AND %s.status = :status", table);
  }
  cve_match_append_search(sql, filter, product);
}

static void cve_match_append_base_sql(cmdb_strbuf_t *sql,
                                      const cmdb_cve_match_filter_t *filter) {
  cmdb_strbuf_append(
    sql,
    "SELECT m.id AS id, m.cve_id AS cve_id, a.title AS title, "
    "a.severity AS severity, a.cvss_score AS cvss_score, "
    "a.cvss_vector AS cvss_vector, a.published AS published, "
    "a.modified AS modified, a.kev AS kev, a.epss AS epss, "
    "m.source_id AS source_id, COALESCE(s.name, '') AS source_name, "
    "m.agent_id AS agent_id, "
    "COALESCE(ag.display_name, '') AS agent_display_name, "
    "COALESCE(ag.hostname, '') AS hostname, "
    "COALESCE(ag.ci_id, '') AS ci_id, COALESCE(c.name, '') AS ci_name, "
    "COALESCE(t.name, '') AS ci_type_name, m.app_key AS app_key, "
    "m.package_name AS package_name, m.package_version AS package_version, "
    "m.package_source AS package_source, "
    "COALESCE(m.source_package, '') AS source_package, "
    "m.fixed_version AS fixed_version, m.confidence AS confidence, "
    "m.evidence AS evidence, m.status AS status, m.active AS active, "
    "m.note AS note, m.first_seen_at AS first_seen_at, "
    "m.last_seen_at AS last_seen_at, m.updated_at AS updated_at, "
    "'' AS vendor, '' AS cpe, COALESCE(a.cwe_json, '[]') AS cwe_json, "
    "COALESCE(a.aliases_json, '[]') AS aliases_json, "
    "COALESCE(a.ssvc_json, '{}') AS ssvc_json, "
    "COALESCE(a.euvd_id, '') AS euvd_id, "
    "COALESCE(a.enrichment_json, '{}') AS enrichment_json, "
    "m.owner AS owner, m.justification AS justification, "
    "m.mitigation AS mitigation, m.expires_at AS expires_at, "
    "m.vendor_status AS vendor_status, "
    "m.vendor_status_source AS vendor_status_source, "
    "m.vendor_status_note AS vendor_status_note, "
    "COALESCE(c.criticality, '') AS criticality, "
    "COALESCE(c.environment, '') AS environment, "
    "COALESCE(c.business_service, '') AS business_service, ");
  cmdb_strbuf_appendf(sql, "COALESCE(%s, '') AS exposure ",
                      CVE_MATCH_EXPOSURE_SUBQUERY);
  cmdb_strbuf_append(
    sql,
    "FROM cve_matches m "
    "JOIN cve_advisories a ON a.cve_id = m.cve_id "
    "LEFT JOIN cve_sources s ON s.id = m.source_id "
    "LEFT JOIN agents ag ON ag.id = m.agent_id "
    "LEFT JOIN cis c ON c.id = ag.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 0);
  cmdb_strbuf_append(
    sql,
    " UNION ALL "
    "SELECT pm.id AS id, pm.cve_id AS cve_id, a.title AS title, "
    "a.severity AS severity, a.cvss_score AS cvss_score, "
    "a.cvss_vector AS cvss_vector, a.published AS published, "
    "a.modified AS modified, a.kev AS kev, a.epss AS epss, "
    "pm.source_id AS source_id, COALESCE(s.name, '') AS source_name, "
    "'' AS agent_id, '' AS agent_display_name, '' AS hostname, "
    "pm.ci_id AS ci_id, COALESCE(c.name, '') AS ci_name, "
    "COALESCE(t.name, '') AS ci_type_name, pm.product_key AS app_key, "
    "pm.product_name AS package_name, "
    "pm.product_version AS package_version, 'cpe' AS package_source, "
    "'' AS source_package, pm.fixed_version AS fixed_version, "
    "pm.confidence AS confidence, pm.evidence AS evidence, "
    "pm.status AS status, pm.active AS active, pm.note AS note, "
    "pm.first_seen_at AS first_seen_at, "
    "pm.last_seen_at AS last_seen_at, pm.updated_at AS updated_at, "
    "pm.product_vendor AS vendor, pm.cpe_criteria AS cpe, "
    "COALESCE(a.cwe_json, '[]') AS cwe_json, "
    "COALESCE(a.aliases_json, '[]') AS aliases_json, "
    "COALESCE(a.ssvc_json, '{}') AS ssvc_json, "
    "COALESCE(a.euvd_id, '') AS euvd_id, "
    "COALESCE(a.enrichment_json, '{}') AS enrichment_json, "
    "pm.owner AS owner, pm.justification AS justification, "
    "pm.mitigation AS mitigation, pm.expires_at AS expires_at, "
    "pm.vendor_status AS vendor_status, "
    "pm.vendor_status_source AS vendor_status_source, "
    "pm.vendor_status_note AS vendor_status_note, "
    "COALESCE(c.criticality, '') AS criticality, "
    "COALESCE(c.environment, '') AS environment, "
    "COALESCE(c.business_service, '') AS business_service, ");
  cmdb_strbuf_appendf(sql, "COALESCE(%s, '') AS exposure ",
                      CVE_MATCH_EXPOSURE_SUBQUERY);
  cmdb_strbuf_append(
    sql,
    "FROM cve_product_matches pm "
    "JOIN cve_advisories a ON a.cve_id = pm.cve_id "
    "LEFT JOIN cve_sources s ON s.id = pm.source_id "
    "LEFT JOIN cis c ON c.id = pm.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 1);
}

static void cve_match_append_stats_sql(cmdb_strbuf_t *sql,
                                       const cmdb_cve_match_filter_t *filter) {
  cmdb_strbuf_append(
    sql,
    "SELECT m.status AS status, a.severity AS severity, "
    "a.cvss_score AS cvss_score, a.kev AS kev, a.epss AS epss, "
    "COALESCE(ag.ci_id, '') AS ci_id, "
    "COALESCE(c.criticality, '') AS criticality, "
    "COALESCE(c.environment, '') AS environment, ");
  cmdb_strbuf_appendf(sql, "COALESCE(%s, '') AS exposure ",
                      CVE_MATCH_EXPOSURE_SUBQUERY);
  cmdb_strbuf_append(
    sql,
    "FROM cve_matches m "
    "JOIN cve_advisories a ON a.cve_id = m.cve_id "
    "LEFT JOIN cve_sources s ON s.id = m.source_id "
    "LEFT JOIN agents ag ON ag.id = m.agent_id "
    "LEFT JOIN cis c ON c.id = ag.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 0);
  cmdb_strbuf_append(
    sql,
    " UNION ALL "
    "SELECT pm.status AS status, a.severity AS severity, "
    "a.cvss_score AS cvss_score, a.kev AS kev, a.epss AS epss, "
    "pm.ci_id AS ci_id, COALESCE(c.criticality, '') AS criticality, "
    "COALESCE(c.environment, '') AS environment, ");
  cmdb_strbuf_appendf(sql, "COALESCE(%s, '') AS exposure ",
                      CVE_MATCH_EXPOSURE_SUBQUERY);
  cmdb_strbuf_append(
    sql,
    "FROM cve_product_matches pm "
    "JOIN cve_advisories a ON a.cve_id = pm.cve_id "
    "LEFT JOIN cve_sources s ON s.id = pm.source_id "
    "LEFT JOIN cis c ON c.id = pm.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 1);
}

static void cve_match_append_ci_counts_sql(cmdb_strbuf_t *sql,
                                           const cmdb_cve_match_filter_t *filter) {
  cmdb_strbuf_append(
    sql,
    "SELECT COALESCE(ci_id, '') AS ci_id, COUNT(*) FROM ("
    "SELECT COALESCE(ag.ci_id, '') AS ci_id "
    "FROM cve_matches m "
    "JOIN cve_advisories a ON a.cve_id = m.cve_id "
    "LEFT JOIN cve_sources s ON s.id = m.source_id "
    "LEFT JOIN agents ag ON ag.id = m.agent_id "
    "LEFT JOIN cis c ON c.id = ag.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 0);
  cmdb_strbuf_append(
    sql,
    " UNION ALL "
    "SELECT pm.ci_id AS ci_id "
    "FROM cve_product_matches pm "
    "JOIN cve_advisories a ON a.cve_id = pm.cve_id "
    "LEFT JOIN cve_sources s ON s.id = pm.source_id "
    "LEFT JOIN cis c ON c.id = pm.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 1);
  cmdb_strbuf_append(sql, ") AS q GROUP BY COALESCE(ci_id, '') ORDER BY 1");
}

static void cve_match_append_groups_sql(cmdb_strbuf_t *sql,
                                        const cmdb_cve_match_filter_t *filter) {
  cmdb_strbuf_append(
    sql,
    "SELECT cve_id, title, severity, cvss_score, kev, epss, status, "
    "ci_name, agent_display_name, hostname, criticality, environment, "
    "business_service, exposure FROM ("
    "SELECT m.cve_id AS cve_id, a.title AS title, "
    "a.severity AS severity, a.cvss_score AS cvss_score, "
    "a.kev AS kev, a.epss AS epss, m.status AS status, "
    "COALESCE(c.name, '') AS ci_name, "
    "COALESCE(ag.display_name, '') AS agent_display_name, "
    "COALESCE(ag.hostname, '') AS hostname, "
    "COALESCE(c.criticality, '') AS criticality, "
    "COALESCE(c.environment, '') AS environment, "
    "COALESCE(c.business_service, '') AS business_service, ");
  cmdb_strbuf_appendf(sql, "COALESCE(%s, '') AS exposure ",
                      CVE_MATCH_EXPOSURE_SUBQUERY);
  cmdb_strbuf_append(
    sql,
    "FROM cve_matches m "
    "JOIN cve_advisories a ON a.cve_id = m.cve_id "
    "LEFT JOIN cve_sources s ON s.id = m.source_id "
    "LEFT JOIN agents ag ON ag.id = m.agent_id "
    "LEFT JOIN cis c ON c.id = ag.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 0);
  cmdb_strbuf_append(
    sql,
    " UNION ALL "
    "SELECT pm.cve_id AS cve_id, a.title AS title, "
    "a.severity AS severity, a.cvss_score AS cvss_score, "
    "a.kev AS kev, a.epss AS epss, pm.status AS status, "
    "COALESCE(c.name, '') AS ci_name, '' AS agent_display_name, "
    "'' AS hostname, COALESCE(c.criticality, '') AS criticality, "
    "COALESCE(c.environment, '') AS environment, "
    "COALESCE(c.business_service, '') AS business_service, ");
  cmdb_strbuf_appendf(sql, "COALESCE(%s, '') AS exposure ",
                      CVE_MATCH_EXPOSURE_SUBQUERY);
  cmdb_strbuf_append(
    sql,
    "FROM cve_product_matches pm "
    "JOIN cve_advisories a ON a.cve_id = pm.cve_id "
    "LEFT JOIN cve_sources s ON s.id = pm.source_id "
    "LEFT JOIN cis c ON c.id = pm.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id");
  cve_match_append_branch_filters(sql, filter, 1);
  cmdb_strbuf_append(
    sql,
    ") AS q ORDER BY q.cve_id, q.ci_name COLLATE NOCASE, "
    "q.agent_display_name COLLATE NOCASE");
}

static void cve_match_bind_filter(sqlite3_stmt *stmt, const char *name,
                                  const char *value) {
  int index;

  if (value == NULL || value[0] == '\0') {
    return;
  }
  index = sqlite3_bind_parameter_index(stmt, name);
  if (index > 0) {
    sqlite3_bind_text(stmt, index, value, -1, SQLITE_TRANSIENT);
  }
}

static void cve_match_bind_filters(sqlite3_stmt *stmt,
                                   const cmdb_cve_match_filter_t *filter) {
  int index;

  if (filter == NULL) {
    return;
  }
  cve_match_bind_filter(stmt, ":cve_id", filter->cve_id);
  cve_match_bind_filter(stmt, ":ci_id", filter->ci_id);
  cve_match_bind_filter(stmt, ":severity", filter->severity);
  cve_match_bind_filter(stmt, ":status", filter->status);
  if (filter->query != NULL && filter->query[0] != '\0') {
    size_t length = strlen(filter->query);
    char *pattern = cmdb_malloc(length * 2 + 3);
    size_t out = 0;
    size_t i;
    if (pattern != NULL) {
      pattern[out++] = '%';
      for (i = 0; i < length; i++) {
        char c = filter->query[i];
        if (c == '\\' || c == '%' || c == '_') {
          pattern[out++] = '\\';
        }
        pattern[out++] = c;
      }
      pattern[out++] = '%';
      pattern[out] = '\0';
      index = sqlite3_bind_parameter_index(stmt, ":query");
      if (index > 0) {
        sqlite3_bind_text(stmt, index, pattern, -1, SQLITE_TRANSIENT);
      }
      free(pattern);
    }
  }
}

static void cve_match_copy_row(cmdb_cve_match_t *item, sqlite3_stmt *stmt) {
  memset(item, 0, sizeof(*item));
  (void)cve_copy_sql_text(item->id, sizeof(item->id), stmt, 0);
  (void)cve_copy_sql_text(item->cve_id, sizeof(item->cve_id), stmt, 1);
  (void)cve_copy_sql_text(item->title, sizeof(item->title), stmt, 2);
  (void)cve_copy_sql_text(item->severity, sizeof(item->severity), stmt, 3);
  item->cvss_score = sqlite3_column_double(stmt, 4);
  (void)cve_copy_sql_text(item->cvss_vector, sizeof(item->cvss_vector),
                          stmt, 5);
  (void)cve_copy_sql_text(item->published, sizeof(item->published), stmt, 6);
  (void)cve_copy_sql_text(item->modified, sizeof(item->modified), stmt, 7);
  item->kev = sqlite3_column_int(stmt, 8);
  item->epss = sqlite3_column_double(stmt, 9);
  (void)cve_copy_sql_text(item->source_id, sizeof(item->source_id), stmt, 10);
  (void)cve_copy_sql_text(item->source_name, sizeof(item->source_name), stmt,
                          11);
  (void)cve_copy_sql_text(item->agent_id, sizeof(item->agent_id), stmt, 12);
  (void)cve_copy_sql_text(item->agent_display_name,
                          sizeof(item->agent_display_name), stmt, 13);
  (void)cve_copy_sql_text(item->hostname, sizeof(item->hostname), stmt, 14);
  (void)cve_copy_sql_text(item->ci_id, sizeof(item->ci_id), stmt, 15);
  (void)cve_copy_sql_text(item->ci_name, sizeof(item->ci_name), stmt, 16);
  (void)cve_copy_sql_text(item->ci_type_name, sizeof(item->ci_type_name),
                          stmt, 17);
  (void)cve_copy_sql_text(item->app_key, sizeof(item->app_key), stmt, 18);
  (void)cve_copy_sql_text(item->package_name, sizeof(item->package_name),
                          stmt, 19);
  (void)cve_copy_sql_text(item->package_version,
                          sizeof(item->package_version), stmt, 20);
  (void)cve_copy_sql_text(item->package_source, sizeof(item->package_source),
                          stmt, 21);
  (void)cve_copy_sql_text(item->source_package,
                          sizeof(item->source_package), stmt, 22);
  (void)cve_copy_sql_text(item->fixed_version, sizeof(item->fixed_version),
                          stmt, 23);
  (void)cve_copy_sql_text(item->confidence, sizeof(item->confidence), stmt,
                          24);
  (void)cve_copy_sql_text(item->evidence, sizeof(item->evidence), stmt, 25);
  (void)cve_copy_sql_text(item->status, sizeof(item->status), stmt, 26);
  item->active = sqlite3_column_int(stmt, 27);
  (void)cve_copy_sql_text(item->note, sizeof(item->note), stmt, 28);
  (void)cve_copy_sql_text(item->first_seen_at, sizeof(item->first_seen_at),
                          stmt, 29);
  (void)cve_copy_sql_text(item->last_seen_at, sizeof(item->last_seen_at), stmt,
                          30);
  (void)cve_copy_sql_text(item->updated_at, sizeof(item->updated_at), stmt,
                          31);
  (void)cve_copy_sql_text(item->vendor, sizeof(item->vendor), stmt, 32);
  (void)cve_copy_sql_text(item->cpe, sizeof(item->cpe), stmt, 33);
  (void)cve_copy_sql_text(item->cwe_json, sizeof(item->cwe_json), stmt, 34);
  (void)cve_copy_sql_text(item->aliases_json, sizeof(item->aliases_json), stmt,
                          35);
  (void)cve_copy_sql_text(item->ssvc_json, sizeof(item->ssvc_json), stmt, 36);
  (void)cve_copy_sql_text(item->euvd_id, sizeof(item->euvd_id), stmt, 37);
  (void)cve_copy_sql_text(item->enrichment_json,
                          sizeof(item->enrichment_json), stmt, 38);
  (void)cve_copy_sql_text(item->owner, sizeof(item->owner), stmt, 39);
  (void)cve_copy_sql_text(item->justification, sizeof(item->justification), stmt,
                          40);
  (void)cve_copy_sql_text(item->mitigation, sizeof(item->mitigation), stmt, 41);
  (void)cve_copy_sql_text(item->expires_at, sizeof(item->expires_at), stmt, 42);
  (void)cve_copy_sql_text(item->vendor_status, sizeof(item->vendor_status),
                          stmt, 43);
  (void)cve_copy_sql_text(item->vendor_status_source,
                          sizeof(item->vendor_status_source), stmt, 44);
  (void)cve_copy_sql_text(item->vendor_status_note,
                          sizeof(item->vendor_status_note), stmt, 45);
  (void)cve_copy_sql_text(item->criticality, sizeof(item->criticality), stmt,
                          46);
  (void)cve_copy_sql_text(item->environment, sizeof(item->environment), stmt,
                          47);
  (void)cve_copy_sql_text(item->business_service,
                          sizeof(item->business_service), stmt, 48);
  (void)cve_copy_sql_text(item->exposure, sizeof(item->exposure), stmt, 49);
  cve_risk_calculate(item);
}

int cmdb_cve_matches_query(cmdb_db_t *db,
                           const cmdb_cve_match_filter_t *filter,
                           cmdb_cve_match_t **out, size_t *count,
                           size_t *total, cmdb_error_t *err) {
  cmdb_cve_match_filter_t empty;
  const cmdb_cve_match_filter_t *active_filter = filter;
  cmdb_strbuf_t base;
  cmdb_strbuf_t sql;
  cmdb_strbuf_t count_sql;
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_match_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  size_t limit = 0;
  size_t offset = 0;
  int rc;

  if (db == NULL || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE match query arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (total != NULL) {
    *total = 0;
  }
  if (cve_register_risk_function(db, err) != 0) {
    return -1;
  }
  memset(&empty, 0, sizeof(empty));
  if (active_filter == NULL) {
    active_filter = &empty;
  }
  limit = active_filter->limit;
  offset = active_filter->offset;
  cmdb_strbuf_init(&base);
  cmdb_strbuf_init(&sql);
  cmdb_strbuf_init(&count_sql);
  cve_match_append_base_sql(&base, active_filter);
  if (base.data == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE match query");
    goto fail;
  }
  if (total != NULL) {
    int count_rc;
    cmdb_strbuf_append(&count_sql, "SELECT COUNT(*) FROM (");
    cmdb_strbuf_append(&count_sql, base.data);
    cmdb_strbuf_append(&count_sql, ") AS q");
    if (sqlite3_prepare_v2(cmdb_db_sqlite(db), count_sql.data, -1, &stmt,
                           NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE match count: %s",
                     sqlite3_errmsg(cmdb_db_sqlite(db)));
      goto fail;
    }
    cve_match_bind_filters(stmt, active_filter);
    count_rc = sqlite3_step(stmt);
    if (count_rc == SQLITE_ROW) {
      sqlite3_int64 value = sqlite3_column_int64(stmt, 0);
      *total = value > 0 ? (size_t)value : 0;
    } else {
      sqlite3_finalize(stmt);
      stmt = NULL;
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot count CVE matches");
      goto fail;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
  }
  cmdb_strbuf_append(&sql, "SELECT q.*, ");
  cmdb_strbuf_append(&sql, CVE_MATCH_RISK_SCORE_SQL("q"));
  cmdb_strbuf_append(&sql, " AS risk_score FROM (");
  cmdb_strbuf_append(&sql, base.data);
  cmdb_strbuf_append(
    &sql,
    ") AS q ORDER BY q.active DESC, "
    "(q.status IN ('open','acknowledged')) DESC, risk_score DESC, "
    "q.cvss_score DESC, q.cve_id, "
    "q.ci_name COLLATE NOCASE, q.agent_display_name COLLATE NOCASE, "
    "q.package_name COLLATE NOCASE");
  if (limit > 0) {
    cmdb_strbuf_append(&sql, " LIMIT :limit OFFSET :offset");
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql.data, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE match list: %s",
                   sqlite3_errmsg(cmdb_db_sqlite(db)));
    goto fail;
  }
  cve_match_bind_filters(stmt, active_filter);
  if (limit > 0) {
    int index = sqlite3_bind_parameter_index(stmt, ":limit");
    if (index > 0) {
      sqlite3_bind_int64(stmt, index, (sqlite3_int64)limit);
    }
    index = sqlite3_bind_parameter_index(stmt, ":offset");
    if (index > 0) {
      sqlite3_bind_int64(stmt, index, (sqlite3_int64)offset);
    }
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_match_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 32 : capacity * 2;
      if (capacity == 0 && limit > 0 && limit < 32) {
        next = limit;
      }
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    cve_match_copy_row(item, stmt);
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE matches");
    goto fail;
  }
  if (used > 1) {
    qsort(items, used, sizeof(*items), cve_match_risk_compare);
  }
  cmdb_strbuf_free(&base);
  cmdb_strbuf_free(&sql);
  cmdb_strbuf_free(&count_sql);
  *out = items;
  *count = used;
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  free(items);
  cmdb_strbuf_free(&base);
  cmdb_strbuf_free(&sql);
  cmdb_strbuf_free(&count_sql);
  return -1;
}

int cmdb_cve_matches_list(cmdb_db_t *db, int include_inactive,
                          cmdb_cve_match_t **out, size_t *count,
                          cmdb_error_t *err) {
  cmdb_cve_match_filter_t filter;

  memset(&filter, 0, sizeof(filter));
  filter.include_inactive = include_inactive ? 1 : 0;
  return cmdb_cve_matches_query(db, &filter, out, count, NULL, err);
}

typedef struct {
  size_t active_matches;
  size_t actionable_matches;
  size_t handled_matches;
  size_t kev_matches;
  size_t unlinked_matches;
  size_t high_risk_matches;
  size_t critical_severity;
  size_t high_severity;
  size_t medium_severity;
  size_t low_severity;
  size_t unknown_severity;
  size_t critical_risk_matches;
  size_t high_risk_band_matches;
  long long risk_score;
} cve_match_stats_t;

static int cve_match_global_stats(cmdb_db_t *db, cve_match_stats_t *out,
                                  cmdb_error_t *err) {
  cmdb_cve_match_filter_t filter;
  cmdb_strbuf_t base;
  cmdb_strbuf_t sql;
  sqlite3_stmt *stmt = NULL;
  int rc;

  memset(&filter, 0, sizeof(filter));
  memset(out, 0, sizeof(*out));
  cmdb_strbuf_init(&base);
  cmdb_strbuf_init(&sql);
  cve_match_append_stats_sql(&base, &filter);
  if (base.data == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE match statistics");
    goto fail;
  }
  cmdb_strbuf_append(
    &sql,
    "SELECT q.status, q.severity, q.cvss_score, q.kev, q.epss, q.ci_id, "
    "q.criticality, q.environment, q.exposure FROM (");
  cmdb_strbuf_append(&sql, base.data);
  cmdb_strbuf_append(&sql, ") AS q");
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql.data, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE match statistics: %s",
                   sqlite3_errmsg(cmdb_db_sqlite(db)));
    goto fail;
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    const char *status = (const char *)sqlite3_column_text(stmt, 0);
    const char *severity = (const char *)sqlite3_column_text(stmt, 1);
    double cvss_score = sqlite3_column_double(stmt, 2);
    int kev = sqlite3_column_int(stmt, 3);
    double epss = sqlite3_column_double(stmt, 4);
    const char *ci_id = (const char *)sqlite3_column_text(stmt, 5);
    const char *criticality = (const char *)sqlite3_column_text(stmt, 6);
    const char *environment = (const char *)sqlite3_column_text(stmt, 7);
    const char *exposure = (const char *)sqlite3_column_text(stmt, 8);
    int actionable;
    int score;

    if (status == NULL) {
      status = "";
    }
    if (severity == NULL) {
      severity = "";
    }
    if (ci_id == NULL) {
      ci_id = "";
    }
    if (criticality == NULL) {
      criticality = "";
    }
    if (environment == NULL) {
      environment = "";
    }
    if (exposure == NULL) {
      exposure = "";
    }
    actionable = strcmp(status, "open") == 0 ||
                 strcmp(status, "acknowledged") == 0;
    score = cve_risk_score_values(severity, cvss_score, kev, epss,
                                  criticality, environment, exposure);
    out->active_matches++;
    if (kev) {
      out->kev_matches++;
    }
    if (ci_id[0] == '\0') {
      out->unlinked_matches++;
    }
    if (actionable) {
      out->actionable_matches++;
      out->risk_score += score;
      if (score >= 65) {
        out->high_risk_matches++;
      }
      if (score >= 85) {
        out->critical_risk_matches++;
      } else if (score >= 65) {
        out->high_risk_band_matches++;
      }
    } else {
      out->handled_matches++;
    }
    if (cve_risk_text_equal(severity, "critical")) {
      out->critical_severity++;
    } else if (cve_risk_text_equal(severity, "high")) {
      out->high_severity++;
    } else if (cve_risk_text_equal(severity, "medium")) {
      out->medium_severity++;
    } else if (cve_risk_text_equal(severity, "low")) {
      out->low_severity++;
    } else {
      out->unknown_severity++;
    }
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    stmt = NULL;
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE match statistics");
    goto fail;
  }
  cmdb_strbuf_free(&base);
  cmdb_strbuf_free(&sql);
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  cmdb_strbuf_free(&base);
  cmdb_strbuf_free(&sql);
  return -1;
}

int cmdb_cve_matches_summary(cmdb_db_t *db,
                             const cmdb_cve_match_filter_t *filter,
                             cmdb_cve_match_summary_t *out,
                             cmdb_error_t *err) {
  cve_match_stats_t stats;
  cmdb_cve_match_filter_t active_filter;
  cmdb_strbuf_t sql;
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_ci_match_count_t *by_ci = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  if (db == NULL || out == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE match summary arguments");
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (cve_match_global_stats(db, &stats, err) != 0) {
    return -1;
  }
  out->active_matches = stats.active_matches;
  out->kev_matches = stats.kev_matches;
  out->unlinked_matches = stats.unlinked_matches;
  out->high_risk_matches = stats.high_risk_matches;
  if (filter != NULL) {
    active_filter = *filter;
  } else {
    memset(&active_filter, 0, sizeof(active_filter));
  }
  active_filter.include_inactive = 0;
  active_filter.limit = 0;
  active_filter.offset = 0;
  cmdb_strbuf_init(&sql);
  cve_match_append_ci_counts_sql(&sql, &active_filter);
  if (sql.data == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE match summary");
    goto fail;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql.data, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE match summary: %s",
                   sqlite3_errmsg(cmdb_db_sqlite(db)));
    goto fail;
  }
  cve_match_bind_filters(stmt, &active_filter);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_ci_match_count_t *item;
    size_t count = (size_t)sqlite3_column_int64(stmt, 1);
    if (used == capacity) {
      size_t next = capacity == 0 ? 16 : capacity * 2;
      by_ci = cmdb_realloc(by_ci, next * sizeof(*by_ci));
      capacity = next;
    }
    item = &by_ci[used++];
    memset(item, 0, sizeof(*item));
    (void)cve_copy_sql_text(item->ci_id, sizeof(item->ci_id), stmt, 0);
    item->match_count = count;
    out->filtered_total += count;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE match summary");
    goto fail;
  }
  out->by_ci = by_ci;
  out->by_ci_count = used;
  cmdb_strbuf_free(&sql);
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  free(by_ci);
  cmdb_strbuf_free(&sql);
  memset(out, 0, sizeof(*out));
  return -1;
}

void cmdb_cve_matches_summary_free(cmdb_cve_match_summary_t *summary) {
  if (summary == NULL) {
    return;
  }
  free(summary->by_ci);
  memset(summary, 0, sizeof(*summary));
}

static int cve_match_group_compare(const void *left, const void *right) {
  const cmdb_cve_match_group_t *a = (const cmdb_cve_match_group_t *)left;
  const cmdb_cve_match_group_t *b = (const cmdb_cve_match_group_t *)right;

  if (a->risk_score != b->risk_score) {
    return b->risk_score > a->risk_score ? 1 : -1;
  }
  if (a->cvss_score != b->cvss_score) {
    return b->cvss_score > a->cvss_score ? 1 : -1;
  }
  return strcmp(a->cve_id, b->cve_id);
}

static void cve_match_group_add_host(cmdb_cve_match_group_t *group,
                                     const char *host) {
  size_t i;

  if (host == NULL || host[0] == '\0') {
    host = "Unlinked agent";
  }
  for (i = 0; i < group->host_stored; i++) {
    if (strcmp(group->hosts[i], host) == 0) {
      return;
    }
  }
  group->host_count++;
  if (group->host_stored < sizeof(group->hosts) /
                               sizeof(group->hosts[0])) {
    (void)cmdb_str_copy(group->hosts[group->host_stored],
                        sizeof(group->hosts[0]), host);
    group->host_stored++;
  }
}

int cmdb_cve_match_groups(cmdb_db_t *db,
                          const cmdb_cve_match_filter_t *filter,
                          cmdb_cve_match_group_t **out, size_t *count,
                          size_t *total, cmdb_error_t *err) {
  cmdb_cve_match_filter_t active_filter;
  cmdb_strbuf_t sql;
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_match_group_t *groups = NULL;
  size_t used = 0;
  size_t capacity = 0;
  size_t limit;
  size_t offset;
  size_t i;
  int rc;

  if (db == NULL || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE match group arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (total != NULL) {
    *total = 0;
  }
  if (filter != NULL) {
    active_filter = *filter;
  } else {
    memset(&active_filter, 0, sizeof(active_filter));
  }
  active_filter.include_inactive = 0;
  limit = active_filter.limit == 0 ? 200 : active_filter.limit;
  offset = active_filter.offset;
  active_filter.limit = 0;
  active_filter.offset = 0;
  cmdb_strbuf_init(&sql);
  cve_match_append_groups_sql(&sql, &active_filter);
  if (sql.data == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate CVE match groups");
    goto fail;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql.data, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE match groups: %s",
                   sqlite3_errmsg(cmdb_db_sqlite(db)));
    goto fail;
  }
  cve_match_bind_filters(stmt, &active_filter);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    const char *cve_id = (const char *)sqlite3_column_text(stmt, 0);
    const char *severity = (const char *)sqlite3_column_text(stmt, 2);
    double cvss_score = sqlite3_column_double(stmt, 3);
    int kev = sqlite3_column_int(stmt, 4);
    double epss = sqlite3_column_double(stmt, 5);
    const char *criticality = (const char *)sqlite3_column_text(stmt, 10);
    const char *environment = (const char *)sqlite3_column_text(stmt, 11);
    const char *exposure = (const char *)sqlite3_column_text(stmt, 13);
    cmdb_cve_match_group_t *group;
    const char *host;
    int risk_score;
    size_t slot;

    if (cve_id == NULL) {
      cve_id = "";
    }
    if (severity == NULL) {
      severity = "";
    }
    if (criticality == NULL) {
      criticality = "";
    }
    if (environment == NULL) {
      environment = "";
    }
    if (exposure == NULL) {
      exposure = "";
    }
    risk_score = cve_risk_score_values(severity, cvss_score, kev, epss,
                                       criticality, environment, exposure);
    if (used == 0 || strcmp(groups[used - 1].cve_id, cve_id) != 0) {
      if (used == capacity) {
        size_t next = capacity == 0 ? 64 : capacity * 2;
        groups = cmdb_realloc(groups, next * sizeof(*groups));
        capacity = next;
      }
      group = &groups[used++];
      memset(group, 0, sizeof(*group));
      (void)cmdb_str_copy(group->cve_id, sizeof(group->cve_id), cve_id);
      (void)cve_copy_sql_text(group->title, sizeof(group->title), stmt, 1);
      (void)cmdb_str_copy(group->severity, sizeof(group->severity),
                          severity);
      group->cvss_score = cvss_score;
      group->kev = kev;
      group->epss = epss;
      group->top_risk_score = -1;
    } else {
      group = &groups[used - 1];
    }
    if (group->match_count == 0 || risk_score > group->top_risk_score) {
      group->top_risk_score = risk_score;
      group->risk_score = risk_score;
      cve_match_risk_band_text(risk_score, group->risk_band,
                               sizeof(group->risk_band));
      cve_match_risk_band_text(risk_score, group->top_risk_band,
                               sizeof(group->top_risk_band));
      (void)cve_copy_sql_text(group->top_status, sizeof(group->top_status), stmt,
                              6);
      (void)cve_copy_sql_text(group->top_criticality,
                              sizeof(group->top_criticality), stmt, 10);
      (void)cve_copy_sql_text(group->top_environment,
                              sizeof(group->top_environment), stmt, 11);
      (void)cve_copy_sql_text(group->top_business_service,
                              sizeof(group->top_business_service), stmt, 12);
      (void)cve_copy_sql_text(group->top_exposure, sizeof(group->top_exposure),
                              stmt, 13);
    }
    group->match_count++;
    {
      const char *status = (const char *)sqlite3_column_text(stmt, 6);
      slot = cve_match_status_slot(status);
      if (slot < sizeof(group->status_counts) /
                   sizeof(group->status_counts[0])) {
        group->status_counts[slot]++;
      }
    }
    host = (const char *)sqlite3_column_text(stmt, 7);
    if (host == NULL || host[0] == '\0') {
      host = (const char *)sqlite3_column_text(stmt, 8);
    }
    if (host == NULL || host[0] == '\0') {
      host = (const char *)sqlite3_column_text(stmt, 9);
    }
    cve_match_group_add_host(group, host != NULL ? host : "");
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE match groups");
    goto fail;
  }
  if (used > 1) {
    qsort(groups, used, sizeof(*groups), cve_match_group_compare);
  }
  if (total != NULL) {
    *total = used;
  }
  if (offset > used) {
    offset = used;
  }
  if (limit > used - offset) {
    limit = used - offset;
  }
  if (limit > 0) {
    cmdb_cve_match_group_t *page = cmdb_calloc(limit, sizeof(*page));
    for (i = 0; i < limit; i++) {
      page[i] = groups[offset + i];
    }
    free(groups);
    groups = page;
  } else {
    free(groups);
    groups = NULL;
  }
  cmdb_strbuf_free(&sql);
  *out = groups;
  *count = limit;
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  free(groups);
  cmdb_strbuf_free(&sql);
  return -1;
}

void cmdb_cve_match_groups_free(cmdb_cve_match_group_t *groups) {
  free(groups);
}

int cmdb_cve_vendor_matches_list(cmdb_db_t *db, const char *source_prefix,
                                 cmdb_cve_vendor_match_t **out, size_t *count,
                                 cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_vendor_match_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;
  int index;

  if (db == NULL || out == NULL || count == NULL ||
      source_prefix == NULL || source_prefix[0] == '\0' ||
      !cve_valid_text(source_prefix, 63)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE vendor match query arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, cve_id, source_id, package_name, source_package, "
        "       vendor_status, vendor_status_source FROM ("
        "SELECT m.id AS id, m.cve_id AS cve_id, m.source_id AS source_id, "
        "       m.package_name AS package_name, "
        "       COALESCE(m.source_package, '') AS source_package, "
        "       m.vendor_status AS vendor_status, "
        "       m.vendor_status_source AS vendor_status_source "
        "FROM cve_matches m WHERE m.active = 1 AND "
        "  substr(m.source_id, 1, length(:prefix)) = :prefix "
        "UNION ALL "
        "SELECT pm.id AS id, pm.cve_id AS cve_id, pm.source_id AS source_id, "
        "       pm.product_name AS package_name, '' AS source_package, "
        "       pm.vendor_status AS vendor_status, "
        "       pm.vendor_status_source AS vendor_status_source "
        "FROM cve_product_matches pm WHERE pm.active = 1 AND "
        "  substr(pm.source_id, 1, length(:prefix)) = :prefix"
        ") ORDER BY cve_id, id;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE vendor match list");
    return -1;
  }
  index = sqlite3_bind_parameter_index(stmt, ":prefix");
  if (index > 0) {
    sqlite3_bind_text(stmt, index, source_prefix, -1, SQLITE_TRANSIENT);
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_vendor_match_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 64 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    (void)cve_copy_sql_text(item->id, sizeof(item->id), stmt, 0);
    (void)cve_copy_sql_text(item->cve_id, sizeof(item->cve_id), stmt, 1);
    (void)cve_copy_sql_text(item->source_id, sizeof(item->source_id), stmt, 2);
    (void)cve_copy_sql_text(item->package_name, sizeof(item->package_name),
                            stmt, 3);
    (void)cve_copy_sql_text(item->source_package,
                            sizeof(item->source_package), stmt, 4);
    (void)cve_copy_sql_text(item->vendor_status,
                            sizeof(item->vendor_status), stmt, 5);
    (void)cve_copy_sql_text(item->vendor_status_source,
                            sizeof(item->vendor_status_source), stmt, 6);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE vendor match list");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_cve_vendor_matches_free(cmdb_cve_vendor_match_t *matches) {
  free(matches);
}

void cmdb_cve_matches_free(cmdb_cve_match_t *matches) {
  free(matches);
}

int cmdb_cve_advisory_get(cmdb_db_t *db, const char *cve_id,
                          cmdb_cve_advisory_t *out, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || cve_id == NULL || cve_id[0] == '\0' || out == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid CVE advisory ID");
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT cve_id, title, description, severity, cvss_score, "
        "       cvss_vector, published, modified, kev, epss, references_json, "
        "       cwe_json, ssvc_json, aliases_json, euvd_id, enrichment_json, "
        "       source_id, updated_at "
        "FROM cve_advisories WHERE cve_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE advisory");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    if (rc == SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "CVE advisory not found");
    } else {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE advisory");
    }
    return -1;
  }
  (void)cve_copy_sql_text(out->cve_id, sizeof(out->cve_id), stmt, 0);
  (void)cve_copy_sql_text(out->title, sizeof(out->title), stmt, 1);
  out->description = cve_sql_dup_text(stmt, 2, "");
  (void)cve_copy_sql_text(out->severity, sizeof(out->severity), stmt, 3);
  out->cvss_score = sqlite3_column_double(stmt, 4);
  (void)cve_copy_sql_text(out->cvss_vector, sizeof(out->cvss_vector), stmt, 5);
  (void)cve_copy_sql_text(out->published, sizeof(out->published), stmt, 6);
  (void)cve_copy_sql_text(out->modified, sizeof(out->modified), stmt, 7);
  out->kev = sqlite3_column_int(stmt, 8);
  out->epss = sqlite3_column_double(stmt, 9);
  out->references_json = cve_sql_dup_text(stmt, 10, "[]");
  out->cwe_json = cve_sql_dup_text(stmt, 11, "[]");
  out->ssvc_json = cve_sql_dup_text(stmt, 12, "{}");
  out->aliases_json = cve_sql_dup_text(stmt, 13, "[]");
  (void)cve_copy_sql_text(out->euvd_id, sizeof(out->euvd_id), stmt, 14);
  out->enrichment_json = cve_sql_dup_text(stmt, 15, "{}");
  (void)cve_copy_sql_text(out->source_id, sizeof(out->source_id), stmt, 16);
  (void)cve_copy_sql_text(out->updated_at, sizeof(out->updated_at), stmt, 17);
  sqlite3_finalize(stmt);
  if (out->description == NULL || out->references_json == NULL ||
      out->cwe_json == NULL || out->ssvc_json == NULL ||
      out->aliases_json == NULL || out->enrichment_json == NULL) {
    cmdb_cve_advisory_free(out);
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot allocate CVE advisory");
    return -1;
  }
  return 0;
}

void cmdb_cve_advisory_free(cmdb_cve_advisory_t *advisory) {
  if (advisory == NULL) {
    return;
  }
  free(advisory->description);
  free(advisory->references_json);
  free(advisory->cwe_json);
  free(advisory->ssvc_json);
  free(advisory->aliases_json);
  free(advisory->enrichment_json);
  advisory->description = NULL;
  advisory->references_json = NULL;
  advisory->cwe_json = NULL;
  advisory->ssvc_json = NULL;
  advisory->aliases_json = NULL;
  advisory->enrichment_json = NULL;
}

int cmdb_cve_enrichment_pending_filtered(cmdb_db_t *db, const char *source_id,
                                         const char *match_prefix,
                                         const char *stale_before,
                                         size_t limit,
                                         cmdb_cve_enrichment_pending_t **out,
                                         size_t *count, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_enrichment_pending_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  const char *prefix = match_prefix != NULL ? match_prefix : "";
  int filtered = prefix[0] != '\0';
  int rc;

  if (db == NULL || source_id == NULL || source_id[0] == '\0' ||
      !cve_valid_text(source_id, 63) ||
      !cve_valid_text(stale_before, 31) || !cve_valid_text(prefix, 63) ||
      limit == 0 || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE enrichment pending arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        filtered
          ? "SELECT m.cve_id, COALESCE(e.status, ''), "
            "       COALESCE(e.fetched_at, '') "
            "FROM ("
            "  SELECT cve_id FROM cve_matches "
            "  WHERE active = 1 AND source_id LIKE ? || '%' "
            "  UNION "
            "  SELECT cve_id FROM cve_product_matches "
            "  WHERE active = 1 AND source_id LIKE ? || '%'"
            ") m "
            "LEFT JOIN cve_enrichment e "
            "  ON e.cve_id = m.cve_id AND e.source_id = ? "
            "WHERE e.fetched_at IS NULL OR "
            "      (? <> '' AND e.fetched_at <= ?) "
            "ORDER BY m.cve_id LIMIT ?;"
          : "SELECT m.cve_id, COALESCE(e.status, ''), "
            "       COALESCE(e.fetched_at, '') "
            "FROM ("
            "  SELECT cve_id FROM cve_matches WHERE active = 1 "
            "  UNION "
            "  SELECT cve_id FROM cve_product_matches WHERE active = 1"
            ") m "
            "LEFT JOIN cve_enrichment e "
            "  ON e.cve_id = m.cve_id AND e.source_id = ? "
            "WHERE e.fetched_at IS NULL OR "
            "      (? <> '' AND e.fetched_at <= ?) "
            "ORDER BY m.cve_id LIMIT ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE enrichment pending list");
    return -1;
  }
  if (filtered) {
    sqlite3_bind_text(stmt, 1, prefix, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, prefix, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, source_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, stale_before != NULL ? stale_before : "", -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, stale_before != NULL ? stale_before : "", -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)limit);
  } else {
    sqlite3_bind_text(stmt, 1, source_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, stale_before != NULL ? stale_before : "", -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, stale_before != NULL ? stale_before : "", -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)limit);
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_enrichment_pending_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 16 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    (void)cve_copy_sql_text(item->cve_id, sizeof(item->cve_id), stmt, 0);
    (void)cve_copy_sql_text(item->status, sizeof(item->status), stmt, 1);
    (void)cve_copy_sql_text(item->fetched_at, sizeof(item->fetched_at), stmt,
                            2);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE enrichment pending list");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

int cmdb_cve_enrichment_pending(cmdb_db_t *db, const char *source_id,
                                const char *stale_before, size_t limit,
                                cmdb_cve_enrichment_pending_t **out,
                                size_t *count, cmdb_error_t *err) {
  return cmdb_cve_enrichment_pending_filtered(db, source_id, "",
                                              stale_before, limit, out, count,
                                              err);
}

void cmdb_cve_enrichment_pending_free(cmdb_cve_enrichment_pending_t *items) {
  free(items);
}

int cmdb_cve_match_set_triage(cmdb_db_t *db, const char *match_id,
                              const cmdb_cve_triage_t *triage,
                              cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char old_status[32];
  char cve_id[CMDB_CVE_ID_LEN];
  char now[21];
  int product = 0;
  int found = 0;
  int rc;
  const char *note;

  if (db == NULL || match_id == NULL || !cmdb_uuid_valid(match_id) ||
      !cve_triage_valid(triage, err)) {
    if (err != NULL && err->code == CMDB_OK) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE match status");
    }
    return -1;
  }
  note = cve_text_or_empty(triage->note);
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, CVE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT cve_id, status FROM cve_matches WHERE id = ?;", -1, &stmt,
        NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE match lookup");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, match_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    cmdb_str_copy(cve_id, sizeof(cve_id),
                  (const char *)sqlite3_column_text(stmt, 0));
    cmdb_str_copy(old_status, sizeof(old_status),
                  (const char *)sqlite3_column_text(stmt, 1));
    found = 1;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (!found) {
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE match");
      goto fail;
    }
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "SELECT cve_id, status FROM cve_product_matches WHERE id = ?;", -1,
          &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE product match lookup");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, match_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
      cmdb_str_copy(cve_id, sizeof(cve_id),
                    (const char *)sqlite3_column_text(stmt, 0));
      cmdb_str_copy(old_status, sizeof(old_status),
                    (const char *)sqlite3_column_text(stmt, 1));
      found = 1;
      product = 1;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
  }
  if (!found) {
    if (rc == SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "CVE match not found");
    } else {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE match");
    }
    goto fail;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        product
          ? "UPDATE cve_product_matches SET status = ?, note = ?, owner = ?, "
            "justification = ?, mitigation = ?, expires_at = ?, "
            "updated_at = ? WHERE id = ?;"
          : "UPDATE cve_matches SET status = ?, note = ?, owner = ?, "
            "justification = ?, mitigation = ?, expires_at = ?, "
            "updated_at = ? WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE match update");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, triage->status, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, note, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, cve_text_or_empty(triage->owner), -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, cve_text_or_empty(triage->justification), -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, cve_text_or_empty(triage->mitigation), -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, cve_text_or_empty(triage->expires_at), -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, match_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot update CVE match");
    goto fail;
  }
  if (cve_event_insert_impl(db, product, match_id, now, cmdb_audit_actor(),
                            old_status, triage->status, note, "status",
                            err) != 0 ||
      cve_audit_triage(db, match_id, cve_id, triage, err) != 0) {
    goto fail;
  }
  if (cmdb_db_savepoint_release(db, CVE_SAVEPOINT, err) != 0) {
    return -1;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, CVE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_cve_match_set_status(cmdb_db_t *db, const char *match_id,
                              const char *status, const char *note,
                              cmdb_error_t *err) {
  cmdb_cve_triage_t triage;

  memset(&triage, 0, sizeof(triage));
  triage.status = status;
  triage.note = note;
  return cmdb_cve_match_set_triage(db, match_id, &triage, err);
}

typedef struct {
  char id[37];
  char old_status[32];
  int product;
} cve_bulk_match_row_t;

int cmdb_cve_set_cve_triage(cmdb_db_t *db, const char *cve_id,
                            const cmdb_cve_triage_t *triage,
                            size_t *updated, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cve_bulk_match_row_t *rows = NULL;
  size_t count = 0;
  size_t capacity = 0;
  size_t i;
  char now[21];
  int exists;
  int rc;
  const char *status;
  const char *note;
  const char *owner;
  const char *justification;
  const char *mitigation;
  const char *expires_at;

  if (updated != NULL) {
    *updated = 0;
  }
  if (db == NULL || cve_id == NULL || cve_id[0] == '\0' ||
      !cve_valid_text(cve_id, 63) || !cve_triage_valid(triage, err)) {
    if (err != NULL && err->code == CMDB_OK) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CVE bulk status");
    }
    return -1;
  }
  status = triage->status;
  note = cve_text_or_empty(triage->note);
  owner = cve_text_or_empty(triage->owner);
  justification = cve_text_or_empty(triage->justification);
  mitigation = cve_text_or_empty(triage->mitigation);
  expires_at = cve_text_or_empty(triage->expires_at);
  exists = cve_row_exists(db,
                          "SELECT 1 FROM cve_advisories WHERE cve_id = ?;",
                          cve_id, err);
  if (exists <= 0) {
    if (exists == 0) {
      cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "CVE advisory not found");
    }
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, CVE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, status, 0 FROM cve_matches "
        "WHERE cve_id = ?1 AND active = 1 "
        "UNION ALL "
        "SELECT id, status, 1 FROM cve_product_matches "
        "WHERE cve_id = ?1 AND active = 1;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE bulk status matches");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cve_bulk_match_row_t *row;
    if (count == capacity) {
      size_t next = capacity == 0 ? 16 : capacity * 2;
      rows = cmdb_realloc(rows, next * sizeof(*rows));
      capacity = next;
    }
    row = &rows[count++];
    memset(row, 0, sizeof(*row));
    (void)cmdb_str_copy(row->id, sizeof(row->id),
                        (const char *)sqlite3_column_text(stmt, 0));
    (void)cmdb_str_copy(row->old_status, sizeof(row->old_status),
                        (const char *)sqlite3_column_text(stmt, 1));
    row->product = sqlite3_column_int(stmt, 2);
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE bulk status matches");
    goto fail;
  }
  for (i = 0; i < count; i++) {
    char sql[256];
    (void)snprintf(sql, sizeof(sql),
                   "UPDATE %s SET status = ?, note = ?, owner = ?, "
                   "justification = ?, mitigation = ?, expires_at = ?, "
                   "updated_at = ? WHERE id = ?;",
                   rows[i].product ? "cve_product_matches" : "cve_matches");
    if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql, -1, &stmt, NULL) !=
        SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE bulk status update");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, justification, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, mitigation, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, expires_at, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, rows[i].id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot update CVE bulk match status");
      goto fail;
    }
    if (cve_event_insert_impl(db, rows[i].product, rows[i].id, now,
                              cmdb_audit_actor(), rows[i].old_status, status,
                              note, "status", err) != 0 ||
        cve_audit_triage(db, rows[i].id, cve_id, triage, err) != 0) {
      goto fail;
    }
  }
  if (strcmp(status, "open") == 0) {
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "DELETE FROM cve_dispositions WHERE cve_id = ?;", -1, &stmt,
          NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE disposition clear");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  } else {
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "INSERT INTO cve_dispositions"
          "(cve_id, status, note, owner, justification, mitigation, "
          " expires_at, actor, updated_at) "
          "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) "
          "ON CONFLICT(cve_id) DO UPDATE SET status = excluded.status, "
          "note = excluded.note, owner = excluded.owner, "
          "justification = excluded.justification, "
          "mitigation = excluded.mitigation, "
          "expires_at = excluded.expires_at, actor = excluded.actor, "
          "updated_at = excluded.updated_at;",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare CVE disposition update");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, note, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, justification, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, mitigation, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, expires_at, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, cmdb_audit_actor(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, now, -1, SQLITE_TRANSIENT);
  }
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot update CVE disposition");
    goto fail;
  }
  {
    cJSON *detail = cJSON_CreateObject();
    char *json;
    if (detail == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL,
                     "Cannot create CVE bulk audit detail");
      goto fail;
    }
    cJSON_AddStringToObject(detail, "cve_id", cve_id);
    cJSON_AddStringToObject(detail, "status", status);
    cJSON_AddStringToObject(detail, "note", note);
    cJSON_AddStringToObject(detail, "owner", owner);
    cJSON_AddStringToObject(detail, "justification", justification);
    cJSON_AddStringToObject(detail, "mitigation", mitigation);
    cJSON_AddStringToObject(detail, "expires_at", expires_at);
    cJSON_AddNumberToObject(detail, "updated", (double)count);
    json = cJSON_PrintUnformatted(detail);
    cJSON_Delete(detail);
    if (json == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL,
                     "Cannot create CVE bulk audit detail");
      goto fail;
    }
    rc = cmdb_audit_add(db, cmdb_audit_actor(), "update-status-bulk", "cve",
                        cve_id, json, err);
    free(json);
    if (rc != 0) {
      goto fail;
    }
  }
  if (cmdb_db_savepoint_release(db, CVE_SAVEPOINT, err) != 0) {
    free(rows);
    return -1;
  }
  if (updated != NULL) {
    *updated = count;
  }
  free(rows);
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  free(rows);
  (void)cmdb_db_savepoint_rollback(db, CVE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_cve_set_cve_status(cmdb_db_t *db, const char *cve_id,
                            const char *status, const char *note,
                            size_t *updated, cmdb_error_t *err) {
  cmdb_cve_triage_t triage;

  memset(&triage, 0, sizeof(triage));
  triage.status = status;
  triage.note = note;
  return cmdb_cve_set_cve_triage(db, cve_id, &triage, updated, err);
}

int cmdb_cve_expire_risks(cmdb_db_t *db, const char *today,
                          size_t *expired, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char now[21];
  int rc;
  int product;
  size_t count = 0;

  if (expired != NULL) {
    *expired = 0;
  }
  if (db == NULL || today == NULL || !cve_valid_date(today)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid risk expiry date");
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, CVE_SAVEPOINT, err) != 0) {
    return -1;
  }
  for (product = 0; product <= 1; product++) {
    const char *table = product ? "cve_product_matches" : "cve_matches";
    char select_sql[320];
    char update_sql[320];
    (void)snprintf(select_sql, sizeof(select_sql),
                   "SELECT id, cve_id FROM %s WHERE active = 1 AND "
                   "status = 'accepted_risk' AND expires_at <> '' AND "
                   "expires_at < ? ORDER BY id;",
                   table);
    if (sqlite3_prepare_v2(cmdb_db_sqlite(db), select_sql, -1, &stmt, NULL) !=
        SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare expired risk lookup");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, today, -1, SQLITE_TRANSIENT);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
      char id[37];
      char cve_id[CMDB_CVE_ID_LEN];
      cmdb_str_copy(id, sizeof(id),
                    (const char *)sqlite3_column_text(stmt, 0));
      cmdb_str_copy(cve_id, sizeof(cve_id),
                    (const char *)sqlite3_column_text(stmt, 1));
      sqlite3_finalize(stmt);
      stmt = NULL;
      (void)snprintf(update_sql, sizeof(update_sql),
                     "UPDATE %s SET status = 'open', note = ?, owner = '', "
                     "justification = '', mitigation = '', expires_at = '', "
                     "updated_at = ? WHERE id = ?;",
                     table);
      if (sqlite3_prepare_v2(cmdb_db_sqlite(db), update_sql, -1, &stmt,
                             NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot prepare expired risk update");
        goto fail;
      }
      sqlite3_bind_text(stmt, 1, "Risk acceptance expired", -1,
                        SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 2, now, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(stmt, 3, id, -1, SQLITE_TRANSIENT);
      rc = sqlite3_step(stmt);
      sqlite3_finalize(stmt);
      stmt = NULL;
      if (rc != SQLITE_DONE) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot expire accepted risk match");
        goto fail;
      }
      if (cve_event_insert_impl(db, product, id, now, "system:cve-sync",
                                "accepted_risk", "open",
                                "Risk acceptance expired", "expired",
                                err) != 0 ||
          cve_audit_status(db, id, cve_id, "open",
                           "Risk acceptance expired", err) != 0) {
        goto fail;
      }
      count++;
      if (sqlite3_prepare_v2(cmdb_db_sqlite(db), select_sql, -1, &stmt,
                             NULL) != SQLITE_OK) {
        cmdb_error_set(err, CMDB_ERR_DATABASE,
                       "Cannot prepare expired risk lookup");
        goto fail;
      }
      sqlite3_bind_text(stmt, 1, today, -1, SQLITE_TRANSIENT);
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot read expired accepted risks");
      goto fail;
    }
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "DELETE FROM cve_dispositions WHERE status = 'accepted_risk' AND "
        "(expires_at = '' OR expires_at < ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare expired disposition cleanup");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, today, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot clean expired dispositions");
    goto fail;
  }
  if (cmdb_db_savepoint_release(db, CVE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (expired != NULL) {
    *expired = count;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, CVE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_cve_history_capture(cmdb_db_t *db, const char *trigger,
                             cmdb_error_t *err) {
  cmdb_cve_ci_assessment_t *assessments = NULL;
  cve_match_stats_t stats;
  size_t assessment_count = 0;
  size_t i;
  size_t total_cis, affected_cis, handled_cis, no_matches_cis, unassessed_cis;
  size_t actionable_matches = 0;
  size_t handled_matches = 0;
  size_t critical_matches = 0;
  size_t high_matches = 0;
  size_t medium_matches = 0;
  size_t low_matches = 0;
  size_t unknown_matches = 0;
  size_t kev_matches = 0;
  size_t critical_risk_matches = 0;
  size_t high_risk_matches = 0;
  long long risk_score = 0;
  char now[21];
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || !cve_valid_text(trigger, 31)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE history trigger");
    return -1;
  }
  if (trigger == NULL || trigger[0] == '\0') {
    trigger = "manual";
  }
  if (cmdb_cve_assessments_list(db, &assessments, &assessment_count, err) !=
          0 ||
      cve_match_global_stats(db, &stats, err) != 0) {
    cmdb_cve_assessments_free(assessments);
    return -1;
  }
  total_cis = affected_cis = handled_cis = no_matches_cis = unassessed_cis = 0;
  for (i = 0; i < assessment_count; i++) {
    total_cis++;
    if (strcmp(assessments[i].assessment, "affected") == 0) {
      affected_cis++;
    } else if (strcmp(assessments[i].assessment, "handled") == 0) {
      handled_cis++;
    } else if (strcmp(assessments[i].assessment, "no_matches") == 0) {
      no_matches_cis++;
    } else {
      unassessed_cis++;
    }
  }
  actionable_matches = stats.actionable_matches;
  handled_matches = stats.handled_matches;
  critical_matches = stats.critical_severity;
  high_matches = stats.high_severity;
  medium_matches = stats.medium_severity;
  low_matches = stats.low_severity;
  unknown_matches = stats.unknown_severity;
  kev_matches = stats.kev_matches;
  critical_risk_matches = stats.critical_risk_matches;
  high_risk_matches = stats.high_risk_band_matches;
  risk_score = stats.risk_score;
  cmdb_cve_assessments_free(assessments);
  cmdb_iso8601_now(now);
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO cve_posture_history"
        "(captured_at, trigger, total_cis, affected_cis, handled_cis, "
        " no_matches_cis, unassessed_cis, active_matches, actionable_matches, "
        " handled_matches, critical_matches, high_matches, medium_matches, "
        " low_matches, unknown_matches, kev_matches, critical_risk_matches, "
        " high_risk_matches, risk_score) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE history insert");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, trigger, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 3, (sqlite3_int64)total_cis);
  sqlite3_bind_int64(stmt, 4, (sqlite3_int64)affected_cis);
  sqlite3_bind_int64(stmt, 5, (sqlite3_int64)handled_cis);
  sqlite3_bind_int64(stmt, 6, (sqlite3_int64)no_matches_cis);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)unassessed_cis);
  sqlite3_bind_int64(stmt, 8, (sqlite3_int64)stats.active_matches);
  sqlite3_bind_int64(stmt, 9, (sqlite3_int64)actionable_matches);
  sqlite3_bind_int64(stmt, 10, (sqlite3_int64)handled_matches);
  sqlite3_bind_int64(stmt, 11, (sqlite3_int64)critical_matches);
  sqlite3_bind_int64(stmt, 12, (sqlite3_int64)high_matches);
  sqlite3_bind_int64(stmt, 13, (sqlite3_int64)medium_matches);
  sqlite3_bind_int64(stmt, 14, (sqlite3_int64)low_matches);
  sqlite3_bind_int64(stmt, 15, (sqlite3_int64)unknown_matches);
  sqlite3_bind_int64(stmt, 16, (sqlite3_int64)kev_matches);
  sqlite3_bind_int64(stmt, 17, (sqlite3_int64)critical_risk_matches);
  sqlite3_bind_int64(stmt, 18, (sqlite3_int64)high_risk_matches);
  sqlite3_bind_int64(stmt, 19, (sqlite3_int64)risk_score);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot write CVE posture history");
    return -1;
  }
  return 0;
}

int cmdb_cve_history_list(cmdb_db_t *db, size_t limit,
                          cmdb_cve_history_t **out, size_t *count,
                          cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_history_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  if (db == NULL || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE history list arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (limit == 0) {
    limit = 200;
  }
  if (limit > 1000) {
    limit = 1000;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, captured_at, trigger, total_cis, affected_cis, "
        "       handled_cis, no_matches_cis, unassessed_cis, active_matches, "
        "       actionable_matches, handled_matches, critical_matches, "
        "       high_matches, medium_matches, low_matches, unknown_matches, "
        "       kev_matches, critical_risk_matches, high_risk_matches, "
        "       risk_score "
        "FROM cve_posture_history "
        "ORDER BY captured_at DESC, id DESC LIMIT ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CVE history list");
    return -1;
  }
  sqlite3_bind_int64(stmt, 1, (sqlite3_int64)limit);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_history_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 16 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    item->id = (long long)sqlite3_column_int64(stmt, 0);
    (void)cve_copy_sql_text(item->captured_at, sizeof(item->captured_at),
                            stmt, 1);
    (void)cve_copy_sql_text(item->trigger, sizeof(item->trigger), stmt, 2);
    item->total_cis = (size_t)sqlite3_column_int64(stmt, 3);
    item->affected_cis = (size_t)sqlite3_column_int64(stmt, 4);
    item->handled_cis = (size_t)sqlite3_column_int64(stmt, 5);
    item->no_matches_cis = (size_t)sqlite3_column_int64(stmt, 6);
    item->unassessed_cis = (size_t)sqlite3_column_int64(stmt, 7);
    item->active_matches = (size_t)sqlite3_column_int64(stmt, 8);
    item->actionable_matches = (size_t)sqlite3_column_int64(stmt, 9);
    item->handled_matches = (size_t)sqlite3_column_int64(stmt, 10);
    item->critical_matches = (size_t)sqlite3_column_int64(stmt, 11);
    item->high_matches = (size_t)sqlite3_column_int64(stmt, 12);
    item->medium_matches = (size_t)sqlite3_column_int64(stmt, 13);
    item->low_matches = (size_t)sqlite3_column_int64(stmt, 14);
    item->unknown_matches = (size_t)sqlite3_column_int64(stmt, 15);
    item->kev_matches = (size_t)sqlite3_column_int64(stmt, 16);
    item->critical_risk_matches = (size_t)sqlite3_column_int64(stmt, 17);
    item->high_risk_matches = (size_t)sqlite3_column_int64(stmt, 18);
    item->risk_score = (long long)sqlite3_column_int64(stmt, 19);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CVE history list");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_cve_history_free(cmdb_cve_history_t *items) {
  free(items);
}

int cmdb_cve_match_events(cmdb_db_t *db, const char *match_id,
                          cmdb_cve_event_t **out, size_t *count,
                          cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_cve_event_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  if (db == NULL || match_id == NULL || !cmdb_uuid_valid(match_id) ||
      out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE match event arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, match_id, ts, actor, old_status, new_status, note, "
        "       event_type "
        "FROM cve_match_events WHERE match_id = ?1 "
        "UNION ALL "
        "SELECT id, match_id, ts, actor, old_status, new_status, note, "
        "       event_type "
        "FROM cve_product_match_events WHERE match_id = ?1 "
        "ORDER BY ts, id;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE match events");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, match_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_cve_event_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 8 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    item->id = (long long)sqlite3_column_int64(stmt, 0);
    (void)cve_copy_sql_text(item->match_id, sizeof(item->match_id), stmt, 1);
    (void)cve_copy_sql_text(item->ts, sizeof(item->ts), stmt, 2);
    (void)cve_copy_sql_text(item->actor, sizeof(item->actor), stmt, 3);
    (void)cve_copy_sql_text(item->old_status, sizeof(item->old_status), stmt, 4);
    (void)cve_copy_sql_text(item->new_status, sizeof(item->new_status), stmt, 5);
    (void)cve_copy_sql_text(item->note, sizeof(item->note), stmt, 6);
    (void)cve_copy_sql_text(item->event_type, sizeof(item->event_type), stmt, 7);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE match events");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_cve_events_free(cmdb_cve_event_t *events) {
  free(events);
}

static void cve_lower_copy(char *dst, size_t dst_size, const char *src) {
  size_t i = 0;

  if (dst_size == 0) {
    return;
  }
  if (src != NULL) {
    for (; src[i] != '\0' && i + 1 < dst_size; i++) {
      unsigned char c = (unsigned char)src[i];
      dst[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
    }
  }
  dst[i] = '\0';
}

static void cve_extract_version(const char *text, char *out, size_t out_size) {
  size_t i;
  size_t j;
  size_t len;

  if (out_size == 0) {
    return;
  }
  out[0] = '\0';
  if (text == NULL) {
    return;
  }
  for (i = 0; text[i] != '\0'; i++) {
    if (text[i] < '0' || text[i] > '9') {
      continue;
    }
    j = i;
    while ((text[j] >= '0' && text[j] <= '9') || text[j] == '.') {
      j++;
    }
    while (j > i && text[j - 1] == '.') {
      j--;
    }
    len = j - i;
    if (len >= out_size) {
      len = out_size - 1;
    }
    memcpy(out, text + i, len);
    out[len] = '\0';
    return;
  }
}

static int cve_ubuntu_version_supported(const char *version) {
  static const char *const versions[] = {
    "14.04", "16.04", "18.04", "20.04", "22.04", "24.04",
    "24.10", "25.04", "25.10", "26.04", "26.10"
  };
  size_t i;

  for (i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
    if (strcmp(version, versions[i]) == 0) {
      return 1;
    }
  }
  return 0;
}

static const char *cve_debian_codename(const char *major) {
  if (strcmp(major, "10") == 0) {
    return "buster";
  }
  if (strcmp(major, "11") == 0) {
    return "bullseye";
  }
  if (strcmp(major, "12") == 0) {
    return "bookworm";
  }
  if (strcmp(major, "13") == 0) {
    return "trixie";
  }
  return NULL;
}

typedef struct {
  char source_id[CMDB_CVE_SOURCE_ID_LEN];
  char package_source[16];
} cve_platform_t;

static int cve_platform_version_parts(const char *version, char *major,
                                      size_t major_size, char *minor,
                                      size_t minor_size) {
  const char *p = version;
  size_t used = 0;

  if (major == NULL || major_size == 0) {
    return 0;
  }
  major[0] = '\0';
  if (minor != NULL && minor_size > 0) {
    minor[0] = '\0';
  }
  while (*p != '\0' && (*p < '0' || *p > '9')) {
    p++;
  }
  while (*p >= '0' && *p <= '9' && used + 1 < major_size) {
    major[used++] = *p++;
  }
  major[used] = '\0';
  if (used == 0) {
    return 0;
  }
  if (minor == NULL || minor_size == 0) {
    return 1;
  }
  if (*p != '.') {
    return 1;
  }
  p++;
  used = 0;
  while (*p >= '0' && *p <= '9' && used + 1 < minor_size) {
    minor[used++] = *p++;
  }
  minor[used] = '\0';
  return 1;
}

static int cve_platform_for_agent(const char *os_name, const char *os_version,
                                  cve_platform_t *platform) {
  char lower[128];
  char version[64];
  char major[32];
  char minor[32];
  const char *codename;
  size_t len;

  memset(platform, 0, sizeof(*platform));
  cve_lower_copy(lower, sizeof(lower), os_name);
  cve_extract_version(os_version, version, sizeof(version));
  if (version[0] == '\0') {
    cve_extract_version(os_name, version, sizeof(version));
  }
  if (strstr(lower, "ubuntu") != NULL) {
    if (strlen(version) > 5) {
      version[5] = '\0';
    }
    if (!cve_ubuntu_version_supported(version)) {
      return 0;
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "ubuntu:%.5s", version);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "deb");
    return 1;
  }
  if (strstr(lower, "kali") != NULL) {
    (void)cmdb_str_copy(platform->source_id, sizeof(platform->source_id),
                        "kali:rolling");
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "deb");
    return 1;
  }
  if (strstr(lower, "debian") != NULL) {
    len = strcspn(version, ".");
    if (len >= sizeof(major)) {
      len = sizeof(major) - 1;
    }
    memcpy(major, version, len);
    major[len] = '\0';
    codename = cve_debian_codename(major);
    if (codename == NULL) {
      return 0;
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "debian:%s", codename);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "deb");
    return 1;
  }
  if (strstr(lower, "alpine") != NULL) {
    if (!cve_platform_version_parts(version, major, sizeof(major), minor,
                                    sizeof(minor)) ||
        minor[0] == '\0') {
      return 0;
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "alpine:%.24s.%.24s", major, minor);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "apk");
    return 1;
  }
  if (strstr(lower, "almalinux") != NULL) {
    if (!cve_platform_version_parts(version, major, sizeof(major), NULL, 0)) {
      return 0;
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "almalinux:%s", major);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "rpm");
    return 1;
  }
  if (strstr(lower, "rocky") != NULL) {
    if (!cve_platform_version_parts(version, major, sizeof(major), NULL, 0)) {
      return 0;
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "rocky:%s", major);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "rpm");
    return 1;
  }
  if (strstr(lower, "opensuse") != NULL) {
    if (strstr(lower, "tumbleweed") != NULL) {
      (void)cmdb_str_copy(platform->source_id, sizeof(platform->source_id),
                          "opensuse:tumbleweed");
    } else {
      if (!cve_platform_version_parts(version, major, sizeof(major), minor,
                                      sizeof(minor)) ||
          minor[0] == '\0') {
        return 0;
      }
      (void)snprintf(platform->source_id, sizeof(platform->source_id),
                     "opensuse:%.24s.%.24s", major, minor);
    }
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "rpm");
    return 1;
  }
  if (strstr(lower, "suse") != NULL || strstr(lower, "sles") != NULL ||
      strstr(lower, "sle ") != NULL) {
    if (!cve_platform_version_parts(version, major, sizeof(major), minor,
                                    sizeof(minor))) {
      return 0;
    }
    if (minor[0] != '\0') {
      (void)snprintf(platform->source_id, sizeof(platform->source_id),
                     "suse:%.24s.%.24s", major, minor);
    } else {
      (void)snprintf(platform->source_id, sizeof(platform->source_id),
                     "suse:%s", major);
    }
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "rpm");
    return 1;
  }
  if (strstr(lower, "fedora") != NULL) {
    len = strcspn(version, ".");
    if (len == 0 || len >= sizeof(major)) {
      return 0;
    }
    memcpy(major, version, len);
    major[len] = '\0';
    for (size_t i = 0; i < len; i++) {
      if (major[i] < '0' || major[i] > '9') {
        return 0;
      }
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "fedora:%s", major);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "rpm");
    return 1;
  }
  if (strstr(lower, "red hat") != NULL || strstr(lower, "redhat") != NULL ||
      strstr(lower, "rhel") != NULL) {
    len = strcspn(version, ".");
    if (len >= sizeof(major)) {
      len = sizeof(major) - 1;
    }
    memcpy(major, version, len);
    major[len] = '\0';
    if (strcmp(major, "8") != 0 && strcmp(major, "9") != 0 &&
        strcmp(major, "10") != 0) {
      return 0;
    }
    (void)snprintf(platform->source_id, sizeof(platform->source_id),
                   "redhat:%s", major);
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "rpm");
    return 1;
  }
  if (strstr(lower, "windows") != NULL) {
    (void)cmdb_str_copy(platform->source_id, sizeof(platform->source_id),
                        "nvd-cpe");
    (void)cmdb_str_copy(platform->package_source,
                        sizeof(platform->package_source), "windows");
    return 1;
  }
  return 0;
}

typedef struct {
  char id[37];
  char display_name[256];
  char hostname[256];
  char os_name[128];
  char os_version[128];
  char last_report_at[21];
  char os_family[32];
} cve_agent_row_t;

static int cve_ci_agents(cmdb_db_t *db, const char *ci_id,
                         cve_agent_row_t **out, size_t *count,
                         cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cve_agent_row_t *agents = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, display_name, hostname, os_name, os_version, "
        "       last_report_at, os_family "
        "FROM agents WHERE ci_id = ? AND status = 'active' "
        "ORDER BY last_report_at DESC, updated_at DESC;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CI agent list");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cve_agent_row_t *agent;
    if (used == capacity) {
      size_t next = capacity == 0 ? 4 : capacity * 2;
      agents = cmdb_realloc(agents, next * sizeof(*agents));
      capacity = next;
    }
    agent = &agents[used++];
    memset(agent, 0, sizeof(*agent));
    (void)cve_copy_sql_text(agent->id, sizeof(agent->id), stmt, 0);
    (void)cve_copy_sql_text(agent->display_name,
                            sizeof(agent->display_name), stmt, 1);
    (void)cve_copy_sql_text(agent->hostname, sizeof(agent->hostname), stmt, 2);
    (void)cve_copy_sql_text(agent->os_name, sizeof(agent->os_name), stmt, 3);
    (void)cve_copy_sql_text(agent->os_version, sizeof(agent->os_version), stmt,
                            4);
    (void)cve_copy_sql_text(agent->last_report_at,
                            sizeof(agent->last_report_at), stmt, 5);
    (void)cve_copy_sql_text(agent->os_family, sizeof(agent->os_family),
                            stmt, 6);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(agents);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CI agents");
    return -1;
  }
  *out = agents;
  *count = used;
  return 0;
}

static int cve_agent_app_stats(cmdb_db_t *db, const char *agent_id,
                               const char *package_source, size_t *total,
                               size_t *matching, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  *total = 0;
  *matching = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT COUNT(*), "
        "       COALESCE(SUM(CASE WHEN lower(source) = ? THEN 1 ELSE 0 END), "
        "                0) "
        "FROM agent_apps WHERE agent_id = ? AND removed_at = '';",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare agent application counts");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, package_source, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, agent_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    *total = (size_t)sqlite3_column_int64(stmt, 0);
    *matching = (size_t)sqlite3_column_int64(stmt, 1);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read agent application counts");
    return -1;
  }
  return 0;
}

static int cve_source_status(cmdb_db_t *db, const char *source_id,
                             char *status, size_t status_size, int *found,
                             cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  *found = 0;
  if (status_size > 0) {
    status[0] = '\0';
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "SELECT status FROM cve_sources WHERE id = ?;", -1,
                         &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CVE source lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, source_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    *found = 1;
    if (status_size > 0) {
      (void)cmdb_str_copy(status, status_size,
                          (const char *)sqlite3_column_text(stmt, 0));
    }
  }
  sqlite3_finalize(stmt);
  if (rc == SQLITE_ROW || rc == SQLITE_DONE) {
    return 0;
  }
  cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CVE source lookup");
  return -1;
}

static int cve_language_feed_id(const char *source, char *out,
                                size_t out_size) {
  static const char *const mapping[][2] = {
    {"pypi", "osv:pypi"},
    {"npm", "osv:npm"},
    {"rubygems", "osv:rubygems"},
    {"packagist", "osv:packagist"},
    {"golang", "osv:golang"},
    {"cargo", "osv:cargo"},
    {"maven", "osv:maven"},
    {"nuget", "osv:nuget"},
    {NULL, NULL},
  };
  size_t i;

  for (i = 0; mapping[i][0] != NULL; i++) {
    if (strcmp(source, mapping[i][0]) == 0) {
      (void)cmdb_str_copy(out, out_size, mapping[i][1]);
      return 1;
    }
  }
  return 0;
}

static void cve_add_feed_id(char ids[][CMDB_CVE_SOURCE_ID_LEN],
                            size_t *count, size_t max_ids,
                            const char *source_id) {
  size_t i;

  if (source_id == NULL || source_id[0] == '\0' || *count >= max_ids) {
    return;
  }
  for (i = 0; i < *count; i++) {
    if (strcmp(ids[i], source_id) == 0) {
      return;
    }
  }
  (void)cmdb_str_copy(ids[*count], CMDB_CVE_SOURCE_ID_LEN, source_id);
  (*count)++;
}

static int cve_sbom_agent_assessment(cmdb_db_t *db,
                                     const cve_agent_row_t *agent,
                                     int *assessed, char *reason,
                                     size_t reason_size,
                                     cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char sources[16][32];
  size_t source_count = 0;
  char feed_ids[24][CMDB_CVE_SOURCE_ID_LEN];
  size_t feed_count = 0;
  cve_platform_t platform;
  int platform_checked = 0;
  int platform_ok = 0;
  int has_unsupported_os = 0;
  size_t i;
  int rc;

  *assessed = 0;
  if (reason_size > 0) {
    reason[0] = '\0';
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT DISTINCT lower(source) FROM agent_apps "
        "WHERE agent_id = ? AND removed_at = '' AND source <> '';",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare SBOM source coverage query");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, agent->id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    const char *value = (const char *)sqlite3_column_text(stmt, 0);
    if (value == NULL || value[0] == '\0') {
      continue;
    }
    if (source_count < sizeof(sources) / sizeof(sources[0])) {
      (void)cmdb_str_copy(sources[source_count], sizeof(sources[0]), value);
      source_count++;
    }
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read SBOM source coverage");
    return -1;
  }
  if (source_count == 0) {
    (void)cmdb_str_copy(reason, reason_size,
                        "No software inventory reported yet");
    return 0;
  }
  for (i = 0; i < source_count; i++) {
    char feed_id[CMDB_CVE_SOURCE_ID_LEN];
    if (cve_language_feed_id(sources[i], feed_id, sizeof(feed_id))) {
      cve_add_feed_id(feed_ids, &feed_count,
                      sizeof(feed_ids) / sizeof(feed_ids[0]), feed_id);
      continue;
    }
    if (strcmp(sources[i], "deb") == 0 || strcmp(sources[i], "apk") == 0 ||
        strcmp(sources[i], "rpm") == 0) {
      if (!platform_checked) {
        platform_ok = cve_platform_for_agent(agent->os_name,
                                             agent->os_version, &platform);
        platform_checked = 1;
      }
      if (platform_ok && strcmp(platform.package_source, sources[i]) == 0) {
        cve_add_feed_id(feed_ids, &feed_count,
                        sizeof(feed_ids) / sizeof(feed_ids[0]),
                        platform.source_id);
      } else {
        has_unsupported_os = 1;
      }
    }
  }
  if (has_unsupported_os) {
    (void)cmdb_str_copy(reason, reason_size,
                        "Unsupported platform for automated matching");
    return 0;
  }
  if (feed_count == 0) {
    (void)cmdb_str_copy(reason, reason_size,
                        "No supported package inventory reported");
    return 0;
  }
  for (i = 0; i < feed_count; i++) {
    char status[CMDB_CVE_STATUS_LEN];
    int found = 0;
    if (cve_source_status(db, feed_ids[i], status, sizeof(status), &found,
                          err) != 0) {
      return -1;
    }
    if (!found) {
      (void)cmdb_str_copy(reason, reason_size,
                          "No vulnerability feed synced for this platform");
      return 0;
    }
    if (strcmp(status, "ok") != 0) {
      (void)cmdb_str_copy(reason, reason_size,
                          "Vulnerability feed sync failed for this platform");
      return 0;
    }
  }
  *assessed = 1;
  (void)cmdb_str_copy(reason, reason_size,
                      "No matching CVEs in synced sources");
  return 0;
}

static int cve_ci_match_count(cmdb_db_t *db, const char *ci_id, size_t *count,
                              cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT COUNT(*) FROM cve_matches m "
        "JOIN agents a ON a.id = m.agent_id "
        "WHERE m.active = 1 AND a.ci_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare CI match count");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    *count = (size_t)sqlite3_column_int64(stmt, 0);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read CI match count");
    return -1;
  }
  return 0;
}

static int cve_ci_product_match_count(cmdb_db_t *db, const char *ci_id,
                                      size_t *count, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT COUNT(*) FROM cve_product_matches "
        "WHERE active = 1 AND ci_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CI product match count");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    *count = (size_t)sqlite3_column_int64(stmt, 0);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CI product match count");
    return -1;
  }
  return 0;
}

static int cve_ci_actionable_match_count(cmdb_db_t *db, const char *ci_id,
                                         size_t *count, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT "
        "  (SELECT COUNT(*) FROM cve_matches m "
        "   JOIN agents a ON a.id = m.agent_id "
        "   WHERE m.active = 1 AND a.ci_id = ?1 AND "
        "         m.status NOT IN ('accepted_risk','vendor_wont_fix',"
        "                           'false_positive','ignored','resolved')) + "
        "  (SELECT COUNT(*) FROM cve_product_matches pm "
        "   WHERE pm.active = 1 AND pm.ci_id = ?1 AND "
        "         pm.status NOT IN ('accepted_risk','vendor_wont_fix',"
        "                            'false_positive','ignored','resolved'));",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare CI actionable match count");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    *count = (size_t)sqlite3_column_int64(stmt, 0);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read CI actionable match count");
    return -1;
  }
  return 0;
}

static int cve_ascii_char_equal(char a, char b) {
  if (a >= 'A' && a <= 'Z') {
    a = (char)(a - 'A' + 'a');
  }
  if (b >= 'A' && b <= 'Z') {
    b = (char)(b - 'A' + 'a');
  }
  return a == b;
}

static int cve_ascii_equal(const char *a, const char *b) {
  if (a == NULL || b == NULL) {
    return a == b;
  }
  while (*a != '\0' && *b != '\0') {
    if (!cve_ascii_char_equal(*a, *b)) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static const char *cve_ci_attr(const cmdb_ci_t *ci, const char *key) {
  size_t i;

  for (i = 0; i < ci->attr_count; i++) {
    if (cve_ascii_equal(ci->attrs[i].key, key)) {
      return ci->attrs[i].value;
    }
  }
  return "";
}

static const char *cve_first_text(const char *a, const char *b,
                                  const char *c, const char *d,
                                  const char *e) {
  if (a != NULL && a[0] != '\0') {
    return a;
  }
  if (b != NULL && b[0] != '\0') {
    return b;
  }
  if (c != NULL && c[0] != '\0') {
    return c;
  }
  if (d != NULL && d[0] != '\0') {
    return d;
  }
  if (e != NULL && e[0] != '\0') {
    return e;
  }
  return "";
}

static void cve_trim_copy(const char *src, char *dst, size_t dst_size) {
  size_t start = 0;
  size_t end;
  size_t len;

  if (dst_size == 0) {
    return;
  }
  if (src == NULL) {
    src = "";
  }
  while (src[start] != '\0' &&
         (src[start] == ' ' || src[start] == '\t' ||
          src[start] == '\r' || src[start] == '\n')) {
    start++;
  }
  end = strlen(src);
  while (end > start &&
         (src[end - 1] == ' ' || src[end - 1] == '\t' ||
          src[end - 1] == '\r' || src[end - 1] == '\n')) {
    end--;
  }
  len = end - start;
  if (len >= dst_size) {
    len = dst_size - 1;
  }
  memcpy(dst, src + start, len);
  dst[len] = '\0';
}

static void cve_slug_copy(const char *src, char *dst, size_t dst_size) {
  size_t in = 0;
  size_t out = 0;
  int last_underscore = 0;

  if (dst_size == 0) {
    return;
  }
  dst[0] = '\0';
  if (src == NULL) {
    return;
  }
  for (; src[in] != '\0' && out + 1 < dst_size; in++) {
    unsigned char c = (unsigned char)src[in];
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c - 'A' + 'a');
    }
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
        c == '.' || c == '-' || c == '+') {
      dst[out++] = (char)c;
      last_underscore = 0;
    } else if (!last_underscore && out > 0) {
      dst[out++] = '_';
      last_underscore = 1;
    }
  }
  while (out > 0 && dst[out - 1] == '_') {
    out--;
  }
  dst[out] = '\0';
}

static void cve_cpe_field_escape_strip(const char *src, char *dst,
                                       size_t dst_size) {
  size_t in = 0;
  size_t out = 0;

  if (dst_size == 0) {
    return;
  }
  dst[0] = '\0';
  if (src == NULL) {
    return;
  }
  while (src[in] != '\0' && out + 1 < dst_size) {
    if (src[in] == '\\' && src[in + 1] != '\0') {
      in++;
    }
    dst[out++] = src[in++];
  }
  dst[out] = '\0';
}

static int cve_cpe_split(const char *value, char fields[][CMDB_CVE_CPE_LEN],
                         size_t max_fields) {
  size_t field = 0;
  size_t out = 0;
  size_t in = 0;

  if (value == NULL || max_fields == 0) {
    return 0;
  }
  fields[0][0] = '\0';
  while (value[in] != '\0') {
    char c = value[in++];
    if (c == '\\' && value[in] != '\0') {
      c = value[in++];
    } else if (c == ':') {
      fields[field][out] = '\0';
      field++;
      out = 0;
      if (field >= max_fields) {
        return (int)field;
      }
      fields[field][0] = '\0';
      continue;
    }
    if (out + 1 < CMDB_CVE_CPE_LEN) {
      fields[field][out++] = c;
      fields[field][out] = '\0';
    }
  }
  fields[field][out] = '\0';
  return (int)(field + 1);
}

typedef struct {
  int state; /* 0 none, 1 partial, 2 valid */
  char vendor[256];
  char product[256];
  char version[256];
  char description[384];
} cve_product_mapping_t;

static int cve_product_alias_match(const char *value, const char *const *aliases) {
  size_t i;
  for (i = 0; aliases[i] != NULL; i++) {
    if (strcmp(value, aliases[i]) == 0) {
      return 1;
    }
  }
  return 0;
}

static void cve_apply_product_alias(int vendor_explicit, int product_explicit,
                                    char *vendor, size_t vendor_size,
                                    char *product, size_t product_size) {
  static const char *const ubiquiti_vendors[] = {
    "ubiquiti", "ubiquiti_networks", "ubiquiti_inc", "unifi", NULL
  };
  static const char *const opnsense_vendors[] = {
    "deciso", "deciso_systems", "opensense", NULL
  };
  static const char *const udm_aliases[] = {
    "unifi_dream_machine", "unifi_udm", "unifi_udm_dream_machine", "udm",
    "dream_machine", "unifi_dream_machine_router", "unifi_dream_machine_udm",
    "unifi_dream_machine_firmware", NULL
  };
  static const char *const udm_pro_aliases[] = {
    "unifi_dream_machine_pro", "unifi_udm_pro", "udm_pro", "udm-pro",
    "unifi_dream_machine_pro_firmware", NULL
  };
  static const char *const udm_pro_max_aliases[] = {
    "unifi_dream_machine_pro_max", "unifi_udm_pro_max", "udm_pro_max",
    "udm-pro-max", "unifi_dream_machine_pro_max_firmware", NULL
  };
  static const char *const udm_beast_aliases[] = {
    "unifi_dream_machine_beast", "unifi_udm_beast", "udm_beast", "udm-beast",
    "unifi_dream_machine_beast_firmware", NULL
  };
  static const char *const udm_se_aliases[] = {
    "unifi_dream_machine_special_edition", "unifi_udm_se",
    "unifi_dream_machine_se", "udm_se", "udm-se",
    "unifi_dream_machine_special_edition_firmware", NULL
  };
  static const char *const opnsense_products[] = {
    "opensense", "opnsense_firewall", "opnsense_fw", "opnsense_ce", NULL
  };

  if (!vendor_explicit) {
    if (cve_product_alias_match(vendor, ubiquiti_vendors)) {
      (void)cmdb_str_copy(vendor, vendor_size, "ui");
    } else if (cve_product_alias_match(vendor, opnsense_vendors)) {
      (void)cmdb_str_copy(vendor, vendor_size, "opnsense");
    }
  }
  if (product_explicit) {
    return;
  }
  if (strcmp(vendor, "ui") == 0) {
    if (cve_product_alias_match(product, udm_pro_max_aliases)) {
      (void)cmdb_str_copy(product, product_size,
                          "unifi_dream_machine_pro_max_firmware");
    } else if (cve_product_alias_match(product, udm_pro_aliases)) {
      (void)cmdb_str_copy(product, product_size,
                          "unifi_dream_machine_pro_firmware");
    } else if (cve_product_alias_match(product, udm_beast_aliases)) {
      (void)cmdb_str_copy(product, product_size,
                          "unifi_dream_machine_beast_firmware");
    } else if (cve_product_alias_match(product, udm_se_aliases)) {
      (void)cmdb_str_copy(product, product_size,
                          "unifi_dream_machine_special_edition_firmware");
    } else if (cve_product_alias_match(product, udm_aliases)) {
      (void)cmdb_str_copy(product, product_size,
                          "unifi_dream_machine_firmware");
    }
  } else if (strcmp(vendor, "opnsense") == 0) {
    if (strcmp(product, "opnsense") == 0 ||
        cve_product_alias_match(product, opnsense_products)) {
      (void)cmdb_str_copy(product, product_size, "opnsense");
    }
  }
}

static void cve_ci_product_mapping(const cmdb_ci_t *ci,
                                   cve_product_mapping_t *mapping) {
  const char *cpe = cve_ci_attr(ci, "cpe");
  const char *cpe_vendor = cve_ci_attr(ci, "cpe_vendor");
  const char *cpe_product = cve_ci_attr(ci, "cpe_product");
  const char *cpe_version = cve_ci_attr(ci, "cpe_version");
  const char *vendor = cve_ci_attr(ci, "vendor");
  const char *product = cve_ci_attr(ci, "product");
  const char *model = cve_ci_attr(ci, "model");
  const char *engine = cve_ci_attr(ci, "engine");
  const char *technology = cve_ci_attr(ci, "technology");
  const char *version = cve_ci_attr(ci, "version");
  const char *firmware = cve_ci_attr(ci, "firmware");
  char parsed_vendor[CMDB_CVE_CPE_LEN] = "";
  char parsed_product[CMDB_CVE_CPE_LEN] = "";
  char parsed_version[CMDB_CVE_CPE_LEN] = "";
  const char *raw_vendor;
  const char *raw_product;
  const char *raw_version;
  char vendor_text[CMDB_CVE_CPE_LEN];
  char product_text[CMDB_CVE_CPE_LEN];
  char version_text[CMDB_CVE_CPE_LEN];
  int has_any;
  int vendor_explicit;
  int product_explicit;

  memset(mapping, 0, sizeof(*mapping));
  has_any = cpe[0] != '\0' || cpe_vendor[0] != '\0' ||
            cpe_product[0] != '\0' || cpe_version[0] != '\0' ||
            vendor[0] != '\0' || product[0] != '\0' || model[0] != '\0' ||
            engine[0] != '\0' || technology[0] != '\0' ||
            version[0] != '\0' || firmware[0] != '\0';
  if (!has_any) {
    return;
  }
  mapping->state = 1;
  if (cpe[0] != '\0') {
    char fields[16][CMDB_CVE_CPE_LEN];
    int count = cve_cpe_split(cpe, fields, 16);
    if (count >= 6 && strcmp(fields[0], "cpe") == 0 &&
        strcmp(fields[1], "2.3") == 0) {
      cve_cpe_field_escape_strip(fields[3], parsed_vendor,
                                 sizeof(parsed_vendor));
      cve_cpe_field_escape_strip(fields[4], parsed_product,
                                 sizeof(parsed_product));
      cve_cpe_field_escape_strip(fields[5], parsed_version,
                                 sizeof(parsed_version));
    }
  }
  if (strcmp(parsed_version, "*") == 0 || strcmp(parsed_version, "-") == 0) {
    parsed_version[0] = '\0';
  }
  vendor_explicit = cpe_vendor[0] != '\0' || parsed_vendor[0] != '\0';
  product_explicit = cpe_product[0] != '\0' || parsed_product[0] != '\0';
  raw_vendor = cve_first_text(cpe_vendor, parsed_vendor, vendor, "", "");
  raw_product = cve_first_text(cpe_product, parsed_product, product, model,
                               engine);
  if (raw_product[0] == '\0') {
    raw_product = technology;
  }
  raw_version = cve_first_text(cpe_version, parsed_version, version, firmware,
                               "");
  cve_trim_copy(raw_vendor, vendor_text, sizeof(vendor_text));
  cve_trim_copy(raw_product, product_text, sizeof(product_text));
  if (raw_version[0] == 'v' || raw_version[0] == 'V') {
    if (raw_version[1] >= '0' && raw_version[1] <= '9') {
      raw_version++;
    }
  }
  cve_trim_copy(raw_version, version_text, sizeof(version_text));
  cve_slug_copy(vendor_text, mapping->vendor, sizeof(mapping->vendor));
  cve_slug_copy(product_text, mapping->product, sizeof(mapping->product));
  cve_apply_product_alias(vendor_explicit, product_explicit, mapping->vendor,
                          sizeof(mapping->vendor), mapping->product,
                          sizeof(mapping->product));
  (void)cmdb_str_copy(mapping->version, sizeof(mapping->version),
                      version_text);
  if (mapping->vendor[0] != '\0' && mapping->product[0] != '\0' &&
      mapping->version[0] != '\0') {
    mapping->state = 2;
    (void)snprintf(mapping->description, sizeof(mapping->description),
                   "%.120s/%.120s %.100s", mapping->vendor, mapping->product,
                   mapping->version);
  }
}

static void cve_copy_agent_fields(cmdb_cve_ci_assessment_t *item,
                                  const cve_agent_row_t *agent) {
  if (agent == NULL) {
    return;
  }
  (void)cmdb_str_copy(item->agent_id, sizeof(item->agent_id), agent->id);
  (void)cmdb_str_copy(item->agent_display_name,
                      sizeof(item->agent_display_name), agent->display_name);
  (void)cmdb_str_copy(item->hostname, sizeof(item->hostname), agent->hostname);
  (void)cmdb_str_copy(item->os_name, sizeof(item->os_name), agent->os_name);
  (void)cmdb_str_copy(item->os_version, sizeof(item->os_version),
                      agent->os_version);
  (void)cmdb_str_copy(item->last_report_at, sizeof(item->last_report_at),
                      agent->last_report_at);
}

static int cve_assess_ci(cmdb_db_t *db, const cmdb_ci_t *ci,
                         cmdb_cve_ci_assessment_t *item, cmdb_error_t *err) {
  cve_agent_row_t *agents = NULL;
  size_t agent_count = 0;
  size_t i;
  size_t agent_match_count = 0;
  size_t product_match_count = 0;
  size_t actionable_match_count = 0;
  size_t total_match_count = 0;
  size_t selected = 0;
  int agent_has_agent = 0;
  int agent_assessed = 0;
  int reason_set = 0;
  int product_assessed = 0;
  char agent_reason[256];
  char product_reason[256];
  char source_status[CMDB_CVE_STATUS_LEN];
  int source_found = 0;
  cve_product_mapping_t mapping;

  (void)cmdb_str_copy(item->ci_id, sizeof(item->ci_id), ci->id);
  (void)cmdb_str_copy(item->ci_name, sizeof(item->ci_name), ci->name);
  (void)cmdb_str_copy(item->ci_type_name, sizeof(item->ci_type_name),
                      ci->type_name);
  (void)cmdb_str_copy(item->environment, sizeof(item->environment),
                      ci->environment);
  (void)cmdb_str_copy(item->status, sizeof(item->status), ci->status);
  agent_reason[0] = '\0';
  product_reason[0] = '\0';
  cve_ci_product_mapping(ci, &mapping);
  if (mapping.state == 2) {
    (void)cmdb_str_copy(item->product_mapping, sizeof(item->product_mapping),
                        mapping.description);
  }
  if (cve_ci_match_count(db, ci->id, &agent_match_count, err) != 0 ||
      cve_ci_product_match_count(db, ci->id, &product_match_count, err) != 0 ||
      cve_ci_actionable_match_count(db, ci->id, &actionable_match_count,
                                    err) != 0) {
    return -1;
  }
  total_match_count = agent_match_count + product_match_count;
  item->match_count = total_match_count;
  if (cve_ci_agents(db, ci->id, &agents, &agent_count, err) != 0) {
    return -1;
  }
  agent_has_agent = agent_count > 0;
  if (agent_match_count > 0) {
    agent_assessed = 1;
    if (agent_count > 0) {
      cve_copy_agent_fields(item, &agents[0]);
    }
  } else if (agent_count == 0) {
    (void)cmdb_str_copy(agent_reason, sizeof(agent_reason),
                        "No active agent software inventory");
  } else {
    for (i = 0; i < agent_count; i++) {
      cve_platform_t platform;
      char sbom_reason[256];
      size_t total_apps = 0;
      size_t matching_apps = 0;
      int found = 0;
      const char *failure = NULL;

      if (strcmp(agents[i].os_family, "sbom") == 0) {
        int sbom_assessed = 0;
        if (cve_sbom_agent_assessment(db, &agents[i], &sbom_assessed,
                                      sbom_reason, sizeof(sbom_reason),
                                      err) != 0) {
          free(agents);
          return -1;
        }
        if (sbom_assessed) {
          agent_assessed = 1;
          (void)cmdb_str_copy(agent_reason, sizeof(agent_reason), sbom_reason);
          cve_copy_agent_fields(item, &agents[i]);
          break;
        }
        failure = sbom_reason[0] != '\0'
                    ? sbom_reason
                    : "Unsupported platform for automated matching";
      } else if (!cve_platform_for_agent(agents[i].os_name,
                                         agents[i].os_version, &platform)) {
        failure = "Unsupported platform for automated matching";
      } else if (cve_agent_app_stats(db, agents[i].id, platform.package_source,
                                     &total_apps, &matching_apps, err) != 0) {
        free(agents);
        return -1;
      } else if (total_apps == 0) {
        failure = "No software inventory reported yet";
      } else if (matching_apps == 0) {
        failure = "No supported package inventory reported";
      } else if (cve_source_status(db, platform.source_id, source_status,
                                   sizeof(source_status), &found, err) != 0) {
        free(agents);
        return -1;
      } else if (!found) {
        failure = "No vulnerability feed synced for this platform";
      } else if (strcmp(source_status, "ok") != 0) {
        failure = "Vulnerability feed sync failed for this platform";
      }
      if (failure != NULL) {
        if (!reason_set) {
          reason_set = 1;
          selected = i;
          (void)cmdb_str_copy(agent_reason, sizeof(agent_reason), failure);
        }
        continue;
      }
      agent_assessed = 1;
      (void)cmdb_str_copy(agent_reason, sizeof(agent_reason),
                          "No matching CVEs in synced sources");
      cve_copy_agent_fields(item, &agents[i]);
      break;
    }
    if (!agent_assessed && !reason_set) {
      (void)cmdb_str_copy(agent_reason, sizeof(agent_reason),
                          "Unsupported platform for automated matching");
    }
    if (!agent_assessed) {
      cve_copy_agent_fields(item, &agents[selected]);
    }
  }
  if (mapping.state == 2) {
    if (product_match_count > 0) {
      product_assessed = 1;
      (void)snprintf(product_reason, sizeof(product_reason),
                     "Product mapping: %.180s", mapping.description);
    } else if (cve_source_status(db, "nvd-cpe", source_status,
                                 sizeof(source_status), &source_found,
                                 err) != 0) {
      free(agents);
      return -1;
    } else if (!source_found) {
      (void)cmdb_str_copy(product_reason, sizeof(product_reason),
                          "No vulnerability feed synced for this product");
    } else if (strcmp(source_status, "ok") != 0) {
      (void)cmdb_str_copy(product_reason, sizeof(product_reason),
                          "Vulnerability feed sync failed for this product");
    } else {
      product_assessed = 1;
      (void)snprintf(product_reason, sizeof(product_reason),
                     "No matching CVEs for product mapping %.150s",
                     mapping.description);
    }
  } else if (mapping.state == 1) {
    (void)cmdb_str_copy(product_reason, sizeof(product_reason),
                        "Product mapping requires vendor, product, and version");
  }
  free(agents);
  if (total_match_count > 0) {
    if (actionable_match_count == 0) {
      (void)cmdb_str_copy(item->assessment, sizeof(item->assessment),
                          "handled");
      (void)cmdb_str_copy(item->reason, sizeof(item->reason),
                          "All active matches handled");
      return 0;
    }
    (void)cmdb_str_copy(item->assessment, sizeof(item->assessment),
                        "affected");
    if (product_match_count > 0 && agent_match_count == 0) {
      if (mapping.state == 2) {
        (void)snprintf(item->reason, sizeof(item->reason),
                       "Product mapping: %.180s", mapping.description);
      } else {
        (void)cmdb_str_copy(item->reason, sizeof(item->reason),
                            "Product mapping match");
      }
    }
    return 0;
  }
  if (agent_assessed) {
    (void)cmdb_str_copy(item->assessment, sizeof(item->assessment),
                        "no_matches");
    (void)cmdb_str_copy(item->reason, sizeof(item->reason), agent_reason);
    return 0;
  }
  if (product_assessed) {
    (void)cmdb_str_copy(item->assessment, sizeof(item->assessment),
                        "no_matches");
    (void)cmdb_str_copy(item->reason, sizeof(item->reason), product_reason);
    return 0;
  }
  (void)cmdb_str_copy(item->assessment, sizeof(item->assessment),
                      "unassessed");
  if (mapping.state == 2 && product_reason[0] != '\0') {
    (void)cmdb_str_copy(item->reason, sizeof(item->reason), product_reason);
  } else if (mapping.state == 1 && !agent_has_agent) {
    (void)cmdb_str_copy(item->reason, sizeof(item->reason), product_reason);
  } else {
    (void)cmdb_str_copy(item->reason, sizeof(item->reason), agent_reason);
  }
  return 0;
}

int cmdb_cve_assessments_list(cmdb_db_t *db,
                              cmdb_cve_ci_assessment_t **out,
                              size_t *count, cmdb_error_t *err) {
  cmdb_cve_ci_assessment_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  size_t offset = 0;

  if (db == NULL || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CVE assessment list arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  for (;;) {
    cmdb_ci_t *cis = NULL;
    size_t ci_count = 0;
    size_t total = 0;
    size_t i;
    cmdb_ci_filter_t filter;

    memset(&filter, 0, sizeof(filter));
    filter.limit = CMDB_MAX_LIST_LIMIT;
    filter.offset = offset;
    filter.include_attrs = 1;
    if (cmdb_ci_list(db, &filter, &cis, &ci_count, &total, err) != 0) {
      free(items);
      return -1;
    }
    if (ci_count == 0) {
      cmdb_ci_free_list(cis, ci_count);
      break;
    }
    if (used + ci_count > capacity) {
      size_t next = capacity == 0 ? 16 : capacity;
      while (next < used + ci_count) {
        next *= 2;
      }
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    for (i = 0; i < ci_count; i++) {
      cmdb_cve_ci_assessment_t *item = &items[used];
      memset(item, 0, sizeof(*item));
      if (cve_assess_ci(db, &cis[i], item, err) != 0) {
        cmdb_ci_free_list(cis, ci_count);
        free(items);
        return -1;
      }
      used++;
    }
    cmdb_ci_free_list(cis, ci_count);
    offset += ci_count;
    if (offset >= total) {
      break;
    }
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_cve_assessments_free(cmdb_cve_ci_assessment_t *assessments) {
  free(assessments);
}
