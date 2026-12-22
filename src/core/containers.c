#include "cmdb/containers.h"

#include "cmdb/crypto.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONTAINER_MAX_REPORT_ITEMS 4096u

typedef struct {
  cmdb_container_t item;
  int has_meta;
} container_candidate_t;

static void container_copy(char *dst, size_t dst_size, const char *src) {
  (void)cmdb_str_copy(dst, dst_size, src != NULL ? src : "");
}

static const char *container_json_str(cJSON *obj, const char *key) {
  cJSON *item;

  if (obj == NULL || key == NULL || !cJSON_IsObject(obj)) {
    return "";
  }
  item = cJSON_GetObjectItemCaseSensitive(obj, key);
  if (item == NULL || !cJSON_IsString(item) || item->valuestring == NULL) {
    return "";
  }
  return item->valuestring;
}

static void container_parse_image_ref(const char *image, char *repo,
                                      size_t repo_size, char *tag,
                                      size_t tag_size) {
  char clean[256];
  const char *end;
  const char *last_slash;
  const char *last_colon;
  size_t len;

  if (repo != NULL && repo_size > 0) {
    repo[0] = '\0';
  }
  if (tag != NULL && tag_size > 0) {
    tag[0] = '\0';
  }
  if (image == NULL || image[0] == '\0') {
    return;
  }
  container_copy(clean, sizeof(clean), image);
  len = strlen(clean);
  for (size_t i = 0; i < len; i++) {
    if (clean[i] >= 'A' && clean[i] <= 'Z') {
      clean[i] = (char)(clean[i] - 'A' + 'a');
    }
  }
  end = clean + strlen(clean);
  {
    const char *at = strchr(clean, '@');
    if (at != NULL) {
      end = at;
    }
  }
  last_slash = NULL;
  for (const char *p = clean; p < end; p++) {
    if (*p == '/') {
      last_slash = p;
    }
  }
  last_colon = NULL;
  for (const char *p = clean; p < end; p++) {
    if (*p == ':') {
      last_colon = p;
    }
  }
  if (last_colon != NULL &&
      (last_slash == NULL || last_colon > last_slash) &&
      last_colon + 1 < end) {
    char *tag_out = tag;
    size_t tag_len;
    if (tag_out != NULL && tag_size > 0) {
      tag_len = (size_t)(end - (last_colon + 1));
      if (tag_len >= tag_size) {
        tag_len = tag_size - 1;
      }
      memcpy(tag_out, last_colon + 1, tag_len);
      tag_out[tag_len] = '\0';
    }
    end = last_colon;
  }
  if (repo != NULL && repo_size > 0) {
    const char *start = clean;
    const char *tail = end;
    size_t repo_len = (size_t)(tail - start);
    if (repo_len >= 10 &&
        (strncmp(start, "docker.io/", 10) == 0 ||
         strncmp(start, "index.docker.io/", 16) == 0 ||
         strncmp(start, "registry-1.docker.io/", 21) == 0)) {
      /* strip a well-known registry prefix */
      const char *prefix = start;
      if (strncmp(prefix, "docker.io/", 10) == 0) {
        start += 10;
      } else if (strncmp(prefix, "index.docker.io/", 16) == 0) {
        start += 16;
      } else {
        start += 21;
      }
      repo_len = (size_t)(tail - start);
    }
    if (repo_len >= 8 && strncmp(start, "library/", 8) == 0) {
      start += 8;
      repo_len -= 8;
    }
    if (repo_len >= repo_size) {
      repo_len = repo_size - 1;
    }
    memcpy(repo, start, repo_len);
    repo[repo_len] = '\0';
  }
}

static void container_parse_labels(cJSON *obj, char *labels, size_t size) {
  cJSON *labels_obj;
  char *json;

  if (labels == NULL || size == 0) {
    return;
  }
  labels[0] = '\0';
  labels_obj = cJSON_GetObjectItemCaseSensitive(obj, "labels");
  if (labels_obj == NULL || !cJSON_IsObject(labels_obj)) {
    return;
  }
  json = cJSON_PrintUnformatted(labels_obj);
  if (json != NULL) {
    container_copy(labels, size, json);
    free(json);
  }
}

static int container_candidate_index(container_candidate_t *items,
                                     size_t count, const char *name) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(items[i].item.container_name, name) == 0) {
      return (int)i;
    }
  }
  return -1;
}

static container_candidate_t *container_candidate_get(
    container_candidate_t **items, size_t *count, size_t *capacity,
    const char *name, cmdb_error_t *err) {
  int index = container_candidate_index(*items, *count, name);
  container_candidate_t *item;

  if (index >= 0) {
    return &(*items)[index];
  }
  if (*count >= CONTAINER_MAX_REPORT_ITEMS) {
    cmdb_error_set(err, CMDB_ERR_LIMIT,
                   "Agent report contains too many Docker containers");
    return NULL;
  }
  if (*count == *capacity) {
    size_t next = *capacity == 0 ? 16 : *capacity * 2;
    if (next > CONTAINER_MAX_REPORT_ITEMS) {
      next = CONTAINER_MAX_REPORT_ITEMS;
    }
    *items = cmdb_realloc(*items, next * sizeof(**items));
    *capacity = next;
  }
  item = &(*items)[(*count)++];
  memset(item, 0, sizeof(*item));
  container_copy(item->item.container_name, sizeof(item->item.container_name),
                 name);
  return item;
}

static void container_merge_text(char *dst, size_t dst_size, const char *src) {
  if (src != NULL && src[0] != '\0') {
    container_copy(dst, dst_size, src);
  }
}

static int container_apply_metadata(cJSON *obj, container_candidate_t *item,
                                    cmdb_error_t *err) {
  const char *name = container_json_str(obj, "container");
  if (name[0] == '\0') {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Docker container metadata is missing a container name");
    return -1;
  }
  container_copy(item->item.container_name, sizeof(item->item.container_name),
                 name);
  container_merge_text(item->item.container_id,
                       sizeof(item->item.container_id),
                       container_json_str(obj, "container_id"));
  container_merge_text(item->item.image_ref, sizeof(item->item.image_ref),
                       container_json_str(obj, "image"));
  container_merge_text(item->item.image_repo, sizeof(item->item.image_repo),
                       container_json_str(obj, "repo"));
  container_merge_text(item->item.image_tag, sizeof(item->item.image_tag),
                       container_json_str(obj, "tag"));
  container_merge_text(item->item.image_id, sizeof(item->item.image_id),
                       container_json_str(obj, "image_id"));
  container_merge_text(item->item.image_digest,
                       sizeof(item->item.image_digest),
                       container_json_str(obj, "image_digest"));
  container_merge_text(item->item.state, sizeof(item->item.state),
                       container_json_str(obj, "state"));
  container_merge_text(item->item.status, sizeof(item->item.status),
                       container_json_str(obj, "status"));
  container_merge_text(item->item.os_id, sizeof(item->item.os_id),
                       container_json_str(obj, "os_id"));
  container_merge_text(item->item.os_name, sizeof(item->item.os_name),
                       container_json_str(obj, "os_name"));
  container_merge_text(item->item.os_version, sizeof(item->item.os_version),
                       container_json_str(obj, "os_version"));
  container_merge_text(item->item.codename, sizeof(item->item.codename),
                       container_json_str(obj, "codename"));
  container_merge_text(item->item.architecture,
                       sizeof(item->item.architecture),
                       container_json_str(obj, "architecture"));
  container_merge_text(item->item.publisher, sizeof(item->item.publisher),
                       container_json_str(obj, "publisher"));
  container_merge_text(item->item.compose_project,
                       sizeof(item->item.compose_project),
                       container_json_str(obj, "compose_project"));
  container_merge_text(item->item.compose_service,
                       sizeof(item->item.compose_service),
                       container_json_str(obj, "compose_service"));
  container_merge_text(item->item.compose_workdir,
                       sizeof(item->item.compose_workdir),
                       container_json_str(obj, "compose_workdir"));
  container_merge_text(item->item.compose_config,
                       sizeof(item->item.compose_config),
                       container_json_str(obj, "compose_config"));
  container_merge_text(item->item.k8s_namespace,
                       sizeof(item->item.k8s_namespace),
                       container_json_str(obj, "k8s_namespace"));
  container_merge_text(item->item.k8s_pod, sizeof(item->item.k8s_pod),
                       container_json_str(obj, "k8s_pod"));
  container_merge_text(item->item.k8s_container,
                       sizeof(item->item.k8s_container),
                       container_json_str(obj, "k8s_container"));
  container_merge_text(item->item.k8s_uid, sizeof(item->item.k8s_uid),
                       container_json_str(obj, "k8s_uid"));
  container_parse_labels(obj, item->item.labels_json,
                         sizeof(item->item.labels_json));
  item->has_meta = 1;
  return 0;
}

static int container_build_candidates(const cmdb_agent_app_t *apps,
                                      size_t app_count,
                                      container_candidate_t **out,
                                      size_t *out_count,
                                      cmdb_error_t *err) {
  container_candidate_t *items = NULL;
  size_t count = 0;
  size_t capacity = 0;
  size_t i;

  for (i = 0; i < app_count; i++) {
    const cmdb_agent_app_t *app = &apps[i];
    const char *location = app->install_location;

    if (strncmp(location, "docker-meta:", 12) == 0) {
      cJSON *root = cJSON_Parse(location + 12);
      const char *name;
      container_candidate_t *item;
      if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        continue;
      }
      name = container_json_str(root, "container");
      if (name[0] == '\0') {
        cJSON_Delete(root);
        continue;
      }
      item = container_candidate_get(&items, &count, &capacity, name, err);
      if (item == NULL) {
        cJSON_Delete(root);
        free(items);
        return -1;
      }
      if (container_apply_metadata(root, item, err) != 0) {
        cJSON_Delete(root);
        free(items);
        return -1;
      }
      cJSON_Delete(root);
    } else if (strncmp(location, "docker-pkg:", 11) == 0) {
      cJSON *root = cJSON_Parse(location + 11);
      const char *name;
      container_candidate_t *item;
      if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        continue;
      }
      name = container_json_str(root, "container");
      if (name[0] == '\0') {
        cJSON_Delete(root);
        continue;
      }
      item = container_candidate_get(&items, &count, &capacity, name, err);
      if (item == NULL) {
        cJSON_Delete(root);
        free(items);
        return -1;
      }
      container_merge_text(item->item.image_ref, sizeof(item->item.image_ref),
                           container_json_str(root, "image"));
      container_merge_text(item->item.os_id, sizeof(item->item.os_id),
                           container_json_str(root, "os_id"));
      container_merge_text(item->item.os_name, sizeof(item->item.os_name),
                           container_json_str(root, "os_name"));
      container_merge_text(item->item.os_version,
                           sizeof(item->item.os_version),
                           container_json_str(root, "os_version"));
      container_merge_text(item->item.codename, sizeof(item->item.codename),
                           container_json_str(root, "codename"));
      container_merge_text(item->item.architecture,
                           sizeof(item->item.architecture),
                           container_json_str(root, "arch"));
      cJSON_Delete(root);
    } else if (strcmp(app->source, "docker") == 0 &&
               strncmp(location, "container ", 10) == 0) {
      char legacy[1024];
      char *middle;
      char name[CMDB_CONTAINER_NAME_LEN];
      const char *image = "";
      container_candidate_t *item;
      container_copy(legacy, sizeof(legacy), location + 10);
      middle = strstr(legacy, " \xc2\xb7 ");
      if (middle != NULL) {
        *middle = '\0';
        image = middle + 4;
      }
      container_copy(name, sizeof(name), legacy);
      if (name[0] == '\0') {
        if (strncmp(app->app_key, "docker:", 7) == 0) {
          container_copy(name, sizeof(name), app->app_key + 7);
        } else {
          continue;
        }
      }
      item = container_candidate_get(&items, &count, &capacity, name, err);
      if (item == NULL) {
        free(items);
        return -1;
      }
      container_merge_text(item->item.image_ref, sizeof(item->item.image_ref),
                           image);
      container_merge_text(item->item.publisher, sizeof(item->item.publisher),
                           app->publisher);
      container_parse_image_ref(item->item.image_ref, item->item.image_repo,
                                sizeof(item->item.image_repo),
                                item->item.image_tag,
                                sizeof(item->item.image_tag));
      item->has_meta = 1;
    }
  }
  *out = items;
  *out_count = count;
  return 0;
}

static void container_snapshot_string(const cmdb_container_t *item,
                                      cmdb_strbuf_t *buffer) {
  const char *fields[] = {
    item->container_id, item->image_ref, item->image_repo, item->image_tag,
    item->image_id, item->image_digest, item->state, item->status,
    item->os_id, item->os_name, item->os_version, item->codename,
    item->architecture, item->publisher, item->compose_project,
    item->compose_service, item->compose_workdir, item->compose_config,
    item->k8s_namespace, item->k8s_pod, item->k8s_container, item->k8s_uid,
    item->labels_json,
  };
  size_t i;

  cmdb_strbuf_init(buffer);
  for (i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    cmdb_strbuf_append(buffer, fields[i]);
    cmdb_strbuf_append_n(buffer, "\x1f", 1);
  }
}

static int container_snapshot_hash(const cmdb_container_t *item,
                                   char out[65], cmdb_error_t *err) {
  cmdb_strbuf_t buffer;
  int rc;

  container_snapshot_string(item, &buffer);
  rc = cmdb_crypto_hash_hex(buffer.data != NULL ? buffer.data : "",
                            buffer.len, out, err);
  cmdb_strbuf_free(&buffer);
  return rc;
}

static char *container_event_detail(const cmdb_container_t *item) {
  cJSON *detail = cJSON_CreateObject();
  char *json;

  if (detail == NULL) {
    return NULL;
  }
  cJSON_AddStringToObject(detail, "container_id", item->container_id);
  cJSON_AddStringToObject(detail, "image", item->image_ref);
  cJSON_AddStringToObject(detail, "digest", item->image_digest);
  cJSON_AddStringToObject(detail, "state", item->state);
  cJSON_AddStringToObject(detail, "status", item->status);
  cJSON_AddStringToObject(detail, "os_name", item->os_name);
  cJSON_AddStringToObject(detail, "os_version", item->os_version);
  cJSON_AddStringToObject(detail, "compose_project", item->compose_project);
  cJSON_AddStringToObject(detail, "compose_service", item->compose_service);
  cJSON_AddStringToObject(detail, "k8s_namespace", item->k8s_namespace);
  cJSON_AddStringToObject(detail, "k8s_pod", item->k8s_pod);
  json = cJSON_PrintUnformatted(detail);
  cJSON_Delete(detail);
  return json;
}

static int container_insert_event(cmdb_db_t *db, const char *container_id,
                                  const char *agent_id, const char *report_id,
                                  const char *event_type, const char *detail,
                                  const char *now, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO container_events"
        "(container_id, agent_id, report_id, event_type, detail, occurred_at) "
        "VALUES(?, ?, ?, ?, ?, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container event insert");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, container_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, agent_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, report_id != NULL ? report_id : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, event_type, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, detail != NULL ? detail : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot record container event");
    return -1;
  }
  return 0;
}

static int container_upsert_candidate(cmdb_db_t *db, const char *agent_id,
                                      const char *report_id, const char *now,
                                      const cmdb_container_t *item,
                                      cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char existing_id[37] = "";
  char existing_hash[65] = "";
  char existing_removed[21] = "";
  char snapshot_hash[65];
  int exists = 0;
  int rc;

  if (container_snapshot_hash(item, snapshot_hash, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, snapshot_hash, removed_at FROM containers "
        "WHERE agent_id = ? AND container_name = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, agent_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, item->container_name, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    container_copy(existing_id, sizeof(existing_id),
                   (const char *)sqlite3_column_text(stmt, 0));
    container_copy(existing_hash, sizeof(existing_hash),
                   (const char *)sqlite3_column_text(stmt, 1));
    container_copy(existing_removed, sizeof(existing_removed),
                   (const char *)sqlite3_column_text(stmt, 2));
    exists = 1;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read container lookup");
    return -1;
  }

  if (!exists) {
    char id[37];
    char *detail;
    if (cmdb_random_uuid(id) != 0) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL,
                     "Cannot generate container ID");
      return -1;
    }
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "INSERT INTO containers"
          "(id, agent_id, container_name, container_id, image_ref, image_repo, "
          " image_tag, image_id, image_digest, state, status, os_id, os_name, "
          " os_version, codename, architecture, publisher, compose_project, "
          " compose_service, compose_workdir, compose_config, k8s_namespace, "
          " k8s_pod, k8s_container, k8s_uid, labels_json, owner_ci_id, "
          " snapshot_hash, first_seen_at, last_seen_at, last_report_id, "
          " removed_at) "
          "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
          "       ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, '');",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare container insert");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, agent_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, item->container_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, item->container_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, item->image_ref, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, item->image_repo, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, item->image_tag, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, item->image_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, item->image_digest, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, item->state, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, item->status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, item->os_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, item->os_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 14, item->os_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 15, item->codename, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, item->architecture, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 17, item->publisher, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 18, item->compose_project, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 19, item->compose_service, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 20, item->compose_workdir, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 21, item->compose_config, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 22, item->k8s_namespace, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 23, item->k8s_pod, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 24, item->k8s_container, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 25, item->k8s_uid, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 26, item->labels_json, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 27, snapshot_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 28, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 29, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 30, report_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot insert container record");
      return -1;
    }
    detail = container_event_detail(item);
    if (container_insert_event(db, id, agent_id, report_id, "added",
                               detail != NULL ? detail : "{}", now,
                               err) != 0) {
      free(detail);
      return -1;
    }
    free(detail);
    return 0;
  }

  if (strcmp(existing_hash, snapshot_hash) != 0 ||
      existing_removed[0] != '\0') {
    const char *event_type = existing_removed[0] != '\0' ? "added" : "updated";
    char *detail;
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "UPDATE containers SET container_id = ?, image_ref = ?, "
          "  image_repo = ?, image_tag = ?, image_id = ?, image_digest = ?, "
          "  state = ?, status = ?, os_id = ?, os_name = ?, os_version = ?, "
          "  codename = ?, architecture = ?, publisher = ?, "
          "  compose_project = ?, compose_service = ?, compose_workdir = ?, "
          "  compose_config = ?, k8s_namespace = ?, k8s_pod = ?, "
          "  k8s_container = ?, k8s_uid = ?, labels_json = ?, "
          "  snapshot_hash = ?, last_seen_at = ?, last_report_id = ?, "
          "  removed_at = '' WHERE id = ?;",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare container update");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, item->container_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, item->image_ref, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, item->image_repo, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, item->image_tag, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, item->image_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, item->image_digest, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, item->state, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, item->status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, item->os_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 10, item->os_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, item->os_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 12, item->codename, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 13, item->architecture, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 14, item->publisher, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 15, item->compose_project, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 16, item->compose_service, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 17, item->compose_workdir, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 18, item->compose_config, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 19, item->k8s_namespace, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 20, item->k8s_pod, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 21, item->k8s_container, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 22, item->k8s_uid, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 23, item->labels_json, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 24, snapshot_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 25, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 26, report_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 27, existing_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot update container record");
      return -1;
    }
    detail = container_event_detail(item);
    if (container_insert_event(db, existing_id, agent_id, report_id,
                               event_type, detail != NULL ? detail : "{}",
                               now, err) != 0) {
      free(detail);
      return -1;
    }
    free(detail);
    return 0;
  }

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE containers SET last_seen_at = ?, last_report_id = ? "
        "WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container touch");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, report_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, existing_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot touch container record");
    return -1;
  }
  return 0;
}

static int container_mark_removed(cmdb_db_t *db, const char *agent_id,
                                  const char *report_id, const char *now,
                                  cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char (*ids)[37] = NULL;
  size_t count = 0;
  size_t capacity = 0;
  size_t i;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id FROM containers WHERE agent_id = ? AND removed_at = '' "
        "AND last_report_id <> ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare removed container scan");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, agent_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, report_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    if (count == capacity) {
      size_t next = capacity == 0 ? 8 : capacity * 2;
      ids = cmdb_realloc(ids, next * sizeof(*ids));
      capacity = next;
    }
    container_copy(ids[count++], sizeof(ids[0]),
                   (const char *)sqlite3_column_text(stmt, 0));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(ids);
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read removed container candidates");
    return -1;
  }
  for (i = 0; i < count; i++) {
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "UPDATE containers SET removed_at = ? WHERE id = ?;",
          -1, &stmt, NULL) != SQLITE_OK) {
      free(ids);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare container removal");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, ids[i], -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
      free(ids);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot mark container removed");
      return -1;
    }
    if (container_insert_event(db, ids[i], agent_id, report_id, "removed",
                               "{}", now, err) != 0) {
      free(ids);
      return -1;
    }
  }
  free(ids);
  return 0;
}

int cmdb_container_sync_report(cmdb_db_t *db, const char *agent_id,
                               const char *report_id, const char *now,
                               const cmdb_agent_app_t *apps, size_t app_count,
                               int complete, cmdb_error_t *err) {
  container_candidate_t *items = NULL;
  size_t count = 0;
  size_t i;

  if (db == NULL || agent_id == NULL || report_id == NULL || now == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid container report synchronization arguments");
    return -1;
  }
  if (container_build_candidates(apps, app_count, &items, &count, err) != 0) {
    return -1;
  }
  for (i = 0; i < count; i++) {
    if (container_upsert_candidate(db, agent_id, report_id, now,
                                   &items[i].item, err) != 0) {
      free(items);
      return -1;
    }
  }
  free(items);
  if (complete) {
    if (container_mark_removed(db, agent_id, report_id, now, err) != 0) {
      return -1;
    }
  }
  return 0;
}

static void container_fill_row(sqlite3_stmt *stmt, cmdb_container_t *item) {
  memset(item, 0, sizeof(*item));
  container_copy(item->id, sizeof(item->id),
                 (const char *)sqlite3_column_text(stmt, 0));
  container_copy(item->agent_id, sizeof(item->agent_id),
                 (const char *)sqlite3_column_text(stmt, 1));
  container_copy(item->agent_display_name, sizeof(item->agent_display_name),
                 (const char *)sqlite3_column_text(stmt, 2));
  container_copy(item->hostname, sizeof(item->hostname),
                 (const char *)sqlite3_column_text(stmt, 3));
  container_copy(item->ci_id, sizeof(item->ci_id),
                 (const char *)sqlite3_column_text(stmt, 4));
  container_copy(item->ci_name, sizeof(item->ci_name),
                 (const char *)sqlite3_column_text(stmt, 5));
  container_copy(item->owner_ci_id, sizeof(item->owner_ci_id),
                 (const char *)sqlite3_column_text(stmt, 6));
  container_copy(item->owner_ci_name, sizeof(item->owner_ci_name),
                 (const char *)sqlite3_column_text(stmt, 7));
  container_copy(item->container_name, sizeof(item->container_name),
                 (const char *)sqlite3_column_text(stmt, 8));
  container_copy(item->container_id, sizeof(item->container_id),
                 (const char *)sqlite3_column_text(stmt, 9));
  container_copy(item->image_ref, sizeof(item->image_ref),
                 (const char *)sqlite3_column_text(stmt, 10));
  container_copy(item->image_repo, sizeof(item->image_repo),
                 (const char *)sqlite3_column_text(stmt, 11));
  container_copy(item->image_tag, sizeof(item->image_tag),
                 (const char *)sqlite3_column_text(stmt, 12));
  container_copy(item->image_id, sizeof(item->image_id),
                 (const char *)sqlite3_column_text(stmt, 13));
  container_copy(item->image_digest, sizeof(item->image_digest),
                 (const char *)sqlite3_column_text(stmt, 14));
  container_copy(item->state, sizeof(item->state),
                 (const char *)sqlite3_column_text(stmt, 15));
  container_copy(item->status, sizeof(item->status),
                 (const char *)sqlite3_column_text(stmt, 16));
  container_copy(item->os_id, sizeof(item->os_id),
                 (const char *)sqlite3_column_text(stmt, 17));
  container_copy(item->os_name, sizeof(item->os_name),
                 (const char *)sqlite3_column_text(stmt, 18));
  container_copy(item->os_version, sizeof(item->os_version),
                 (const char *)sqlite3_column_text(stmt, 19));
  container_copy(item->codename, sizeof(item->codename),
                 (const char *)sqlite3_column_text(stmt, 20));
  container_copy(item->architecture, sizeof(item->architecture),
                 (const char *)sqlite3_column_text(stmt, 21));
  container_copy(item->publisher, sizeof(item->publisher),
                 (const char *)sqlite3_column_text(stmt, 22));
  container_copy(item->compose_project, sizeof(item->compose_project),
                 (const char *)sqlite3_column_text(stmt, 23));
  container_copy(item->compose_service, sizeof(item->compose_service),
                 (const char *)sqlite3_column_text(stmt, 24));
  container_copy(item->compose_workdir, sizeof(item->compose_workdir),
                 (const char *)sqlite3_column_text(stmt, 25));
  container_copy(item->compose_config, sizeof(item->compose_config),
                 (const char *)sqlite3_column_text(stmt, 26));
  container_copy(item->k8s_namespace, sizeof(item->k8s_namespace),
                 (const char *)sqlite3_column_text(stmt, 27));
  container_copy(item->k8s_pod, sizeof(item->k8s_pod),
                 (const char *)sqlite3_column_text(stmt, 28));
  container_copy(item->k8s_container, sizeof(item->k8s_container),
                 (const char *)sqlite3_column_text(stmt, 29));
  container_copy(item->k8s_uid, sizeof(item->k8s_uid),
                 (const char *)sqlite3_column_text(stmt, 30));
  container_copy(item->labels_json, sizeof(item->labels_json),
                 (const char *)sqlite3_column_text(stmt, 31));
  container_copy(item->first_seen_at, sizeof(item->first_seen_at),
                 (const char *)sqlite3_column_text(stmt, 32));
  container_copy(item->last_seen_at, sizeof(item->last_seen_at),
                 (const char *)sqlite3_column_text(stmt, 33));
  container_copy(item->removed_at, sizeof(item->removed_at),
                 (const char *)sqlite3_column_text(stmt, 34));
  item->app_count = (size_t)sqlite3_column_int64(stmt, 35);
}

static int container_load_match_counts(cmdb_db_t *db,
                                      cmdb_container_t *items, size_t count,
                                      cmdb_error_t *err) {
  cmdb_strbuf_t sql;
  sqlite3_stmt *stmt = NULL;
  size_t i;
  int rc;

  if (count == 0) {
    return 0;
  }
  cmdb_strbuf_init(&sql);
  cmdb_strbuf_append(
    &sql,
    "SELECT m.agent_id, m.app_key, m.status FROM cve_matches m "
    "WHERE m.active = 1 AND m.app_key LIKE 'docker:%' AND m.agent_id IN (");
  for (i = 0; i < count; i++) {
    cmdb_strbuf_append(&sql, i == 0 ? "?" : ",?");
  }
  cmdb_strbuf_append(&sql, ");");
  if (sql.data == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot allocate container match count query");
    cmdb_strbuf_free(&sql);
    return -1;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql.data, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container match counts");
    cmdb_strbuf_free(&sql);
    return -1;
  }
  for (i = 0; i < count; i++) {
    sqlite3_bind_text(stmt, (int)i + 1, items[i].agent_id, -1,
                      SQLITE_TRANSIENT);
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    const char *agent_id = (const char *)sqlite3_column_text(stmt, 0);
    const char *app_key = (const char *)sqlite3_column_text(stmt, 1);
    const char *status = (const char *)sqlite3_column_text(stmt, 2);
    const char *name;
    const char *end;
    size_t name_len;

    if (agent_id == NULL || app_key == NULL || status == NULL ||
        strncmp(app_key, "docker:", 7) != 0) {
      continue;
    }
    name = app_key + 7;
    end = strchr(name, ':');
    name_len = end != NULL ? (size_t)(end - name) : strlen(name);
    for (i = 0; i < count; i++) {
      if (strcmp(items[i].agent_id, agent_id) == 0 &&
          strlen(items[i].container_name) == name_len &&
          strncmp(items[i].container_name, name, name_len) == 0) {
        items[i].match_count++;
        if (strcmp(status, "open") == 0 ||
            strcmp(status, "acknowledged") == 0) {
          items[i].actionable_match_count++;
        }
        break;
      }
    }
  }
  sqlite3_finalize(stmt);
  cmdb_strbuf_free(&sql);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot read container match counts");
    return -1;
  }
  return 0;
}

int cmdb_container_list(cmdb_db_t *db, const cmdb_container_filter_t *filter,
                        cmdb_container_t **out, size_t *count, size_t *total,
                        cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_container_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  size_t limit = 200;
  size_t offset = 0;
  const char *query = "";
  const char *agent_id = "";
  const char *ci_id = "";
  const char *state = "";
  int include_removed = 0;
  int rc;

  if (db == NULL || out == NULL || count == NULL || total == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid container list arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  *total = 0;
  if (filter != NULL) {
    query = filter->query;
    agent_id = filter->agent_id;
    ci_id = filter->ci_id;
    state = filter->state;
    include_removed = filter->include_removed;
    limit = filter->limit > 0 ? filter->limit : 200;
    if (limit > 500) {
      limit = 500;
    }
    offset = filter->offset;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT c.id, c.agent_id, COALESCE(a.display_name, ''), "
        "  COALESCE(a.hostname, ''), COALESCE(a.ci_id, ''), "
        "  COALESCE(ac.name, ''), c.owner_ci_id, COALESCE(oc.name, ''), "
        "  c.container_name, c.container_id, c.image_ref, c.image_repo, "
        "  c.image_tag, c.image_id, c.image_digest, c.state, c.status, "
        "  c.os_id, c.os_name, c.os_version, c.codename, c.architecture, "
        "  c.publisher, c.compose_project, c.compose_service, "
        "  c.compose_workdir, c.compose_config, c.k8s_namespace, c.k8s_pod, "
        "  c.k8s_container, c.k8s_uid, c.labels_json, c.first_seen_at, "
        "  c.last_seen_at, c.removed_at, "
        "  (SELECT COUNT(*) FROM agent_apps ap WHERE ap.agent_id = c.agent_id "
        "    AND ap.removed_at = '' AND "
        "    (ap.app_key = 'docker:' || c.container_name OR "
        "     substr(ap.app_key, 1, length('docker:' || c.container_name || ':')) "
        "       = 'docker:' || c.container_name || ':')) "
        "FROM containers c JOIN agents a ON a.id = c.agent_id "
        "LEFT JOIN cis ac ON ac.id = a.ci_id "
        "LEFT JOIN cis oc ON oc.id = c.owner_ci_id "
        "WHERE (?1 = '' OR c.removed_at = '' OR ?2 = 1) "
        "  AND (?3 = '' OR c.agent_id = ?3) "
        "  AND (?4 = '' OR c.state = ?4 COLLATE NOCASE) "
        "  AND (?5 = '' OR a.ci_id = ?5 OR c.owner_ci_id = ?5) "
        "  AND (?6 = '' OR instr(lower(c.container_name || ' ' || "
        "      c.container_id || ' ' || c.image_ref || ' ' || "
        "      c.image_repo || ' ' || c.image_tag || ' ' || c.image_digest || "
        "      ' ' || c.state || ' ' || c.status || ' ' || c.os_name || ' ' || "
        "      c.os_version || ' ' || c.compose_project || ' ' || "
        "      c.compose_service || ' ' || c.k8s_namespace || ' ' || "
        "      c.k8s_pod || ' ' || COALESCE(oc.name, '') || ' ' || "
        "      COALESCE(a.display_name, '') || ' ' || COALESCE(a.hostname, '')), "
        "      lower(?6)) > 0) "
        "ORDER BY (c.removed_at = '') DESC, c.last_seen_at DESC, "
        "         c.container_name COLLATE NOCASE LIMIT ?7 OFFSET ?8;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container list");
    return -1;
  }
  sqlite3_bind_int(stmt, 1, include_removed ? 1 : 0);
  sqlite3_bind_int(stmt, 2, include_removed ? 1 : 0);
  sqlite3_bind_text(stmt, 3, agent_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, state, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, query, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)limit);
  sqlite3_bind_int64(stmt, 8, (sqlite3_int64)offset);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_container_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 16 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    container_fill_row(stmt, item);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read containers");
    return -1;
  }
  if (container_load_match_counts(db, items, used, err) != 0) {
    free(items);
    return -1;
  }
  {
    sqlite3_stmt *count_stmt = NULL;
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "SELECT COUNT(*) FROM containers c JOIN agents a ON a.id = c.agent_id "
          "LEFT JOIN cis oc ON oc.id = c.owner_ci_id "
          "WHERE (?1 = '' OR c.removed_at = '' OR ?2 = 1) "
          "  AND (?3 = '' OR c.agent_id = ?3) "
          "  AND (?4 = '' OR c.state = ?4 COLLATE NOCASE) "
          "  AND (?5 = '' OR a.ci_id = ?5 OR c.owner_ci_id = ?5) "
          "  AND (?6 = '' OR instr(lower(c.container_name || ' ' || "
          "      c.container_id || ' ' || c.image_ref || ' ' || "
          "      c.image_repo || ' ' || c.image_tag || ' ' || c.image_digest || "
          "      ' ' || c.state || ' ' || c.status || ' ' || c.os_name || ' ' || "
          "      c.os_version || ' ' || c.compose_project || ' ' || "
          "      c.compose_service || ' ' || c.k8s_namespace || ' ' || "
          "      c.k8s_pod || ' ' || COALESCE(oc.name, '') || ' ' || "
          "      COALESCE(a.display_name, '') || ' ' || COALESCE(a.hostname, '')), "
          "      lower(?6)) > 0);",
          -1, &count_stmt, NULL) != SQLITE_OK) {
      free(items);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare container count");
      return -1;
    }
    sqlite3_bind_int(count_stmt, 1, include_removed ? 1 : 0);
    sqlite3_bind_int(count_stmt, 2, include_removed ? 1 : 0);
    sqlite3_bind_text(count_stmt, 3, agent_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(count_stmt, 4, state, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(count_stmt, 5, ci_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(count_stmt, 6, query, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(count_stmt);
    if (rc == SQLITE_ROW) {
      *total = (size_t)sqlite3_column_int64(count_stmt, 0);
    }
    sqlite3_finalize(count_stmt);
    if (rc != SQLITE_ROW) {
      free(items);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot count container records");
      return -1;
    }
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_containers_free(cmdb_container_t *items) {
  free(items);
}

int cmdb_container_events(cmdb_db_t *db, const char *container_id,
                          cmdb_container_event_t **out, size_t *count,
                          cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_container_event_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  if (db == NULL || !cmdb_uuid_valid(container_id) || out == NULL ||
      count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid container event arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, container_id, agent_id, report_id, event_type, detail, "
        "       occurred_at "
        "FROM container_events WHERE container_id = ? "
        "ORDER BY occurred_at DESC, id DESC LIMIT 500;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container event list");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, container_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_container_event_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 8 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    item->id = sqlite3_column_int64(stmt, 0);
    container_copy(item->container_id, sizeof(item->container_id),
                   (const char *)sqlite3_column_text(stmt, 1));
    container_copy(item->agent_id, sizeof(item->agent_id),
                   (const char *)sqlite3_column_text(stmt, 2));
    container_copy(item->report_id, sizeof(item->report_id),
                   (const char *)sqlite3_column_text(stmt, 3));
    container_copy(item->event_type, sizeof(item->event_type),
                   (const char *)sqlite3_column_text(stmt, 4));
    container_copy(item->detail, sizeof(item->detail),
                   (const char *)sqlite3_column_text(stmt, 5));
    container_copy(item->occurred_at, sizeof(item->occurred_at),
                   (const char *)sqlite3_column_text(stmt, 6));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read container events");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_container_events_free(cmdb_container_event_t *events) {
  free(events);
}

int cmdb_container_link_ci(cmdb_db_t *db, const char *container_id,
                           const char *ci_id, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int found = 0;
  int rc;

  if (db == NULL || !cmdb_uuid_valid(container_id) || ci_id == NULL ||
      (ci_id[0] != '\0' && !cmdb_uuid_valid(ci_id))) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid container or CI ID");
    return -1;
  }
  if (ci_id[0] != '\0') {
    if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                           "SELECT 1 FROM cis WHERE id = ?;", -1, &stmt,
                           NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot validate container CI link");
      return -1;
    }
    sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW) {
      cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "CI not found");
      return -1;
    }
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE containers SET owner_ci_id = ? WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare container CI link update");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, container_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot update container CI link");
    return -1;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "SELECT 1 FROM containers WHERE id = ?;", -1, &stmt,
                         NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot verify container CI link");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, container_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  found = rc == SQLITE_ROW;
  sqlite3_finalize(stmt);
  if (!found) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "Container not found");
    return -1;
  }
  return 0;
}

int cmdb_artifact_record_import(cmdb_db_t *db, const char *agent_id,
                                const char *ci_id, const char *artifact_key,
                                const char *format, const char *spec_version,
                                const char *content_checksum,
                                size_t component_count, size_t skipped_count,
                                cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char existing_id[37] = "";
  char now[21];
  int exists = 0;
  int rc;
  const char *event_type;

  if (db == NULL || agent_id == NULL || ci_id == NULL || artifact_key == NULL ||
      format == NULL || spec_version == NULL || content_checksum == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid artifact import arguments");
    return -1;
  }
  if (cmdb_db_savepoint_begin(db, "artifact_import", err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id FROM artifacts WHERE ci_id = ? AND artifact_key = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare artifact lookup");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, artifact_key, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    container_copy(existing_id, sizeof(existing_id),
                   (const char *)sqlite3_column_text(stmt, 0));
    exists = 1;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read artifact lookup");
    goto fail;
  }
  cmdb_iso8601_now(now);
  event_type = exists ? "updated" : "imported";
  if (!exists) {
    char id[37];
    if (cmdb_random_uuid(id) != 0) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate artifact ID");
      goto fail;
    }
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "INSERT INTO artifacts"
          "(id, agent_id, ci_id, artifact_key, format, spec_version, "
          " content_checksum, component_count, skipped_count, "
          " first_imported_at, last_imported_at, removed_at) "
          "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '');",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare artifact insert");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, agent_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, ci_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, artifact_key, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, format, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 6, spec_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 7, content_checksum, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)component_count);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)skipped_count);
    sqlite3_bind_text(stmt, 10, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 11, now, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot insert artifact record");
      goto fail;
    }
    container_copy(existing_id, sizeof(existing_id), id);
  } else {
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "UPDATE artifacts SET agent_id = ?, format = ?, spec_version = ?, "
          "  content_checksum = ?, component_count = ?, skipped_count = ?, "
          "  last_imported_at = ?, removed_at = '' WHERE id = ?;",
          -1, &stmt, NULL) != SQLITE_OK) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare artifact update");
      goto fail;
    }
    sqlite3_bind_text(stmt, 1, agent_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, format, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, spec_version, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, content_checksum, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)component_count);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)skipped_count);
    sqlite3_bind_text(stmt, 7, now, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 8, existing_id, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) {
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot update artifact record");
      goto fail;
    }
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO artifact_events"
        "(artifact_id, ci_id, event_type, format, spec_version, "
        " content_checksum, component_count, skipped_count, detail, "
        " occurred_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, '{}', ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare artifact event insert");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, existing_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, event_type, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, format, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, spec_version, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, content_checksum, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)component_count);
  sqlite3_bind_int64(stmt, 8, (sqlite3_int64)skipped_count);
  sqlite3_bind_text(stmt, 9, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot record artifact event");
    goto fail;
  }
  if (cmdb_db_savepoint_release(db, "artifact_import", err) != 0) {
    (void)cmdb_db_savepoint_rollback(db, "artifact_import", NULL);
    return -1;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, "artifact_import", NULL);
  return -1;
}

int cmdb_artifact_list(cmdb_db_t *db, const cmdb_artifact_filter_t *filter,
                       cmdb_artifact_t **out, size_t *count, size_t *total,
                       cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_artifact_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  size_t limit = 200;
  size_t offset = 0;
  const char *query = "";
  const char *ci_id = "";
  const char *agent_id = "";
  int include_removed = 0;
  int rc;

  if (db == NULL || out == NULL || count == NULL || total == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid artifact list arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  *total = 0;
  if (filter != NULL) {
    query = filter->query;
    ci_id = filter->ci_id;
    agent_id = filter->agent_id;
    include_removed = filter->include_removed;
    limit = filter->limit > 0 ? filter->limit : 200;
    if (limit > 500) {
      limit = 500;
    }
    offset = filter->offset;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT ar.id, ar.agent_id, COALESCE(a.display_name, ''), ar.ci_id, "
        "  COALESCE(c.name, ''), ar.artifact_key, ar.format, ar.spec_version, "
        "  ar.content_checksum, ar.component_count, ar.skipped_count, "
        "  (SELECT COUNT(*) FROM artifact_events ae "
        "    WHERE ae.artifact_id = ar.id), ar.first_imported_at, "
        "  ar.last_imported_at, ar.removed_at "
        "FROM artifacts ar LEFT JOIN agents a ON a.id = ar.agent_id "
        "LEFT JOIN cis c ON c.id = ar.ci_id "
        "WHERE (?1 = '' OR ar.removed_at = '' OR ?2 = 1) "
        "  AND (?3 = '' OR ar.ci_id = ?3) "
        "  AND (?4 = '' OR ar.agent_id = ?4) "
        "  AND (?5 = '' OR instr(lower(ar.artifact_key || ' ' || ar.format || "
        "      ' ' || ar.spec_version || ' ' || ar.content_checksum || ' ' || "
        "      ar.ci_id || ' ' || COALESCE(c.name, '') || ' ' || "
        "      COALESCE(a.display_name, '')), lower(?5)) > 0) "
        "ORDER BY (ar.removed_at = '') DESC, ar.last_imported_at DESC, "
        "         ar.artifact_key COLLATE NOCASE LIMIT ?6 OFFSET ?7;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare artifact list");
    return -1;
  }
  sqlite3_bind_int(stmt, 1, include_removed ? 1 : 0);
  sqlite3_bind_int(stmt, 2, include_removed ? 1 : 0);
  sqlite3_bind_text(stmt, 3, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, agent_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, query, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 6, (sqlite3_int64)limit);
  sqlite3_bind_int64(stmt, 7, (sqlite3_int64)offset);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_artifact_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 16 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    container_copy(item->id, sizeof(item->id),
                   (const char *)sqlite3_column_text(stmt, 0));
    container_copy(item->agent_id, sizeof(item->agent_id),
                   (const char *)sqlite3_column_text(stmt, 1));
    container_copy(item->agent_display_name, sizeof(item->agent_display_name),
                   (const char *)sqlite3_column_text(stmt, 2));
    container_copy(item->ci_id, sizeof(item->ci_id),
                   (const char *)sqlite3_column_text(stmt, 3));
    container_copy(item->ci_name, sizeof(item->ci_name),
                   (const char *)sqlite3_column_text(stmt, 4));
    container_copy(item->artifact_key, sizeof(item->artifact_key),
                   (const char *)sqlite3_column_text(stmt, 5));
    container_copy(item->format, sizeof(item->format),
                   (const char *)sqlite3_column_text(stmt, 6));
    container_copy(item->spec_version, sizeof(item->spec_version),
                   (const char *)sqlite3_column_text(stmt, 7));
    container_copy(item->content_checksum, sizeof(item->content_checksum),
                   (const char *)sqlite3_column_text(stmt, 8));
    item->component_count = (size_t)sqlite3_column_int64(stmt, 9);
    item->skipped_count = (size_t)sqlite3_column_int64(stmt, 10);
    item->import_count = (size_t)sqlite3_column_int64(stmt, 11);
    container_copy(item->first_imported_at, sizeof(item->first_imported_at),
                   (const char *)sqlite3_column_text(stmt, 12));
    container_copy(item->last_imported_at, sizeof(item->last_imported_at),
                   (const char *)sqlite3_column_text(stmt, 13));
    container_copy(item->removed_at, sizeof(item->removed_at),
                   (const char *)sqlite3_column_text(stmt, 14));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read artifacts");
    return -1;
  }
  {
    sqlite3_stmt *count_stmt = NULL;
    if (sqlite3_prepare_v2(
          cmdb_db_sqlite(db),
          "SELECT COUNT(*) FROM artifacts ar LEFT JOIN agents a ON a.id = "
          "ar.agent_id LEFT JOIN cis c ON c.id = ar.ci_id "
          "WHERE (?1 = '' OR ar.removed_at = '' OR ?2 = 1) "
          "  AND (?3 = '' OR ar.ci_id = ?3) "
          "  AND (?4 = '' OR ar.agent_id = ?4) "
          "  AND (?5 = '' OR instr(lower(ar.artifact_key || ' ' || ar.format || "
          "      ' ' || ar.spec_version || ' ' || ar.content_checksum || ' ' || "
          "      ar.ci_id || ' ' || COALESCE(c.name, '') || ' ' || "
          "      COALESCE(a.display_name, '')), lower(?5)) > 0);",
          -1, &count_stmt, NULL) != SQLITE_OK) {
      free(items);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot prepare artifact count");
      return -1;
    }
    sqlite3_bind_int(count_stmt, 1, include_removed ? 1 : 0);
    sqlite3_bind_int(count_stmt, 2, include_removed ? 1 : 0);
    sqlite3_bind_text(count_stmt, 3, ci_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(count_stmt, 4, agent_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(count_stmt, 5, query, -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(count_stmt);
    if (rc == SQLITE_ROW) {
      *total = (size_t)sqlite3_column_int64(count_stmt, 0);
    }
    sqlite3_finalize(count_stmt);
    if (rc != SQLITE_ROW) {
      free(items);
      cmdb_error_set(err, CMDB_ERR_DATABASE,
                     "Cannot count artifact records");
      return -1;
    }
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_artifacts_free(cmdb_artifact_t *items) {
  free(items);
}

int cmdb_artifact_events(cmdb_db_t *db, const char *artifact_id,
                         cmdb_artifact_event_t **out, size_t *count,
                         cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  cmdb_artifact_event_t *items = NULL;
  size_t used = 0;
  size_t capacity = 0;
  int rc;

  if (db == NULL || !cmdb_uuid_valid(artifact_id) || out == NULL ||
      count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid artifact event arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT id, artifact_id, ci_id, event_type, format, spec_version, "
        "       content_checksum, component_count, skipped_count, detail, "
        "       occurred_at "
        "FROM artifact_events WHERE artifact_id = ? "
        "ORDER BY occurred_at DESC, id DESC LIMIT 500;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare artifact event list");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, artifact_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    cmdb_artifact_event_t *item;
    if (used == capacity) {
      size_t next = capacity == 0 ? 8 : capacity * 2;
      items = cmdb_realloc(items, next * sizeof(*items));
      capacity = next;
    }
    item = &items[used++];
    memset(item, 0, sizeof(*item));
    item->id = sqlite3_column_int64(stmt, 0);
    container_copy(item->artifact_id, sizeof(item->artifact_id),
                   (const char *)sqlite3_column_text(stmt, 1));
    container_copy(item->ci_id, sizeof(item->ci_id),
                   (const char *)sqlite3_column_text(stmt, 2));
    container_copy(item->event_type, sizeof(item->event_type),
                   (const char *)sqlite3_column_text(stmt, 3));
    container_copy(item->format, sizeof(item->format),
                   (const char *)sqlite3_column_text(stmt, 4));
    container_copy(item->spec_version, sizeof(item->spec_version),
                   (const char *)sqlite3_column_text(stmt, 5));
    container_copy(item->content_checksum, sizeof(item->content_checksum),
                   (const char *)sqlite3_column_text(stmt, 6));
    item->component_count = (size_t)sqlite3_column_int64(stmt, 7);
    item->skipped_count = (size_t)sqlite3_column_int64(stmt, 8);
    container_copy(item->detail, sizeof(item->detail),
                   (const char *)sqlite3_column_text(stmt, 9));
    container_copy(item->occurred_at, sizeof(item->occurred_at),
                   (const char *)sqlite3_column_text(stmt, 10));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    free(items);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read artifact events");
    return -1;
  }
  *out = items;
  *count = used;
  return 0;
}

void cmdb_artifact_events_free(cmdb_artifact_event_t *events) {
  free(events);
}
