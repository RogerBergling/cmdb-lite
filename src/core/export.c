#include "cmdb/export.h"

#include "cmdb/ci.h"
#include "cmdb/cve.h"
#include "cmdb/ipam.h"
#include "cmdb/pdf.h"
#include "cmdb/relationships.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cJSON *export_ipam_json_object(cmdb_db_t *db, cmdb_error_t *err);

static void export_csv_field(cmdb_strbuf_t *buffer, const char *value) {
  const char *cursor;
  int quote = 0;
  int neutralize = 0;

  if (value == NULL) {
    value = "";
  }
  neutralize = value[0] == '=' || value[0] == '+' || value[0] == '-' ||
               value[0] == '@';
  for (cursor = value; *cursor != '\0'; cursor++) {
    if (*cursor == ',' || *cursor == '"' || *cursor == '\n' ||
        *cursor == '\r') {
      quote = 1;
      break;
    }
  }
  if (quote) {
    cmdb_strbuf_append(buffer, "\"");
  }
  if (neutralize) {
    cmdb_strbuf_append(buffer, "'");
  }
  for (cursor = value; *cursor != '\0'; cursor++) {
    if (*cursor == '"') {
      cmdb_strbuf_append(buffer, "\"\"");
    } else {
      cmdb_strbuf_append_n(buffer, cursor, 1);
    }
  }
  if (quote) {
    cmdb_strbuf_append(buffer, "\"");
  }
}

static void export_csv_value(cmdb_strbuf_t *buffer, const char *value) {
  export_csv_field(buffer, value);
}

static void export_csv_end(cmdb_strbuf_t *buffer, int last) {
  if (!last) {
    cmdb_strbuf_append(buffer, ",");
  }
}

static int export_collect_attribute_keys(cmdb_db_t *db,
                                         char keys[][CMDB_MAX_FIELD_KEY],
                                         size_t *count, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  *count = 0;
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT DISTINCT field_key FROM ci_attributes "
        "ORDER BY field_key;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot list export attributes");
    return -1;
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW &&
         *count < CMDB_MAX_ATTRIBUTES) {
    const char *key = (const char *)sqlite3_column_text(stmt, 0);
    (void)cmdb_str_copy(keys[*count], CMDB_MAX_FIELD_KEY, key);
    (*count)++;
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot list export attributes");
    return -1;
  }
  return 0;
}

static const char *export_attr_value(const cmdb_ci_t *ci, const char *key) {
  size_t i;
  for (i = 0; i < ci->attr_count; i++) {
    if (strcmp(ci->attrs[i].key, key) == 0) {
      return ci->attrs[i].value;
    }
  }
  return "";
}

static int export_text_equal(const char *a, const char *b) {
  int ca;
  int cb;

  if (a == NULL || b == NULL) {
    return a == b;
  }
  while (*a != '\0' && *b != '\0') {
    ca = tolower((unsigned char)*a);
    cb = tolower((unsigned char)*b);
    if (ca != cb) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int export_text_contains(const char *haystack, const char *needle) {
  size_t needle_len;

  if (haystack == NULL || needle == NULL || needle[0] == '\0') {
    return 0;
  }
  needle_len = strlen(needle);
  while (*haystack != '\0') {
    size_t i;
    for (i = 0; i < needle_len; i++) {
      if (haystack[i] == '\0' ||
          tolower((unsigned char)haystack[i]) !=
            tolower((unsigned char)needle[i])) {
        break;
      }
    }
    if (i == needle_len) {
      return 1;
    }
    haystack++;
  }
  return 0;
}

static int export_host_like(const char *value) {
  const unsigned char *p;

  if (value == NULL || value[0] == '\0') {
    return 0;
  }
  for (p = (const unsigned char *)value; *p != '\0'; p++) {
    if (!(isalnum(*p) || *p == '.' || *p == '-' || *p == '_' ||
          *p == ':' || *p == '%')) {
      return 0;
    }
  }
  return 1;
}

static const char *export_first_attr(const cmdb_ci_t *ci, const char *key,
                                     const char *fallback) {
  const char *value = export_attr_value(ci, key);
  return value[0] != '\0' ? value : fallback;
}

static const char *hibp_address(const cmdb_ci_t *ci) {
  const char *value;

  value = export_attr_value(ci, "ip_address");
  if (export_host_like(value)) {
    return value;
  }
  value = export_attr_value(ci, "management_ip");
  if (export_host_like(value)) {
    return value;
  }
  value = export_attr_value(ci, "hostname");
  if (export_host_like(value)) {
    return value;
  }
  value = export_attr_value(ci, "address");
  if (export_host_like(value)) {
    return value;
  }
  return export_host_like(ci->name) ? ci->name : NULL;
}

static int hibp_linux_ci(const cmdb_ci_t *ci) {
  const char *family = export_attr_value(ci, "os_family");
  return (family[0] != '\0' && export_text_equal(family, "linux")) ||
         export_text_contains(ci->type_name, "linux");
}

static const char *hibp_auth_type(const char *value) {
  if (export_text_equal(value, "key")) {
    return "key";
  }
  if (export_text_equal(value, "agent")) {
    return "agent";
  }
  if (export_text_equal(value, "certificate")) {
    return "certificate";
  }
  if (export_text_equal(value, "password")) {
    return "password";
  }
  return NULL;
}

static int hibp_port(const cmdb_ci_t *ci, int default_port, int *out) {
  const char *value = export_attr_value(ci, "ssh_port");
  if (value[0] == '\0') {
    value = export_attr_value(ci, "port");
  }
  if (value[0] == '\0') {
    *out = default_port;
    return 0;
  }
  return cmdb_parse_int(value, 1, 65535, out);
}

static void hibp_append_tag(cmdb_strbuf_t *tags, const char *value) {
  if (value == NULL || value[0] == '\0') {
    return;
  }
  if (tags->len > 0) {
    cmdb_strbuf_append(tags, ",");
  }
  cmdb_strbuf_append(tags, value);
}

static int export_hibp_csv(cmdb_db_t *db, const char *path,
                           const cmdb_hibp_export_options_t *options,
                           cmdb_hibp_export_stats_t *stats,
                           cmdb_error_t *err) {
  cmdb_strbuf_t buffer;
  cmdb_ci_filter_t filter;
  size_t offset = 0;
  size_t exported = 0;
  size_t skipped = 0;

  if (stats != NULL) {
    stats->exported = 0;
    stats->skipped = 0;
  }
  if (options == NULL || options->ssh_username == NULL ||
      options->ssh_username[0] == '\0') {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "A default SSH username is required");
    return -1;
  }
  if (options->ssh_port < 1 || options->ssh_port > 65535) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "The default SSH port must be between 1 and 65535");
    return -1;
  }
  if (hibp_auth_type(options->ssh_auth_type == NULL ? "agent"
                                                    : options->ssh_auth_type)
        == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "The default SSH authentication type is invalid");
    return -1;
  }

  cmdb_strbuf_init(&buffer);
  cmdb_strbuf_append(
    &buffer,
    "name,address,port,username,auth_type,key_path,group,tags,"
    "cmdb_ci_id,external_id,os_family,os_version,status\n");

  memset(&filter, 0, sizeof(filter));
  filter.limit = CMDB_MAX_LIST_LIMIT;
  for (;;) {
    cmdb_ci_t *items = NULL;
    size_t count = 0;
    size_t total = 0;
    size_t i;

    filter.offset = offset;
    if (cmdb_ci_list(db, &filter, &items, &count, &total, err) != 0) {
      cmdb_strbuf_free(&buffer);
      return -1;
    }
    if (count == 0) {
      cmdb_ci_free_list(items, count);
      break;
    }
    for (i = 0; i < count; i++) {
      cmdb_ci_t ci;
      cmdb_strbuf_t tags;
      const char *address;
      const char *username;
      const char *auth_value;
      const char *auth_type;
      const char *key_path;
      const char *group;
      const char *os_version;
      int port;
      char port_text[16];

      if (cmdb_ci_get(db, items[i].id, &ci, err) != 0) {
        cmdb_ci_free_list(items, count);
        cmdb_strbuf_free(&buffer);
        return -1;
      }
      if (!hibp_linux_ci(&ci)) {
        cmdb_ci_free(&ci);
        continue;
      }
      address = hibp_address(&ci);
      if (address == NULL || hibp_port(&ci, options->ssh_port, &port) != 0) {
        skipped++;
        cmdb_ci_free(&ci);
        continue;
      }
      auth_value = export_first_attr(&ci, "ssh_auth_type",
                                     export_first_attr(&ci, "auth_type",
                                                       options->ssh_auth_type));
      auth_type = hibp_auth_type(auth_value == NULL ? "agent" : auth_value);
      if (auth_type == NULL) {
        skipped++;
        cmdb_ci_free(&ci);
        continue;
      }
      username = export_first_attr(&ci, "ssh_username",
                                   export_first_attr(&ci, "username",
                                                     options->ssh_username));
      key_path = export_first_attr(&ci, "ssh_key_path",
                                   export_first_attr(&ci, "key_path",
                                     options->ssh_key_path == NULL
                                       ? "" : options->ssh_key_path));
      if (strcmp(auth_type, "key") == 0 && key_path[0] == '\0') {
        skipped++;
        cmdb_ci_free(&ci);
        continue;
      }
      group = ci.environment[0] != '\0'
                ? ci.environment
                : (ci.support_team[0] != '\0'
                     ? ci.support_team
                     : ci.hosting_location);
      os_version = export_first_attr(&ci, "os_version",
                                     export_first_attr(&ci, "os", ""));

      cmdb_strbuf_init(&tags);
      hibp_append_tag(&tags, "cmdb-lite");
      hibp_append_tag(&tags, ci.environment);
      hibp_append_tag(&tags, ci.criticality);
      hibp_append_tag(&tags, ci.support_team);
      hibp_append_tag(&tags, ci.status);

      (void)snprintf(port_text, sizeof(port_text), "%d", port);
      export_csv_value(&buffer, ci.name);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, address);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, port_text);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, username);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, auth_type);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, key_path);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, group);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, tags.data != NULL ? tags.data : "");
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.id);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.external_id);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, "Linux");
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, os_version);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.status);
      cmdb_strbuf_append(&buffer, "\n");

      cmdb_strbuf_free(&tags);
      exported++;
      cmdb_ci_free(&ci);
    }
    cmdb_ci_free_list(items, count);
    offset += count;
    if (offset >= total) {
      break;
    }
  }

  {
    char *data = cmdb_strbuf_steal(&buffer);
    int rc;
    if (data == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build CSV export");
      return -1;
    }
    rc = cmdb_file_write_atomic(path, data, strlen(data), 0600, err);
    free(data);
    if (rc == 0 && stats != NULL) {
      stats->exported = exported;
      stats->skipped = skipped;
    }
    return rc;
  }
}

static int export_cis_csv(cmdb_db_t *db, const char *path,
                          cmdb_error_t *err) {
  static char keys[CMDB_MAX_ATTRIBUTES][CMDB_MAX_FIELD_KEY];
  size_t key_count = 0;
  size_t offset = 0;
  cmdb_strbuf_t buffer;
  cmdb_ci_filter_t filter;
  size_t i;
  size_t k;

  if (export_collect_attribute_keys(db, keys, &key_count, err) != 0) {
    return -1;
  }
  cmdb_strbuf_init(&buffer);
  cmdb_strbuf_append(
    &buffer,
    "ci_id,ci_name,ci_type,description,environment,status,"
    "business_service,technical_owner,support_team,criticality,"
    "hosting_location,last_updated,external_id");
  for (k = 0; k < key_count; k++) {
    cmdb_strbuf_append(&buffer, ",custom.");
    export_csv_value(&buffer, keys[k]);
  }
  cmdb_strbuf_append(&buffer, "\n");

  memset(&filter, 0, sizeof(filter));
  filter.limit = CMDB_MAX_LIST_LIMIT;
  for (;;) {
    cmdb_ci_t *items = NULL;
    size_t count = 0;
    size_t total = 0;
    filter.offset = offset;
    if (cmdb_ci_list(db, &filter, &items, &count, &total, err) != 0) {
      cmdb_strbuf_free(&buffer);
      return -1;
    }
    if (count == 0) {
      cmdb_ci_free_list(items, count);
      break;
    }
    for (i = 0; i < count; i++) {
      cmdb_ci_t ci;
      if (cmdb_ci_get(db, items[i].id, &ci, err) != 0) {
        cmdb_ci_free_list(items, count);
        cmdb_strbuf_free(&buffer);
        return -1;
      }
      export_csv_value(&buffer, ci.id);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.name);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.type_name);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.description);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.environment);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.status);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.business_service);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.technical_owner);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.support_team);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.criticality);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.hosting_location);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.updated_at);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, ci.external_id);
      for (k = 0; k < key_count; k++) {
        cmdb_strbuf_append(&buffer, ",");
        export_csv_value(&buffer, export_attr_value(&ci, keys[k]));
      }
      cmdb_strbuf_append(&buffer, "\n");
      cmdb_ci_free(&ci);
    }
    cmdb_ci_free_list(items, count);
    offset += count;
    if (offset >= total) {
      break;
    }
  }
  {
    char *data = cmdb_strbuf_steal(&buffer);
    int rc;
    if (data == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build CSV export");
      return -1;
    }
    rc = cmdb_file_write_atomic(path, data, strlen(data), 0600, err);
    free(data);
    return rc;
  }
}

static int export_relationships_csv(cmdb_db_t *db, const char *path,
                                   cmdb_error_t *err) {
  cmdb_strbuf_t buffer;
  size_t offset = 0;

  cmdb_strbuf_init(&buffer);
  cmdb_strbuf_append(&buffer,
                     "source_ci,relationship_type,target_ci,description,"
                     "impact\n");
  for (;;) {
    cmdb_relationship_t *items = NULL;
    size_t count = 0;
    size_t total = 0;
    size_t i;
    if (cmdb_relationship_list(db, NULL, CMDB_MAX_LIST_LIMIT, offset,
                               &items, &count, &total, err) != 0) {
      cmdb_strbuf_free(&buffer);
      return -1;
    }
    if (count == 0) {
      cmdb_relationship_free_list(items, count);
      break;
    }
    for (i = 0; i < count; i++) {
      export_csv_value(&buffer, items[i].source_name);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, items[i].type_name);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, items[i].target_name);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, items[i].description);
      export_csv_end(&buffer, 0);
      export_csv_value(&buffer, items[i].impact);
      cmdb_strbuf_append(&buffer, "\n");
    }
    cmdb_relationship_free_list(items, count);
    offset += count;
    if (offset >= total) {
      break;
    }
  }
  {
    char *data = cmdb_strbuf_steal(&buffer);
    int rc;
    if (data == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build CSV export");
      return -1;
    }
    rc = cmdb_file_write_atomic(path, data, strlen(data), 0600, err);
    free(data);
    return rc;
  }
}

static cJSON *export_ci_json(const cmdb_ci_t *ci) {
  cJSON *obj = cJSON_CreateObject();
  cJSON *attrs = cJSON_CreateObject();
  size_t i;

  if (obj == NULL || attrs == NULL) {
    cJSON_Delete(obj);
    cJSON_Delete(attrs);
    return NULL;
  }
  cJSON_AddStringToObject(obj, "id", ci->id);
  cJSON_AddStringToObject(obj, "name", ci->name);
  cJSON_AddStringToObject(obj, "type_id", ci->type_id);
  cJSON_AddStringToObject(obj, "type_name", ci->type_name);
  cJSON_AddStringToObject(obj, "description", ci->description);
  cJSON_AddStringToObject(obj, "environment", ci->environment);
  cJSON_AddStringToObject(obj, "status", ci->status);
  cJSON_AddStringToObject(obj, "business_service", ci->business_service);
  cJSON_AddStringToObject(obj, "technical_owner", ci->technical_owner);
  cJSON_AddStringToObject(obj, "support_team", ci->support_team);
  cJSON_AddStringToObject(obj, "criticality", ci->criticality);
  cJSON_AddStringToObject(obj, "hosting_location", ci->hosting_location);
  cJSON_AddStringToObject(obj, "external_id", ci->external_id);
  cJSON_AddStringToObject(obj, "created_at", ci->created_at);
  cJSON_AddStringToObject(obj, "updated_at", ci->updated_at);
  for (i = 0; i < ci->attr_count; i++) {
    cJSON_AddStringToObject(attrs, ci->attrs[i].key, ci->attrs[i].value);
  }
  cJSON_AddItemToObject(obj, "attributes", attrs);
  return obj;
}

static int export_json(cmdb_db_t *db, const char *path, cmdb_error_t *err) {
  cJSON *root = cJSON_CreateObject();
  cJSON *cis = cJSON_CreateArray();
  cJSON *rels = cJSON_CreateArray();
  size_t offset = 0;
  char now[21];
  char *json;
  int rc;

  if (root == NULL || cis == NULL || rels == NULL) {
    cJSON_Delete(root);
    cJSON_Delete(cis);
    cJSON_Delete(rels);
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build JSON export");
    return -1;
  }
  cmdb_iso8601_now(now);
  cJSON_AddNumberToObject(root, "format_version", 1);
  cJSON_AddStringToObject(root, "exported_at", now);
  for (;;) {
    cmdb_ci_t *items = NULL;
    size_t count = 0;
    size_t total = 0;
    size_t i;
    cmdb_ci_filter_t filter;
    memset(&filter, 0, sizeof(filter));
    filter.limit = CMDB_MAX_LIST_LIMIT;
    filter.offset = offset;
    if (cmdb_ci_list(db, &filter, &items, &count, &total, err) != 0) {
      goto fail;
    }
    if (count == 0) {
      cmdb_ci_free_list(items, count);
      break;
    }
    for (i = 0; i < count; i++) {
      cmdb_ci_t ci;
      cJSON *item;
      if (cmdb_ci_get(db, items[i].id, &ci, err) != 0) {
        cmdb_ci_free_list(items, count);
        goto fail;
      }
      item = export_ci_json(&ci);
      cmdb_ci_free(&ci);
      if (item == NULL) {
        cmdb_ci_free_list(items, count);
        cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build JSON export");
        goto fail;
      }
      cJSON_AddItemToArray(cis, item);
    }
    cmdb_ci_free_list(items, count);
    offset += count;
    if (offset >= total) {
      break;
    }
  }
  offset = 0;
  for (;;) {
    cmdb_relationship_t *items = NULL;
    size_t count = 0;
    size_t total = 0;
    size_t i;
    if (cmdb_relationship_list(db, NULL, CMDB_MAX_LIST_LIMIT, offset,
                               &items, &count, &total, err) != 0) {
      goto fail;
    }
    if (count == 0) {
      cmdb_relationship_free_list(items, count);
      break;
    }
    for (i = 0; i < count; i++) {
      cJSON *item = cJSON_CreateObject();
      if (item == NULL) {
        cmdb_relationship_free_list(items, count);
        cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build JSON export");
        goto fail;
      }
      cJSON_AddStringToObject(item, "id", items[i].id);
      cJSON_AddStringToObject(item, "source_id", items[i].source_id);
      cJSON_AddStringToObject(item, "source_name", items[i].source_name);
      cJSON_AddStringToObject(item, "target_id", items[i].target_id);
      cJSON_AddStringToObject(item, "target_name", items[i].target_name);
      cJSON_AddStringToObject(item, "type_id", items[i].type_id);
      cJSON_AddStringToObject(item, "type_name", items[i].type_name);
      cJSON_AddStringToObject(item, "description", items[i].description);
      cJSON_AddStringToObject(item, "impact", items[i].impact);
      cJSON_AddItemToArray(rels, item);
    }
    cmdb_relationship_free_list(items, count);
    offset += count;
    if (offset >= total) {
      break;
    }
  }
  cJSON_AddItemToObject(root, "cis", cis);
  cJSON_AddItemToObject(root, "relationships", rels);
  {
    cJSON *ipam = export_ipam_json_object(db, err);
    if (ipam == NULL) {
      goto fail;
    }
    cJSON_AddItemToObject(root, "ipam", ipam);
  }
  json = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot encode JSON export");
    return -1;
  }
  rc = cmdb_file_write_atomic(path, json, strlen(json), 0600, err);
  free(json);
  return rc;

fail:
  cJSON_Delete(root);
  cJSON_Delete(cis);
  cJSON_Delete(rels);
  return -1;
}

static cJSON *export_ipam_json_object(cmdb_db_t *db, cmdb_error_t *err) {
  cmdb_ip_subnet_t *subnets = NULL;
  size_t subnet_count = 0;
  size_t i;
  cJSON *root = cJSON_CreateObject();
  cJSON *items = cJSON_CreateArray();

  if (root == NULL || items == NULL) {
    cJSON_Delete(root);
    cJSON_Delete(items);
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build IP plan JSON");
    return NULL;
  }
  if (cmdb_ipam_subnets_list(db, &subnets, &subnet_count, err) != 0) {
    cJSON_Delete(root);
    cJSON_Delete(items);
    return NULL;
  }
  for (i = 0; i < subnet_count; i++) {
    cmdb_ip_address_t *addresses = NULL;
    size_t address_count = 0;
    size_t j;
    cJSON *subnet = cJSON_CreateObject();
    cJSON *address_items = cJSON_CreateArray();
    if (subnet == NULL || address_items == NULL) {
      cJSON_Delete(subnet);
      cJSON_Delete(address_items);
      cmdb_ipam_subnets_free(subnets);
      cJSON_Delete(root);
      cJSON_Delete(items);
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build IP plan JSON");
      return NULL;
    }
    cJSON_AddStringToObject(subnet, "id", subnets[i].id);
    cJSON_AddStringToObject(subnet, "name", subnets[i].name);
    cJSON_AddStringToObject(subnet, "cidr", subnets[i].cidr);
    cJSON_AddStringToObject(subnet, "gateway", subnets[i].gateway);
    cJSON_AddStringToObject(subnet, "vlan", subnets[i].vlan);
    cJSON_AddStringToObject(subnet, "description", subnets[i].description);
    cJSON_AddStringToObject(subnet, "network_ci_id",
                            subnets[i].network_ci_id);
    cJSON_AddStringToObject(subnet, "network_ci_name",
                            subnets[i].network_ci_name);
    if (cmdb_ipam_addresses_list(db, subnets[i].id, &addresses,
                                 &address_count, err) != 0) {
      cJSON_Delete(subnet);
      cJSON_Delete(address_items);
      cmdb_ipam_subnets_free(subnets);
      cJSON_Delete(root);
      cJSON_Delete(items);
      return NULL;
    }
    for (j = 0; j < address_count; j++) {
      cJSON *address = cJSON_CreateObject();
      cJSON *ports = cJSON_CreateArray();
      size_t p;
      if (address == NULL || ports == NULL) {
        cJSON_Delete(address);
        cJSON_Delete(ports);
        cmdb_ipam_addresses_free(addresses);
        cJSON_Delete(subnet);
        cJSON_Delete(address_items);
        cmdb_ipam_subnets_free(subnets);
        cJSON_Delete(root);
        cJSON_Delete(items);
        cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build IP plan JSON");
        return NULL;
      }
      cJSON_AddStringToObject(address, "id", addresses[j].id);
      cJSON_AddStringToObject(address, "address", addresses[j].address);
      cJSON_AddStringToObject(address, "range_end", addresses[j].range_end);
      cJSON_AddStringToObject(address, "assignment",
                              addresses[j].assignment);
      cJSON_AddStringToObject(address, "ci_id", addresses[j].ci_id);
      cJSON_AddStringToObject(address, "ci_name", addresses[j].ci_name);
      cJSON_AddStringToObject(address, "ci_type_name",
                              addresses[j].ci_type_name);
      for (p = 0; p < addresses[j].port_count; p++) {
        cJSON *port = cJSON_CreateNumber(addresses[j].ports[p]);
        if (port != NULL) {
          cJSON_AddItemToArray(ports, port);
        }
      }
      cJSON_AddItemToObject(address, "ports", ports);
      cJSON_AddStringToObject(address, "hostname", addresses[j].hostname);
      cJSON_AddStringToObject(address, "description",
                              addresses[j].description);
      cJSON_AddItemToArray(address_items, address);
    }
    cmdb_ipam_addresses_free(addresses);
    cJSON_AddItemToObject(subnet, "addresses", address_items);
    cJSON_AddItemToArray(items, subnet);
  }
  cmdb_ipam_subnets_free(subnets);
  cJSON_AddItemToObject(root, "subnets", items);
  return root;
}

static int export_ipam_csv(cmdb_db_t *db, const char *path,
                           cmdb_error_t *err) {
  cmdb_ip_subnet_t *subnets = NULL;
  size_t subnet_count = 0;
  size_t i;
  cmdb_strbuf_t buffer;
  int rc = -1;

  cmdb_strbuf_init(&buffer);
  cmdb_strbuf_append(
    &buffer,
    "subnet_name,subnet_cidr,gateway,vlan,network_ci,address,range_end,"
    "assignment,ci_name,ci_type,ports,hostname,description\n");
  if (cmdb_ipam_subnets_list(db, &subnets, &subnet_count, err) != 0) {
    cmdb_strbuf_free(&buffer);
    return -1;
  }
  for (i = 0; i < subnet_count; i++) {
    cmdb_ip_address_t *addresses = NULL;
    size_t address_count = 0;
    size_t j;
    if (cmdb_ipam_addresses_list(db, subnets[i].id, &addresses,
                                 &address_count, err) != 0) {
      cmdb_ipam_subnets_free(subnets);
      cmdb_strbuf_free(&buffer);
      return -1;
    }
    for (j = 0; j < address_count; j++) {
      char ports[512];
      size_t p;
      size_t offset = 0;
      ports[0] = '\0';
      for (p = 0; p < addresses[j].port_count; p++) {
        int written = snprintf(ports + offset, sizeof(ports) - offset,
                               "%s%d", p == 0 ? "" : ", ",
                               addresses[j].ports[p]);
        if (written < 0 || (size_t)written >= sizeof(ports) - offset) {
          break;
        }
        offset += (size_t)written;
      }
      export_csv_field(&buffer, subnets[i].name);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, subnets[i].cidr);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, subnets[i].gateway);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, subnets[i].vlan);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, subnets[i].network_ci_name);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].address);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].range_end);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].assignment);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].ci_name);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].ci_type_name);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, ports);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].hostname);
      export_csv_end(&buffer, 0);
      export_csv_field(&buffer, addresses[j].description);
      cmdb_strbuf_append(&buffer, "\n");
    }
    cmdb_ipam_addresses_free(addresses);
  }
  cmdb_ipam_subnets_free(subnets);
  {
    char *data = cmdb_strbuf_steal(&buffer);
    if (data == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build IP plan CSV");
      return -1;
    }
    rc = cmdb_file_write_atomic(path, data, strlen(data), 0600, err);
    free(data);
  }
  return rc;
}

static int export_ipam_json(cmdb_db_t *db, const char *path,
                            cmdb_error_t *err) {
  cJSON *root = cJSON_CreateObject();
  cJSON *ipam;
  char now[21];
  char *json;
  int rc;

  if (root == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build IP plan JSON");
    return -1;
  }
  ipam = export_ipam_json_object(db, err);
  if (ipam == NULL) {
    cJSON_Delete(root);
    return -1;
  }
  cmdb_iso8601_now(now);
  cJSON_AddNumberToObject(root, "format_version", 1);
  cJSON_AddStringToObject(root, "exported_at", now);
  cJSON_AddItemToObject(root, "ipam", ipam);
  json = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot encode IP plan JSON");
    return -1;
  }
  rc = cmdb_file_write_atomic(path, json, strlen(json), 0600, err);
  free(json);
  return rc;
}

typedef struct {
  cmdb_cve_ci_assessment_t *assessments;
  size_t assessment_count;
  cmdb_cve_match_t *matches;
  size_t match_count;
  cmdb_cve_source_t *sources;
  size_t source_count;
  size_t affected_count;
  size_t handled_count;
  size_t no_match_count;
  size_t unassessed_count;
  size_t unlinked_match_count;
} cve_report_data_t;

typedef struct {
  const cmdb_cve_ci_assessment_t *ci;
  const cmdb_cve_match_t *match;
} cve_report_row_t;

static void cve_report_data_free(cve_report_data_t *data) {
  cmdb_cve_sources_free(data->sources);
  cmdb_cve_matches_free(data->matches);
  cmdb_cve_assessments_free(data->assessments);
  memset(data, 0, sizeof(*data));
}

#define CVE_REPORT_MATCH_LIMIT 5000

static int cve_report_load(cmdb_db_t *db, cve_report_data_t *data,
                           cmdb_error_t *err) {
  cmdb_cve_match_summary_t summary;
  size_t i;

  memset(data, 0, sizeof(*data));
  if (cmdb_cve_matches_summary(db, NULL, &summary, err) != 0) {
    return -1;
  }
  if (summary.active_matches > CVE_REPORT_MATCH_LIMIT) {
    size_t active_matches = summary.active_matches;
    cmdb_cve_matches_summary_free(&summary);
    cmdb_error_set(
      err, CMDB_ERR_VALIDATION,
      "CVE report supports up to %d active matches; %zu active matches "
      "require the paginated vulnerability view",
      CVE_REPORT_MATCH_LIMIT, active_matches);
    return -1;
  }
  cmdb_cve_matches_summary_free(&summary);
  if (cmdb_cve_assessments_list(db, &data->assessments,
                                &data->assessment_count, err) != 0) {
    return -1;
  }
  if (cmdb_cve_matches_list(db, 0, &data->matches, &data->match_count,
                            err) != 0) {
    cve_report_data_free(data);
    return -1;
  }
  if (cmdb_cve_sources_list(db, &data->sources, &data->source_count,
                            err) != 0) {
    cve_report_data_free(data);
    return -1;
  }
  for (i = 0; i < data->assessment_count; i++) {
    const char *assessment = data->assessments[i].assessment;
    if (strcmp(assessment, "affected") == 0) {
      data->affected_count++;
    } else if (strcmp(assessment, "handled") == 0) {
      data->handled_count++;
    } else if (strcmp(assessment, "no_matches") == 0) {
      data->no_match_count++;
    } else {
      data->unassessed_count++;
    }
  }
  for (i = 0; i < data->match_count; i++) {
    if (data->matches[i].ci_id[0] == '\0') {
      data->unlinked_match_count++;
    }
  }
  return 0;
}

static int cve_report_build_rows(const cve_report_data_t *data,
                                 cve_report_row_t **out_rows,
                                 size_t *out_count, cmdb_error_t *err) {
  size_t capacity = data->assessment_count + data->match_count;
  cve_report_row_t *rows;
  size_t used = 0;
  size_t i;
  size_t j;

  *out_rows = NULL;
  *out_count = 0;
  if (capacity == 0) {
    return 0;
  }
  rows = cmdb_calloc(capacity, sizeof(*rows));
  for (i = 0; i < data->assessment_count; i++) {
    const cmdb_cve_ci_assessment_t *ci = &data->assessments[i];
    int found = 0;
    if (strcmp(ci->assessment, "affected") != 0 &&
        strcmp(ci->assessment, "handled") != 0) {
      rows[used].ci = ci;
      rows[used].match = NULL;
      used++;
      continue;
    }
    for (j = 0; j < data->match_count; j++) {
      if (strcmp(data->matches[j].ci_id, ci->ci_id) == 0) {
        rows[used].ci = ci;
        rows[used].match = &data->matches[j];
        used++;
        found = 1;
      }
    }
    if (!found) {
      rows[used].ci = ci;
      rows[used].match = NULL;
      used++;
    }
  }
  for (j = 0; j < data->match_count; j++) {
    if (data->matches[j].ci_id[0] == '\0') {
      rows[used].ci = NULL;
      rows[used].match = &data->matches[j];
      used++;
    }
  }
  if (used == 0) {
    free(rows);
    return 0;
  }
  *out_rows = rows;
  *out_count = used;
  (void)err;
  return 0;
}

static const char *cve_row_ci_id(const cve_report_row_t *row) {
  return row->ci != NULL ? row->ci->ci_id : "";
}

static const char *cve_row_ci_name(const cve_report_row_t *row) {
  if (row->ci != NULL) {
    return row->ci->ci_name;
  }
  if (row->match != NULL && row->match->agent_display_name[0] != '\0') {
    return row->match->agent_display_name;
  }
  if (row->match != NULL) {
    return row->match->hostname;
  }
  return "";
}

static const char *cve_row_ci_type(const cve_report_row_t *row) {
  if (row->ci != NULL) {
    return row->ci->ci_type_name;
  }
  return "Unlinked agent";
}

static const char *cve_row_assessment(const cve_report_row_t *row) {
  if (row->ci != NULL) {
    return row->ci->assessment;
  }
  return "affected";
}

static const char *cve_row_reason(const cve_report_row_t *row) {
  if (row->ci != NULL) {
    return row->ci->reason;
  }
  return "Agent is not linked to a CI";
}

static const char *cve_row_agent(const cve_report_row_t *row) {
  if (row->match != NULL && row->match->agent_display_name[0] != '\0') {
    return row->match->agent_display_name;
  }
  if (row->ci != NULL) {
    return row->ci->agent_display_name;
  }
  return "";
}

static const char *cve_row_hostname(const cve_report_row_t *row) {
  if (row->match != NULL && row->match->hostname[0] != '\0') {
    return row->match->hostname;
  }
  if (row->ci != NULL) {
    return row->ci->hostname;
  }
  return "";
}

static const char *cve_row_os_name(const cve_report_row_t *row) {
  return row->ci != NULL ? row->ci->os_name : "";
}

static const char *cve_row_os_version(const cve_report_row_t *row) {
  return row->ci != NULL ? row->ci->os_version : "";
}

static void export_cve_csv_string_list(cmdb_strbuf_t *buffer,
                                          const char *json) {
  cJSON *array = json != NULL && json[0] != '\0' ? cJSON_Parse(json) : NULL;
  cmdb_strbuf_t joined;
  int first = 1;

  cmdb_strbuf_init(&joined);
  if (array != NULL && cJSON_IsArray(array)) {
    cJSON *item;
    cJSON_ArrayForEach(item, array) {
      if (!cJSON_IsString(item) || item->valuestring == NULL ||
          item->valuestring[0] == '\0') {
        continue;
      }
      if (!first) {
        cmdb_strbuf_append(&joined, "; ");
      }
      cmdb_strbuf_append(&joined, item->valuestring);
      first = 0;
    }
  }
  cJSON_Delete(array);
  export_csv_value(buffer, joined.data != NULL ? joined.data : "");
  cmdb_strbuf_free(&joined);
}

static void export_cve_container(const cmdb_cve_match_t *match,
                                 char *out, size_t out_size);

static int export_cve_csv(cmdb_db_t *db, const char *path,
                          cmdb_error_t *err) {
  cve_report_data_t data;
  cve_report_row_t *rows = NULL;
  size_t row_count = 0;
  size_t i;
  cmdb_strbuf_t buffer;
  char *output;
  int rc;

  if (cve_report_load(db, &data, err) != 0) {
    return -1;
  }
  if (cve_report_build_rows(&data, &rows, &row_count, err) != 0) {
    cve_report_data_free(&data);
    return -1;
  }
  cmdb_strbuf_init(&buffer);
  cmdb_strbuf_append(
    &buffer,
    "ci_id,ci_name,ci_type,assessment,reason,agent,hostname,os_name,"
    "os_version,package_name,package_version,package_source,"
    "source_package,vendor,cpe,cwe,aliases,euvd_id,fixed_version,cve_id,"
    "severity,cvss_score,kev,epss,status,confidence,source_name,evidence,"
    "first_seen_at,last_seen_at,note,risk_score,risk_band,ci_criticality,"
    "ci_environment,ci_business_service,ci_exposure,owner,justification,"
    "mitigation,expires_at,vendor_status,vendor_status_source,"
    "vendor_status_note,container\n");
  for (i = 0; i < row_count; i++) {
    const cve_report_row_t *row = &rows[i];
    const cmdb_cve_match_t *match = row->match;
    char cvss_text[32];
    char epss_text[32];
    char risk_text[32];
    char container[256];

    cvss_text[0] = '\0';
    epss_text[0] = '\0';
    risk_text[0] = '\0';
    container[0] = '\0';
    if (match != NULL) {
      (void)snprintf(cvss_text, sizeof(cvss_text), "%.1f", match->cvss_score);
      (void)snprintf(epss_text, sizeof(epss_text), "%.5f", match->epss);
      (void)snprintf(risk_text, sizeof(risk_text), "%d", match->risk_score);
      export_cve_container(match, container, sizeof(container));
    }
    export_csv_value(&buffer, cve_row_ci_id(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_ci_name(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_ci_type(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_assessment(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_reason(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_agent(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_hostname(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_os_name(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cve_row_os_version(row));
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->package_name : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->package_version : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->package_source : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->source_package : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->vendor : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->cpe : "");
    export_csv_end(&buffer, 0);
    export_cve_csv_string_list(&buffer, match != NULL ? match->cwe_json : "");
    export_csv_end(&buffer, 0);
    export_cve_csv_string_list(&buffer, match != NULL ? match->aliases_json : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->euvd_id : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->fixed_version : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->cve_id : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->severity : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, cvss_text);
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? (match->kev ? "true" : "false") : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, epss_text);
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->status : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->confidence : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->source_name : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->evidence : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->first_seen_at : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->last_seen_at : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->note : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? risk_text : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->risk_band : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->criticality : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->environment : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->business_service : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->exposure : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->owner : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->justification : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->mitigation : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->expires_at : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->vendor_status : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->vendor_status_source : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, match != NULL ? match->vendor_status_note : "");
    export_csv_end(&buffer, 0);
    export_csv_value(&buffer, container);
    cmdb_strbuf_append(&buffer, "\n");
  }
  output = cmdb_strbuf_steal(&buffer);
  free(rows);
  cve_report_data_free(&data);
  if (output == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build CVE CSV report");
    return -1;
  }
  rc = cmdb_file_write_atomic(path, output, strlen(output), 0600, err);
  free(output);
  return rc;
}

static void export_cve_add_json_field(cJSON *item, const char *name,
                                      const char *json, const char *fallback) {
  cJSON *parsed = json != NULL && json[0] != '\0' ? cJSON_Parse(json) : NULL;
  if (parsed != NULL) {
    cJSON_AddItemToObject(item, name, parsed);
  } else {
    cJSON_AddStringToObject(item, name,
                            json != NULL && json[0] != '\0' ? json : fallback);
  }
}

static void export_cve_container(const cmdb_cve_match_t *match,
                                 char *out, size_t out_size) {
  const char *key = match != NULL ? match->app_key : "";
  const char *start;
  const char *end;
  size_t len;

  if (out == NULL || out_size == 0) {
    return;
  }
  out[0] = '\0';
  if (strncmp(key, "docker:", 7) != 0) {
    return;
  }
  start = key + 7;
  end = strchr(start, ':');
  if (end == NULL || end <= start) {
    return;
  }
  len = (size_t)(end - start);
  if (len >= out_size) {
    len = out_size - 1;
  }
  memcpy(out, start, len);
  out[len] = '\0';
}

static cJSON *export_cve_match_json(const cmdb_cve_match_t *match) {
  cJSON *item = cJSON_CreateObject();

  if (item == NULL) {
    return NULL;
  }
  cJSON_AddStringToObject(item, "id", match->id);
  cJSON_AddStringToObject(item, "cve_id", match->cve_id);
  cJSON_AddStringToObject(item, "title", match->title);
  cJSON_AddStringToObject(item, "severity", match->severity);
  cJSON_AddNumberToObject(item, "cvss_score", match->cvss_score);
  cJSON_AddStringToObject(item, "cvss_vector", match->cvss_vector);
  cJSON_AddStringToObject(item, "published", match->published);
  cJSON_AddStringToObject(item, "modified", match->modified);
  cJSON_AddBoolToObject(item, "kev", match->kev);
  cJSON_AddNumberToObject(item, "epss", match->epss);
  cJSON_AddStringToObject(item, "status", match->status);
  cJSON_AddBoolToObject(item, "active", match->active);
  cJSON_AddStringToObject(item, "note", match->note);
  cJSON_AddStringToObject(item, "owner", match->owner);
  cJSON_AddStringToObject(item, "justification", match->justification);
  cJSON_AddStringToObject(item, "mitigation", match->mitigation);
  cJSON_AddStringToObject(item, "expires_at", match->expires_at);
  cJSON_AddStringToObject(item, "vendor_status", match->vendor_status);
  cJSON_AddStringToObject(item, "vendor_status_source",
                          match->vendor_status_source);
  cJSON_AddStringToObject(item, "vendor_status_note",
                          match->vendor_status_note);
  cJSON_AddStringToObject(item, "criticality", match->criticality);
  cJSON_AddStringToObject(item, "environment", match->environment);
  cJSON_AddStringToObject(item, "business_service", match->business_service);
  cJSON_AddStringToObject(item, "exposure", match->exposure);
  cJSON_AddNumberToObject(item, "risk_score", (double)match->risk_score);
  cJSON_AddStringToObject(item, "risk_band", match->risk_band);
  cJSON_AddStringToObject(item, "confidence", match->confidence);
  cJSON_AddStringToObject(item, "evidence", match->evidence);
  cJSON_AddStringToObject(item, "package_name", match->package_name);
  cJSON_AddStringToObject(item, "package_version", match->package_version);
  cJSON_AddStringToObject(item, "package_source", match->package_source);
  cJSON_AddStringToObject(item, "source_package", match->source_package);
  cJSON_AddStringToObject(item, "vendor", match->vendor);
  cJSON_AddStringToObject(item, "cpe", match->cpe);
  export_cve_add_json_field(item, "cwe", match->cwe_json, "[]");
  export_cve_add_json_field(item, "aliases", match->aliases_json, "[]");
  export_cve_add_json_field(item, "ssvc", match->ssvc_json, "{}");
  cJSON_AddStringToObject(item, "euvd_id", match->euvd_id);
  export_cve_add_json_field(item, "enrichment", match->enrichment_json, "{}");
  cJSON_AddStringToObject(item, "fixed_version", match->fixed_version);
  cJSON_AddStringToObject(item, "app_key", match->app_key);
  {
    char container[256];
    export_cve_container(match, container, sizeof(container));
    cJSON_AddStringToObject(item, "container", container);
  }
  cJSON_AddStringToObject(item, "source_id", match->source_id);
  cJSON_AddStringToObject(item, "source_name", match->source_name);
  cJSON_AddStringToObject(item, "ci_id", match->ci_id);
  cJSON_AddStringToObject(item, "ci_name", match->ci_name);
  cJSON_AddStringToObject(item, "ci_type_name", match->ci_type_name);
  cJSON_AddStringToObject(item, "agent_id", match->agent_id);
  cJSON_AddStringToObject(item, "agent_display_name",
                          match->agent_display_name);
  cJSON_AddStringToObject(item, "hostname", match->hostname);
  cJSON_AddStringToObject(item, "first_seen_at", match->first_seen_at);
  cJSON_AddStringToObject(item, "last_seen_at", match->last_seen_at);
  cJSON_AddStringToObject(item, "updated_at", match->updated_at);
  return item;
}

static int export_cve_json(cmdb_db_t *db, const char *path,
                           cmdb_error_t *err) {
  cve_report_data_t data;
  cJSON *root = cJSON_CreateObject();
  cJSON *summary = cJSON_CreateObject();
  cJSON *sources = cJSON_CreateArray();
  cJSON *cis = cJSON_CreateArray();
  cJSON *matches = cJSON_CreateArray();
  char now[21];
  char *json;
  size_t i;
  int rc;

  if (root == NULL || summary == NULL || sources == NULL || cis == NULL ||
      matches == NULL) {
    cJSON_Delete(root);
    cJSON_Delete(summary);
    cJSON_Delete(sources);
    cJSON_Delete(cis);
    cJSON_Delete(matches);
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build CVE JSON report");
    return -1;
  }
  if (cve_report_load(db, &data, err) != 0) {
    cJSON_Delete(root);
    cJSON_Delete(summary);
    cJSON_Delete(sources);
    cJSON_Delete(cis);
    cJSON_Delete(matches);
    return -1;
  }
  cmdb_iso8601_now(now);
  cJSON_AddNumberToObject(root, "format_version", 1);
  cJSON_AddStringToObject(root, "exported_at", now);
  cJSON_AddNumberToObject(summary, "ci_count",
                          (double)data.assessment_count);
  cJSON_AddNumberToObject(summary, "affected_ci_count",
                          (double)data.affected_count);
  cJSON_AddNumberToObject(summary, "handled_ci_count",
                          (double)data.handled_count);
  cJSON_AddNumberToObject(summary, "no_match_ci_count",
                          (double)data.no_match_count);
  cJSON_AddNumberToObject(summary, "unassessed_ci_count",
                          (double)data.unassessed_count);
  cJSON_AddNumberToObject(summary, "active_match_count",
                          (double)data.match_count);
  cJSON_AddNumberToObject(summary, "unlinked_match_count",
                          (double)data.unlinked_match_count);
  cJSON_AddItemToObject(root, "summary", summary);
  for (i = 0; i < data.source_count; i++) {
    const cmdb_cve_source_t *source = &data.sources[i];
    cJSON *item = cJSON_CreateObject();
    if (item == NULL) {
      goto fail;
    }
    cJSON_AddStringToObject(item, "id", source->id);
    cJSON_AddStringToObject(item, "name", source->name);
    cJSON_AddStringToObject(item, "kind", source->kind);
    cJSON_AddStringToObject(item, "url", source->url);
    cJSON_AddStringToObject(item, "status", source->status);
    cJSON_AddStringToObject(item, "last_error", source->last_error);
    cJSON_AddStringToObject(item, "last_sync_at", source->last_sync_at);
    cJSON_AddStringToObject(item, "last_modified", source->last_modified);
    cJSON_AddNumberToObject(item, "advisory_count",
                            (double)source->advisory_count);
    cJSON_AddNumberToObject(item, "match_count",
                            (double)source->match_count);
    cJSON_AddNumberToObject(item, "duration_ms",
                            (double)source->duration_ms);
    cJSON_AddItemToArray(sources, item);
  }
  cJSON_AddItemToObject(root, "sources", sources);
  for (i = 0; i < data.assessment_count; i++) {
    const cmdb_cve_ci_assessment_t *ci = &data.assessments[i];
    cJSON *item = cJSON_CreateObject();
    cJSON *agent;
    if (item == NULL) {
      goto fail;
    }
    cJSON_AddStringToObject(item, "id", ci->ci_id);
    cJSON_AddStringToObject(item, "name", ci->ci_name);
    cJSON_AddStringToObject(item, "type_name", ci->ci_type_name);
    cJSON_AddStringToObject(item, "environment", ci->environment);
    cJSON_AddStringToObject(item, "status", ci->status);
    cJSON_AddStringToObject(item, "assessment", ci->assessment);
    cJSON_AddStringToObject(item, "reason", ci->reason);
    cJSON_AddStringToObject(item, "product_mapping", ci->product_mapping);
    cJSON_AddNumberToObject(item, "match_count", (double)ci->match_count);
    if (ci->agent_id[0] != '\0') {
      agent = cJSON_CreateObject();
      if (agent == NULL) {
        cJSON_Delete(item);
        goto fail;
      }
      cJSON_AddStringToObject(agent, "id", ci->agent_id);
      cJSON_AddStringToObject(agent, "display_name",
                              ci->agent_display_name);
      cJSON_AddStringToObject(agent, "hostname", ci->hostname);
      cJSON_AddStringToObject(agent, "os_name", ci->os_name);
      cJSON_AddStringToObject(agent, "os_version", ci->os_version);
      cJSON_AddStringToObject(agent, "last_report_at", ci->last_report_at);
    } else {
      agent = cJSON_CreateNull();
      if (agent == NULL) {
        cJSON_Delete(item);
        goto fail;
      }
    }
    cJSON_AddItemToObject(item, "agent", agent);
    cJSON_AddItemToArray(cis, item);
  }
  cJSON_AddItemToObject(root, "cis", cis);
  for (i = 0; i < data.match_count; i++) {
    cJSON *item = export_cve_match_json(&data.matches[i]);
    if (item == NULL) {
      goto fail;
    }
    cJSON_AddItemToArray(matches, item);
  }
  cJSON_AddItemToObject(root, "matches", matches);
  json = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  cve_report_data_free(&data);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot encode CVE JSON report");
    return -1;
  }
  rc = cmdb_file_write_atomic(path, json, strlen(json), 0600, err);
  free(json);
  return rc;

fail:
  cJSON_Delete(root);
  cve_report_data_free(&data);
  cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build CVE JSON report");
  return -1;
}

static int export_cve_pdf(cmdb_db_t *db, const char *path,
                          cmdb_error_t *err) {
  static const char *const headers[] = {
    "CI", "Assessment", "CVE", "Severity", "CVSS", "KEV",
    "Package", "Container", "Installed", "Fixed", "Status", "Risk"
  };
  static const double widths[] = {
    95.0, 50.0, 80.0, 36.0, 30.0, 22.0, 82.0, 55.0, 78.0, 78.0, 52.0, 52.0
  };
  cve_report_data_t data;
  cve_report_row_t *rows = NULL;
  size_t row_count = 0;
  const char **cells = NULL;
  char (*cvss_text)[32] = NULL;
  char (*risk_text)[32] = NULL;
  char (*container_text)[256] = NULL;
  char subtitle[256];
  const char *title = "cmdb-lite Vulnerability Report";
  size_t i;
  int rc;

  if (cve_report_load(db, &data, err) != 0) {
    return -1;
  }
  if (cve_report_build_rows(&data, &rows, &row_count, err) != 0) {
    cve_report_data_free(&data);
    return -1;
  }
  if (row_count > 0) {
    cells = cmdb_calloc(row_count * 12, sizeof(*cells));
    cvss_text = cmdb_calloc(row_count, sizeof(*cvss_text));
    risk_text = cmdb_calloc(row_count, sizeof(*risk_text));
    container_text = cmdb_calloc(row_count, sizeof(*container_text));
  }
  for (i = 0; i < row_count; i++) {
    const cve_report_row_t *row = &rows[i];
    const cmdb_cve_match_t *match = row->match;
    size_t base = i * 12;
    if (match != NULL) {
      (void)snprintf(cvss_text[i], sizeof(cvss_text[i]), "%.1f",
                     match->cvss_score);
      (void)snprintf(risk_text[i], sizeof(risk_text[i]), "%s %d",
                     match->risk_band[0] != '\0' ? match->risk_band : "low",
                     match->risk_score);
      export_cve_container(match, container_text[i], sizeof(container_text[i]));
    }
    cells[base + 0] = cve_row_ci_name(row);
    cells[base + 1] = strcmp(cve_row_assessment(row), "no_matches") == 0
                       ? "no matches"
                       : cve_row_assessment(row);
    cells[base + 2] = match != NULL ? match->cve_id : "";
    cells[base + 3] = match != NULL ? match->severity : "";
    cells[base + 4] = match != NULL ? cvss_text[i] : "";
    cells[base + 5] = match != NULL && match->kev ? "yes" : "";
    cells[base + 6] = match != NULL ? match->package_name : "";
    cells[base + 7] = match != NULL ? container_text[i] : "";
    cells[base + 8] = match != NULL ? match->package_version : "";
    cells[base + 9] = match != NULL ? match->fixed_version : "";
    cells[base + 10] = match != NULL ? match->status : "";
    cells[base + 11] = match != NULL ? risk_text[i] : "";
  }
  {
    char now[21];
    cmdb_iso8601_now(now);
    (void)snprintf(
      subtitle, sizeof(subtitle),
      "Generated %s | %zu CIs | %zu active matches | %zu unassessed",
      now, data.assessment_count, data.match_count, data.unassessed_count);
  }
  rc = cmdb_pdf_write_report(path, title, subtitle, headers, widths, 12,
                             row_count > 0 ? cells : NULL, row_count, err);
  free(container_text);
  free(risk_text);
  free(cvss_text);
  free(cells);
  free(rows);
  cve_report_data_free(&data);
  return rc;
}

int cmdb_export_save(cmdb_db_t *db, cmdb_export_kind_t kind,
                     const char *path, cmdb_error_t *err) {
  if (db == NULL || path == NULL || path[0] == '\0') {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid export arguments");
    return -1;
  }
  switch (kind) {
    case CMDB_EXPORT_CI_CSV:
      return export_cis_csv(db, path, err);
    case CMDB_EXPORT_REL_CSV:
      return export_relationships_csv(db, path, err);
    case CMDB_EXPORT_JSON:
      return export_json(db, path, err);
    case CMDB_EXPORT_IPAM_CSV:
      return export_ipam_csv(db, path, err);
    case CMDB_EXPORT_IPAM_JSON:
      return export_ipam_json(db, path, err);
    case CMDB_EXPORT_CVE_CSV:
      return export_cve_csv(db, path, err);
    case CMDB_EXPORT_CVE_JSON:
      return export_cve_json(db, path, err);
    case CMDB_EXPORT_CVE_PDF:
      return export_cve_pdf(db, path, err);
    default:
      cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid export format");
      return -1;
  }
}

int cmdb_export_hibp_csv(cmdb_db_t *db, const char *path,
                         const cmdb_hibp_export_options_t *options,
                         cmdb_hibp_export_stats_t *stats,
                         cmdb_error_t *err) {
  if (db == NULL || path == NULL || path[0] == '\0') {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid export arguments");
    return -1;
  }
  return export_hibp_csv(db, path, options, stats, err);
}
