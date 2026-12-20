#include "cmdb/cve.h"

#include "cmdb/audit.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VEX_MAX_CONTENT (8u * 1024u * 1024u)
#define VEX_MAX_PRODUCTS 1024u
#define VEX_SAVEPOINT "cve_vex"

typedef struct {
  char product_id[256];
  char name[512];
} vex_product_t;

typedef struct {
  vex_product_t *items;
  size_t count;
  size_t capacity;
} vex_product_list_t;

static const char *vex_json_str(cJSON *obj, const char *key) {
  cJSON *item;

  if (obj == NULL || key == NULL) {
    return "";
  }
  item = cJSON_GetObjectItemCaseSensitive(obj, key);
  if (item == NULL || !cJSON_IsString(item) || item->valuestring == NULL) {
    return "";
  }
  return item->valuestring;
}

static void vex_limit_copy(char *dst, size_t dst_size, const char *src) {
  size_t len;

  if (dst_size == 0) {
    return;
  }
  if (src == NULL) {
    src = "";
  }
  len = strlen(src);
  if (len >= dst_size) {
    len = dst_size - 1;
    while (len > 0 && (((unsigned char)src[len] & 0xC0) == 0x80)) {
      len--;
    }
  }
  memcpy(dst, src, len);
  dst[len] = '\0';
}

static void vex_lower(char *dst, size_t dst_size, const char *src) {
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

static int vex_contains(const char *haystack, const char *needle) {
  char lower_hay[1024];
  char lower_needle[1024];
  size_t needle_len;

  vex_lower(lower_needle, sizeof(lower_needle), needle);
  needle_len = strlen(lower_needle);
  if (needle_len == 0) {
    return 0;
  }
  vex_lower(lower_hay, sizeof(lower_hay), haystack);
  if (strstr(lower_hay, lower_needle) != NULL) {
    return 1;
  }
  if (strlen(lower_hay) >= 3 && strstr(lower_needle, lower_hay) != NULL) {
    return 1;
  }
  return 0;
}

static void vex_products_free(vex_product_list_t *list) {
  free(list->items);
  memset(list, 0, sizeof(*list));
}

static int vex_products_add(vex_product_list_t *list, const char *product_id,
                            const char *name) {
  size_t i;

  if (list == NULL || product_id == NULL || product_id[0] == '\0') {
    return 0;
  }
  for (i = 0; i < list->count; i++) {
    if (strcmp(list->items[i].product_id, product_id) == 0) {
      if (list->items[i].name[0] == '\0' && name != NULL && name[0] != '\0') {
        vex_limit_copy(list->items[i].name, sizeof(list->items[i].name), name);
      }
      return 0;
    }
  }
  if (list->count >= VEX_MAX_PRODUCTS) {
    return 0;
  }
  if (list->count == list->capacity) {
    size_t next = list->capacity == 0 ? 16 : list->capacity * 2;
    if (next > VEX_MAX_PRODUCTS) {
      next = VEX_MAX_PRODUCTS;
    }
    list->items = cmdb_realloc(list->items, next * sizeof(*list->items));
    list->capacity = next;
  }
  memset(&list->items[list->count], 0, sizeof(list->items[list->count]));
  vex_limit_copy(list->items[list->count].product_id,
                 sizeof(list->items[list->count].product_id), product_id);
  vex_limit_copy(list->items[list->count].name,
                 sizeof(list->items[list->count].name),
                 name != NULL && name[0] != '\0' ? name : product_id);
  list->count++;
  return 1;
}

static const char *vex_product_name(const vex_product_list_t *list,
                                    const char *product_id) {
  size_t i;

  if (list == NULL || product_id == NULL) {
    return product_id;
  }
  for (i = 0; i < list->count; i++) {
    if (strcmp(list->items[i].product_id, product_id) == 0 &&
        list->items[i].name[0] != '\0') {
      return list->items[i].name;
    }
  }
  return product_id;
}

static void vex_collect_csaf_branches(cJSON *node, const char *prefix,
                                      vex_product_list_t *products,
                                      int depth) {
  cJSON *branches;
  cJSON *product;
  cJSON *child;
  char local_prefix[512];

  if (node == NULL || depth > 16) {
    return;
  }
  vex_limit_copy(local_prefix, sizeof(local_prefix), prefix);
  if (strlen(local_prefix) > 0) {
    const char *name = vex_json_str(node, "name");
    if (name[0] != '\0' && strlen(local_prefix) + strlen(name) + 2 <
                               sizeof(local_prefix)) {
      strncat(local_prefix, " / ", sizeof(local_prefix) - strlen(local_prefix) - 1);
      strncat(local_prefix, name, sizeof(local_prefix) - strlen(local_prefix) - 1);
    }
  } else {
    const char *name = vex_json_str(node, "name");
    if (name[0] != '\0') {
      vex_limit_copy(local_prefix, sizeof(local_prefix), name);
    }
  }
  product = cJSON_GetObjectItemCaseSensitive(node, "product");
  if (product != NULL && cJSON_IsObject(product)) {
    const char *id = vex_json_str(product, "product_id");
    const char *name = vex_json_str(product, "name");
    if (id[0] != '\0') {
      (void)vex_products_add(products, id,
                             name[0] != '\0' ? name : local_prefix);
    }
  }
  branches = cJSON_GetObjectItemCaseSensitive(node, "branches");
  if (branches != NULL && cJSON_IsArray(branches)) {
    cJSON_ArrayForEach(child, branches) {
      if (cJSON_IsObject(child)) {
        vex_collect_csaf_branches(child, local_prefix, products, depth + 1);
      }
    }
  }
}

static void vex_collect_csaf_products(cJSON *root,
                                      vex_product_list_t *products) {
  cJSON *tree = cJSON_GetObjectItemCaseSensitive(root, "product_tree");
  cJSON *full_names;
  cJSON *item;

  if (tree == NULL || !cJSON_IsObject(tree)) {
    return;
  }
  full_names = cJSON_GetObjectItemCaseSensitive(tree, "full_product_names");
  if (full_names != NULL && cJSON_IsArray(full_names)) {
    cJSON_ArrayForEach(item, full_names) {
      const char *id = vex_json_str(item, "product_id");
      const char *name = vex_json_str(item, "name");
      (void)vex_products_add(products, id, name[0] != '\0' ? name : id);
    }
  }
  {
    cJSON *branches = cJSON_GetObjectItemCaseSensitive(tree, "branches");
    if (branches != NULL && cJSON_IsArray(branches)) {
      cJSON_ArrayForEach(item, branches) {
        if (cJSON_IsObject(item)) {
          vex_collect_csaf_branches(item, "", products, 0);
        }
      }
    }
  }
}

static void vex_note_from_object(cJSON *obj, const char *key, char *out,
                                 size_t out_size) {
  cJSON *array = cJSON_GetObjectItemCaseSensitive(obj, key);
  cJSON *item;
  size_t used = 0;

  out[0] = '\0';
  if (array == NULL || !cJSON_IsArray(array)) {
    return;
  }
  cJSON_ArrayForEach(item, array) {
    const char *title = vex_json_str(item, "title");
    const char *text = vex_json_str(item, "text");
    const char *value = text[0] != '\0' ? text : title;
    size_t len;
    if (value[0] == '\0' || used + 4 >= out_size) {
      continue;
    }
    if (used > 0) {
      strncat(out + used, "; ", out_size - used - 1);
      used = strlen(out);
    }
    len = strlen(value);
    if (used + len >= out_size) {
      len = out_size - used - 1;
      while (len > 0 && (((unsigned char)value[len] & 0xC0) == 0x80)) {
        len--;
      }
    }
    memcpy(out + used, value, len);
    used += len;
    out[used] = '\0';
  }
}

static int vex_apply_to_table(cmdb_db_t *db, const char *table,
                              const char *select_sql, const char *cve_id,
                              const char *product, const char *vendor_status,
                              const char *source_tag, const char *note,
                              size_t *updated, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  sqlite3_stmt *update = NULL;
  char (*ids)[37] = NULL;
  size_t id_count = 0;
  size_t id_capacity = 0;
  char update_sql[256];
  size_t i;
  int rc;

  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), select_sql, -1, &stmt, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare VEX match lookup");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cve_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    int matches = product == NULL || product[0] == '\0' ||
                  strcmp(product, "*") == 0;
    int col;
    for (col = 1; !matches && col < sqlite3_column_count(stmt); col++) {
      const char *field = (const char *)sqlite3_column_text(stmt, col);
      if (field != NULL && field[0] != '\0' && vex_contains(field, product)) {
        matches = 1;
      }
    }
    if (!matches) {
      continue;
    }
    if (id_count == id_capacity) {
      size_t next = id_capacity == 0 ? 16 : id_capacity * 2;
      ids = cmdb_realloc(ids, next * sizeof(*ids));
      id_capacity = next;
    }
    cmdb_str_copy(ids[id_count], 37,
                  (const char *)sqlite3_column_text(stmt, 0));
    id_count++;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    free(ids);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read VEX matches");
    return -1;
  }
  if (id_count == 0) {
    free(ids);
    return 0;
  }
  (void)snprintf(update_sql, sizeof(update_sql),
                 "UPDATE %s SET vendor_status = ?, "
                 "vendor_status_source = ?, vendor_status_note = ? "
                 "WHERE id = ? AND active = 1;",
                 table);
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), update_sql, -1, &update, NULL) !=
      SQLITE_OK) {
    free(ids);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare VEX match update");
    return -1;
  }
  for (i = 0; i < id_count; i++) {
    sqlite3_reset(update);
    sqlite3_clear_bindings(update);
    sqlite3_bind_text(update, 1, vendor_status, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(update, 2, source_tag, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(update, 3, note != NULL ? note : "", -1,
                      SQLITE_TRANSIENT);
    sqlite3_bind_text(update, 4, ids[i], -1, SQLITE_TRANSIENT);
    rc = sqlite3_step(update);
    if (rc != SQLITE_DONE) {
      sqlite3_finalize(update);
      free(ids);
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot apply VEX vendor status");
      return -1;
    }
    if (updated != NULL && sqlite3_changes(cmdb_db_sqlite(db)) > 0) {
      (*updated)++;
    }
  }
  sqlite3_finalize(update);
  free(ids);
  return 0;
}

static int vex_apply_statement(cmdb_db_t *db, const char *source_name,
                               const char *document_id, const char *cve_id,
                               const char *product, const char *status,
                               const char *justification,
                               const char *action_statement,
                               const char *note, const char *timestamp,
                               const char *now, size_t *applied,
                               cmdb_error_t *err) {
  static const char match_select_sql[] =
    "SELECT m.id, m.package_name, m.source_package, "
    "       COALESCE(c.name, ''), COALESCE(ag.hostname, ''), "
    "       COALESCE(ag.os_name, '') "
    "FROM cve_matches m JOIN agents ag ON ag.id = m.agent_id "
    "LEFT JOIN cis c ON c.id = ag.ci_id "
    "WHERE m.cve_id = ? AND m.active = 1;";
  static const char product_select_sql[] =
    "SELECT pm.id, pm.product_vendor, pm.product_name, pm.product_key, "
    "       pm.product_version, COALESCE(c.name, '') "
    "FROM cve_product_matches pm LEFT JOIN cis c ON c.id = pm.ci_id "
    "WHERE pm.cve_id = ? AND pm.active = 1;";
  const char *vendor_status;
  char source_tag[CMDB_CVE_VENDOR_SOURCE_LEN];
  char id[37];
  sqlite3_stmt *stmt = NULL;
  int rc;
  size_t updated = 0;

  if (strcmp(status, "not_affected") == 0) {
    vendor_status = "not_affected";
  } else if (strcmp(status, "affected") == 0) {
    vendor_status = "affected";
  } else if (strcmp(status, "fixed") == 0) {
    vendor_status = "fixed";
  } else if (strcmp(status, "under_investigation") == 0) {
    vendor_status = "under_investigation";
  } else {
    return 0;
  }
  if (strlen(source_name) > 55) {
    vex_limit_copy(source_tag, sizeof(source_tag), "vex:");
    strncat(source_tag, source_name, sizeof(source_tag) - strlen(source_tag) - 1);
  } else {
    (void)snprintf(source_tag, sizeof(source_tag), "vex:%s", source_name);
  }
  if (cmdb_random_uuid(id) != 0) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL,
                   "Cannot generate VEX statement ID");
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO cve_vex_statements"
        "(id, cve_id, source_name, document_id, product_id, status, "
        " justification, action_statement, timestamp, imported_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(cve_id, source_name, document_id, product_id, status) "
        "DO UPDATE SET justification = excluded.justification, "
        "  action_statement = excluded.action_statement, "
        "  timestamp = excluded.timestamp, "
        "  imported_at = excluded.imported_at;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot prepare VEX statement insert");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, cve_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, source_name, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, document_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, product != NULL ? product : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, status, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, justification != NULL ? justification : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, action_statement != NULL ? action_statement : "",
                    -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, timestamp != NULL ? timestamp : "", -1,
                    SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot write VEX statement");
    return -1;
  }
  if (applied != NULL) {
    (*applied)++;
  }
  if (vex_apply_to_table(db, "cve_matches", match_select_sql, cve_id,
                         product, vendor_status, source_tag, note, &updated,
                         err) != 0 ||
      vex_apply_to_table(db, "cve_product_matches", product_select_sql, cve_id,
                         product, vendor_status, source_tag, note, &updated,
                         err) != 0) {
    return -1;
  }
  return (int)updated;
}

static int vex_openvex_products(cJSON *stmt_obj, char products[][512],
                                size_t max_products, size_t *product_count) {
  cJSON *products_json =
    cJSON_GetObjectItemCaseSensitive(stmt_obj, "products");
  cJSON *item;
  size_t count = 0;

  *product_count = 0;
  if (products_json == NULL || !cJSON_IsArray(products_json) ||
      max_products == 0) {
    return 0;
  }
  cJSON_ArrayForEach(item, products_json) {
    const char *value = "";
    if (count >= max_products) {
      break;
    }
    if (cJSON_IsString(item) && item->valuestring != NULL) {
      value = item->valuestring;
    } else if (cJSON_IsObject(item)) {
      value = vex_json_str(item, "@id");
      if (value[0] == '\0') {
        value = vex_json_str(item, "id");
      }
      if (value[0] == '\0') {
        value = vex_json_str(item, "name");
      }
      if (value[0] == '\0') {
        cJSON *identifiers = cJSON_GetObjectItemCaseSensitive(item,
                                                               "identifiers");
        cJSON *ident;
        if (identifiers != NULL && cJSON_IsArray(identifiers)) {
          cJSON_ArrayForEach(ident, identifiers) {
            const char *purl = vex_json_str(ident, "purl");
            const char *other = vex_json_str(ident, "name");
            const char *chosen = purl[0] != '\0' ? purl : other;
            if (chosen[0] != '\0') {
              value = chosen;
              break;
            }
          }
        }
      }
    }
    if (value[0] == '\0') {
      continue;
    }
    vex_limit_copy(products[count], 512, value);
    count++;
  }
  *product_count = count;
  return 0;
}

static int vex_import_openvex(cmdb_db_t *db, cJSON *root,
                              const char *source_name, const char *now,
                              size_t *statement_count, size_t *match_count,
                              cmdb_error_t *err) {
  cJSON *statements = cJSON_GetObjectItemCaseSensitive(root, "statements");
  cJSON *stmt_obj;
  const char *document_id = vex_json_str(root, "id");
  const char *doc_timestamp = vex_json_str(root, "timestamp");

  if (statements == NULL || !cJSON_IsArray(statements)) {
    return 0;
  }
  if (document_id[0] == '\0') {
    document_id = vex_json_str(root, "@id");
  }
  if (document_id[0] == '\0') {
    document_id = source_name;
  }
  cJSON_ArrayForEach(stmt_obj, statements) {
    const char *cve_id = "";
    const char *status = vex_json_str(stmt_obj, "status");
    const char *justification = vex_json_str(stmt_obj, "justification");
    const char *impact = vex_json_str(stmt_obj, "impact_statement");
    const char *action = vex_json_str(stmt_obj, "action_statement");
    const char *timestamp = vex_json_str(stmt_obj, "timestamp");
    cJSON *vulnerability =
      cJSON_GetObjectItemCaseSensitive(stmt_obj, "vulnerability");
    char products[64][512];
    size_t product_count = 0;
    char note[CMDB_CVE_NOTE_LEN];
    char cve_copy[CMDB_CVE_ID_LEN];
    size_t i;

    if (timestamp[0] == '\0') {
      timestamp = doc_timestamp;
    }
    if (cJSON_IsString(vulnerability)) {
      cve_id = vulnerability->valuestring;
    } else if (cJSON_IsObject(vulnerability)) {
      cve_id = vex_json_str(vulnerability, "name");
      if (cve_id[0] == '\0') {
        cve_id = vex_json_str(vulnerability, "@id");
      }
      if (cve_id[0] == '\0') {
        cve_id = vex_json_str(vulnerability, "id");
      }
    }
    if (cve_id[0] == '\0' || status[0] == '\0') {
      continue;
    }
    vex_limit_copy(cve_copy, sizeof(cve_copy), cve_id);
    for (i = 0; cve_copy[i] != '\0'; i++) {
      if (cve_copy[i] >= 'a' && cve_copy[i] <= 'z') {
        cve_copy[i] = (char)(cve_copy[i] - 'a' + 'A');
      }
    }
    note[0] = '\0';
    if (justification[0] != '\0') {
      strncat(note, justification, sizeof(note) - strlen(note) - 1);
    }
    if (impact[0] != '\0') {
      if (note[0] != '\0') {
        strncat(note, "; ", sizeof(note) - strlen(note) - 1);
      }
      strncat(note, impact, sizeof(note) - strlen(note) - 1);
    }
    if (action[0] != '\0') {
      if (note[0] != '\0') {
        strncat(note, "; ", sizeof(note) - strlen(note) - 1);
      }
      strncat(note, action, sizeof(note) - strlen(note) - 1);
    }
    if (vex_openvex_products(stmt_obj, products, 64, &product_count) != 0) {
      continue;
    }
    if (product_count == 0) {
      (void)cmdb_str_copy(products[0], sizeof(products[0]), "*");
      product_count = 1;
    }
    for (i = 0; i < product_count; i++) {
      int rc = vex_apply_statement(db, source_name, document_id, cve_copy,
                                   products[i], status, justification, action,
                                   note, timestamp, now, statement_count, err);
      if (rc < 0) {
        return -1;
      }
      if (match_count != NULL) {
        *match_count += (size_t)rc;
      }
    }
  }
  return 0;
}

static int vex_import_csaf(cmdb_db_t *db, cJSON *root, const char *source_name,
                           const char *now, size_t *statement_count,
                           size_t *match_count, cmdb_error_t *err) {
  cJSON *document = cJSON_GetObjectItemCaseSensitive(root, "document");
  cJSON *vulnerabilities =
    cJSON_GetObjectItemCaseSensitive(root, "vulnerabilities");
  cJSON *items;
  const char *document_id;
  const char *doc_timestamp = "";
  vex_product_list_t products = {0};

  if (document == NULL || !cJSON_IsObject(document) ||
      vulnerabilities == NULL || !cJSON_IsArray(vulnerabilities)) {
    return 0;
  }
  {
    cJSON *tracking = cJSON_GetObjectItemCaseSensitive(document, "tracking");
    document_id = cJSON_IsObject(tracking)
                    ? vex_json_str(tracking, "id")
                    : vex_json_str(document, "title");
    if (cJSON_IsObject(tracking)) {
      const char *date = vex_json_str(tracking, "current_release_date");
      if (date[0] == '\0') {
        date = vex_json_str(tracking, "initial_release_date");
      }
      doc_timestamp = date;
    }
  }
  if (document_id[0] == '\0') {
    document_id = vex_json_str(document, "title");
  }
  if (document_id[0] == '\0') {
    document_id = source_name;
  }
  vex_collect_csaf_products(root, &products);
  cJSON_ArrayForEach(items, vulnerabilities) {
    static const struct {
      const char *csaf_key;
      const char *status;
    } statuses[] = {
      {"known_not_affected", "not_affected"},
      {"known_affected", "affected"},
      {"first_affected", "affected"},
      {"last_affected", "affected"},
      {"fixed", "fixed"},
      {"first_fixed", "fixed"},
      {"under_investigation", "under_investigation"}
    };
    cJSON *ids = cJSON_GetObjectItemCaseSensitive(items, "ids");
    const char *cve = vex_json_str(items, "cve");
    char cves[8][CMDB_CVE_ID_LEN];
    size_t cve_count = 0;
    char note[CMDB_CVE_NOTE_LEN];
    cJSON *id_item;
    size_t i;

    if (cve[0] != '\0') {
      vex_limit_copy(cves[cve_count], sizeof(cves[cve_count]), cve);
      cve_count++;
    }
    if (ids != NULL && cJSON_IsArray(ids)) {
      cJSON_ArrayForEach(id_item, ids) {
        const char *text = vex_json_str(id_item, "text");
        if (cve_count < 8 && text[0] != '\0' &&
            (strncmp(text, "CVE-", 4) == 0 || strncmp(text, "cve-", 4) == 0)) {
          vex_limit_copy(cves[cve_count], sizeof(cves[cve_count]), text);
          cve_count++;
        }
      }
    }
    if (cve_count == 0) {
      continue;
    }
    for (i = 0; i < cve_count; i++) {
      size_t j;
      for (j = 0; cves[i][j] != '\0'; j++) {
        if (cves[i][j] >= 'a' && cves[i][j] <= 'z') {
          cves[i][j] = (char)(cves[i][j] - 'a' + 'A');
        }
      }
    }
    vex_note_from_object(items, "notes", note, sizeof(note));
    if (note[0] == '\0') {
      vex_note_from_object(items, "threats", note, sizeof(note));
    }
    for (i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
      cJSON *status_list =
        cJSON_GetObjectItemCaseSensitive(items, "product_status");
      cJSON *product_ids;
      cJSON *product_id;
      const char *mapped = statuses[i].status;
      if (status_list == NULL || !cJSON_IsObject(status_list)) {
        break;
      }
      product_ids =
        cJSON_GetObjectItemCaseSensitive(status_list, statuses[i].csaf_key);
      if (product_ids == NULL || !cJSON_IsArray(product_ids)) {
        continue;
      }
      cJSON_ArrayForEach(product_id, product_ids) {
        const char *id;
        const char *product;
        size_t c;
        if (!cJSON_IsString(product_id) || product_id->valuestring == NULL) {
          continue;
        }
        id = product_id->valuestring;
        product = products.count > 0 ? vex_product_name(&products, id) : id;
        for (c = 0; c < cve_count; c++) {
          int rc = vex_apply_statement(db, source_name, document_id, cves[c],
                                       product != NULL ? product : id, mapped,
                                       note, note, note, doc_timestamp, now,
                                       statement_count, err);
          if (rc < 0) {
            vex_products_free(&products);
            return -1;
          }
          if (match_count != NULL) {
            *match_count += (size_t)rc;
          }
        }
      }
    }
  }
  vex_products_free(&products);
  return 0;
}

int cmdb_cve_import_vex(cmdb_db_t *db, const char *content,
                        const char *source_name, size_t *statements,
                        size_t *matches_updated, cmdb_error_t *err) {
  cJSON *root = NULL;
  char now[21];
  char clean_source[128];
  const char *source;
  size_t statement_count = 0;
  size_t match_count = 0;
  int openvex = 0;
  int csaf = 0;
  int rc = 0;

  if (statements != NULL) {
    *statements = 0;
  }
  if (matches_updated != NULL) {
    *matches_updated = 0;
  }
  if (db == NULL || content == NULL || content[0] == '\0' ||
      strlen(content) > VEX_MAX_CONTENT) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid VEX/CSAF document");
    return -1;
  }
  source = source_name != NULL && source_name[0] != '\0' ? source_name
                                                               : "import";
  vex_limit_copy(clean_source, sizeof(clean_source), source);
  root = cJSON_Parse(content);
  if (root == NULL || !cJSON_IsObject(root)) {
    cJSON_Delete(root);
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid VEX/CSAF JSON");
    return -1;
  }
  openvex = cJSON_GetObjectItemCaseSensitive(root, "statements") != NULL;
  csaf = cJSON_GetObjectItemCaseSensitive(root, "vulnerabilities") != NULL &&
         cJSON_GetObjectItemCaseSensitive(root, "document") != NULL;
  if (!openvex && !csaf) {
    cJSON_Delete(root);
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "JSON is not OpenVEX or CSAF VEX/CSAF");
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, VEX_SAVEPOINT, err) != 0) {
    cJSON_Delete(root);
    return -1;
  }
  if (openvex) {
    rc = vex_import_openvex(db, root, clean_source, now, &statement_count,
                            &match_count, err);
  } else {
    rc = vex_import_csaf(db, root, clean_source, now, &statement_count,
                         &match_count, err);
  }
  cJSON_Delete(root);
  if (rc != 0 || cmdb_db_savepoint_release(db, VEX_SAVEPOINT, err) != 0) {
    (void)cmdb_db_savepoint_rollback(db, VEX_SAVEPOINT, NULL);
    return -1;
  }
  {
    cJSON *detail = cJSON_CreateObject();
    char *json;
    if (detail != NULL) {
      cJSON_AddStringToObject(detail, "source", clean_source);
      cJSON_AddNumberToObject(detail, "statements", (double)statement_count);
      cJSON_AddNumberToObject(detail, "matches_updated",
                              (double)match_count);
      json = cJSON_PrintUnformatted(detail);
      cJSON_Delete(detail);
      if (json != NULL) {
        (void)cmdb_audit_add(db, cmdb_audit_actor(), "import-vex", "cve_vex",
                             clean_source, json, NULL);
        free(json);
      }
    }
  }
  if (statements != NULL) {
    *statements = statement_count;
  }
  if (matches_updated != NULL) {
    *matches_updated = match_count;
  }
  return 0;
}
