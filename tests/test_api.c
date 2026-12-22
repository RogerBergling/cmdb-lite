#include "test.h"
#include "test_util.h"

#include "cmdb/api.h"
#include "cmdb/ci.h"
#include "cmdb/diagram.h"
#include "cmdb/export.h"
#include "cmdb/relationships.h"
#include "cmdb/scan.h"
#include "cmdb/types.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char choose_path[4096];

static int choose_file_stub(void *userdata, int save, const char *title,
                            const char *filter_name, const char *pattern,
                            const char *suggested_name, char **path_out,
                            cmdb_error_t *err) {
  (void)userdata;
  (void)save;
  (void)title;
  (void)filter_name;
  (void)pattern;
  (void)suggested_name;
  (void)err;
  *path_out = cmdb_strdup(choose_path);
  return 0;
}

static void json_escape(const char *input, char *output, size_t output_size) {
  size_t out = 0;
  const unsigned char *p = (const unsigned char *)input;

  while (*p != '\0') {
    const char *escape = NULL;
    char encoded[7];
    switch (*p) {
      case '\\': escape = "\\\\"; break;
      case '"': escape = "\\\""; break;
      case '\b': escape = "\\b"; break;
      case '\f': escape = "\\f"; break;
      case '\n': escape = "\\n"; break;
      case '\r': escape = "\\r"; break;
      case '\t': escape = "\\t"; break;
      default: break;
    }
    if (escape == NULL && *p < 0x20) {
      (void)snprintf(encoded, sizeof(encoded), "\\u%04x",
                     (unsigned int)*p);
      escape = encoded;
    }
    if (escape != NULL) {
      size_t len = strlen(escape);
      if (out + len + 1 >= output_size) {
        break;
      }
      memcpy(output + out, escape, len);
      out += len;
    } else {
      if (out + 2 >= output_size) {
        break;
      }
      output[out++] = (char)*p;
    }
    p++;
  }
  output[out] = '\0';
}

static cJSON *api_call(cmdb_app_t *app, const char *request) {
  char *response_text;
  cJSON *response;

  response_text = cmdb_app_handle(app, request, strlen(request));
  TEST_ASSERT(response_text != NULL);
  if (response_text == NULL) {
    return NULL;
  }
  response = cJSON_Parse(response_text);
  free(response_text);
  TEST_ASSERT(response != NULL);
  return response;
}

void test_api(void) {
  char *dir = test_temp_dir();
  char path[4096];
  char request[16384];
  char json_path[8192];
  cmdb_app_t *app;
  cmdb_error_t err;
  cJSON *response;
  cJSON *result;
  cJSON *ok;
  cmdb_ci_type_t type;
  cmdb_relationship_type_t manages_type;
  char type_id[37];
  char category_id[37] = "";
  char ci_id[37] = "";
  char response_id[37] = "";
  char imported_id[37] = "";
  char rel_id[37] = "";
  char ipam_subnet_id[37] = "";
  char ipam_address_id[37] = "";
  char sbom_agent_id[37] = "";
  char artifact_id[37] = "";
  cmdb_api_host_t host;
  char drawio_path[4096];
  char backup_path[4096];
  char restored_path[4096];
  char export_path[4096];
  char export_json_path[4096];
  char export_hibp_path[4096];

  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  test_path(path, sizeof(path), dir, "api.cmdb");
  test_path(drawio_path, sizeof(drawio_path), dir, "map.drawio");
  test_path(backup_path, sizeof(backup_path), dir, "backup.cmdb");
  test_path(restored_path, sizeof(restored_path), dir, "restored.cmdb");
  test_path(export_path, sizeof(export_path), dir, "export.csv");
  test_path(export_json_path, sizeof(export_json_path), dir, "export.json");
  test_path(export_hibp_path, sizeof(export_hibp_path), dir,
            "hibp-hosts.csv");
#ifdef _WIN32
  _putenv_s("CMDB_CONFIG_DIR", dir);
#else
  setenv("CMDB_CONFIG_DIR", dir, 1);
#endif
  memset(&host, 0, sizeof(host));
  host.choose_file = choose_file_stub;
  cmdb_error_clear(&err);
  app = cmdb_app_new(&host, &err);
  TEST_ASSERT(app != NULL);
  if (app == NULL) {
    free(dir);
    return;
  }

  response = api_call(app, "{\"id\":1,\"method\":\"app.info\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }

  json_escape(path, json_path, sizeof(json_path));
  (void)snprintf(request, sizeof(request),
                 "{\"id\":2,\"method\":\"db.create\",\"params\":{"
                 "\"path\":\"%s\",\"passphrase\":\"%s\"}}",
                 json_path, TEST_PASSPHRASE);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }
  TEST_ASSERT(cmdb_app_db(app) != NULL);

  response = api_call(app, "{\"id\":50,\"actor\":\"alice\",\"method\":\"auth.state.set\",\"params\":{\"state\":\"auth-test-state\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }
  response = api_call(app, "{\"id\":51,\"method\":\"auth.state.get\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *state = cJSON_GetObjectItemCaseSensitive(result, "state");
      TEST_ASSERT(cJSON_IsString(state));
      TEST_ASSERT(state != NULL &&
                  strcmp(state->valuestring, "auth-test-state") == 0);
    }
    cJSON_Delete(response);
  }
  response = api_call(app, "{\"id\":52,\"actor\":\"alice\",\"method\":\"auth.audit\",\"params\":{\"actor\":\"alice\",\"action\":\"login-test\",\"entity_type\":\"auth\",\"entity_id\":\"\",\"detail\":\"{}\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":3,\"method\":\"types.list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    TEST_ASSERT(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(result, "items")) >= 12);
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":30,\"method\":\"categories.list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    TEST_ASSERT(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(result, "items")) >= 5);
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":34,\"method\":\"categories.create\",\"params\":{"
                            "\"name\":\"API Category\",\"description\":\"Test\","
                            "\"sort_order\":60}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *id = cJSON_GetObjectItemCaseSensitive(result, "id");
      TEST_ASSERT(cJSON_IsString(id));
      if (cJSON_IsString(id)) {
        (void)cmdb_str_copy(category_id, sizeof(category_id), id->valuestring);
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(category_id[0] != '\0');
  if (category_id[0] != '\0') {
    (void)snprintf(request, sizeof(request),
                   "{\"id\":35,\"method\":\"categories.update\",\"params\":{"
                   "\"id\":\"%s\",\"name\":\"API Category Updated\"}}",
                   category_id);
    response = api_call(app, request);
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsTrue(ok));
      cJSON_Delete(response);
    }
    response = api_call(app,
      "{\"id\":36,\"method\":\"categories.delete\",\"params\":{"
      "\"id\":\"API Category Updated\"}}");
    /* Delete requires the ID; verify validation rejects the name. */
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsFalse(ok));
      cJSON_Delete(response);
    }
    (void)snprintf(request, sizeof(request),
                   "{\"id\":37,\"method\":\"categories.delete\",\"params\":{"
                   "\"id\":\"%s\"}}", category_id);
    response = api_call(app, request);
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsTrue(ok));
      cJSON_Delete(response);
    }
  }

  response = api_call(app, "{\"id\":31,\"method\":\"prefs.get\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    cJSON_Delete(response);
  }
  response = api_call(app, "{\"id\":32,\"method\":\"prefs.set\",\"params\":{"
                            "\"theme\":\"light\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }
  response = api_call(app, "{\"id\":33,\"method\":\"prefs.get\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *theme = cJSON_GetObjectItemCaseSensitive(result, "theme");
      cJSON *persisted = cJSON_GetObjectItemCaseSensitive(result,
                                                          "persisted");
      TEST_ASSERT(cJSON_IsString(theme));
      TEST_ASSERT(theme != NULL && strcmp(theme->valuestring, "light") == 0);
      TEST_ASSERT(cJSON_IsTrue(persisted));
    }
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":38,\"method\":\"settings.get\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    if (cJSON_IsObject(result)) {
      cJSON *last = cJSON_GetObjectItemCaseSensitive(result, "last_database");
      cJSON *recent = cJSON_GetObjectItemCaseSensitive(result,
                                                       "recent_databases");
      TEST_ASSERT(cJSON_IsString(last));
      TEST_ASSERT(last != NULL && strcmp(last->valuestring, path) == 0);
      TEST_ASSERT(cJSON_IsArray(recent));
      TEST_ASSERT(cJSON_GetArraySize(recent) >= 1);
    }
    cJSON_Delete(response);
  }

  TEST_ASSERT(cmdb_types_find_by_name(cmdb_app_db(app), "Linux Server",
                                      &type, &err) == 0);
  TEST_ASSERT(strcmp(type.category, "Compute") == 0);
  (void)cmdb_str_copy(type_id, sizeof(type_id), type.id);
  (void)snprintf(request, sizeof(request),
                 "{\"id\":4,\"method\":\"cis.create\",\"params\":{"
                 "\"name\":\"api-app\",\"type_id\":\"%s\","
                 "\"description\":\"Created via API\","
                 "\"business_service\":\"Existing Service\","
                 "\"attributes\":{\"ip_address\":\"10.0.0.99\"}}}",
                 type_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *id = cJSON_GetObjectItemCaseSensitive(result, "id");
      TEST_ASSERT(cJSON_IsString(id));
      if (cJSON_IsString(id)) {
        (void)cmdb_str_copy(response_id, sizeof(response_id), id->valuestring);
      }
    }
    cJSON_Delete(response);
  }
  (void)cmdb_str_copy(ci_id, sizeof(ci_id), response_id);

  (void)snprintf(request, sizeof(request),
                 "{\"id\":45,\"method\":\"sbom.import\",\"params\":{"
                 "\"ci_id\":\"%s\",\"artifact\":\"api-sbom\","
                 "\"content\":\"{\\\"spdxVersion\\\":\\\"SPDX-2.3\\\","
                 "\\\"name\\\":\\\"api\\\",\\\"packages\\\":["
                 "{\\\"name\\\":\\\"requests\\\","
                 "\\\"versionInfo\\\":\\\"2.19.0\\\","
                 "\\\"externalRefs\\\":[{\\\"referenceType\\\":\\\"purl\\\","
                 "\\\"referenceLocator\\\":\\\"pkg:pypi/requests@2.19.0\\\"}]}]}\"}}",
                 ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    if (cJSON_IsObject(result)) {
      TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(result, "format")
                           ->valuestring, "spdx") == 0);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(result, "components")
                    ->valueint == 1);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(result, "added")
                    ->valueint == 1);
      {
        cJSON *agent_item = cJSON_GetObjectItemCaseSensitive(result, "agent_id");
        TEST_ASSERT(cJSON_IsString(agent_item));
        if (cJSON_IsString(agent_item)) {
          (void)cmdb_str_copy(sbom_agent_id, sizeof(sbom_agent_id),
                              agent_item->valuestring);
        }
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(sbom_agent_id[0] != '\0');
  response = api_call(app,
    "{\"id\":48,\"method\":\"artifacts.list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    cJSON *items;
    TEST_ASSERT(cJSON_IsTrue(
      cJSON_GetObjectItemCaseSensitive(response, "ok")));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    items = cJSON_GetObjectItemCaseSensitive(result, "items");
    TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 1);
    if (cJSON_IsArray(items) && cJSON_GetArraySize(items) == 1) {
      cJSON *item = cJSON_GetArrayItem(items, 0);
      cJSON *id = cJSON_GetObjectItemCaseSensitive(item, "id");
      TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(item, "artifact_key")
                           ->valuestring, "api-sbom") == 0);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(item, "components")
                    ->valueint == 1);
      if (cJSON_IsString(id)) {
        (void)cmdb_str_copy(artifact_id, sizeof(artifact_id),
                            id->valuestring);
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(artifact_id[0] != '\0');
  (void)snprintf(request, sizeof(request),
                 "{\"id\":49,\"method\":\"artifacts.events\",\"params\":{"
                 "\"id\":\"%s\"}}", artifact_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    cJSON *items;
    TEST_ASSERT(cJSON_IsTrue(
      cJSON_GetObjectItemCaseSensitive(response, "ok")));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    items = cJSON_GetObjectItemCaseSensitive(result, "items");
    TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 1);
    if (cJSON_IsArray(items) && cJSON_GetArraySize(items) == 1) {
      TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(
                           cJSON_GetArrayItem(items, 0), "event_type")
                           ->valuestring, "imported") == 0);
    }
    cJSON_Delete(response);
  }
  response = api_call(app,
    "{\"id\":50,\"method\":\"containers.list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    TEST_ASSERT(cJSON_IsTrue(
      cJSON_GetObjectItemCaseSensitive(response, "ok")));
    cJSON_Delete(response);
  }
  (void)snprintf(request, sizeof(request),
                 "{\"id\":47,\"method\":\"agents.delete\",\"params\":{"
                 "\"id\":\"%s\"}}", sbom_agent_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    TEST_ASSERT(cJSON_IsTrue(
      cJSON_GetObjectItemCaseSensitive(response, "ok")));
    cJSON_Delete(response);
  }

  response = api_call(app,
    "{\"id\":46,\"method\":\"sbom.import\",\"params\":{"
    "\"ci_id\":\"11111111-1111-4111-8111-111111111111\","
    "\"content\":\"not-json\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    TEST_ASSERT(cJSON_IsFalse(
      cJSON_GetObjectItemCaseSensitive(response, "ok")));
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":60,\"method\":\"ipam.subnet_create\",\"params\":{"
                            "\"name\":\"API LAN\",\"cidr\":\"10.44.0.0/24\","
                            "\"gateway\":\"10.44.0.1\",\"vlan\":\"44\","
                            "\"description\":\"Created via API\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *id = cJSON_GetObjectItemCaseSensitive(result, "id");
      TEST_ASSERT(cJSON_IsString(id));
      if (cJSON_IsString(id)) {
        (void)cmdb_str_copy(ipam_subnet_id, sizeof(ipam_subnet_id),
                            id->valuestring);
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(ipam_subnet_id[0] != '\0');

  (void)snprintf(request, sizeof(request),
                 "{\"id\":61,\"method\":\"ipam.address_create\",\"params\":{"
                 "\"subnet_id\":\"%s\",\"address\":\"10.44.0.10\","
                 "\"range_end\":\"10.44.0.20\",\"assignment\":\"static\","
                 "\"ci_id\":\"%s\",\"ports\":[443,8443],"
                 "\"hostname\":\"api-app\","
                 "\"description\":\"HTTPS\"}}",
                 ipam_subnet_id, ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *id = cJSON_GetObjectItemCaseSensitive(result, "id");
      TEST_ASSERT(cJSON_IsString(id));
      if (cJSON_IsString(id)) {
        (void)cmdb_str_copy(ipam_address_id, sizeof(ipam_address_id),
                            id->valuestring);
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(ipam_address_id[0] != '\0');

  response = api_call(app, "{\"id\":62,\"method\":\"ipam.subnets_list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_GetArraySize(items) == 1);
      if (cJSON_GetArraySize(items) == 1) {
        cJSON *subnet = cJSON_GetArrayItem(items, 0);
        cJSON *count = cJSON_GetObjectItemCaseSensitive(subnet,
                                                        "address_count");
        cJSON *assigned = cJSON_GetObjectItemCaseSensitive(subnet,
                                                           "assigned_count");
        cJSON *cidr = cJSON_GetObjectItemCaseSensitive(subnet, "cidr");
        TEST_ASSERT(cJSON_IsString(cidr));
        TEST_ASSERT(cidr != NULL && strcmp(cidr->valuestring,
                                           "10.44.0.0/24") == 0);
        TEST_ASSERT(count != NULL && count->valueint == 1);
        TEST_ASSERT(assigned != NULL && assigned->valueint == 1);
      }
    }
    cJSON_Delete(response);
  }

  (void)snprintf(request, sizeof(request),
                 "{\"id\":63,\"method\":\"ipam.addresses_list\",\"params\":{"
                 "\"subnet_id\":\"%s\"}}", ipam_subnet_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_GetArraySize(items) == 1);
      if (cJSON_GetArraySize(items) == 1) {
        cJSON *item = cJSON_GetArrayItem(items, 0);
        cJSON *ci_name = cJSON_GetObjectItemCaseSensitive(item, "ci_name");
        cJSON *ports = cJSON_GetObjectItemCaseSensitive(item, "ports");
        TEST_ASSERT(ci_name != NULL &&
                    strcmp(ci_name->valuestring, "api-app") == 0);
        TEST_ASSERT(cJSON_IsArray(ports));
        TEST_ASSERT(cJSON_GetArraySize(ports) == 2);
        if (cJSON_GetArraySize(ports) == 2) {
          cJSON *first = cJSON_GetArrayItem(ports, 0);
          cJSON *second = cJSON_GetArrayItem(ports, 1);
          TEST_ASSERT(first != NULL && first->valueint == 443);
          TEST_ASSERT(second != NULL && second->valueint == 8443);
        }
      }
    }
    cJSON_Delete(response);
  }

  (void)snprintf(request, sizeof(request),
                 "{\"id\":67,\"method\":\"ipam.addresses_for_ci\",\"params\":{"
                 "\"ci_id\":\"%s\"}}", ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_GetArraySize(items) == 1);
      if (cJSON_GetArraySize(items) == 1) {
        cJSON *subnet_name = cJSON_GetObjectItemCaseSensitive(
          cJSON_GetArrayItem(items, 0), "subnet_name");
        TEST_ASSERT(subnet_name != NULL &&
                    strcmp(subnet_name->valuestring, "API LAN") == 0);
      }
    }
    cJSON_Delete(response);
  }

  (void)snprintf(request, sizeof(request),
                 "{\"id\":64,\"method\":\"ipam.address_update\",\"params\":{"
                 "\"id\":\"%s\",\"subnet_id\":\"%s\","
                 "\"address\":\"10.44.0.11\",\"range_end\":\"\","
                 "\"assignment\":\"reservation\",\"ci_id\":\"%s\","
                 "\"ports\":[8443],\"hostname\":\"api-app\","
                 "\"description\":\"Updated\"}}",
                 ipam_address_id, ipam_subnet_id, ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }

  (void)snprintf(request, sizeof(request),
                 "{\"id\":65,\"method\":\"ipam.address_delete\",\"params\":{"
                 "\"id\":\"%s\"}}", ipam_address_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }
  (void)snprintf(request, sizeof(request),
                 "{\"id\":66,\"method\":\"ipam.subnet_delete\",\"params\":{"
                 "\"id\":\"%s\"}}", ipam_subnet_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":5,\"method\":\"cis.list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    if (cJSON_IsObject(result)) {
      cJSON *total = cJSON_GetObjectItemCaseSensitive(result, "total");
      TEST_ASSERT(cJSON_IsNumber(total));
      TEST_ASSERT(total != NULL && total->valueint == 1);
    }
    cJSON_Delete(response);
  }

  response = api_call(
    app,
    "{\"id\":55,\"method\":\"cis.list\",\"params\":{"
    "\"query\":\"api-app\",\"include_attrs\":true}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items));
      if (cJSON_IsArray(items) && cJSON_GetArraySize(items) == 1) {
        cJSON *attrs = cJSON_GetObjectItemCaseSensitive(
          cJSON_GetArrayItem(items, 0), "attributes");
        cJSON *ip = cJSON_GetObjectItemCaseSensitive(attrs, "ip_address");
        TEST_ASSERT(cJSON_IsString(ip));
        TEST_ASSERT(ip != NULL && strcmp(ip->valuestring, "10.0.0.99") == 0);
      }
    }
    cJSON_Delete(response);
  }

  (void)snprintf(request, sizeof(request),
                 "{\"id\":6,\"method\":\"graph.dependencies\",\"params\":{"
                 "\"ids\":[\"%s\"],\"depth\":2,\"direction\":\"both\"}}",
                 ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    if (cJSON_IsObject(result)) {
      cJSON *nodes = cJSON_GetObjectItemCaseSensitive(result, "nodes");
      TEST_ASSERT(cJSON_GetArraySize(nodes) == 1);
    }
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":20,\"method\":\"scan.start\",\"params\":{"
                            "\"target\":\"10.20.0.0/24\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsFalse(ok));
    cJSON_Delete(response);
  }

  {
    cmdb_scan_result_t scan;
    char job_id[37];
    char asset_id[37];
    char matched_asset_id[37];
    memset(&scan, 0, sizeof(scan));
    memset(&err, 0, sizeof(err));
    err.code = CMDB_OK;
    TEST_ASSERT(cmdb_scan_store_begin(cmdb_app_db(app), "10.20.0.0/24",
                                      "22,443", 1, 0, job_id, &err) == 0);
    (void)cmdb_str_copy(scan.job_id, sizeof(scan.job_id), job_id);
    (void)cmdb_str_copy(scan.target, sizeof(scan.target), "10.20.0.0/24");
    (void)cmdb_str_copy(scan.ports, sizeof(scan.ports), "22,443");
    (void)cmdb_str_copy(scan.method, sizeof(scan.method), "nmap");
    scan.service_detection = 1;
    (void)cmdb_iso8601_now(scan.started_at);
    scan.hosts = cmdb_calloc(2, sizeof(*scan.hosts));
    scan.host_count = 2;
    (void)cmdb_str_copy(scan.hosts[0].ip_address,
                        sizeof(scan.hosts[0].ip_address), "10.20.0.77");
    (void)cmdb_str_copy(scan.hosts[0].hostname,
                        sizeof(scan.hosts[0].hostname), "imported-app");
    (void)cmdb_str_copy(scan.hosts[0].mac_address,
                        sizeof(scan.hosts[0].mac_address),
                        "aa:bb:cc:dd:ee:77");
    (void)cmdb_str_copy(scan.hosts[0].os_guess,
                        sizeof(scan.hosts[0].os_guess), "Linux 6.8");
    (void)cmdb_str_copy(scan.hosts[0].open_ports,
                        sizeof(scan.hosts[0].open_ports), "22/tcp,443/tcp");
    scan.hosts[0].port_count = 2;
    (void)cmdb_str_copy(scan.hosts[1].ip_address,
                        sizeof(scan.hosts[1].ip_address), "10.0.0.99");
    (void)cmdb_str_copy(scan.hosts[1].hostname,
                        sizeof(scan.hosts[1].hostname), "api-app");
    (void)cmdb_str_copy(scan.hosts[1].open_ports,
                        sizeof(scan.hosts[1].open_ports), "443/tcp");
    scan.hosts[1].port_count = 1;
    TEST_ASSERT(cmdb_scan_store_finish(cmdb_app_db(app), &scan,
                                       "completed", NULL, &err) == 0);
    TEST_ASSERT(scan.hosts[1].match_count > 0);
    (void)cmdb_str_copy(asset_id, sizeof(asset_id),
                        scan.hosts[0].asset_id);
    (void)cmdb_str_copy(matched_asset_id, sizeof(matched_asset_id),
                        scan.hosts[1].asset_id);
    cmdb_scan_result_free(&scan);

    response = api_call(app, "{\"id\":21,\"method\":\"scan.jobs\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsObject(result));
      if (cJSON_IsObject(result)) {
        cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
        TEST_ASSERT(cJSON_GetArraySize(items) >= 1);
      }
      cJSON_Delete(response);
    }

    (void)snprintf(request, sizeof(request),
                   "{\"id\":22,\"method\":\"scan.import\",\"params\":{"
                   "\"job_id\":\"%s\",\"type_id\":\"%s\","
                   "\"decisions\":[{\"asset_id\":\"%s\","
                   "\"action\":\"create\"},{\"asset_id\":\"%s\","
                   "\"action\":\"merge\",\"ci_id\":\"%s\"}]}}",
                   job_id, type_id, asset_id, matched_asset_id, ci_id);
    response = api_call(app, request);
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsTrue(ok));
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsObject(result));
      if (cJSON_IsObject(result)) {
        cJSON *created = cJSON_GetObjectItemCaseSensitive(result, "created");
        cJSON *merged = cJSON_GetObjectItemCaseSensitive(result, "merged");
        TEST_ASSERT(cJSON_IsNumber(created));
        TEST_ASSERT(created != NULL && created->valueint == 1);
        TEST_ASSERT(cJSON_IsNumber(merged));
        TEST_ASSERT(merged != NULL && merged->valueint == 1);
      }
      cJSON_Delete(response);
    }
  }

  (void)snprintf(request, sizeof(request),
                 "{\"id\":24,\"method\":\"cis.get\",\"params\":{\"id\":\"%s\"}}",
                 ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *service = cJSON_GetObjectItemCaseSensitive(result,
                                                        "business_service");
      TEST_ASSERT(cJSON_IsString(service));
      TEST_ASSERT(service != NULL &&
                  strcmp(service->valuestring, "Existing Service") == 0);
    }
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":23,\"method\":\"cis.list\",\"params\":{"
                            "\"query\":\"imported-app\"}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *total = cJSON_GetObjectItemCaseSensitive(result, "total");
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsNumber(total));
      TEST_ASSERT(total != NULL && total->valueint == 1);
      if (cJSON_IsArray(items) && cJSON_GetArraySize(items) == 1) {
        cJSON *id = cJSON_GetObjectItemCaseSensitive(
          cJSON_GetArrayItem(items, 0), "id");
        TEST_ASSERT(cJSON_IsString(id));
        if (cJSON_IsString(id)) {
          (void)cmdb_str_copy(imported_id, sizeof(imported_id),
                              id->valuestring);
        }
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(imported_id[0] != '\0');
  TEST_ASSERT(cmdb_relationship_type_find(cmdb_app_db(app), "manages",
                                          &manages_type, &err) == 0);
  TEST_ASSERT(strcmp(manages_type.default_impact, "management") == 0);
  (void)snprintf(request, sizeof(request),
                 "{\"id\":42,\"method\":\"relationships.create\",\"params\":{"
                 "\"source_id\":\"%s\",\"target_id\":\"%s\","
                 "\"type_id\":\"%s\",\"impact\":\"management\","
                 "\"description\":\"Management link\"}}",
                 ci_id, imported_id, manages_type.id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *id = cJSON_GetObjectItemCaseSensitive(result, "id");
      TEST_ASSERT(cJSON_IsString(id));
      if (cJSON_IsString(id)) {
        (void)cmdb_str_copy(rel_id, sizeof(rel_id), id->valuestring);
      }
    }
    cJSON_Delete(response);
  }
  TEST_ASSERT(rel_id[0] != '\0');
  (void)snprintf(request, sizeof(request),
                 "{\"id\":43,\"method\":\"relationships.set_impact\","
                 "\"params\":{\"id\":\"%s\",\"impact\":\"monitoring\"}}",
                 rel_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *impact = cJSON_GetObjectItemCaseSensitive(result, "impact");
      TEST_ASSERT(cJSON_IsString(impact));
      TEST_ASSERT(impact != NULL &&
                  strcmp(impact->valuestring, "monitoring") == 0);
    }
    cJSON_Delete(response);
  }
  (void)snprintf(request, sizeof(request),
                 "{\"id\":44,\"method\":\"relationships.list\",\"params\":{"
                 "\"ci_id\":\"%s\",\"limit\":200}}", ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    if (cJSON_IsObject(result)) {
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      cJSON *first = cJSON_IsArray(items) ? cJSON_GetArrayItem(items, 0)
                                          : NULL;
      cJSON *impact = first != NULL
                        ? cJSON_GetObjectItemCaseSensitive(first, "impact")
                        : NULL;
      TEST_ASSERT(cJSON_IsString(impact));
      TEST_ASSERT(impact != NULL &&
                  strcmp(impact->valuestring, "monitoring") == 0);
    }
    cJSON_Delete(response);
  }
  (void)snprintf(request, sizeof(request),
                 "{\"id\":45,\"method\":\"relationships.delete\","
                 "\"params\":{\"id\":\"%s\"}}", rel_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":7,\"method\":\"security.info\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }

  (void)cmdb_str_copy(choose_path, sizeof(choose_path), path);
  (void)snprintf(request, sizeof(request),
                 "{\"id\":11,\"method\":\"graph.save_drawio\",\"params\":{"
                 "\"ids\":[\"%s\"],\"depth\":1,\"direction\":\"both\"}}",
                 ci_id);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsFalse(ok));
    cJSON_Delete(response);
  }

  (void)cmdb_str_copy(choose_path, sizeof(choose_path), drawio_path);
  response = api_call(app, request);
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }
  TEST_ASSERT(cmdb_is_regular_file(drawio_path));
  TEST_ASSERT(test_file_contains(drawio_path, "<mxfile"));

  response = api_call(app, "{\"id\":39,\"method\":\"audit.list\",\"params\":{"
                            "\"limit\":10,\"offset\":0}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    if (cJSON_IsObject(result)) {
      cJSON *total = cJSON_GetObjectItemCaseSensitive(result, "total");
      cJSON *items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsNumber(total));
      TEST_ASSERT(total != NULL && total->valueint > 0);
      TEST_ASSERT(cJSON_IsArray(items));
      TEST_ASSERT(cJSON_GetArraySize(items) > 0);
    }
    cJSON_Delete(response);
  }

  response = api_call(app, "{\"id\":10,\"method\":\"audit.verify\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    result = cJSON_GetObjectItemCaseSensitive(response, "result");
    TEST_ASSERT(cJSON_IsObject(result));
    if (cJSON_IsObject(result)) {
      cJSON *valid = cJSON_GetObjectItemCaseSensitive(result, "valid");
      TEST_ASSERT(cJSON_IsTrue(valid));
    }
    cJSON_Delete(response);
  }

  response = api_call(app, "not json");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsFalse(ok));
    cJSON_Delete(response);
  }

  {
    char diagram_id[37];
    cmdb_diagram_t diagram;
    cmdb_diagram_t *list = NULL;
    size_t list_count = 0;
    cmdb_error_clear(&err);
    TEST_ASSERT(cmdb_diagram_save(cmdb_app_db(app), NULL, "Test diagram",
                                  "<mxfile><diagram><mxGraphModel><root>"
                                  "<mxCell id=\"0\"/><mxCell id=\"1\" parent=\"0\"/>"
                                  "</root></mxGraphModel></diagram></mxfile>",
                                  diagram_id, &err) == 0);
    TEST_ASSERT(cmdb_diagram_get(cmdb_app_db(app), diagram_id, &diagram,
                                 &err) == 0);
    TEST_ASSERT(strcmp(diagram.name, "Test diagram") == 0);
    cmdb_diagram_free(&diagram);
    TEST_ASSERT(cmdb_diagram_list(cmdb_app_db(app), &list, &list_count, 0,
                                  &err) == 0);
    TEST_ASSERT(list_count == 1);
    cmdb_diagram_free_list(list, list_count);
    TEST_ASSERT(cmdb_diagram_delete(cmdb_app_db(app), diagram_id, &err) == 0);
  }

  {
    cmdb_db_t *backup_db = NULL;
    cmdb_db_t *restored_db = NULL;
    size_t count = 0;
    cmdb_error_clear(&err);
    TEST_ASSERT(cmdb_export_save(cmdb_app_db(app), CMDB_EXPORT_CI_CSV,
                                 export_path, &err) == 0);
    TEST_ASSERT(test_file_contains(export_path, "ci_name,ci_type"));
    TEST_ASSERT(test_file_contains(export_path, "api-app"));
    TEST_ASSERT(cmdb_export_save(cmdb_app_db(app), CMDB_EXPORT_JSON,
                                 export_json_path, &err) == 0);
    TEST_ASSERT(test_file_contains(export_json_path, "\"cis\""));
    (void)cmdb_str_copy(choose_path, sizeof(choose_path), export_hibp_path);
    response = api_call(app,
      "{\"id\":41,\"method\":\"export.save\",\"params\":{"
      "\"kind\":\"hibp_csv\",\"ssh_username\":\"ops\","
      "\"ssh_port\":22,\"ssh_auth_type\":\"agent\","
      "\"ssh_key_path\":\"\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      cJSON *exported;
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      TEST_ASSERT(cJSON_IsObject(result));
      exported = cJSON_GetObjectItemCaseSensitive(result, "exported");
      TEST_ASSERT(cJSON_IsNumber(exported));
      TEST_ASSERT(exported != NULL && exported->valueint == 2);
      cJSON_Delete(response);
    }
    TEST_ASSERT(test_file_contains(export_hibp_path,
                                   "api-app,10.0.0.99,22,ops,agent,,,"
                                   "cmdb-lite,"));
    TEST_ASSERT(cmdb_db_backup(cmdb_app_db(app), backup_path, &err) == 0);
    TEST_ASSERT(cmdb_db_open(backup_path, TEST_PASSPHRASE, &backup_db,
                             &err) == 0);
    if (backup_db != NULL) {
      TEST_ASSERT(cmdb_ci_count(backup_db, &count, &err) == 0);
      TEST_ASSERT(count == 2);
      cmdb_db_close(backup_db);
    }
    TEST_ASSERT(cmdb_db_restore(backup_path, restored_path, &err) == 0);
    TEST_ASSERT(cmdb_db_open(restored_path, TEST_PASSPHRASE, &restored_db,
                             &err) == 0);
    if (restored_db != NULL) {
      TEST_ASSERT(cmdb_ci_count(restored_db, &count, &err) == 0);
      TEST_ASSERT(count == 2);
      cmdb_db_close(restored_db);
    }
    {
      char online_backup[4096];
      char safety_backup[4096];
      char online_backup_json[4096];
      char safety_backup_json[4096];
      char third_ci[37];
      test_path(online_backup, sizeof(online_backup), dir,
                "online-backup.cmdb");
      test_path(safety_backup, sizeof(safety_backup), dir,
                "pre-restore-safety.cmdb");
      json_escape(online_backup, online_backup_json,
                  sizeof(online_backup_json));
      json_escape(safety_backup, safety_backup_json,
                  sizeof(safety_backup_json));
      (void)snprintf(request, sizeof(request),
                     "{\"id\":140,\"method\":\"db.backup_to\",\"params\":{"
                     "\"path\":\"%s\"}}", online_backup_json);
      response = api_call(app, request);
      TEST_ASSERT(response != NULL);
      if (response != NULL) {
        TEST_ASSERT(cJSON_IsTrue(
          cJSON_GetObjectItemCaseSensitive(response, "ok")));
        cJSON_Delete(response);
      }
      (void)snprintf(request, sizeof(request),
                     "{\"id\":141,\"method\":\"cis.create\",\"params\":{"
                     "\"name\":\"after backup\",\"type_id\":\"%s\"}}",
                     type_id);
      response = api_call(app, request);
      TEST_ASSERT(response != NULL);
      if (response != NULL) {
        TEST_ASSERT(cJSON_IsTrue(
          cJSON_GetObjectItemCaseSensitive(response, "ok")));
        result = cJSON_GetObjectItemCaseSensitive(response, "result");
        (void)cmdb_str_copy(third_ci, sizeof(third_ci),
                            cJSON_GetObjectItemCaseSensitive(result, "id")
                              ->valuestring);
        cJSON_Delete(response);
      }
      TEST_ASSERT(cmdb_ci_count(cmdb_app_db(app), &count, &err) == 0);
      TEST_ASSERT(count == 3);
      (void)snprintf(request, sizeof(request),
                     "{\"id\":142,\"method\":\"db.restore_online\","
                     "\"params\":{\"source\":\"%s\","
                     "\"passphrase\":\"%s\",\"backup_path\":\"%s\"}}",
                     online_backup_json, TEST_PASSPHRASE,
                     safety_backup_json);
      response = api_call(app, request);
      TEST_ASSERT(response != NULL);
      if (response != NULL) {
        TEST_ASSERT_MSG(cJSON_IsTrue(
          cJSON_GetObjectItemCaseSensitive(response, "ok")), response->valuestring);
        result = cJSON_GetObjectItemCaseSensitive(response, "result");
        TEST_ASSERT(result != NULL &&
                    cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(result,
                                                                  "restored")));
        cJSON_Delete(response);
      }
      TEST_ASSERT(cmdb_ci_count(cmdb_app_db(app), &count, &err) == 0);
      TEST_ASSERT(count == 2);
      TEST_ASSERT(cmdb_is_regular_file(safety_backup));
      (void)third_ci;
    }
  }
  {
    char cve_csv_path[4096];
    char cve_json_path[4096];
    char cve_pdf_path[4096];
    char escaped[8192];
    cJSON *items;
    cJSON *item;

    test_path(cve_csv_path, sizeof(cve_csv_path), dir, "api-cve.csv");
    test_path(cve_json_path, sizeof(cve_json_path), dir, "api-cve.json");
    test_path(cve_pdf_path, sizeof(cve_pdf_path), dir, "api-cve.pdf");

    response = api_call(app,
      "{\"id\":70,\"method\":\"cve.sources_list\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":71,\"method\":\"cve.assessments_list\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 2);
      if (cJSON_IsArray(items) && cJSON_GetArraySize(items) == 2) {
        item = cJSON_GetArrayItem(items, 0);
        TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(
          item, "assessment")->valuestring, "unassessed") == 0);
        TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(
          item, "reason")->valuestring,
          "No active agent software inventory") == 0);
      }
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":72,\"method\":\"cve.matches_list\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 0);
      {
        cJSON *total = cJSON_GetObjectItemCaseSensitive(result, "total");
        TEST_ASSERT(total != NULL && total->valuedouble == 0);
      }
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":720,\"method\":\"cve.matches_list\",\"params\":{"
      "\"limit\":0}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      TEST_ASSERT(cJSON_IsFalse(
        cJSON_GetObjectItemCaseSensitive(response, "ok")));
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":724,\"method\":\"cve.matches_summary\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      cJSON *value;
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      value = cJSON_GetObjectItemCaseSensitive(result, "active_matches");
      TEST_ASSERT(value != NULL && value->valuedouble == 0);
      value = cJSON_GetObjectItemCaseSensitive(result, "by_ci");
      TEST_ASSERT(cJSON_IsArray(value) && cJSON_GetArraySize(value) == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":725,\"method\":\"cve.match_groups\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 0);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(result, "total")
                    ->valuedouble == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":726,\"method\":\"cve.vendor_matches_list\",\"params\":{"
      "\"source_prefix\":\"ubuntu:\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":721,\"method\":\"cve.set_cve_status\",\"params\":{"
      "\"cve_id\":\"CVE-1999-0000\",\"status\":\"vendor_wont_fix\","
      "\"note\":\"vendor will not fix\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsFalse(ok));
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":722,\"method\":\"cve.set_cve_status\",\"params\":{"
      "\"cve_id\":\"CVE-1999-0000\",\"status\":\"bogus\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      cJSON *error = cJSON_GetObjectItemCaseSensitive(response, "error");
      TEST_ASSERT(cJSON_IsFalse(
        cJSON_GetObjectItemCaseSensitive(response, "ok")));
      TEST_ASSERT(error != NULL);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":723,\"method\":\"cve.enrichment_pending\",\"params\":{"
      "\"source_id\":\"ubuntu-cve\",\"match_prefix\":\"ubuntu:\","
      "\"limit\":10}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsTrue(ok));
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":724,\"method\":\"cve.history_list\",\"params\":{"
      "\"limit\":5}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":725,\"method\":\"cve.history_capture\",\"params\":{"
      "\"trigger\":\"api-test\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      TEST_ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(
        result, "captured")));
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":726,\"method\":\"cve.history_list\",\"params\":{}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) >= 1);
      if (cJSON_IsArray(items) && cJSON_GetArraySize(items) >= 1) {
        item = cJSON_GetArrayItem(items, 0);
        TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(
          item, "trigger")->valuestring, "api-test") == 0);
      }
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":727,\"method\":\"cve.import_vex\",\"params\":{"
      "\"content\":\"{\\\"statements\\\":[]}\","
      "\"source_name\":\"api-vex\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(result, "statements")
                    ->valueint == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":728,\"method\":\"cve.import_vex\",\"params\":{"
      "\"content\":\"not-json\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      TEST_ASSERT(cJSON_IsFalse(
        cJSON_GetObjectItemCaseSensitive(response, "ok")));
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":729,\"method\":\"cve.expire_risks\",\"params\":{"
      "\"today\":\"2026-12-20\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(result, "expired")
                    ->valueint == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":720,\"method\":\"cve.enrichment_pending\",\"params\":{"
      "\"source_id\":\"cve-list\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      items = cJSON_GetObjectItemCaseSensitive(result, "items");
      TEST_ASSERT(cJSON_IsArray(items) && cJSON_GetArraySize(items) == 0);
      cJSON_Delete(response);
    }

    response = api_call(app,
      "{\"id\":73,\"method\":\"cve.advisory_get\",\"params\":{"
      "\"cve_id\":\"CVE-1999-0000\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsFalse(ok));
      cJSON_Delete(response);
    }

    (void)cmdb_str_copy(choose_path, sizeof(choose_path), cve_csv_path);
    response = api_call(app,
      "{\"id\":74,\"method\":\"export.save\",\"params\":{"
      "\"kind\":\"cve_csv\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      TEST_ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(
        result, "saved")));
      cJSON_Delete(response);
    }
    TEST_ASSERT(test_file_contains(cve_csv_path,
                                   "ci_id,ci_name,ci_type,assessment"));
    TEST_ASSERT(test_file_contains(cve_csv_path, "api-app"));
    TEST_ASSERT(test_file_contains(cve_csv_path, "unassessed"));

    json_escape(cve_json_path, escaped, sizeof(escaped));
    (void)snprintf(request, sizeof(request),
                   "{\"id\":75,\"method\":\"cve.export_file\",\"params\":{"
                   "\"format\":\"json\",\"path\":\"%s\"}}", escaped);
    response = api_call(app, request);
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      result = cJSON_GetObjectItemCaseSensitive(response, "result");
      TEST_ASSERT(cJSON_IsTrue(ok));
      TEST_ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(
        result, "exported")));
      cJSON_Delete(response);
    }
    TEST_ASSERT(test_file_contains(cve_json_path, "\"summary\""));
    TEST_ASSERT(test_file_contains(cve_json_path, "\"assessment\":\"unassessed\""));

    json_escape(cve_pdf_path, escaped, sizeof(escaped));
    (void)snprintf(request, sizeof(request),
                   "{\"id\":76,\"method\":\"cve.export_file\",\"params\":{"
                   "\"format\":\"pdf\",\"path\":\"%s\"}}", escaped);
    response = api_call(app, request);
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsTrue(ok));
      cJSON_Delete(response);
    }
    TEST_ASSERT(test_file_contains(cve_pdf_path, "%PDF-1.4"));
    TEST_ASSERT(test_file_contains(cve_pdf_path, "(api-app)"));
    TEST_ASSERT(test_file_contains(cve_pdf_path, "(unassessed)"));

    response = api_call(app,
      "{\"id\":77,\"method\":\"cve.export_file\",\"params\":{"
      "\"format\":\"xml\",\"path\":\"/tmp/never-written\"}}");
    TEST_ASSERT(response != NULL);
    if (response != NULL) {
      ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
      TEST_ASSERT(cJSON_IsFalse(ok));
      cJSON_Delete(response);
    }

    (void)remove(cve_csv_path);
    (void)remove(cve_json_path);
    (void)remove(cve_pdf_path);
  }
  test_cleanup_db(dir, "backup.cmdb");
  test_cleanup_db(dir, "restored.cmdb");
  (void)remove(export_path);
  (void)remove(export_json_path);
  (void)remove(export_hibp_path);

  response = api_call(app, "{\"id\":8,\"method\":\"db.lock\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsTrue(ok));
    cJSON_Delete(response);
  }
  TEST_ASSERT(cmdb_app_db(app) == NULL);

  response = api_call(app, "{\"id\":9,\"method\":\"cis.list\",\"params\":{}}");
  TEST_ASSERT(response != NULL);
  if (response != NULL) {
    ok = cJSON_GetObjectItemCaseSensitive(response, "ok");
    TEST_ASSERT(cJSON_IsFalse(ok));
    cJSON_Delete(response);
  }

  cmdb_app_free(app);
  (void)remove(drawio_path);
  test_cleanup_db(dir, "api.cmdb");
  free(dir);
}
