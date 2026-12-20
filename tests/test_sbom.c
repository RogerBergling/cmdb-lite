#include "test.h"
#include "test_util.h"

#include "cmdb/agents.h"
#include "cmdb/audit.h"
#include "cmdb/ci.h"
#include "cmdb/cve.h"
#include "cmdb/sbom.h"
#include "cmdb/types.h"
#include "cmdb/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *sbom_test_find_app(const cmdb_agent_app_t *apps,
                                      size_t count, const char *key) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(apps[i].app_key, key) == 0) {
      return apps[i].name;
    }
  }
  return NULL;
}

static const cmdb_agent_app_t *sbom_test_app(const cmdb_agent_app_t *apps,
                                             size_t count, const char *key) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(apps[i].app_key, key) == 0) {
      return &apps[i];
    }
  }
  return NULL;
}

static void sbom_test_ci(cmdb_db_t *db, const char *name, char ci_id[37],
                         cmdb_error_t *err) {
  cmdb_ci_type_t type;
  cmdb_ci_input_t input;

  TEST_ASSERT_MSG(cmdb_types_find_by_name(db, "Linux Server", &type, err) == 0,
                  err->message);
  memset(&input, 0, sizeof(input));
  input.name = name;
  input.type_id = type.id;
  TEST_ASSERT_MSG(cmdb_ci_create(db, &input, ci_id, err) == 0, err->message);
}

static void sbom_test_import_source_metas(cmdb_db_t *db, const char *dir,
                                            const char *status,
                                            cmdb_error_t *err) {
  static const char *const feeds[][2] = {
    {"osv:pypi", "language-osv"},
    {"osv:npm", "language-osv"},
    {"osv:rubygems", "language-osv"},
    {"osv:packagist", "language-osv"},
    {"osv:golang", "language-osv"},
    {"osv:cargo", "language-osv"},
    {"osv:maven", "language-osv"},
    {"osv:nuget", "language-osv"},
    {"ubuntu:24.04", "ubuntu-oval"},
    {NULL, NULL},
  };
  char path[4096];
  size_t i;

  test_path(path, sizeof(path), dir, "sbom-source.ndjson");
  for (i = 0; feeds[i][0] != NULL; i++) {
    FILE *file = fopen(path, "wb");
    TEST_ASSERT(file != NULL);
    if (file == NULL) {
      return;
    }
    if (fprintf(file,
                "{\"type\":\"meta\",\"source_id\":\"%s\",\"name\":\"%s\","
                "\"kind\":\"%s\",\"url\":\"https://example.test/%s/all.zip\","
                "\"status\":\"%s\",\"error\":\"\","
                "\"synced_at\":\"2026-12-20T10:00:00Z\","
                "\"last_modified\":\"\",\"checksum\":\"\","
                "\"advisory_count\":0,\"match_count\":0,\"duration_ms\":1}\n",
                feeds[i][0], feeds[i][0], feeds[i][1], feeds[i][0],
                status) < 0) {
      TEST_ASSERT(0);
    }
    (void)fclose(file);
    TEST_ASSERT_MSG(cmdb_cve_import_file(db, path, err) == 0, err->message);
  }
}

static const cmdb_cve_ci_assessment_t *sbom_test_assessment(
    const cmdb_cve_ci_assessment_t *items, size_t count, const char *ci_id) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(items[i].ci_id, ci_id) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

static const char *sbom_cyclonedx_document =
  "{"
  "\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,"
  "\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"web-api\","
  "\"version\":\"1.4.0\"}},"
  "\"components\":["
  "{\"type\":\"library\",\"name\":\"requests\",\"version\":\"2.19.0\","
  "\"purl\":\"pkg:pypi/requests@2.19.0\",\"publisher\":\"Kenneth Reitz\"},"
  "{\"type\":\"library\",\"name\":\"@scope/pkg\",\"version\":\"1.2.3\","
  "\"purl\":\"pkg:npm/%40scope/pkg@1.2.3\",\"publisher\":\"Scope\\nCorp\"},"
  "{\"type\":\"library\",\"name\":\"rack\",\"version\":\"2.2.0\","
  "\"purl\":\"pkg:gem/rack@2.2.0\"},"
  "{\"type\":\"library\",\"name\":\"symfony/http-foundation\",\"version\":\"5.4.1\","
  "\"purl\":\"pkg:composer/symfony/http-foundation@5.4.1\"},"
  "{\"type\":\"library\",\"name\":\"mod\",\"version\":\"v1.7.4\","
  "\"purl\":\"pkg:golang/github.com/example/mod@v1.7.4\"},"
  "{\"type\":\"library\",\"name\":\"time\",\"version\":\"0.2.22\","
  "\"purl\":\"pkg:cargo/time@0.2.22\"},"
  "{\"type\":\"library\",\"name\":\"log4j-core\",\"version\":\"2.14.1\","
  "\"purl\":\"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1\"},"
  "{\"type\":\"library\",\"name\":\"Newtonsoft.Json\",\"version\":\"12.0.1\","
  "\"purl\":\"pkg:nuget/Newtonsoft.Json@12.0.1\"},"
  "{\"type\":\"library\",\"name\":\"openssl\",\"version\":\"3.0.13-0ubuntu3\","
  "\"purl\":\"pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?arch=amd64&distro=ubuntu-24.04\"},"
  "{\"type\":\"library\",\"name\":\"urllib3\",\"version\":\"1.26.0\","
  "\"purl\":\"pkg:pypi/urllib3@1.26.0\",\"components\":["
  "  {\"type\":\"library\",\"name\":\"nested-dep\",\"version\":\"0.1.0\","
  "   \"purl\":\"pkg:pypi/nested-dep@0.1.0\"}]},"
  "{\"type\":\"library\",\"name\":\"internal-tool\",\"version\":\"2.0\"},"
  "{\"type\":\"library\",\"name\":\"duplicate\",\"version\":\"1.0\","
  "\"purl\":\"pkg:pypi/requests@2.19.0\"},"
  "{\"type\":\"library\",\"name\":\"missing-version\"}"
  "]"
  "}";

static void test_sbom_cyclonedx_import(const char *dir) {
  char path[4096];
  char ci_id[37];
  char agent_id[37];
  char machine_id[128];
  char os_name_before[128];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_sbom_import_result_t result;
  cmdb_agent_t agent;
  cmdb_agent_app_t *apps = NULL;
  size_t app_count = 0;
  const cmdb_agent_app_t *app;
  const cmdb_audit_entry_t *unused = NULL;

  (void)unused;
  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  cmdb_error_clear(&err);
  db = test_create_db(dir, "sbom-cyclonedx.cmdb", path, sizeof(path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  sbom_test_ci(db, "Web API", ci_id, &err);
  TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, "web-api",
                                   sbom_cyclonedx_document, &result,
                                   &err) == 0, err.message);
  TEST_ASSERT(strcmp(result.format, "cyclonedx") == 0);
  TEST_ASSERT(strcmp(result.artifact, "web-api") == 0);
  TEST_ASSERT(strcmp(result.ci_id, ci_id) == 0);
  TEST_ASSERT(result.components == 12);
  TEST_ASSERT(result.skipped == 1);
  TEST_ASSERT(result.added == 12);
  TEST_ASSERT(result.removed == 0);
  TEST_ASSERT(result.updated == 0);
  TEST_ASSERT(cmdb_uuid_valid(result.agent_id));
  TEST_ASSERT(cmdb_uuid_valid(result.report_id));

  TEST_ASSERT_MSG(cmdb_agent_get(db, result.agent_id, &agent, &err) == 0,
                  err.message);
  TEST_ASSERT(strcmp(agent.os_family, "sbom") == 0);
  TEST_ASSERT(strcmp(agent.display_name, "web-api") == 0);
  TEST_ASSERT(strcmp(agent.hostname, "web-api") == 0);
  TEST_ASSERT(strcmp(agent.ci_id, ci_id) == 0);
  TEST_ASSERT(strcmp(agent.status, "active") == 0);
  TEST_ASSERT(strcmp(agent.os_name, "Ubuntu 24.04") == 0);
  TEST_ASSERT(strcmp(agent.os_version, "24.04") == 0);
  TEST_ASSERT(strcmp(agent.agent_version, "CycloneDX 1.5") == 0);
  TEST_ASSERT(strncmp(agent.machine_id, "sbom:", 5) == 0);
  TEST_ASSERT(agent.app_count == 12);
  (void)cmdb_str_copy(agent_id, sizeof(agent_id), result.agent_id);
  (void)cmdb_str_copy(machine_id, sizeof(machine_id), agent.machine_id);
  (void)cmdb_str_copy(os_name_before, sizeof(os_name_before), agent.os_name);

  TEST_ASSERT_MSG(cmdb_agent_apps(db, agent_id, &apps, &app_count, &err) == 0,
                  err.message);
  TEST_ASSERT(app_count == 12);
  TEST_ASSERT(sbom_test_find_app(apps, app_count, "sbom:pypi:requests") != NULL);
  app = sbom_test_app(apps, app_count, "sbom:pypi:requests");
  TEST_ASSERT(app != NULL);
  if (app != NULL) {
    TEST_ASSERT(strcmp(app->name, "requests") == 0);
    TEST_ASSERT(strcmp(app->version, "2.19.0") == 0);
    TEST_ASSERT(strcmp(app->source, "pypi") == 0);
    TEST_ASSERT(strcmp(app->publisher, "Kenneth Reitz") == 0);
    TEST_ASSERT(strcmp(app->source_package, "requests") == 0);
    TEST_ASSERT(strcmp(app->source_version, "2.19.0") == 0);
    TEST_ASSERT(strstr(app->install_location, "pkg:pypi/requests@2.19.0") != NULL);
  }
  app = sbom_test_app(apps, app_count, "sbom:npm:@scope/pkg");
  TEST_ASSERT(app != NULL);
  if (app != NULL) {
    TEST_ASSERT(strcmp(app->name, "@scope/pkg") == 0);
    TEST_ASSERT(strcmp(app->source, "npm") == 0);
    TEST_ASSERT(strcmp(app->publisher, "Scope Corp") == 0);
  }
  app = sbom_test_app(apps, app_count, "sbom:rubygems:rack");
  TEST_ASSERT(app != NULL && strcmp(app->source, "rubygems") == 0);
  app = sbom_test_app(apps, app_count, "sbom:packagist:symfony/http-foundation");
  TEST_ASSERT(app != NULL && strcmp(app->source, "packagist") == 0);
  app = sbom_test_app(apps, app_count, "sbom:golang:github.com/example/mod");
  TEST_ASSERT(app != NULL && strcmp(app->source, "golang") == 0);
  TEST_ASSERT(app != NULL && strcmp(app->name, "github.com/example/mod") == 0);
  app = sbom_test_app(apps, app_count, "sbom:cargo:time");
  TEST_ASSERT(app != NULL && strcmp(app->source, "cargo") == 0);
  app = sbom_test_app(apps, app_count,
                      "sbom:maven:org.apache.logging.log4j:log4j-core");
  TEST_ASSERT(app != NULL && strcmp(app->source, "maven") == 0);
  app = sbom_test_app(apps, app_count, "sbom:nuget:Newtonsoft.Json");
  TEST_ASSERT(app != NULL && strcmp(app->source, "nuget") == 0);
  app = sbom_test_app(apps, app_count, "sbom:deb:openssl");
  TEST_ASSERT(app != NULL);
  if (app != NULL) {
    TEST_ASSERT(strcmp(app->source, "deb") == 0);
    TEST_ASSERT(strcmp(app->architecture, "amd64") == 0);
    TEST_ASSERT(strcmp(app->version, "3.0.13-0ubuntu3") == 0);
  }
  app = sbom_test_app(apps, app_count, "sbom:pypi:nested-dep");
  TEST_ASSERT(app != NULL && strcmp(app->version, "0.1.0") == 0);
  app = sbom_test_app(apps, app_count, "sbom:sbom:internal-tool");
  TEST_ASSERT(app != NULL && strcmp(app->version, "2.0") == 0);
  TEST_ASSERT(sbom_test_app(apps, app_count, "sbom:pypi:duplicate") == NULL);
  cmdb_agent_apps_free(apps);
  apps = NULL;

  /* SBOM inventory feeds assessment status and match workflows. */
  {
    cmdb_cve_ci_assessment_t *items = NULL;
    size_t count = 0;
    const cmdb_cve_ci_assessment_t *item;
    char match_feed[4096];
    FILE *file;

    TEST_ASSERT_MSG(cmdb_cve_assessments_list(db, &items, &count, &err) == 0,
                    err.message);
    item = sbom_test_assessment(items, count, ci_id);
    TEST_ASSERT(item != NULL);
    if (item != NULL) {
      TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
      TEST_ASSERT(strcmp(item->reason,
                         "No vulnerability feed synced for this platform") ==
                    0);
    }
    cmdb_cve_assessments_free(items);
    items = NULL;

    sbom_test_import_source_metas(db, dir, "ok", &err);
    TEST_ASSERT_MSG(cmdb_cve_assessments_list(db, &items, &count, &err) == 0,
                    err.message);
    item = sbom_test_assessment(items, count, ci_id);
    TEST_ASSERT(item != NULL);
    if (item != NULL) {
      TEST_ASSERT(strcmp(item->assessment, "no_matches") == 0);
      TEST_ASSERT(strcmp(item->reason, "No matching CVEs in synced sources") ==
                  0);
      TEST_ASSERT(item->match_count == 0);
    }
    cmdb_cve_assessments_free(items);
    items = NULL;

    test_path(match_feed, sizeof(match_feed), dir, "sbom-match.ndjson");
    file = fopen(match_feed, "wb");
    TEST_ASSERT(file != NULL);
    if (file != NULL) {
      TEST_ASSERT(fprintf(
        file,
        "{\"type\":\"meta\",\"source_id\":\"osv:pypi\",\"name\":\"PyPI OSV\","
        "\"kind\":\"language-osv\","
        "\"url\":\"https://osv-vulnerabilities.storage.googleapis.com/PyPI/"
        "all.zip\",\"status\":\"ok\",\"error\":\"\","
        "\"synced_at\":\"2026-12-20T11:00:00Z\",\"last_modified\":\"\","
        "\"checksum\":\"fixture\",\"advisory_count\":1,\"match_count\":1,"
        "\"duration_ms\":1}\n"
        "{\"type\":\"advisory\",\"cve_id\":\"CVE-2026-0001\","
        "\"title\":\"SBOM request issue\",\"description\":\"Fixture.\","
        "\"severity\":\"high\",\"cvss_score\":7.5,\"cvss_vector\":\"\","
        "\"published\":\"2026-01-01T00:00:00Z\",\"modified\":\"\","
        "\"kev\":false,\"epss\":0.01,\"references\":[],"
        "\"source_id\":\"osv:pypi\"}\n"
        "{\"type\":\"match\",\"cve_id\":\"CVE-2026-0001\","
        "\"agent_id\":\"%s\",\"app_key\":\"sbom:pypi:requests\","
        "\"package_name\":\"requests\",\"package_version\":\"2.19.0\","
        "\"package_source\":\"pypi\",\"source_package\":\"requests\","
        "\"fixed_version\":\"2.20.0\",\"confidence\":\"high\","
        "\"evidence\":\"PyPI OSV: installed 2.19.0 < fixed 2.20.0\","
        "\"source_id\":\"osv:pypi\"}\n",
        result.agent_id) > 0);
      (void)fclose(file);
    }
    TEST_ASSERT_MSG(cmdb_cve_import_file(db, match_feed, &err) == 0,
                    err.message);
    TEST_ASSERT_MSG(cmdb_cve_assessments_list(db, &items, &count, &err) == 0,
                    err.message);
    item = sbom_test_assessment(items, count, ci_id);
    TEST_ASSERT(item != NULL);
    if (item != NULL) {
      TEST_ASSERT(strcmp(item->assessment, "affected") == 0);
      TEST_ASSERT(item->match_count == 1);
      TEST_ASSERT(strcmp(item->agent_id, result.agent_id) == 0);
      TEST_ASSERT(strcmp(item->os_name, "Ubuntu 24.04") == 0);
    }
    cmdb_cve_assessments_free(items);
    items = NULL;
  }

  /* Reimport with the same artifact derived from metadata updates the same
   * synthetic agent, preserves identity, and records updates. */
  {
    const char *updated =
      "{"
      "\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\","
      "\"metadata\":{\"component\":{\"name\":\"web-api\",\"version\":\"1.5.0\"}},"
      "\"components\":["
      "{\"type\":\"library\",\"name\":\"requests\",\"version\":\"2.20.0\","
      "\"purl\":\"pkg:pypi/requests@2.20.0\"},"
      "{\"type\":\"library\",\"name\":\"@scope/pkg\",\"version\":\"1.2.3\","
      "\"purl\":\"pkg:npm/%40scope/pkg@1.2.3\",\"publisher\":\"Scope Corp\"},"
      "{\"type\":\"library\",\"name\":\"lodash\",\"version\":\"4.17.20\","
      "\"purl\":\"pkg:npm/lodash@4.17.20\"}"
      "]"
      "}";
    cmdb_sbom_import_result_t second;
    cmdb_agent_app_t *second_apps = NULL;
    size_t second_count = 0;

    TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, NULL, updated, &second,
                                     &err) == 0, err.message);
    TEST_ASSERT(strcmp(second.agent_id, agent_id) == 0);
    TEST_ASSERT(strcmp(second.artifact, "web-api") == 0);
    TEST_ASSERT(second.components == 3);
    TEST_ASSERT(second.added == 1);
    TEST_ASSERT(second.updated == 1);
    TEST_ASSERT(second.removed == 10);
    TEST_ASSERT_MSG(cmdb_agent_apps(db, agent_id, &second_apps,
                                    &second_count, &err) == 0,
                    err.message);
    TEST_ASSERT(second_count == 3);
    app = sbom_test_app(second_apps, second_count, "sbom:pypi:requests");
    TEST_ASSERT(app != NULL && strcmp(app->version, "2.20.0") == 0);
    TEST_ASSERT(sbom_test_app(second_apps, second_count,
                              "sbom:npm:@scope/pkg") != NULL);
    TEST_ASSERT(sbom_test_app(second_apps, second_count,
                              "sbom:npm:lodash") != NULL);
    cmdb_agent_apps_free(second_apps);
    (void)os_name_before;
  }

  /* Different artifact label under the same CI creates a separate synthetic
   * agent; machine identity stays deterministic. */
  {
    cmdb_sbom_import_result_t other;
    TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, "web-api-canary",
                                     sbom_cyclonedx_document, &other,
                                     &err) == 0, err.message);
    TEST_ASSERT(strcmp(other.agent_id, agent_id) != 0);
    TEST_ASSERT(strcmp(other.artifact, "web-api-canary") == 0);
    TEST_ASSERT(strcmp(other.ci_id, ci_id) == 0);
    TEST_ASSERT_MSG(cmdb_agent_get(db, other.agent_id, &agent, &err) == 0,
                    err.message);
    TEST_ASSERT(strcmp(agent.machine_id, machine_id) != 0);
    TEST_ASSERT(strncmp(agent.machine_id, "sbom:", 5) == 0);
  }

  /* Revoking prevents accidental reimport resurrection. */
  TEST_ASSERT_MSG(cmdb_agent_revoke(db, agent_id, &err) == 0, err.message);
  TEST_ASSERT(cmdb_sbom_import(db, ci_id, "web-api", sbom_cyclonedx_document,
                               &result, &err) != 0);
  TEST_ASSERT(err.code == CMDB_ERR_CONFLICT);

  cmdb_db_close(db);
  test_cleanup_db(dir, "sbom-cyclonedx.cmdb");
}

static void test_sbom_spdx_and_errors(const char *dir) {
  static const char *spdx_document =
    "{"
    "\"spdxVersion\":\"SPDX-2.3\",\"dataLicense\":\"CC0-1.0\","
    "\"SPDXID\":\"SPDXRef-DOCUMENT\",\"name\":\"billing-svc\","
    "\"documentNamespace\":\"https://example.test/billing-svc\","
    "\"packages\":["
    "{\"SPDXID\":\"SPDXRef-Package-requests\",\"name\":\"requests\","
    " \"versionInfo\":\"2.19.0\",\"supplier\":\"Organization: Example Inc\","
    " \"externalRefs\":[{\"referenceCategory\":\"PACKAGE-MANAGER\","
    "   \"referenceType\":\"purl\",\"referenceLocator\":\"pkg:pypi/requests@2.19.0\"}]},"
    "{\"SPDXID\":\"SPDXRef-Package-scope\",\"name\":\"@scope/pkg\","
    " \"versionInfo\":\"1.2.3\",\"originator\":\"Person: Jane Doe\","
    " \"externalRefs\":[{\"referenceCategory\":\"PACKAGE-MANAGER\","
    "   \"referenceType\":\"purl\",\"referenceLocator\":\"pkg:npm/%40scope/pkg@1.2.3\"}]},"
    "{\"SPDXID\":\"SPDXRef-Package-internal\",\"name\":\"internal-tool\","
    " \"versionInfo\":\"2.0\"},"
    "{\"SPDXID\":\"SPDXRef-Package-noversion\",\"name\":\"no-version\"}"
    "]"
    "}";
  static const char *second_spdx =
    "{"
    "\"spdxVersion\":\"SPDX-2.3\",\"name\":\"billing-svc\","
    "\"packages\":["
    "{\"name\":\"requests\",\"versionInfo\":\"2.20.0\","
    " \"externalRefs\":[{\"referenceType\":\"purl\","
    "   \"referenceLocator\":\"pkg:pypi/requests@2.20.0\"}]}"
    "]"
    "}";
  char path[4096];
  char ci_id[37];
  char other_ci[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_sbom_import_result_t result;
  cmdb_sbom_import_result_t second;
  cmdb_agent_t agent;
  cmdb_agent_app_t *apps = NULL;
  size_t app_count = 0;
  const cmdb_agent_app_t *app;

  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  cmdb_error_clear(&err);
  db = test_create_db(dir, "sbom-spdx.cmdb", path, sizeof(path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  sbom_test_ci(db, "Billing Service", ci_id, &err);
  sbom_test_ci(db, "Billing Service Backup", other_ci, &err);
  TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, "billing-sbom", spdx_document,
                                   &result, &err) == 0, err.message);
  TEST_ASSERT(strcmp(result.format, "spdx") == 0);
  TEST_ASSERT(strcmp(result.artifact, "billing-sbom") == 0);
  TEST_ASSERT(result.components == 3);
  TEST_ASSERT(result.skipped == 1);
  TEST_ASSERT(result.added == 3);
  TEST_ASSERT_MSG(cmdb_agent_get(db, result.agent_id, &agent, &err) == 0,
                  err.message);
  TEST_ASSERT(strcmp(agent.os_name, "SPDX SBOM") == 0);
  TEST_ASSERT(strcmp(agent.os_version, "SPDX-2.3") == 0);
  TEST_ASSERT(strcmp(agent.agent_version, "SPDX SPDX-2.3") == 0);
  TEST_ASSERT_MSG(cmdb_agent_apps(db, result.agent_id, &apps, &app_count,
                                  &err) == 0, err.message);
  TEST_ASSERT(app_count == 3);
  app = sbom_test_app(apps, app_count, "sbom:pypi:requests");
  TEST_ASSERT(app != NULL);
  if (app != NULL) {
    TEST_ASSERT(strcmp(app->publisher, "Example Inc") == 0);
    TEST_ASSERT(strcmp(app->install_location,
                       "sbom:pkg:pypi/requests@2.19.0") == 0);
  }
  app = sbom_test_app(apps, app_count, "sbom:npm:@scope/pkg");
  TEST_ASSERT(app != NULL && strcmp(app->publisher, "Jane Doe") == 0);
  app = sbom_test_app(apps, app_count, "sbom:sbom:internal-tool");
  TEST_ASSERT(app != NULL);
  cmdb_agent_apps_free(apps);
  apps = NULL;

  TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, "billing-sbom", second_spdx,
                                   &second, &err) == 0, err.message);
  TEST_ASSERT(strcmp(second.agent_id, result.agent_id) == 0);
  TEST_ASSERT(second.added == 0);
  TEST_ASSERT(second.updated == 1);
  TEST_ASSERT(second.removed == 2);

  /* Same artifact on another CI must not share the synthetic agent. */
  {
    cmdb_sbom_import_result_t other;
    TEST_ASSERT_MSG(cmdb_sbom_import(db, other_ci, "billing-sbom",
                                     spdx_document, &other, &err) == 0,
                    err.message);
    TEST_ASSERT(strcmp(other.agent_id, result.agent_id) != 0);
    TEST_ASSERT(strcmp(other.ci_id, other_ci) == 0);
  }

  /* APK PURL distro inference lets an SBOM OS package assess as clean. */
  {
    static const char *alpine_sbom =
      "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":["
      "{\"name\":\"musl\",\"version\":\"1.2.4-r2\","
      "\"purl\":\"pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=alpine-3.19.1\"}"
      "]}";
    cmdb_sbom_import_result_t alpine_result;
    cmdb_cve_ci_assessment_t *items = NULL;
    size_t count = 0;
    const cmdb_cve_ci_assessment_t *item;
    char feed_path[4096];
    FILE *file;

    TEST_ASSERT_MSG(cmdb_sbom_import(db, other_ci, "alpine-sbom", alpine_sbom,
                                     &alpine_result, &err) == 0, err.message);
    TEST_ASSERT_MSG(cmdb_agent_get(db, alpine_result.agent_id, &agent, &err) ==
                        0, err.message);
    TEST_ASSERT(strcmp(agent.os_name, "Alpine Linux v3.19.1") == 0);
    TEST_ASSERT(strcmp(agent.os_version, "3.19.1") == 0);
    test_path(feed_path, sizeof(feed_path), dir, "alpine-source.ndjson");
    file = fopen(feed_path, "wb");
    TEST_ASSERT(file != NULL);
    if (file != NULL) {
      TEST_ASSERT(fprintf(
        file,
        "{\"type\":\"meta\",\"source_id\":\"alpine:3.19\","
        "\"name\":\"Alpine Linux 3.19 (OSV)\",\"kind\":\"alpine-osv\","
        "\"url\":\"https://osv-vulnerabilities.storage.googleapis.com/Alpine/"
        "all.zip\",\"status\":\"ok\",\"error\":\"\","
        "\"synced_at\":\"2026-12-20T10:00:00Z\",\"last_modified\":\"\","
        "\"checksum\":\"\",\"advisory_count\":0,\"match_count\":0,"
        "\"duration_ms\":1}\n") > 0);
      (void)fclose(file);
    }
    TEST_ASSERT_MSG(cmdb_cve_import_file(db, feed_path, &err) == 0,
                    err.message);
    TEST_ASSERT_MSG(cmdb_cve_assessments_list(db, &items, &count, &err) == 0,
                    err.message);
    item = sbom_test_assessment(items, count, other_ci);
    TEST_ASSERT(item != NULL);
    if (item != NULL) {
      TEST_ASSERT(strcmp(item->assessment, "no_matches") == 0);
      TEST_ASSERT(strcmp(item->reason, "No matching CVEs in synced sources") ==
                  0);
      TEST_ASSERT(strcmp(item->os_name, "Alpine Linux v3.19.1") == 0);
    }
    cmdb_cve_assessments_free(items);
  }

  /* Validation failures leave no new agent behind. */
  {
    cmdb_agent_t *agents = NULL;
    size_t count = 0;
    size_t count_before = 0;
    TEST_ASSERT(cmdb_agent_list(db, &agents, &count, &err) == 0);
    count_before = count;
    cmdb_agent_list_free(agents);
    TEST_ASSERT(cmdb_sbom_import(db, ci_id, "x", "not-json", &result,
                                 &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
    TEST_ASSERT(cmdb_sbom_import(db, ci_id, "x", "[]", &result, &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
    TEST_ASSERT(cmdb_sbom_import(db, ci_id, "x", "{\"foo\":1}", &result,
                                 &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
    TEST_ASSERT(cmdb_sbom_import(db, ci_id, "x", "", &result, &err) != 0);
    TEST_ASSERT(cmdb_sbom_import(db, "not-a-ci", "x", spdx_document, &result,
                                 &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
    TEST_ASSERT(cmdb_sbom_import(db, "11111111-1111-4111-8111-111111111111",
                                 "x", spdx_document, &result, &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_NOT_FOUND);
    TEST_ASSERT(cmdb_sbom_import(db, ci_id, "bad\nname", spdx_document,
                                 &result, &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
    TEST_ASSERT(cmdb_agent_list(db, &agents, &count, &err) == 0);
    TEST_ASSERT(count == count_before);
    cmdb_agent_list_free(agents);
  }

  /* Audit trail records the imports. */
  {
    cmdb_audit_entry_t *entries = NULL;
    size_t count = 0;
    size_t total = 0;
    size_t i;
    int found = 0;
    TEST_ASSERT_MSG(cmdb_audit_list(db, 100, 0, &entries, &count, &total,
                                    &err) == 0, err.message);
    for (i = 0; i < count; i++) {
      if (strcmp(entries[i].action, "import-sbom") == 0) {
        found = 1;
        break;
      }
    }
    TEST_ASSERT(found);
    cmdb_audit_entries_free(entries, count);
  }

  cmdb_db_close(db);
  test_cleanup_db(dir, "sbom-spdx.cmdb");
}

void test_sbom(void) {
  char *dir = test_temp_dir();

  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  test_sbom_cyclonedx_import(dir);
  test_sbom_spdx_and_errors(dir);
  free(dir);
}
