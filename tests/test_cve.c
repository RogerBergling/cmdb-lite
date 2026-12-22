#include "test.h"
#include "test_util.h"

#include "cmdb/agents.h"
#include "cmdb/audit.h"
#include "cmdb/ci.h"
#include "cmdb/cve.h"
#include "cmdb/export.h"
#include "cmdb/pdf.h"
#include "cmdb/schema.h"
#include "cmdb/types.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cve_write_feed(const char *path, const char *agent_id,
                          int include_match, const char *status,
                          const char *error_text) {
  FILE *file = fopen(path, "wb");
  int rc = 0;

  if (file == NULL) {
    return -1;
  }
  if (fprintf(file,
              "{\"type\":\"meta\",\"source_id\":\"ubuntu:24.04\","
              "\"name\":\"Ubuntu 24.04 LTS\",\"kind\":\"ubuntu-oval\","
              "\"url\":\"https://security-metadata.canonical.com/oval/"
              "com.ubuntu.noble.cve.oval.xml.bz2\",\"status\":\"%s\","
              "\"error\":\"%s\",\"synced_at\":\"2026-12-17T10:00:00Z\","
              "\"last_modified\":\"Wed, 16 Dec 2026 10:00:00 GMT\","
              "\"checksum\":\"\",\"advisory_count\":2,\"match_count\":1,"
              "\"duration_ms\":1234}\n",
              status, error_text != NULL ? error_text : "") < 0) {
    rc = -1;
  }
  if (rc == 0 && strcmp(status, "ok") == 0) {
    if (fprintf(
          file,
          "{\"type\":\"advisory\",\"cve_id\":\"CVE-2024-0001\","
          "\"title\":\"OpenSSL test issue\","
          "\"description\":\"A test vulnerability in OpenSSL.\","
          "\"severity\":\"high\",\"cvss_score\":8.8,"
          "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\","
          "\"published\":\"2026-01-02T00:00:00Z\","
          "\"modified\":\"2026-01-03T00:00:00Z\",\"kev\":true,"
          "\"epss\":0.42,"
          "\"references\":[{\"type\":\"ADVISORY\","
          "\"url\":\"https://ubuntu.com/security/CVE-2024-0001\"}],"
          "\"source_id\":\"ubuntu:24.04\"}\n") < 0 ||
        fprintf(
          file,
          "{\"type\":\"advisory\",\"cve_id\":\"CVE-2024-0002\","
          "\"title\":\"Bash test issue\","
          "\"description\":\"A test vulnerability in bash.\","
          "\"severity\":\"medium\",\"cvss_score\":5.0,"
          "\"cvss_vector\":\"\",\"published\":\"2026-02-01T00:00:00Z\","
          "\"modified\":\"\",\"kev\":false,\"epss\":0.01,"
          "\"references\":[],\"source_id\":\"ubuntu:24.04\"}\n") < 0) {
      rc = -1;
    }
    if (rc == 0 && include_match && agent_id != NULL &&
        fprintf(
          file,
          "{\"type\":\"match\",\"cve_id\":\"CVE-2024-0001\","
          "\"agent_id\":\"%s\",\"app_key\":\"deb:openssl:amd64\","
          "\"package_name\":\"openssl\","
          "\"package_version\":\"3.0.2-0ubuntu1.14\","
          "\"package_source\":\"deb\",\"source_package\":\"openssl\","
          "\"fixed_version\":\"3.0.2-0ubuntu1.15\",\"confidence\":\"high\","
          "\"evidence\":\"Ubuntu OVAL: installed 3.0.2-0ubuntu1.14 < "
          "3.0.2-0ubuntu1.15\",\"source_id\":\"ubuntu:24.04\"}\n",
          agent_id) < 0) {
      rc = -1;
    }
  }
  if (fclose(file) != 0) {
    rc = -1;
  }
  return rc;
}

static int cve_create_ci(cmdb_db_t *db, const char *type_name,
                         const char *name, char out_id[37]) {
  cmdb_ci_type_t type;
  cmdb_ci_input_t input;
  cmdb_error_t err;

  cmdb_error_clear(&err);
  if (cmdb_types_find_by_name(db, type_name, &type, &err) != 0) {
    return -1;
  }
  memset(&input, 0, sizeof(input));
  input.name = name;
  input.type_id = type.id;
  return cmdb_ci_create(db, &input, out_id, &err);
}

static int cve_create_agent(cmdb_db_t *db, const char *hostname,
                            const char *machine_id, const char *os_name,
                            const char *os_version,
                            const cmdb_agent_app_t *apps, size_t app_count,
                            cmdb_agent_t *agent) {
  cmdb_agent_facts_t facts;
  cmdb_agent_token_t token;
  cmdb_agent_report_t report;
  char enrollment_token[CMDB_AGENT_TOKEN_LEN + 1];
  char agent_token[CMDB_AGENT_TOKEN_LEN + 1];
  char now[21];
  cmdb_error_t err;
  int reused = 0;

  cmdb_error_clear(&err);
  if (cmdb_agent_token_create(db, "CVE test", "tester", 3600,
                              enrollment_token, &token, &err) != 0) {
    return -1;
  }
  memset(&facts, 0, sizeof(facts));
  (void)cmdb_str_copy(facts.display_name, sizeof(facts.display_name),
                      hostname);
  (void)cmdb_str_copy(facts.hostname, sizeof(facts.hostname), hostname);
  (void)cmdb_str_copy(facts.machine_id, sizeof(facts.machine_id), machine_id);
  (void)cmdb_str_copy(facts.os_family, sizeof(facts.os_family), "linux");
  (void)cmdb_str_copy(facts.os_name, sizeof(facts.os_name), os_name);
  (void)cmdb_str_copy(facts.os_version, sizeof(facts.os_version), os_version);
  (void)cmdb_str_copy(facts.architecture, sizeof(facts.architecture), "amd64");
  (void)cmdb_str_copy(facts.agent_version, sizeof(facts.agent_version),
                      "0.7.3");
  (void)cmdb_str_copy(facts.ip_address, sizeof(facts.ip_address),
                      "10.20.0.10");
  (void)cmdb_str_copy(facts.kernel_version, sizeof(facts.kernel_version),
                      "6.8.0-test");
  facts.cpu_cores = 4;
  facts.memory_mb = 8192;
  if (cmdb_agent_enroll(db, enrollment_token, &facts, agent_token, agent,
                        &reused, &err) != 0) {
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_agent_report(db, agent->id, &facts, now, apps, app_count, "", 1,
                        CMDB_AGENT_RETENTION_DAYS,
                        CMDB_AGENT_RETENTION_REPORTS, &report, &err) != 0) {
    return -1;
  }
  return 0;
}

static void cve_make_app(cmdb_agent_app_t *app, const char *key,
                         const char *name, const char *version,
                         const char *source) {
  memset(app, 0, sizeof(*app));
  (void)cmdb_str_copy(app->app_key, sizeof(app->app_key), key);
  (void)cmdb_str_copy(app->name, sizeof(app->name), name);
  (void)cmdb_str_copy(app->version, sizeof(app->version), version);
  (void)cmdb_str_copy(app->publisher, sizeof(app->publisher), "Example");
  (void)cmdb_str_copy(app->source, sizeof(app->source), source);
  (void)cmdb_str_copy(app->source_package, sizeof(app->source_package), name);
  (void)cmdb_str_copy(app->source_version, sizeof(app->source_version),
                      version);
  (void)cmdb_str_copy(app->architecture, sizeof(app->architecture),
                      strcmp(source, "rpm") == 0 ? "x86_64" : "amd64");
  app->size_kb = 123;
}

static const cmdb_cve_ci_assessment_t *cve_find_assessment(
  const cmdb_cve_ci_assessment_t *items, size_t count, const char *ci_id) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(items[i].ci_id, ci_id) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

static void test_cve_pdf_pagination(const char *dir) {
  char pdf_path[4096];
  const char *headers[] = {"A", "B"};
  const char *cells[80];
  double widths[] = {200.0, 300.0};
  cmdb_error_t err;
  size_t i;
  int rc;

  test_path(pdf_path, sizeof(pdf_path), dir, "cve-pagination.pdf");
  for (i = 0; i < 40; i++) {
    cells[i * 2] = "A (test) \\ path";
    cells[i * 2 + 1] = "value";
  }
  cmdb_error_clear(&err);
  rc = cmdb_pdf_write_report(pdf_path, "Pagination test", "Two pages",
                             headers, widths, 2, cells, 40, &err);
  TEST_ASSERT(rc == 0);
  TEST_ASSERT(test_file_contains(pdf_path, "%PDF-1.4"));
  TEST_ASSERT(test_file_contains(pdf_path, "/Count 2"));
  TEST_ASSERT(test_file_contains(pdf_path, "A \\(test\\) \\\\ path"));
  TEST_ASSERT(test_file_contains(pdf_path, "%%EOF"));
  (void)remove(pdf_path);

  test_path(pdf_path, sizeof(pdf_path), dir, "cve-empty.pdf");
  cmdb_error_clear(&err);
  rc = cmdb_pdf_write_report(pdf_path, "Empty test", "No rows",
                             headers, widths, 2, NULL, 0, &err);
  TEST_ASSERT(rc == 0);
  TEST_ASSERT(test_file_contains(pdf_path, "No rows to display."));
  (void)remove(pdf_path);
}

static int cve_write_product_feed(const char *path, const char *ci_id,
                                  int include_match, int incremental,
                                  const char *status,
                                  const char *error_text) {
  FILE *file = fopen(path, "wb");
  int rc = 0;

  if (file == NULL) {
    return -1;
  }
  if (fprintf(
        file,
        "{\"type\":\"meta\",\"source_id\":\"nvd-cpe\","
        "\"name\":\"NIST NVD CPE product matching\",\"kind\":\"nvd-cpe\","
        "\"url\":\"https://github.com/fkie-cad/nvd-json-data-feeds/"
        "releases/latest/download/CVE-all.json.xz\",\"status\":\"%s\","
        "\"error\":\"%s\",\"synced_at\":\"2026-12-17T10:00:00Z\","
        "\"last_modified\":\"Thu, 17 Dec 2026 10:00:00 GMT\","
        "\"checksum\":\"product-fingerprint\",\"advisory_count\":1,"
        "\"match_count\":%d,\"duration_ms\":120,\"incremental\":%s}\n",
        status, error_text != NULL ? error_text : "",
        include_match ? 1 : 0, incremental ? "true" : "false") < 0) {
    rc = -1;
  }
  if (rc == 0 && strcmp(status, "ok") == 0) {
    if (incremental &&
        fprintf(file,
                "{\"type\":\"scope\",\"cve_id\":\"CVE-2024-8888\"}\n") < 0) {
      rc = -1;
    }
    if (rc == 0 &&
        fprintf(
          file,
          "{\"type\":\"advisory\",\"cve_id\":\"CVE-2024-8888\","
          "\"title\":\"NVD product test\","
          "\"description\":\"Product mapping vulnerability.\","
          "\"severity\":\"high\",\"cvss_score\":7.5,"
          "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/"
          "A:H\",\"published\":\"2026-03-01T00:00:00Z\","
          "\"modified\":\"2026-03-02T00:00:00Z\",\"kev\":true,"
          "\"epss\":0.25,\"references\":[{\"type\":\"REFERENCE\","
          "\"url\":\"https://example.test/advisory\"}],"
          "\"source_id\":\"nvd-cpe\"}\n") < 0) {
      rc = -1;
    }
    if (rc == 0 && include_match && ci_id != NULL &&
        fprintf(
          file,
          "{\"type\":\"product_match\",\"cve_id\":\"CVE-2024-8888\","
          "\"ci_id\":\"%s\","
          "\"product_key\":\"acme_networks:edge_1000:1.2.3\","
          "\"product_vendor\":\"acme_networks\","
          "\"product_name\":\"edge_1000\",\"product_version\":\"1.2.3\","
          "\"cpe_criteria\":\"cpe:2.3:o:acme_networks:edge_1000:*:*:*:*:*:"
          "*:*:*\",\"confidence\":\"high\","
          "\"fixed_version\":\"1.3.0\","
          "\"evidence\":\"NVD CPE match: mapped version 1.2.3 < 1.3.0\","
          "\"source_id\":\"nvd-cpe\"}\n",
          ci_id) < 0) {
      rc = -1;
    }
  }
  if (fclose(file) != 0) {
    rc = -1;
  }
  return rc;
}

static int cve_write_chunk_feed(const char *path, int incremental,
                                const char *const *scope, size_t scope_count,
                                const char *const *advisories,
                                size_t advisory_count, const char *agent_id,
                                const char *const *matches,
                                size_t match_count) {
  FILE *file = fopen(path, "wb");
  size_t i;
  int rc = 0;

  if (file == NULL) {
    return -1;
  }
  if (fprintf(file,
              "{\"type\":\"meta\",\"source_id\":\"ubuntu:24.04\","
              "\"name\":\"Ubuntu 24.04 LTS\",\"kind\":\"ubuntu-oval\","
              "\"url\":\"https://example.test/chunked-feed\","
              "\"status\":\"ok\",\"error\":\"\","
              "\"synced_at\":\"2026-12-21T10:00:00Z\","
              "\"last_modified\":\"Mon, 21 Dec 2026 10:00:00 GMT\","
              "\"checksum\":\"chunked-test\",\"advisory_count\":%zu,"
              "\"match_count\":%zu,\"duration_ms\":10,\"incremental\":%s}\n",
              advisory_count, match_count,
              incremental ? "true" : "false") < 0) {
    rc = -1;
  }
  for (i = 0; rc == 0 && i < advisory_count; i++) {
    if (fprintf(file,
                "{\"type\":\"advisory\",\"cve_id\":\"%s\","
                "\"title\":\"Chunked %s\","
                "\"description\":\"Chunked vulnerability.\","
                "\"severity\":\"high\",\"cvss_score\":7.5,"
                "\"cvss_vector\":\"\",\"published\":\"2026-01-02T00:00:00Z\","
                "\"modified\":\"\",\"kev\":false,\"epss\":0.1,"
                "\"references\":[],\"source_id\":\"ubuntu:24.04\"}\n",
                advisories[i], advisories[i]) < 0) {
      rc = -1;
    }
  }
  for (i = 0; rc == 0 && i < match_count; i++) {
    if (fprintf(file,
                "{\"type\":\"match\",\"cve_id\":\"%s\",\"agent_id\":\"%s\","
                "\"app_key\":\"deb:openssl:amd64\",\"package_name\":"
                "\"openssl\",\"package_version\":\"3.0.2-0ubuntu1.14\","
                "\"package_source\":\"deb\",\"source_package\":\"openssl\","
                "\"fixed_version\":\"3.0.2-0ubuntu1.15\","
                "\"confidence\":\"high\",\"evidence\":\"Chunked test\","
                "\"source_id\":\"ubuntu:24.04\"}\n",
                matches[i], agent_id) < 0) {
      rc = -1;
    }
  }
  for (i = 0; rc == 0 && i < scope_count; i++) {
    if (fprintf(file, "{\"type\":\"scope\",\"cve_id\":\"%s\"}\n",
                scope[i]) < 0) {
      rc = -1;
    }
  }
  if (fclose(file) != 0) {
    rc = -1;
  }
  return rc;
}

static int cve_create_ci_attrs(cmdb_db_t *db, const char *type_name,
                               const char *name, const char *vendor,
                               const char *model, const char *firmware,
                               char out_id[37]) {
  cmdb_ci_type_t type;
  cmdb_ci_input_t input;
  cmdb_attr_input_t attrs[3];
  cmdb_error_t err;
  size_t count = 0;

  cmdb_error_clear(&err);
  if (cmdb_types_find_by_name(db, type_name, &type, &err) != 0) {
    return -1;
  }
  if (vendor != NULL && vendor[0] != '\0') {
    attrs[count].key = "vendor";
    attrs[count].value = vendor;
    count++;
  }
  if (model != NULL && model[0] != '\0') {
    attrs[count].key = "model";
    attrs[count].value = model;
    count++;
  }
  if (firmware != NULL && firmware[0] != '\0') {
    attrs[count].key = "firmware";
    attrs[count].value = firmware;
    count++;
  }
  memset(&input, 0, sizeof(input));
  input.name = name;
  input.type_id = type.id;
  input.attrs = attrs;
  input.attr_count = count;
  return cmdb_ci_create(db, &input, out_id, &err);
}

static int cve_create_typed_ci(cmdb_db_t *db, const char *type_name,
                               const char *name,
                               const cmdb_attr_input_t *attrs,
                               size_t attr_count, char out_id[37]) {
  cmdb_ci_type_t type;
  cmdb_ci_input_t input;
  cmdb_error_t err;

  cmdb_error_clear(&err);
  if (cmdb_types_find_by_name(db, type_name, &type, &err) != 0) {
    return -1;
  }
  memset(&input, 0, sizeof(input));
  input.name = name;
  input.type_id = type.id;
  input.attrs = attrs;
  input.attr_count = attr_count;
  return cmdb_ci_create(db, &input, out_id, &err);
}

static void test_cve_cpe_mapping(const char *dir) {
  char db_path[4096];
  char cpe_id[37];
  char override_id[37];
  char partial_id[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_ci_assessment_t *assessments = NULL;
  size_t assessment_count = 0;
  const cmdb_cve_ci_assessment_t *item;
  const cmdb_attr_input_t cpe_attrs[] = {
    {"cpe", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"},
    {"version", "v2.4.50"}
  };
  const cmdb_attr_input_t override_attrs[] = {
    {"vendor", "ignored"}, {"product", "ignored"},
    {"cpe_vendor", "Acme Networks"}, {"cpe_product", "Edge 1000"},
    {"cpe_version", "v1.2.3"}
  };
  const cmdb_attr_input_t partial_attrs[] = {{"vendor", "Acme"}};

  db = test_create_db(dir, "cve-cpe.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_typed_ci(db, "Firewall", "CPE Firewall", cpe_attrs,
                                  sizeof(cpe_attrs) / sizeof(cpe_attrs[0]),
                                  cpe_id) == 0);
  TEST_ASSERT(cve_create_typed_ci(
                db, "Firewall", "Override Firewall", override_attrs,
                sizeof(override_attrs) / sizeof(override_attrs[0]),
                override_id) == 0);
  TEST_ASSERT(cve_create_typed_ci(
                db, "Firewall", "Partial Firewall", partial_attrs,
                sizeof(partial_attrs) / sizeof(partial_attrs[0]),
                partial_id) == 0);

  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  TEST_ASSERT(assessment_count == 3);
  item = cve_find_assessment(assessments, assessment_count, cpe_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "apache/http_server 2.4.50") == 0);
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "No vulnerability feed synced for this product") == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, override_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "acme_networks/edge_1000 1.2.3") == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, partial_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(item->product_mapping[0] == '\0');
    TEST_ASSERT(strcmp(item->reason,
                       "Product mapping requires vendor, product, and "
                       "version") == 0);
  }
  cmdb_cve_assessments_free(assessments);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-cpe.cmdb");
}

static void test_cve_products(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char csv_path[4096];
  char json_path[4096];
  char pdf_path[4096];
  char firewall_id[37];
  char partial_id[37];
  char clean_id[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_source_t *sources = NULL;
  size_t source_count = 0;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  cmdb_cve_ci_assessment_t *assessments = NULL;
  size_t assessment_count = 0;
  const cmdb_cve_ci_assessment_t *item;
  cmdb_cve_advisory_t advisory;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;
  char match_id[37];
  int valid = 0;

  db = test_create_db(dir, "cve-products.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci_attrs(db, "Firewall", "Product Firewall",
                                  "Acme Networks", "Edge 1000", "v1.2.3",
                                  firewall_id) == 0);
  TEST_ASSERT(cve_create_ci_attrs(db, "Switch", "Partial Product", "Acme",
                                  "Switch", NULL, partial_id) == 0);
  TEST_ASSERT(cve_create_ci_attrs(db, "Firewall", "Clean Product",
                                  "Clean Vendor", "Clean", "2.0",
                                  clean_id) == 0);
  test_path(feed_path, sizeof(feed_path), dir, "product-feed.ndjson");

  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  TEST_ASSERT(assessment_count == 3);
  item = cve_find_assessment(assessments, assessment_count, firewall_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "No vulnerability feed synced for this product") == 0);
    TEST_ASSERT(strcmp(item->product_mapping,
                       "acme_networks/edge_1000 1.2.3") == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, partial_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "Product mapping requires vendor, product, and "
                       "version") == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, clean_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->reason,
                       "No vulnerability feed synced for this product") == 0);
  }
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 0, "ok",
                                     NULL) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file(db, feed_path, &err) == 0, err.message);

  TEST_ASSERT(cmdb_cve_sources_list(db, &sources, &source_count, &err) == 0);
  TEST_ASSERT(source_count == 1);
  if (source_count == 1) {
    TEST_ASSERT(strcmp(sources[0].id, "nvd-cpe") == 0);
    TEST_ASSERT(strcmp(sources[0].status, "ok") == 0);
    TEST_ASSERT(strcmp(sources[0].checksum, "product-fingerprint") == 0);
    TEST_ASSERT(sources[0].advisory_count == 1);
    TEST_ASSERT(sources[0].match_count == 1);
  }
  cmdb_cve_sources_free(sources);
  sources = NULL;

  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  if (match_count == 1) {
    TEST_ASSERT(cmdb_uuid_valid(matches[0].id));
    (void)cmdb_str_copy(match_id, sizeof(match_id), matches[0].id);
    TEST_ASSERT(strcmp(matches[0].cve_id, "CVE-2024-8888") == 0);
    TEST_ASSERT(strcmp(matches[0].title, "NVD product test") == 0);
    TEST_ASSERT(strcmp(matches[0].severity, "high") == 0);
    TEST_ASSERT(matches[0].cvss_score > 7.49 && matches[0].cvss_score < 7.51);
    TEST_ASSERT(matches[0].kev == 1);
    TEST_ASSERT(matches[0].epss > 0.249 && matches[0].epss < 0.251);
    TEST_ASSERT(strcmp(matches[0].source_id, "nvd-cpe") == 0);
    TEST_ASSERT(strcmp(matches[0].source_name,
                       "NIST NVD CPE product matching") == 0);
    TEST_ASSERT(matches[0].agent_id[0] == '\0');
    TEST_ASSERT(matches[0].agent_display_name[0] == '\0');
    TEST_ASSERT(strcmp(matches[0].ci_id, firewall_id) == 0);
    TEST_ASSERT(strcmp(matches[0].ci_name, "Product Firewall") == 0);
    TEST_ASSERT(strcmp(matches[0].ci_type_name, "Firewall") == 0);
    TEST_ASSERT(strcmp(matches[0].app_key,
                       "acme_networks:edge_1000:1.2.3") == 0);
    TEST_ASSERT(strcmp(matches[0].package_name, "edge_1000") == 0);
    TEST_ASSERT(strcmp(matches[0].package_version, "1.2.3") == 0);
    TEST_ASSERT(strcmp(matches[0].package_source, "cpe") == 0);
    TEST_ASSERT(strcmp(matches[0].vendor, "acme_networks") == 0);
    TEST_ASSERT(strstr(matches[0].cpe, "cpe:2.3:o:acme_networks:edge_1000") !=
                NULL);
    TEST_ASSERT(strcmp(matches[0].fixed_version, "1.3.0") == 0);
    TEST_ASSERT(strcmp(matches[0].confidence, "high") == 0);
    TEST_ASSERT(strstr(matches[0].evidence, "NVD CPE match") != NULL);
    TEST_ASSERT(strcmp(matches[0].status, "open") == 0);
    TEST_ASSERT(matches[0].active == 1);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-2024-8888", &advisory, &err) ==
              0);
  TEST_ASSERT(strcmp(advisory.title, "NVD product test") == 0);
  TEST_ASSERT(strcmp(advisory.description,
                     "Product mapping vulnerability.") == 0);
  TEST_ASSERT(strcmp(advisory.severity, "high") == 0);
  cmdb_cve_advisory_free(&advisory);

  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  TEST_ASSERT(assessment_count == 3);
  item = cve_find_assessment(assessments, assessment_count, firewall_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "affected") == 0);
    TEST_ASSERT(item->match_count == 1);
    TEST_ASSERT(strcmp(item->reason,
                       "Product mapping: acme_networks/edge_1000 1.2.3") ==
                0);
    TEST_ASSERT(item->agent_id[0] == '\0');
  }
  item = cve_find_assessment(assessments, assessment_count, clean_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "no_matches") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "No matching CVEs for product mapping "
                       "clean_vendor/clean 2.0") == 0);
  }
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 1);
  if (event_count == 1) {
    TEST_ASSERT(strcmp(events[0].event_type, "imported") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  cmdb_audit_set_actor("product-analyst");
  TEST_ASSERT(cmdb_cve_match_set_status(db, match_id, "acknowledged",
                                        "Product triaged", &err) == 0);
  TEST_ASSERT(cmdb_audit_verify(db, &valid, &err) == 0 && valid == 1);
  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 2);
  if (event_count == 2) {
    TEST_ASSERT(strcmp(events[1].event_type, "status") == 0);
    TEST_ASSERT(strcmp(events[1].actor, "product-analyst") == 0);
    TEST_ASSERT(strcmp(events[1].old_status, "open") == 0);
    TEST_ASSERT(strcmp(events[1].new_status, "acknowledged") == 0);
    TEST_ASSERT(strcmp(events[1].note, "Product triaged") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  /* Full re-import must not duplicate history or clear analyst status. */
  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 0, "ok",
                                     NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 2);
  cmdb_cve_events_free(events);
  events = NULL;
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  TEST_ASSERT(strcmp(matches[0].status, "acknowledged") == 0);
  TEST_ASSERT(strcmp(matches[0].note, "Product triaged") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  /* Incremental scope replacement resolves only the changed CVE's match. */
  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 0, 1, "ok",
                                     NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_matches_list(db, 1, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  TEST_ASSERT(matches[0].active == 0);
  TEST_ASSERT(strcmp(matches[0].status, "resolved") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 3);
  if (event_count == 3) {
    TEST_ASSERT(strcmp(events[2].event_type, "resolved") == 0);
    TEST_ASSERT(strcmp(events[2].old_status, "acknowledged") == 0);
    TEST_ASSERT(strcmp(events[2].new_status, "resolved") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 1, "ok",
                                     NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  TEST_ASSERT(strcmp(matches[0].status, "open") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 4);
  if (event_count == 4) {
    TEST_ASSERT(strcmp(events[3].event_type, "reopened") == 0);
    TEST_ASSERT(strcmp(events[3].old_status, "resolved") == 0);
    TEST_ASSERT(strcmp(events[3].new_status, "open") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  test_path(csv_path, sizeof(csv_path), dir, "product-report.csv");
  test_path(json_path, sizeof(json_path), dir, "product-report.json");
  test_path(pdf_path, sizeof(pdf_path), dir, "product-report.pdf");
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_CSV, csv_path, &err) == 0);
  TEST_ASSERT(test_file_contains(csv_path, "Product Firewall"));
  TEST_ASSERT(test_file_contains(csv_path,
                                 "cpe,,acme_networks,"
                                 "cpe:2.3:o:acme_networks:edge_1000"));
  TEST_ASSERT(test_file_contains(csv_path, "edge_1000,1.2.3,cpe,,"));
  TEST_ASSERT(test_file_contains(csv_path, ",1.3.0,CVE-2024-8888,"));
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_JSON, json_path, &err) ==
              0);
  TEST_ASSERT(test_file_contains(json_path, "\"vendor\":\"acme_networks\""));
  TEST_ASSERT(test_file_contains(json_path,
                                 "\"assessment\":\"affected\""));
  TEST_ASSERT(test_file_contains(
    json_path, "\"product_mapping\":\"acme_networks/edge_1000 1.2.3\""));
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_PDF, pdf_path, &err) == 0);
  TEST_ASSERT(test_file_contains(pdf_path, "(Product Firewall)"));
  TEST_ASSERT(test_file_contains(pdf_path, "(CVE-2024-8888)"));

  /* Simulate a v9 database without the v10 product tables; reopen migrates. */
  TEST_ASSERT_MSG(cmdb_db_exec(db,
                            "DROP TABLE IF EXISTS cve_product_match_events;"
                            "DROP TABLE IF EXISTS cve_product_matches;",
                            &err) == 0, err.detail);
  TEST_ASSERT(cmdb_schema_meta_set(db, "schema_version", "9", &err) == 0);
  cmdb_db_close(db);
  db = test_open_db(db_path);
  TEST_ASSERT(db != NULL);
  if (db != NULL) {
    char schema[32];
    TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                     sizeof(schema), &err) == 0);
    TEST_ASSERT(strcmp(schema, "15") == 0);
    TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 0, "ok",
                                       NULL) == 0);
    TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
    TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
                0);
    TEST_ASSERT(match_count == 1);
    cmdb_cve_matches_free(matches);
    matches = NULL;
  }

  (void)remove(csv_path);
  (void)remove(json_path);
  (void)remove(pdf_path);
  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-products.cmdb");
}

static int cve_write_enrichment_feed(const char *path, const char *source_id,
                                     const char *record_json) {
  FILE *file = fopen(path, "wb");
  int rc = 0;

  if (file == NULL) {
    return -1;
  }
  if (fprintf(
        file,
        "{\"type\":\"meta\",\"source_id\":\"%s\",\"name\":\"%s\","
        "\"kind\":\"enrichment-test\",\"url\":\"https://example.test/feed\","
        "\"status\":\"ok\",\"synced_at\":\"2026-12-17T10:00:00Z\","
        "\"advisory_count\":1,\"match_count\":0,\"duration_ms\":10}\n"
        "%s\n",
        source_id, source_id, record_json) < 0) {
    rc = -1;
  }
  if (fclose(file) != 0) {
    rc = -1;
  }
  return rc;
}

static size_t cve_test_count_substr(const char *text, const char *needle) {
  size_t count = 0;
  size_t len = strlen(needle);
  const char *cursor = text;

  if (needle == NULL || len == 0) {
    return 0;
  }
  while ((cursor = strstr(cursor, needle)) != NULL) {
    count++;
    cursor += len;
  }
  return count;
}

static void test_cve_enrichment(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char csv_path[4096];
  char json_path[4096];
  char firewall_id[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_enrichment_pending_t *pending = NULL;
  size_t pending_count = 0;
  cmdb_cve_advisory_t advisory;
  const char *record_cve_list =
    "{\"type\":\"enrichment\",\"cve_id\":\"CVE-2024-8888\","
    "\"status\":\"ok\",\"title\":\"Official title\","
    "\"description\":\"This is a much longer official CVE Program "
    "description used to test merge semantics safely.\","
    "\"severity\":\"critical\",\"cvss_score\":9.8,"
    "\"cwe\":[\"CWE-79\",\"CWE-89\"],"
    "\"ssvc\":{\"exploitation\":\"active\",\"automatable\":\"yes\","
    "\"technical_impact\":\"total\",\"version\":\"2.0.3\"},"
    "\"aliases\":[\"GHSA-abcd-efgh-ijkl\"],\"euvd_id\":\"EUVD-2024-1\","
    "\"references\":[{\"type\":\"REFERENCE\","
    "\"url\":\"https://example.test/ref1\"}],"
    "\"enrichment\":{\"cve_assigner\":\"example\"}}";
  const char *record_cisa =
    "{\"type\":\"enrichment\",\"cve_id\":\"CVE-2024-8888\","
    "\"status\":\"ok\",\"cwe\":[\"CWE-89\",\"CWE-506\"],"
    "\"ssvc\":{\"exploitation\":\"poc\",\"technical_impact\":\"partial\"},"
    "\"aliases\":[\"GHSA-abcd-efgh-ijkl\",\"GHSA-zzzz-zzzz-zzzz\"],"
    "\"references\":[{\"type\":\"REFERENCE\","
    "\"url\":\"https://example.test/ref1\"},{\"type\":\"ADVISORY\","
    "\"url\":\"https://example.test/ref2\"}],"
    "\"enrichment\":{\"cisa_cpes\":[\"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*\"]}}";
  const char *record_miss =
    "{\"type\":\"enrichment\",\"cve_id\":\"CVE-2024-8888\","
    "\"status\":\"not_found\"}";

  db = test_create_db(dir, "cve-enrich.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci_attrs(db, "Firewall", "Enriched Firewall",
                                  "Acme Networks", "Edge 1000", "v1.2.3",
                                  firewall_id) == 0);
  test_path(feed_path, sizeof(feed_path), dir, "enrich-product.ndjson");
  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 0, "ok",
                                     NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);

  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "cve-list", "", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 1);
  if (pending_count == 1) {
    TEST_ASSERT(strcmp(pending[0].cve_id, "CVE-2024-8888") == 0);
    TEST_ASSERT(pending[0].fetched_at[0] == '\0');
  }
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;

  TEST_ASSERT(cve_write_enrichment_feed(feed_path, "cve-list",
                                        record_cve_list) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "cve-list", "", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 0);
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;
  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "cisa-vulnrichment", "", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 1);
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;

  TEST_ASSERT(cve_write_enrichment_feed(feed_path, "cisa-vulnrichment",
                                        record_cisa) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "cisa-vulnrichment", "", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 0);
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;

  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "euvd", "", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 1);
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;
  TEST_ASSERT(cve_write_enrichment_feed(feed_path, "euvd", record_miss) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "euvd", "", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 0);
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;
  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "cve-list",
                                          "2999-01-01T00:00:00Z", 100,
                                          &pending, &pending_count, &err) == 0);
  TEST_ASSERT(pending_count == 1);
  cmdb_cve_enrichment_pending_free(pending);
  pending = NULL;

  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-2024-8888", &advisory, &err) ==
              0);
  TEST_ASSERT(strcmp(advisory.title, "Official title") == 0);
  TEST_ASSERT(strstr(advisory.description, "much longer official CVE Program") !=
              NULL);
  TEST_ASSERT(strcmp(advisory.severity, "high") == 0);
  TEST_ASSERT(advisory.cvss_score > 7.49 && advisory.cvss_score < 7.51);
  TEST_ASSERT(strcmp(advisory.cwe_json,
                     "[\"CWE-79\",\"CWE-89\",\"CWE-506\"]") == 0);
  TEST_ASSERT(strstr(advisory.ssvc_json, "\"exploitation\":\"poc\"") != NULL);
  TEST_ASSERT(strstr(advisory.ssvc_json, "\"automatable\":\"yes\"") != NULL);
  TEST_ASSERT(strstr(advisory.ssvc_json, "\"technical_impact\":\"partial\"") !=
              NULL);
  TEST_ASSERT(strcmp(advisory.aliases_json,
                     "[\"GHSA-abcd-efgh-ijkl\","
                     "\"GHSA-zzzz-zzzz-zzzz\"]") == 0);
  TEST_ASSERT(strcmp(advisory.euvd_id, "EUVD-2024-1") == 0);
  TEST_ASSERT(cve_test_count_substr(advisory.references_json,
                                    "https://example.test/ref1") == 1);
  TEST_ASSERT(cve_test_count_substr(advisory.references_json,
                                    "https://example.test/ref2") == 1);
  TEST_ASSERT(strstr(advisory.enrichment_json, "\"cve-list\"") != NULL);
  TEST_ASSERT(strstr(advisory.enrichment_json, "\"cisa-vulnrichment\"") !=
              NULL);
  TEST_ASSERT(strstr(advisory.enrichment_json, "\"cve_assigner\":\"example\"") !=
              NULL);
  TEST_ASSERT(strstr(advisory.enrichment_json, "cisa_cpes") != NULL);
  cmdb_cve_advisory_free(&advisory);

  /* Re-importing the same enrichment is idempotent. */
  TEST_ASSERT(cve_write_enrichment_feed(feed_path, "cisa-vulnrichment",
                                        record_cisa) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-2024-8888", &advisory, &err) ==
              0);
  TEST_ASSERT(strcmp(advisory.cwe_json,
                     "[\"CWE-79\",\"CWE-89\",\"CWE-506\"]") == 0);
  TEST_ASSERT(cve_test_count_substr(advisory.references_json,
                                    "https://example.test/ref2") == 1);
  cmdb_cve_advisory_free(&advisory);

  /* A later base feed import must not discard enrichment metadata. */
  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 0, "ok",
                                     NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-2024-8888", &advisory, &err) ==
              0);
  TEST_ASSERT(strcmp(advisory.title, "Official title") == 0);
  TEST_ASSERT(strstr(advisory.description, "much longer official CVE Program") !=
              NULL);
  TEST_ASSERT(strcmp(advisory.cwe_json,
                     "[\"CWE-79\",\"CWE-89\",\"CWE-506\"]") == 0);
  TEST_ASSERT(strcmp(advisory.euvd_id, "EUVD-2024-1") == 0);
  TEST_ASSERT(cve_test_count_substr(advisory.references_json,
                                    "https://example.test/ref1") == 1);
  TEST_ASSERT(cve_test_count_substr(advisory.references_json,
                                    "https://example.test/ref2") == 1);
  cmdb_cve_advisory_free(&advisory);

  test_path(csv_path, sizeof(csv_path), dir, "enrich-report.csv");
  test_path(json_path, sizeof(json_path), dir, "enrich-report.json");
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_CSV, csv_path, &err) == 0);
  TEST_ASSERT(test_file_contains(csv_path,
                                 "CWE-79; CWE-89; CWE-506,"
                                 "GHSA-abcd-efgh-ijkl; GHSA-zzzz-zzzz-zzzz,"
                                 "EUVD-2024-1"));
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_JSON, json_path, &err) ==
              0);
  TEST_ASSERT(test_file_contains(json_path,
                                 "\"cwe\":[\"CWE-79\",\"CWE-89\",\"CWE-506\"]"));
  TEST_ASSERT(test_file_contains(json_path, "\"euvd_id\":\"EUVD-2024-1\""));
  TEST_ASSERT(test_file_contains(json_path, "\"exploitation\":\"poc\""));
  TEST_ASSERT(test_file_contains(json_path, "\"cisa-vulnrichment\""));
  (void)remove(csv_path);
  (void)remove(json_path);

  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-enrich.cmdb");
}

static void test_cve_product_aliases(const char *dir) {
  char db_path[4096];
  char udm_id[37];
  char udm_pro_id[37];
  char opnsense_id[37];
  char opensense_id[37];
  char explicit_id[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_ci_assessment_t *assessments = NULL;
  size_t count = 0;
  const cmdb_cve_ci_assessment_t *item;
  const cmdb_attr_input_t udm_attrs[] = {
    {"vendor", "Ubiquiti Networks"}, {"model", "UniFi UDM Dream Machine"},
    {"firmware", "v1.12.22"}
  };
  const cmdb_attr_input_t udm_pro_attrs[] = {
    {"vendor", "Ubiquiti"}, {"model", "UniFi Dream Machine Pro"},
    {"firmware", "3.2.12"}
  };
  const cmdb_attr_input_t opnsense_attrs[] = {
    {"vendor", "Deciso"}, {"model", "OPNsense"}, {"version", "24.7.1"}
  };
  const cmdb_attr_input_t opensense_attrs[] = {
    {"vendor", "OpenSense"}, {"product", "OPNsense Firewall"},
    {"firmware", "25.1"}
  };
  const cmdb_attr_input_t explicit_attrs[] = {
    {"cpe", "cpe:2.3:o:ui:unifi_dream_machine_firmware:1.12.22:*:*:*:*:*:*:*"}
  };

  db = test_create_db(dir, "cve-aliases.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_typed_ci(db, "Firewall", "UDM", udm_attrs,
                                  sizeof(udm_attrs) / sizeof(udm_attrs[0]),
                                  udm_id) == 0);
  TEST_ASSERT(cve_create_typed_ci(db, "Firewall", "UDM Pro", udm_pro_attrs,
                                  sizeof(udm_pro_attrs) /
                                    sizeof(udm_pro_attrs[0]),
                                  udm_pro_id) == 0);
  TEST_ASSERT(cve_create_typed_ci(db, "Firewall", "OPNsense",
                                  opnsense_attrs,
                                  sizeof(opnsense_attrs) /
                                    sizeof(opnsense_attrs[0]),
                                  opnsense_id) == 0);
  TEST_ASSERT(cve_create_typed_ci(db, "Firewall", "OpenSense",
                                  opensense_attrs,
                                  sizeof(opensense_attrs) /
                                    sizeof(opensense_attrs[0]),
                                  opensense_id) == 0);
  TEST_ASSERT(cve_create_typed_ci(db, "Firewall", "Explicit CPE",
                                  explicit_attrs,
                                  sizeof(explicit_attrs) /
                                    sizeof(explicit_attrs[0]),
                                  explicit_id) == 0);
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments, &count, &err) == 0);
  TEST_ASSERT(count == 5);
  item = cve_find_assessment(assessments, count, udm_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "ui/unifi_dream_machine_firmware 1.12.22") == 0);
  }
  item = cve_find_assessment(assessments, count, udm_pro_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "ui/unifi_dream_machine_pro_firmware 3.2.12") == 0);
  }
  item = cve_find_assessment(assessments, count, opnsense_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "opnsense/opnsense 24.7.1") == 0);
  }
  item = cve_find_assessment(assessments, count, opensense_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "opnsense/opnsense 25.1") == 0);
  }
  item = cve_find_assessment(assessments, count, explicit_id);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->product_mapping,
                       "ui/unifi_dream_machine_firmware 1.12.22") == 0);
  }
  cmdb_cve_assessments_free(assessments);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-aliases.cmdb");
}

static int cve_write_bulk_feed(const char *path, const char *agent1,
                              const char *agent2, const char *agent3,
                              const char *ci_id) {
  FILE *file = fopen(path, "wb");
  const char *agents[3] = {agent1, agent2, agent3};
  size_t i;
  int rc = 0;

  if (file == NULL) {
    return -1;
  }
  if (fprintf(
        file,
        "{\"type\":\"meta\",\"source_id\":\"ubuntu:24.04\","
        "\"name\":\"Ubuntu 24.04 LTS\",\"kind\":\"ubuntu-oval\","
        "\"url\":\"https://security-metadata.canonical.com/oval/"
        "com.ubuntu.noble.cve.oval.xml.bz2\",\"status\":\"ok\","
        "\"error\":\"\",\"synced_at\":\"2026-12-17T10:00:00Z\","
        "\"last_modified\":\"\",\"checksum\":\"\",\"advisory_count\":1,"
        "\"match_count\":3,\"duration_ms\":100}\n"
        "{\"type\":\"advisory\",\"cve_id\":\"CVE-2026-110264\","
        "\"title\":\"Ruby library issue with no vendor fix\","
        "\"description\":\"Critical test vulnerability.\","
        "\"severity\":\"critical\",\"cvss_score\":10.0,"
        "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\","
        "\"published\":\"2026-12-01T00:00:00Z\","
        "\"modified\":\"2026-12-02T00:00:00Z\",\"kev\":false,"
        "\"epss\":0.552,\"references\":[],"
        "\"source_id\":\"ubuntu:24.04\"}\n") < 0) {
    rc = -1;
  }
  for (i = 0; rc == 0 && i < 3; i++) {
    if (agents[i] == NULL) {
      continue;
    }
    if (fprintf(
          file,
          "{\"type\":\"match\",\"cve_id\":\"CVE-2026-110264\","
          "\"agent_id\":\"%s\",\"app_key\":\"deb:libruby3.3:amd64\","
          "\"package_name\":\"libruby3.3\","
          "\"package_version\":\"3.3.8-2ubuntu3.2\","
          "\"package_source\":\"deb\",\"source_package\":\"ruby3.3\","
          "\"fixed_version\":\"\",\"confidence\":\"medium\","
          "\"evidence\":\"Ubuntu OVAL: package libruby3.3 has no fixed "
          "version\",\"source_id\":\"ubuntu:24.04\"}\n",
          agents[i]) < 0) {
      rc = -1;
    }
  }
  if (rc == 0 && ci_id != NULL &&
      fprintf(
        file,
        "{\"type\":\"product_match\",\"cve_id\":\"CVE-2026-110264\","
        "\"ci_id\":\"%s\","
        "\"product_key\":\"acme:edge:1.2.3\","
        "\"product_vendor\":\"acme\",\"product_name\":\"edge\","
        "\"product_version\":\"1.2.3\","
        "\"cpe_criteria\":\"cpe:2.3:o:acme:edge:*:*:*:*:*:*:*:*\","
        "\"fixed_version\":\"\",\"confidence\":\"high\","
        "\"evidence\":\"NVD CPE match test\","
        "\"source_id\":\"ubuntu:24.04\"}\n",
        ci_id) < 0) {
    rc = -1;
  }
  if (fclose(file) != 0) {
    rc = -1;
  }
  return rc;
}

static void test_cve_bulk_vendor_wont_fix(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char linux_id[37];
  char linux2_id[37];
  char linux3_id[37];
  char firewall_id[37];
  char agent1_id[37];
  char agent2_id[37];
  char agent3_id[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  cmdb_cve_ci_assessment_t *assessments = NULL;
  size_t assessment_count = 0;
  const cmdb_cve_ci_assessment_t *item;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;
  size_t updated = 0;
  size_t i;
  int handled_count = 0;
  int valid = 0;
  cmdb_agent_t agent;
  cmdb_agent_app_t app;

  db = test_create_db(dir, "cve-bulk.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Bulk Linux 1",
                            linux_id) == 0);
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Bulk Linux 2",
                            linux2_id) == 0);
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Bulk Linux 3",
                            linux3_id) == 0);
  TEST_ASSERT(cve_create_ci_attrs(db, "Firewall", "Bulk Firewall",
                                  "Acme", "Edge", "1.2.3",
                                  firewall_id) == 0);
  cve_make_app(&app, "deb:libruby3.3:amd64", "libruby3.3",
               "3.3.8-2ubuntu3.2", "deb");
  TEST_ASSERT(cve_create_agent(db, "bulk-host-1", "machine-bulk-1",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent1_id, sizeof(agent1_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent1_id, linux_id, &err) == 0);
  TEST_ASSERT(cve_create_agent(db, "bulk-host-2", "machine-bulk-2",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent2_id, sizeof(agent2_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent2_id, linux2_id, &err) == 0);
  TEST_ASSERT(cve_create_agent(db, "bulk-host-3", "machine-bulk-3",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent3_id, sizeof(agent3_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent3_id, linux3_id, &err) == 0);

  test_path(feed_path, sizeof(feed_path), dir, "bulk-feed.ndjson");
  TEST_ASSERT(cve_write_bulk_feed(feed_path, agent1_id, NULL, NULL,
                                  firewall_id) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file(db, feed_path, &err) == 0, err.message);
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  TEST_ASSERT(assessment_count == 4);
  item = cve_find_assessment(assessments, assessment_count, linux_id);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "affected") == 0);
  item = cve_find_assessment(assessments, assessment_count, firewall_id);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "affected") == 0);
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  cmdb_audit_set_actor("risk-analyst");
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2026-110264",
                                      "vendor_wont_fix",
                                      "Ubuntu will not backport a fix",
                                      &updated, &err) == 0);
  TEST_ASSERT(updated == 2);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 2);
  for (i = 0; i < match_count; i++) {
    TEST_ASSERT(strcmp(matches[i].status, "vendor_wont_fix") == 0);
    TEST_ASSERT(strcmp(matches[i].note, "Ubuntu will not backport a fix") ==
                0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  handled_count = 0;
  for (i = 0; i < assessment_count; i++) {
    if (strcmp(assessments[i].assessment, "handled") == 0) {
      handled_count++;
      TEST_ASSERT(strcmp(assessments[i].reason,
                         "All active matches handled") == 0);
    }
  }
  TEST_ASSERT(handled_count == 2);
  item = cve_find_assessment(assessments, assessment_count, linux_id);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "handled") == 0);
  item = cve_find_assessment(assessments, assessment_count, firewall_id);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "handled") == 0);
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;
  TEST_ASSERT(cmdb_audit_verify(db, &valid, &err) == 0 && valid == 1);

  /* Re-import preserves analyst status and note. */
  TEST_ASSERT(cve_write_bulk_feed(feed_path, agent1_id, NULL, NULL,
                                  firewall_id) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 2);
  TEST_ASSERT(strcmp(matches[0].status, "vendor_wont_fix") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  /* A brand-new host match inherits the CVE disposition automatically. */
  TEST_ASSERT(cve_write_bulk_feed(feed_path, agent1_id, agent2_id, NULL,
                                  firewall_id) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 3);
  for (i = 0; i < match_count; i++) {
    TEST_ASSERT(strcmp(matches[i].status, "vendor_wont_fix") == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  item = cve_find_assessment(assessments, assessment_count, linux2_id);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "handled") == 0);
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  /* Bulk open clears the CVE disposition; future matches start open. */
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2026-110264", "open", "",
                                      &updated, &err) == 0);
  TEST_ASSERT(updated == 3);
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  item = cve_find_assessment(assessments, assessment_count, linux3_id);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "no_matches") == 0);
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;
  TEST_ASSERT(cve_write_bulk_feed(feed_path, agent1_id, agent2_id, agent3_id,
                                  firewall_id) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 4);
  for (i = 0; i < match_count; i++) {
    TEST_ASSERT(strcmp(matches[i].status, "open") == 0);
  }
  {
    char match_id[37] = "";
    for (i = 0; i < match_count; i++) {
      if (strcmp(matches[i].agent_id, agent1_id) == 0) {
        (void)cmdb_str_copy(match_id, sizeof(match_id), matches[i].id);
      }
    }
    cmdb_cve_matches_free(matches);
    matches = NULL;
    TEST_ASSERT(match_id[0] != '\0');
    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count >= 3);
    cmdb_cve_events_free(events);
    events = NULL;
  }
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2026-110264", "bogus", "",
                                      &updated, &err) != 0);
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2099-9999", "vendor_wont_fix",
                                      "", &updated, &err) != 0);
  TEST_ASSERT(err.code == CMDB_ERR_NOT_FOUND);

  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-bulk.cmdb");
}

static void test_cve_v12_migration(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char linux_id[37];
  char firewall_id[37];
  char agent_id[37];
  char schema[32];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t agent;
  cmdb_agent_app_t app;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  size_t updated = 0;
  size_t i;

  db = test_create_db(dir, "cve-v12.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Migrated Linux",
                            linux_id) == 0);
  TEST_ASSERT(cve_create_ci_attrs(db, "Firewall", "Migrated Firewall",
                                  "Acme", "Edge", "1.2.3",
                                  firewall_id) == 0);
  cve_make_app(&app, "deb:libruby3.3:amd64", "libruby3.3",
               "3.3.8-2ubuntu3.2", "deb");
  TEST_ASSERT(cve_create_agent(db, "migrated-host", "machine-migrated",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent_id, sizeof(agent_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent_id, linux_id, &err) == 0);
  test_path(feed_path, sizeof(feed_path), dir, "migrate-bulk.ndjson");
  TEST_ASSERT(cve_write_bulk_feed(feed_path, agent_id, NULL, NULL,
                                  firewall_id) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2026-110264",
                                      "vendor_wont_fix", "migrated note",
                                      &updated, &err) == 0);
  TEST_ASSERT(updated == 2);
  TEST_ASSERT(cmdb_schema_meta_set(db, "schema_version", "12", &err) == 0);
  cmdb_db_close(db);
  db = test_open_db(db_path);
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                   sizeof(schema), &err) == 0);
  TEST_ASSERT(strcmp(schema, "15") == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 2);
  for (i = 0; i < match_count; i++) {
    cmdb_cve_event_t *events = NULL;
    size_t event_count = 0;
    TEST_ASSERT(strcmp(matches[i].status, "vendor_wont_fix") == 0);
    TEST_ASSERT(strcmp(matches[i].note, "migrated note") == 0);
    TEST_ASSERT(cmdb_cve_match_events(db, matches[i].id, &events,
                                      &event_count, &err) == 0);
    TEST_ASSERT(event_count == 2);
    cmdb_cve_events_free(events);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2026-110264", "open", "",
                                      &updated, &err) == 0);
  TEST_ASSERT(updated == 2);
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2026-110264",
                                      "vendor_wont_fix", "again",
                                      &updated, &err) == 0);
  TEST_ASSERT(updated == 2);
  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-v12.cmdb");
}

static void test_cve_v11_migration(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char firewall_id[37];
  char schema[32];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_ci_type_t firewall_type;
  cmdb_type_field_t *fields = NULL;
  size_t field_count = 0;
  size_t i;
  int found_cpe = 0;
  cmdb_cve_advisory_t advisory;

  db = test_create_db(dir, "cve-v11.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT_MSG(cmdb_db_exec(
                    db,
                    "DROP TABLE cve_enrichment;"
                    "ALTER TABLE cve_product_matches DROP COLUMN fixed_version;"
                    "ALTER TABLE cve_advisories DROP COLUMN cwe_json;"
                    "ALTER TABLE cve_advisories DROP COLUMN ssvc_json;"
                    "ALTER TABLE cve_advisories DROP COLUMN aliases_json;"
                    "ALTER TABLE cve_advisories DROP COLUMN euvd_id;"
                    "ALTER TABLE cve_advisories DROP COLUMN enrichment_json;"
                    "DELETE FROM ci_type_fields WHERE field_key IN "
                    "('cpe','cpe_vendor','cpe_product','cpe_version') "
                    "AND type_id IN ('44444444-4444-4444-8444-444444444444',"
                    "'55555555-5555-4555-8555-555555555555',"
                    "'66666666-6666-4666-8666-666666666666');",
                    &err) == 0, err.detail);
  TEST_ASSERT(cmdb_schema_meta_set(db, "schema_version", "10", &err) == 0);
  cmdb_db_close(db);
  db = test_open_db(db_path);
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                   sizeof(schema), &err) == 0);
  TEST_ASSERT(strcmp(schema, "15") == 0);
  TEST_ASSERT(cmdb_types_find_by_name(db, "Firewall", &firewall_type,
                                      &err) == 0);
  TEST_ASSERT(cmdb_type_fields_list(db, firewall_type.id, &fields,
                                    &field_count, &err) == 0);
  for (i = 0; i < field_count; i++) {
    if (strcmp(fields[i].key, "cpe") == 0) {
      found_cpe = 1;
    }
  }
  cmdb_type_fields_free(fields);
  TEST_ASSERT(found_cpe);
  TEST_ASSERT(cve_create_ci_attrs(db, "Firewall", "Migrated Firewall",
                                  "Acme Networks", "Edge 1000", "v1.2.3",
                                  firewall_id) == 0);
  test_path(feed_path, sizeof(feed_path), dir, "migrate-product.ndjson");
  TEST_ASSERT(cve_write_product_feed(feed_path, firewall_id, 1, 0, "ok",
                                     NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-2024-8888", &advisory, &err) ==
              0);
  TEST_ASSERT(strcmp(advisory.cwe_json, "[]") == 0);
  TEST_ASSERT(strcmp(advisory.ssvc_json, "{}") == 0);
  TEST_ASSERT(strcmp(advisory.aliases_json, "[]") == 0);
  TEST_ASSERT(advisory.euvd_id[0] == '\0');
  cmdb_cve_advisory_free(&advisory);
  TEST_ASSERT(cmdb_cve_enrichment_pending(db, "cve-list", "", 100, NULL, NULL,
                                          &err) != 0);
  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-v11.cmdb");
}


static int cve_create_context_ci(cmdb_db_t *db, const char *name,
                                 const char *environment,
                                 const char *criticality,
                                 const char *business_service,
                                 const char *exposure, char out_id[37]) {
  cmdb_ci_type_t type;
  cmdb_ci_input_t input;
  cmdb_attr_input_t attrs[1];
  cmdb_error_t err;
  size_t count = 0;

  cmdb_error_clear(&err);
  if (cmdb_types_find_by_name(db, "Linux Server", &type, &err) != 0) {
    return -1;
  }
  if (exposure != NULL && exposure[0] != '\0') {
    attrs[count].key = "exposure";
    attrs[count].value = exposure;
    count++;
  }
  memset(&input, 0, sizeof(input));
  input.name = name;
  input.type_id = type.id;
  input.environment = environment;
  input.criticality = criticality;
  input.business_service = business_service;
  input.attrs = attrs;
  input.attr_count = count;
  return cmdb_ci_create(db, &input, out_id, &err);
}

static int cve_write_risk_feed(const char *path, const char *a1,
                               const char *a2, const char *a3,
                               const char *fixed_cve1,
                               const char *fixed_cve2) {
  FILE *file = fopen(path, "wb");
  const char *agents[3] = {a1, a2, a3};
  const char *fixed1 = fixed_cve1 != NULL ? fixed_cve1 : "";
  const char *fixed2 = fixed_cve2 != NULL ? fixed_cve2 : "";
  const char *vendor1 = fixed1[0] != '\0' ? "fixed" : "no_fix_yet";
  const char *vendor2 = fixed2[0] != '\0' ? "fixed" : "no_fix_yet";
  size_t i;
  int rc = 0;

  if (file == NULL) {
    return -1;
  }
  if (fprintf(
        file,
        "{\"type\":\"meta\",\"source_id\":\"ubuntu:24.04\","
        "\"name\":\"Ubuntu 24.04 LTS\",\"kind\":\"ubuntu-oval\","
        "\"url\":\"https://example.test/noble.oval\",\"status\":\"ok\","
        "\"error\":\"\",\"synced_at\":\"2026-12-17T10:00:00Z\","
        "\"last_modified\":\"\",\"checksum\":\"\",\"advisory_count\":2,"
        "\"match_count\":6,\"duration_ms\":100}\n"
        "{\"type\":\"advisory\",\"cve_id\":\"CVE-2030-0001\","
        "\"title\":\"Risk ranking high issue\","
        "\"description\":\"High risk test vulnerability.\","
        "\"severity\":\"high\",\"cvss_score\":7.5,"
        "\"cvss_vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\","
        "\"published\":\"2026-12-01T00:00:00Z\","
        "\"modified\":\"2026-12-02T00:00:00Z\",\"kev\":true,"
        "\"epss\":0.4,\"references\":[],"
        "\"source_id\":\"ubuntu:24.04\"}\n"
        "{\"type\":\"advisory\",\"cve_id\":\"CVE-2030-0002\","
        "\"title\":\"Risk ranking medium issue\","
        "\"description\":\"Medium risk test vulnerability.\","
        "\"severity\":\"medium\",\"cvss_score\":4.0,"
        "\"cvss_vector\":\"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N\","
        "\"published\":\"2026-12-01T00:00:00Z\","
        "\"modified\":\"2026-12-02T00:00:00Z\",\"kev\":false,"
        "\"epss\":0.01,\"references\":[],"
        "\"source_id\":\"ubuntu:24.04\"}\n") < 0) {
    rc = -1;
  }
  for (i = 0; rc == 0 && i < 3; i++) {
    if (agents[i] == NULL) {
      continue;
    }
    if (fprintf(
          file,
          "{\"type\":\"match\",\"cve_id\":\"CVE-2030-0001\","
          "\"agent_id\":\"%s\",\"app_key\":\"docker:web:deb:openssl:amd64\","
          "\"package_name\":\"openssl\",\"package_version\":\"3.0.2-1\","
          "\"package_source\":\"deb\",\"source_package\":\"openssl\","
          "\"fixed_version\":\"%s\",\"confidence\":\"high\","
          "\"evidence\":\"OVAL match for openssl\","
          "\"vendor_status\":\"%s\","
          "\"vendor_status_source\":\"ubuntu:24.04\","
          "\"source_id\":\"ubuntu:24.04\"}\n"
          "{\"type\":\"match\",\"cve_id\":\"CVE-2030-0002\","
          "\"agent_id\":\"%s\",\"app_key\":\"docker:web:deb:openssl:amd64\","
          "\"package_name\":\"openssl\",\"package_version\":\"3.0.2-1\","
          "\"package_source\":\"deb\",\"source_package\":\"openssl\","
          "\"fixed_version\":\"%s\",\"confidence\":\"high\","
          "\"evidence\":\"OVAL match for openssl\","
          "\"vendor_status\":\"%s\","
          "\"vendor_status_source\":\"ubuntu:24.04\","
          "\"source_id\":\"ubuntu:24.04\"}\n",
          agents[i], fixed1, vendor1, agents[i], fixed2, vendor2) < 0) {
      rc = -1;
    }
  }
  if (fclose(file) != 0) {
    rc = -1;
  }
  return rc;
}

static const cmdb_cve_match_t *cve_find_match(const cmdb_cve_match_t *items,
                                              size_t count,
                                              const char *cve_id,
                                              const char *ci_name) {
  size_t i;
  for (i = 0; i < count; i++) {
    if (strcmp(items[i].cve_id, cve_id) == 0 &&
        strcmp(items[i].ci_name, ci_name) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

static void test_cve_accepted_risk_history_vex(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char csv_path[4096];
  char json_path[4096];
  char pdf_path[4096];
  char high_ci[37];
  char medium_ci[37];
  char low_ci[37];
  char high_agent[37];
  char medium_agent[37];
  char low_agent[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t agent;
  cmdb_agent_app_t app;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  const cmdb_cve_match_t *match;
  cmdb_cve_ci_assessment_t *assessments = NULL;
  size_t assessment_count = 0;
  const cmdb_cve_ci_assessment_t *item;
  cmdb_cve_triage_t triage;
  cmdb_cve_history_t *history = NULL;
  size_t history_count = 0;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;
  size_t updated = 0;
  size_t expanded = 0;
  size_t statements = 0;
  size_t matches_updated = 0;
  int valid = 0;
  static const char openvex[] =
    "{\"@context\":\"https://openvex.dev/ns/v0.2.0\","
    "\"@id\":\"https://example.test/vex/1\",\"timestamp\":\"2026-12-10T00:00:00Z\","
    "\"statements\":[{\"vulnerability\":{\"name\":\"CVE-2030-0002\"},"
    "\"products\":[\"pkg:deb/ubuntu/openssl@3.0.2-1\"],"
    "\"status\":\"not_affected\",\"justification\":\"component_not_present\","
    "\"impact_statement\":\"Not in this build\","
    "\"action_statement\":\"No action required\"}]}";
  static const char csaf_vex[] =
    "{\"document\":{\"title\":\"CSAF test\",\"tracking\":{"
    "\"id\":\"CSAF-TEST-1\",\"current_release_date\":\"2026-12-11T00:00:00Z\"}},"
    "\"product_tree\":{\"full_product_names\":[{\"product_id\":\"P1\","
    "\"name\":\"OpenSSL\"}]},"
    "\"vulnerabilities\":[{\"cve\":\"CVE-2030-0002\","
    "\"product_status\":{\"known_not_affected\":[\"P1\"]}}]}";

  db = test_create_db(dir, "cve-v14.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_context_ci(db, "Risk High", "Production",
                                    "Critical", "Payments", "Internet",
                                    high_ci) == 0);
  TEST_ASSERT(cve_create_context_ci(db, "Risk Medium", "Staging", "Medium",
                                    "Orders", "DMZ", medium_ci) == 0);
  TEST_ASSERT(cve_create_context_ci(db, "Risk Low", "Test", "Low", "", "",
                                    low_ci) == 0);
  cve_make_app(&app, "deb:openssl:amd64", "openssl", "3.0.2-1", "deb");
  TEST_ASSERT(cve_create_agent(db, "risk-high", "machine-risk-high",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(high_agent, sizeof(high_agent), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, high_agent, high_ci, &err) == 0);
  TEST_ASSERT(cve_create_agent(db, "risk-medium", "machine-risk-medium",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(medium_agent, sizeof(medium_agent), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, medium_agent, medium_ci, &err) == 0);
  TEST_ASSERT(cve_create_agent(db, "risk-low", "machine-risk-low",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(low_agent, sizeof(low_agent), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, low_agent, low_ci, &err) == 0);

  test_path(feed_path, sizeof(feed_path), dir, "risk-feed.ndjson");
  TEST_ASSERT(cve_write_risk_feed(feed_path, high_agent, medium_agent,
                                  low_agent, NULL, NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 6);
  TEST_ASSERT(strcmp(matches[0].cve_id, "CVE-2030-0001") == 0);
  TEST_ASSERT(strcmp(matches[0].ci_name, "Risk High") == 0);
  TEST_ASSERT(matches[0].risk_score == 92);
  TEST_ASSERT(strcmp(matches[0].risk_band, "critical") == 0);
  TEST_ASSERT(strcmp(matches[0].criticality, "Critical") == 0);
  TEST_ASSERT(strcmp(matches[0].environment, "Production") == 0);
  TEST_ASSERT(strcmp(matches[0].business_service, "Payments") == 0);
  TEST_ASSERT(strcmp(matches[0].exposure, "Internet") == 0);
  TEST_ASSERT(strcmp(matches[0].vendor_status, "no_fix_yet") == 0);
  TEST_ASSERT(strcmp(matches[0].vendor_status_source, "ubuntu:24.04") == 0);
  match = cve_find_match(matches, match_count, "CVE-2030-0001", "Risk Medium");
  TEST_ASSERT(match != NULL && match->risk_score == 81);
  match = cve_find_match(matches, match_count, "CVE-2030-0001", "Risk Low");
  TEST_ASSERT(match != NULL && match->risk_score == 73);
  match = cve_find_match(matches, match_count, "CVE-2030-0002", "Risk High");
  TEST_ASSERT(match != NULL && match->risk_score == 48 &&
              strcmp(match->risk_band, "medium") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  /* History captures posture trends. */
  TEST_ASSERT(cmdb_cve_history_capture(db, "import", &err) == 0);
  TEST_ASSERT(cmdb_cve_history_list(db, 10, &history, &history_count, &err) ==
              0);
  TEST_ASSERT(history_count == 1);
  TEST_ASSERT(history[0].total_cis == 3 && history[0].affected_cis == 3);
  TEST_ASSERT(history[0].handled_cis == 0 && history[0].active_matches == 6);
  TEST_ASSERT(history[0].actionable_matches == 6 &&
              history[0].handled_matches == 0);
  TEST_ASSERT(history[0].critical_risk_matches == 1 &&
              history[0].high_risk_matches == 2);
  TEST_ASSERT(history[0].risk_score == 360);
  TEST_ASSERT(strcmp(history[0].trigger, "import") == 0);
  cmdb_cve_history_free(history);
  history = NULL;

  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  {
    char match1[37];
    char match2[37];
    match = cve_find_match(matches, match_count, "CVE-2030-0001", "Risk High");
    TEST_ASSERT(match != NULL);
    (void)cmdb_str_copy(match1, sizeof(match1), match != NULL ? match->id : "");
    match = cve_find_match(matches, match_count, "CVE-2030-0002", "Risk High");
    TEST_ASSERT(match != NULL);
    (void)cmdb_str_copy(match2, sizeof(match2), match != NULL ? match->id : "");
    cmdb_cve_matches_free(matches);
    matches = NULL;

    /* Accepted risk requires owner, justification, and expiry. */
    memset(&triage, 0, sizeof(triage));
    triage.status = "accepted_risk";
    triage.note = "compensating control";
    triage.owner = "SecOps";
    triage.justification = "Isolated host";
    triage.expires_at = "";
    cmdb_error_clear(&err);
    TEST_ASSERT(cmdb_cve_match_set_triage(db, match1, &triage, &err) != 0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
    triage.expires_at = "2027-02-30";
    TEST_ASSERT(cmdb_cve_match_set_triage(db, match1, &triage, &err) != 0);
    triage.expires_at = "2026-12-31";
    triage.mitigation = "WAF rules";
    cmdb_audit_set_actor("risk-owner");
    TEST_ASSERT(cmdb_cve_match_set_triage(db, match1, &triage, &err) == 0);
    /* Second match on the same CI accepted so the CI is handled. */
    triage.note = "second accepted";
    triage.expires_at = "2026-12-31";
    TEST_ASSERT(cmdb_cve_match_set_triage(db, match2, &triage, &err) == 0);
  }
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  item = cve_find_assessment(assessments, assessment_count, high_ci);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "handled") == 0);
  item = cve_find_assessment(assessments, assessment_count, medium_ci);
  TEST_ASSERT(item != NULL && strcmp(item->assessment, "affected") == 0);
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  /* Bulk accepted risk sets metadata, disposition, and future inheritance. */
  memset(&triage, 0, sizeof(triage));
  triage.status = "accepted_risk";
  triage.note = "bulk accepted";
  triage.owner = "";
  triage.justification = "No external exposure";
  triage.mitigation = "Monitoring";
  triage.expires_at = "2026-11-30";
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_cve_set_cve_triage(db, "CVE-2030-0001", &triage, &updated,
                                      &err) != 0);
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
  triage.owner = "CISO";
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_cve_set_cve_triage(db, "CVE-2030-0001", &triage, &updated,
                                      &err) == 0);
  TEST_ASSERT(updated == 3);
  TEST_ASSERT(cmdb_cve_history_capture(db, "triage", &err) == 0);
  TEST_ASSERT(cmdb_cve_history_list(db, 10, &history, &history_count, &err) ==
              0);
  TEST_ASSERT(history_count == 2);
  TEST_ASSERT(history[0].affected_cis == 2 && history[0].handled_cis == 1);
  TEST_ASSERT(history[0].actionable_matches == 2 &&
              history[0].handled_matches == 4);
  TEST_ASSERT(history[0].critical_risk_matches == 0 &&
              history[0].high_risk_matches == 0);
  TEST_ASSERT(history[0].risk_score == 66);
  cmdb_cve_history_free(history);
  history = NULL;

  /* Expiry auto-reopens matches, clears metadata, and clears disposition. */
  TEST_ASSERT(cmdb_cve_expire_risks(db, "2026-12-01", &expanded, &err) == 0);
  TEST_ASSERT(expanded == 3);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  {
    size_t cve1_reopened = 0;
    size_t i;
    for (i = 0; i < match_count; i++) {
      if (strcmp(matches[i].cve_id, "CVE-2030-0001") == 0) {
        TEST_ASSERT(strcmp(matches[i].status, "open") == 0);
        TEST_ASSERT(matches[i].owner[0] == '\0');
        TEST_ASSERT(matches[i].justification[0] == '\0');
        TEST_ASSERT(matches[i].expires_at[0] == '\0');
        cve1_reopened++;
      }
    }
    TEST_ASSERT(cve1_reopened == 3);
    match = cve_find_match(matches, match_count, "CVE-2030-0002", "Risk High");
    TEST_ASSERT(match != NULL && strcmp(match->status, "accepted_risk") == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_history_capture(db, "expiry", &err) == 0);
  TEST_ASSERT(cmdb_cve_history_list(db, 10, &history, &history_count, &err) ==
              0);
  TEST_ASSERT(history_count == 3);
  TEST_ASSERT(strcmp(history[0].trigger, "expiry") == 0);
  TEST_ASSERT(history[0].handled_cis == 0 && history[0].affected_cis == 3);
  cmdb_cve_history_free(history);
  history = NULL;

  /* VEX/CSAF ingestion updates vendor status on active matches. */
  TEST_ASSERT(cmdb_cve_import_vex(db, openvex, "TestVendor", &statements,
                                  &matches_updated, &err) == 0);
  TEST_ASSERT(statements == 1 && matches_updated == 3);
  TEST_ASSERT(cmdb_cve_import_vex(db, openvex, "TestVendor", &statements,
                                  &matches_updated, &err) == 0);
  TEST_ASSERT(statements == 1 && matches_updated == 3);
  TEST_ASSERT(cmdb_cve_import_vex(db, csaf_vex, "CSAFVendor", &statements,
                                  &matches_updated, &err) == 0);
  TEST_ASSERT(statements == 1 && matches_updated == 3);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  match = cve_find_match(matches, match_count, "CVE-2030-0002", "Risk High");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->vendor_status, "not_affected") == 0);
    TEST_ASSERT(strcmp(match->vendor_status_source, "vex:CSAFVendor") == 0);
    TEST_ASSERT(strstr(match->vendor_status_note, "CSAF") != NULL ||
                match->vendor_status_note[0] == '\0');
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_cve_import_vex(db, "{\"bad\":true}", "x", &statements,
                                  &matches_updated, &err) != 0);
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

  /* Bulk vendor_wont_fix disposition is cleared when a fix appears. */
  memset(&triage, 0, sizeof(triage));
  triage.status = "vendor_wont_fix";
  triage.note = "Upstream refuses backport";
  TEST_ASSERT(cmdb_cve_set_cve_triage(db, "CVE-2030-0001", &triage, &updated,
                                      &err) == 0);
  TEST_ASSERT(updated == 3);
  TEST_ASSERT(cve_write_risk_feed(feed_path, high_agent, medium_agent,
                                  low_agent, "1.5.0", NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  {
    size_t i;
    size_t reopened = 0;
    for (i = 0; i < match_count; i++) {
      if (strcmp(matches[i].cve_id, "CVE-2030-0001") == 0) {
        TEST_ASSERT(strcmp(matches[i].status, "open") == 0);
        TEST_ASSERT(strcmp(matches[i].fixed_version, "1.5.0") == 0);
        TEST_ASSERT(strcmp(matches[i].vendor_status, "fixed") == 0);
        reopened++;
      }
    }
    TEST_ASSERT(reopened == 3);
  }
  match = cve_find_match(matches, match_count, "CVE-2030-0002", "Risk High");
  TEST_ASSERT(match != NULL &&
              strcmp(match->vendor_status, "not_affected") == 0 &&
              strcmp(match->vendor_status_source, "vex:CSAFVendor") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  /* Look up event history using the first CVE-2030-0001 match ID. */
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  {
    char match_id[37] = "";
    match = cve_find_match(matches, match_count, "CVE-2030-0001", "Risk High");
    TEST_ASSERT(match != NULL);
    if (match != NULL) {
      (void)cmdb_str_copy(match_id, sizeof(match_id), match->id);
    }
    cmdb_cve_matches_free(matches);
    matches = NULL;
    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count >= 3);
    if (event_count >= 3) {
      const cmdb_cve_event_t *last = &events[event_count - 1];
      TEST_ASSERT(strcmp(last->event_type, "reopened") == 0);
      TEST_ASSERT(strcmp(last->old_status, "vendor_wont_fix") == 0);
      TEST_ASSERT(strcmp(last->new_status, "open") == 0);
      TEST_ASSERT(strstr(last->note, "Fixed version published: 1.5.0") !=
                  NULL);
    }
    cmdb_cve_events_free(events);
    events = NULL;
  }

  TEST_ASSERT(cmdb_audit_verify(db, &valid, &err) == 0 && valid == 1);

  /* Exports include risk, accepted-risk metadata, vendor VEX status. */
  test_path(csv_path, sizeof(csv_path), dir, "v14-report.csv");
  test_path(json_path, sizeof(json_path), dir, "v14-report.json");
  test_path(pdf_path, sizeof(pdf_path), dir, "v14-report.pdf");
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_CSV, csv_path, &err) == 0);
  TEST_ASSERT(test_file_contains(csv_path,
                                 "risk_score,risk_band,ci_criticality"));
  TEST_ASSERT(test_file_contains(csv_path, "owner,justification,mitigation"));
  TEST_ASSERT(test_file_contains(csv_path, "vendor_status,vendor_status_source"));
  TEST_ASSERT(test_file_contains(csv_path, ",not_affected,vex:CSAFVendor,"));
  TEST_ASSERT(test_file_contains(csv_path, ",web\n"));
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_JSON, json_path, &err) ==
              0);
  TEST_ASSERT(test_file_contains(json_path, "\"risk_score\":"));
  TEST_ASSERT(test_file_contains(json_path, "\"risk_band\":"));
  TEST_ASSERT(test_file_contains(json_path, "\"vendor_status\":\"not_affected\""));
  TEST_ASSERT(test_file_contains(json_path, "\"business_service\":\"Payments\""));
  TEST_ASSERT(test_file_contains(json_path, "\"handled_ci_count\":"));
  TEST_ASSERT(test_file_contains(json_path, "\"container\":\"web\""));
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_PDF, pdf_path, &err) == 0);
  TEST_ASSERT(test_file_contains(pdf_path, "(Container)"));
  TEST_ASSERT(test_file_contains(pdf_path, "(Risk)"));
  TEST_ASSERT(test_file_contains(pdf_path, "(critical 92)"));

  (void)remove(csv_path);
  (void)remove(json_path);
  (void)remove(pdf_path);
  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-v14.cmdb");
}

static void test_cve_v13_migration(const char *dir) {
  char db_path[4096];
  char feed_path[4096];
  char ci_id[37];
  char agent_id[37];
  char match_id[37];
  char schema[32];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t agent;
  cmdb_agent_app_t app;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;
  cmdb_cve_triage_t triage;
  cmdb_cve_history_t *history = NULL;
  size_t history_count = 0;
  size_t updated = 0;
  int valid = 0;

  db = test_create_db(dir, "cve-v13.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Migrated v13",
                            ci_id) == 0);
  cve_make_app(&app, "deb:openssl:amd64", "openssl", "3.0.2-1", "deb");
  TEST_ASSERT(cve_create_agent(db, "v13-host", "machine-v13",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent_id, sizeof(agent_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent_id, ci_id, &err) == 0);
  test_path(feed_path, sizeof(feed_path), dir, "v13-feed.ndjson");
  TEST_ASSERT(cve_write_feed(feed_path, agent_id, 1, "ok", NULL) == 0);
  TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  (void)cmdb_str_copy(match_id, sizeof(match_id), matches[0].id);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_set_cve_status(db, "CVE-2024-0001", "vendor_wont_fix",
                                      "v13 disposition", &updated, &err) == 0);
  TEST_ASSERT(updated == 1);

  /* Remove v14 objects so reopening performs a real v13 -> v14 migration. */
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_db_exec(
    db,
    "ALTER TABLE cve_matches DROP COLUMN owner;"
    "ALTER TABLE cve_matches DROP COLUMN justification;"
    "ALTER TABLE cve_matches DROP COLUMN mitigation;"
    "ALTER TABLE cve_matches DROP COLUMN expires_at;"
    "ALTER TABLE cve_matches DROP COLUMN vendor_status;"
    "ALTER TABLE cve_matches DROP COLUMN vendor_status_source;"
    "ALTER TABLE cve_matches DROP COLUMN vendor_status_note;"
    "ALTER TABLE cve_product_matches DROP COLUMN owner;"
    "ALTER TABLE cve_product_matches DROP COLUMN justification;"
    "ALTER TABLE cve_product_matches DROP COLUMN mitigation;"
    "ALTER TABLE cve_product_matches DROP COLUMN expires_at;"
    "ALTER TABLE cve_product_matches DROP COLUMN vendor_status;"
    "ALTER TABLE cve_product_matches DROP COLUMN vendor_status_source;"
    "ALTER TABLE cve_product_matches DROP COLUMN vendor_status_note;"
    "ALTER TABLE cve_dispositions DROP COLUMN owner;"
    "ALTER TABLE cve_dispositions DROP COLUMN justification;"
    "ALTER TABLE cve_dispositions DROP COLUMN mitigation;"
    "ALTER TABLE cve_dispositions DROP COLUMN expires_at;"
    "DROP TABLE cve_posture_history;"
    "DROP TABLE cve_vex_statements;"
    "UPDATE app_meta SET value = '13' WHERE key = 'schema_version';",
    &err) == 0, err.message);
  cmdb_db_close(db);
  db = test_open_db(db_path);
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                   sizeof(schema), &err) == 0);
  TEST_ASSERT(strcmp(schema, "15") == 0);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  TEST_ASSERT(strcmp(matches[0].status, "vendor_wont_fix") == 0);
  TEST_ASSERT(strcmp(matches[0].note, "") == 0 ||
              strcmp(matches[0].note, "v13 disposition") == 0);
  TEST_ASSERT(matches[0].owner[0] == '\0');
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 2);
  cmdb_cve_events_free(events);
  events = NULL;
  memset(&triage, 0, sizeof(triage));
  triage.status = "accepted_risk";
  triage.note = "post migration";
  triage.owner = "SecOps";
  triage.justification = "Accepted after migration";
  triage.mitigation = "Monitor";
  triage.expires_at = "2027-01-31";
  TEST_ASSERT(cmdb_cve_set_cve_triage(db, "CVE-2024-0001", &triage, &updated,
                                      &err) == 0);
  TEST_ASSERT(updated == 1);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(strcmp(matches[0].status, "accepted_risk") == 0);
  TEST_ASSERT(strcmp(matches[0].owner, "SecOps") == 0);
  TEST_ASSERT(strcmp(matches[0].expires_at, "2027-01-31") == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_history_capture(db, "migration", &err) == 0);
  TEST_ASSERT(cmdb_cve_history_list(db, 10, &history, &history_count, &err) ==
              0);
  TEST_ASSERT(history_count == 1);
  cmdb_cve_history_free(history);
  history = NULL;
  TEST_ASSERT(cmdb_audit_verify(db, &valid, &err) == 0 && valid == 1);
  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-v13.cmdb");
}

static void test_cve_chunked_import(const char *dir) {
  const char *initial_advisories[] = {
    "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004"
  };
  const char *initial_matches[] = {
    "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004"
  };
  const char *chunk_one[] = {"CVE-2024-0001"};
  const char *chunk_two[] = {"CVE-2024-0002"};
  static const char *old_stamp = "2026-12-20T10:00:00Z";
  static const char *new_stamp = "2026-12-21T10:00:00Z";
  char db_path[4096];
  char initial_path[4096];
  char chunk_one_path[4096];
  char chunk_two_path[4096];
  char ci_id[37];
  char agent_id[37];
  char m1_id[37] = "";
  char m2_id[37] = "";
  char m3_id[37] = "";
  char m4_id[37] = "";
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t agent;
  cmdb_agent_app_t app;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  const cmdb_cve_match_t *match;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;

  db = test_create_db(dir, "cve-chunked.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Chunked Server",
                            ci_id) == 0);
  cve_make_app(&app, "deb:openssl:amd64", "openssl", "3.0.2-0ubuntu1.14",
               "deb");
  TEST_ASSERT(cve_create_agent(db, "chunked-host", "machine-chunked",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent_id, sizeof(agent_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent_id, ci_id, &err) == 0);

  test_path(initial_path, sizeof(initial_path), dir, "chunked-initial.ndjson");
  test_path(chunk_one_path, sizeof(chunk_one_path), dir,
            "chunked-one.ndjson");
  test_path(chunk_two_path, sizeof(chunk_two_path), dir,
            "chunked-two.ndjson");
  TEST_ASSERT(cve_write_chunk_feed(
                initial_path, 0, NULL, 0, initial_advisories, 4, agent_id,
                initial_matches, 4) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, initial_path, 1, old_stamp,
                                          NULL, &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 4);
  match = cve_find_match(matches, match_count, "CVE-2024-0001",
                         "Chunked Server");
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
    (void)cmdb_str_copy(m1_id, sizeof(m1_id), match->id);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0002",
                         "Chunked Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m2_id, sizeof(m2_id), match->id);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0003",
                         "Chunked Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m3_id, sizeof(m3_id), match->id);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0004",
                         "Chunked Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m4_id, sizeof(m4_id), match->id);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(m1_id[0] != '\0' && m2_id[0] != '\0' && m3_id[0] != '\0' &&
              m4_id[0] != '\0');
  TEST_ASSERT(cmdb_cve_match_set_status(db, m1_id, "acknowledged",
                                        "Chunk triage", &err) == 0);

  /* Intermediate chunks update observations without resolving stale rows. */
  TEST_ASSERT(cve_write_chunk_feed(
                chunk_one_path, 0, NULL, 0, chunk_one, 1, agent_id,
                chunk_one, 1) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, chunk_one_path, 0, new_stamp,
                                          NULL, &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 4);
  match = cve_find_match(matches, match_count, "CVE-2024-0001",
                         "Chunked Server");
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m1_id) == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, new_stamp) == 0);
    TEST_ASSERT(strcmp(match->status, "acknowledged") == 0);
    TEST_ASSERT(strcmp(match->note, "Chunk triage") == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0002",
                         "Chunked Server");
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0003",
                         "Chunked Server");
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0004",
                         "Chunked Server");
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  /* Final chunk resolves only matches not observed since the shared stamp. */
  TEST_ASSERT(cve_write_chunk_feed(
                chunk_two_path, 0, NULL, 0, chunk_two, 1, agent_id,
                chunk_two, 1) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, chunk_two_path, 1, new_stamp,
                                          new_stamp, &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 2);
  match = cve_find_match(matches, match_count, "CVE-2024-0001",
                         "Chunked Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m1_id) == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, new_stamp) == 0);
    TEST_ASSERT(strcmp(match->status, "acknowledged") == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0002",
                         "Chunked Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m2_id) == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, new_stamp) == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  TEST_ASSERT(cmdb_cve_matches_list(db, 1, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 4);
  match = cve_find_match(matches, match_count, "CVE-2024-0003",
                         "Chunked Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(match->active == 0);
    TEST_ASSERT(strcmp(match->status, "resolved") == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-0004",
                         "Chunked Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(match->active == 0);
    TEST_ASSERT(strcmp(match->status, "resolved") == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_match_events(db, m3_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 2);
  if (event_count == 2) {
    TEST_ASSERT(strcmp(events[1].event_type, "resolved") == 0);
    TEST_ASSERT(strcmp(events[1].old_status, "open") == 0);
    TEST_ASSERT(strcmp(events[1].new_status, "resolved") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  (void)remove(initial_path);
  (void)remove(chunk_one_path);
  (void)remove(chunk_two_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-chunked.cmdb");
}

static void test_cve_chunked_incremental_scope(const char *dir) {
  const char *initial_advisories[] = {
    "CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1003", "CVE-2024-1004"
  };
  const char *initial_matches[] = {
    "CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1003", "CVE-2024-1004"
  };
  const char *chunk_match[] = {"CVE-2024-1002"};
  const char *scope[] = {"CVE-2024-1001", "CVE-2024-1002"};
  static const char *old_stamp = "2026-12-20T10:00:00Z";
  static const char *new_stamp = "2026-12-21T10:00:00Z";
  char db_path[4096];
  char initial_path[4096];
  char chunk_path[4096];
  char final_path[4096];
  char ci_id[37];
  char agent_id[37];
  char m1_id[37] = "";
  char m2_id[37] = "";
  char m3_id[37] = "";
  char m4_id[37] = "";
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t agent;
  cmdb_agent_app_t app;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  const cmdb_cve_match_t *match;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;

  db = test_create_db(dir, "cve-chunked-scope.cmdb", db_path,
                      sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Scope Server",
                            ci_id) == 0);
  cve_make_app(&app, "deb:openssl:amd64", "openssl", "3.0.2-0ubuntu1.14",
               "deb");
  TEST_ASSERT(cve_create_agent(db, "scope-host", "machine-scope",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &agent) == 0);
  (void)cmdb_str_copy(agent_id, sizeof(agent_id), agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, agent_id, ci_id, &err) == 0);

  test_path(initial_path, sizeof(initial_path), dir,
            "chunk-scope-initial.ndjson");
  test_path(chunk_path, sizeof(chunk_path), dir, "chunk-scope-part.ndjson");
  test_path(final_path, sizeof(final_path), dir, "chunk-scope-final.ndjson");
  TEST_ASSERT(cve_write_chunk_feed(
                initial_path, 0, NULL, 0, initial_advisories, 4, agent_id,
                initial_matches, 4) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, initial_path, 1, old_stamp,
                                          NULL, &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 4);
  match = cve_find_match(matches, match_count, "CVE-2024-1001",
                         "Scope Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m1_id, sizeof(m1_id), match->id);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-1002",
                         "Scope Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m2_id, sizeof(m2_id), match->id);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-1003",
                         "Scope Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m3_id, sizeof(m3_id), match->id);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-1004",
                         "Scope Server");
  if (match != NULL) {
    (void)cmdb_str_copy(m4_id, sizeof(m4_id), match->id);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  TEST_ASSERT(cve_write_chunk_feed(
                chunk_path, 1, NULL, 0, chunk_match, 1, agent_id,
                chunk_match, 1) == 0);
  TEST_ASSERT(cmdb_cve_import_file_ex(db, chunk_path, 0, new_stamp, NULL,
                                      &err) == 0);
  TEST_ASSERT(cve_write_chunk_feed(final_path, 1, scope, 2, NULL, 0, agent_id,
                                   NULL, 0) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, final_path, 1, new_stamp,
                                          new_stamp, &err) == 0,
                  err.message);

  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 3);
  TEST_ASSERT(cve_find_match(matches, match_count, "CVE-2024-1001",
                             "Scope Server") == NULL);
  match = cve_find_match(matches, match_count, "CVE-2024-1002",
                         "Scope Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m2_id) == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, new_stamp) == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-1003",
                         "Scope Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m3_id) == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  match = cve_find_match(matches, match_count, "CVE-2024-1004",
                         "Scope Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m4_id) == 0);
    TEST_ASSERT(strcmp(match->last_seen_at, old_stamp) == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  TEST_ASSERT(cmdb_cve_matches_list(db, 1, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 4);
  match = cve_find_match(matches, match_count, "CVE-2024-1001",
                         "Scope Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    TEST_ASSERT(strcmp(match->id, m1_id) == 0);
    TEST_ASSERT(match->active == 0);
    TEST_ASSERT(strcmp(match->status, "resolved") == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_match_events(db, m1_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 2);
  if (event_count == 2) {
    TEST_ASSERT(strcmp(events[1].event_type, "resolved") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  (void)remove(initial_path);
  (void)remove(chunk_path);
  (void)remove(final_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-chunked-scope.cmdb");
}

static void test_cve_chunked_product_stale(const char *dir) {
  static const char *old_stamp = "2026-12-20T10:00:00Z";
  static const char *new_stamp = "2026-12-21T10:00:00Z";
  char db_path[4096];
  char feed_path[4096];
  char ci_id[37];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  char match_id[37] = "";
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;

  db = test_create_db(dir, "cve-chunked-product.cmdb", db_path,
                      sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Firewall", "Chunked Product",
                            ci_id) == 0);
  test_path(feed_path, sizeof(feed_path), dir,
            "chunked-product-feed.ndjson");
  TEST_ASSERT(cve_write_product_feed(feed_path, ci_id, 1, 0, "ok",
                                     NULL) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, feed_path, 1, old_stamp, NULL,
                                          &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  if (match_count == 1) {
    TEST_ASSERT(strcmp(matches[0].cve_id, "CVE-2024-8888") == 0);
    TEST_ASSERT(strcmp(matches[0].last_seen_at, old_stamp) == 0);
    (void)cmdb_str_copy(match_id, sizeof(match_id), matches[0].id);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  TEST_ASSERT(cve_write_product_feed(feed_path, ci_id, 0, 0, "ok",
                                     NULL) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, feed_path, 1, new_stamp,
                                          new_stamp, &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_matches_list(db, 1, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  if (match_count == 1) {
    TEST_ASSERT(strcmp(matches[0].id, match_id) == 0);
    TEST_ASSERT(matches[0].active == 0);
    TEST_ASSERT(strcmp(matches[0].status, "resolved") == 0);
    TEST_ASSERT(strcmp(matches[0].last_seen_at, old_stamp) == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 2);
  if (event_count == 2) {
    TEST_ASSERT(strcmp(events[1].event_type, "resolved") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-chunked-product.cmdb");
}

static const cmdb_cve_match_group_t *cve_find_group(
  const cmdb_cve_match_group_t *items, size_t count, const char *cve_id) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(items[i].cve_id, cve_id) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

static int cve_group_has_host(const cmdb_cve_match_group_t *group,
                              const char *host) {
  size_t i;

  for (i = 0; i < group->host_stored; i++) {
    if (strcmp(group->hosts[i], host) == 0) {
      return 1;
    }
  }
  return 0;
}

static void test_cve_match_query_summary_groups(const char *dir) {
  const char *cves[] = {
    "CVE-2024-3001", "CVE-2024-3002", "CVE-2024-3003"
  };
  static const char *stamp = "2026-12-21T10:00:00Z";
  char db_path[4096];
  char linked_feed[4096];
  char unlinked_feed[4096];
  char linked_ci[37];
  char linked_agent_id[37];
  char unlinked_agent_id[37];
  char match_id[37] = "";
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t linked_agent;
  cmdb_agent_t unlinked_agent;
  cmdb_agent_app_t app;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  cmdb_cve_match_filter_t filter;
  size_t total = 0;
  cmdb_cve_match_summary_t summary;
  cmdb_cve_match_group_t *groups = NULL;
  size_t group_count = 0;
  size_t group_total = 0;
  const cmdb_cve_match_group_t *group;
  const cmdb_cve_match_t *match;
  size_t i;

  db = test_create_db(dir, "cve-query.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Query Server",
                            linked_ci) == 0);
  cve_make_app(&app, "deb:openssl:amd64", "openssl", "3.0.2-0ubuntu1.14",
               "deb");
  TEST_ASSERT(cve_create_agent(db, "query-host", "machine-query",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &linked_agent) == 0);
  (void)cmdb_str_copy(linked_agent_id, sizeof(linked_agent_id),
                      linked_agent.id);
  TEST_ASSERT(cmdb_agent_link_ci(db, linked_agent_id, linked_ci, &err) == 0);
  TEST_ASSERT(cve_create_agent(db, "unlinked-host", "machine-unlinked",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &unlinked_agent) == 0);
  (void)cmdb_str_copy(unlinked_agent_id, sizeof(unlinked_agent_id),
                      unlinked_agent.id);

  test_path(linked_feed, sizeof(linked_feed), dir, "query-linked.ndjson");
  test_path(unlinked_feed, sizeof(unlinked_feed), dir,
            "query-unlinked.ndjson");
  TEST_ASSERT(cve_write_chunk_feed(linked_feed, 0, NULL, 0, cves, 3,
                                   linked_agent_id, cves, 3) == 0);
  TEST_ASSERT(cve_write_chunk_feed(unlinked_feed, 0, NULL, 0, cves, 3,
                                   unlinked_agent_id, cves, 3) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, linked_feed, 0, stamp, NULL,
                                          &err) == 0,
                  err.message);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, unlinked_feed, 0, stamp, NULL,
                                          &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 6);
  match = cve_find_match(matches, match_count, "CVE-2024-3003",
                         "Query Server");
  TEST_ASSERT(match != NULL);
  if (match != NULL) {
    (void)cmdb_str_copy(match_id, sizeof(match_id), match->id);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(match_id[0] != '\0');
  TEST_ASSERT(cmdb_cve_match_set_status(db, match_id, "acknowledged",
                                        "Triaged", &err) == 0);

  memset(&filter, 0, sizeof(filter));
  filter.limit = 2;
  filter.offset = 0;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 2 && total == 6);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.limit = 2;
  filter.offset = 4;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 2 && total == 6);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.cve_id = "CVE-2024-3002";
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 2 && total == 2);
  for (i = 0; i < match_count; i++) {
    TEST_ASSERT(strcmp(matches[i].cve_id, "CVE-2024-3002") == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.ci_id = linked_ci;
  filter.limit = 10;
  TEST_ASSERT_MSG(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0, err.message);
  TEST_ASSERT(match_count == 3 && total == 3);
  for (i = 0; i < match_count; i++) {
    TEST_ASSERT(strcmp(matches[i].ci_name, "Query Server") == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.unlinked = 1;
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 3 && total == 3);
  for (i = 0; i < match_count; i++) {
    TEST_ASSERT(matches[i].ci_id[0] == '\0');
    TEST_ASSERT(strcmp(matches[i].agent_display_name, "unlinked-host") == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.severity = "HIGH";
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 6 && total == 6);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.severity = "medium";
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 0 && total == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.status = "acknowledged";
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 1 && total == 1);
  if (match_count == 1) {
    TEST_ASSERT(strcmp(matches[0].cve_id, "CVE-2024-3003") == 0);
    TEST_ASSERT(strcmp(matches[0].id, match_id) == 0);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.query = "unlinked-host";
  filter.limit = 10;
  TEST_ASSERT_MSG(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                         &total, &err) == 0, err.message);
  TEST_ASSERT(match_count == 3 && total == 3);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.query = "3002";
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_matches_query(db, &filter, &matches, &match_count,
                                     &total, &err) == 0);
  TEST_ASSERT(match_count == 2 && total == 2);
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  TEST_ASSERT(cmdb_cve_matches_summary(db, &filter, &summary, &err) == 0);
  TEST_ASSERT(summary.active_matches == 6);
  TEST_ASSERT(summary.kev_matches == 0);
  TEST_ASSERT(summary.unlinked_matches == 3);
  TEST_ASSERT(summary.filtered_total == 6);
  TEST_ASSERT(summary.by_ci_count == 2);
  for (i = 0; i < summary.by_ci_count; i++) {
    TEST_ASSERT(summary.by_ci[i].match_count == 3);
  }
  cmdb_cve_matches_summary_free(&summary);

  memset(&filter, 0, sizeof(filter));
  filter.query = "3002";
  TEST_ASSERT(cmdb_cve_matches_summary(db, &filter, &summary, &err) == 0);
  TEST_ASSERT(summary.active_matches == 6);
  TEST_ASSERT(summary.unlinked_matches == 3);
  TEST_ASSERT(summary.filtered_total == 2);
  TEST_ASSERT(summary.by_ci_count == 2);
  for (i = 0; i < summary.by_ci_count; i++) {
    TEST_ASSERT(summary.by_ci[i].match_count == 1);
  }
  cmdb_cve_matches_summary_free(&summary);

  memset(&filter, 0, sizeof(filter));
  filter.limit = 2;
  filter.offset = 0;
  TEST_ASSERT(cmdb_cve_match_groups(db, &filter, &groups, &group_count,
                                    &group_total, &err) == 0);
  TEST_ASSERT(group_total == 3 && group_count == 2);
  group = cve_find_group(groups, group_count, "CVE-2024-3001");
  TEST_ASSERT(group != NULL);
  if (group != NULL) {
    TEST_ASSERT(group->match_count == 2);
    TEST_ASSERT(group->status_counts[0] == 2);
    TEST_ASSERT(group->host_count == 2);
    TEST_ASSERT(cve_group_has_host(group, "Query Server"));
    TEST_ASSERT(cve_group_has_host(group, "unlinked-host"));
    TEST_ASSERT(strcmp(group->top_status, "open") == 0);
    TEST_ASSERT(strcmp(group->risk_band, "medium") == 0);
  }
  cmdb_cve_match_groups_free(groups);
  groups = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.limit = 2;
  filter.offset = 2;
  TEST_ASSERT(cmdb_cve_match_groups(db, &filter, &groups, &group_count,
                                    &group_total, &err) == 0);
  TEST_ASSERT(group_total == 3 && group_count == 1);
  if (group_count == 1) {
    TEST_ASSERT(strcmp(groups[0].cve_id, "CVE-2024-3003") == 0);
  }
  cmdb_cve_match_groups_free(groups);
  groups = NULL;

  memset(&filter, 0, sizeof(filter));
  filter.status = "acknowledged";
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_match_groups(db, &filter, &groups, &group_count,
                                    &group_total, &err) == 0);
  TEST_ASSERT(group_total == 1 && group_count == 1);
  if (group_count == 1) {
    TEST_ASSERT(strcmp(groups[0].cve_id, "CVE-2024-3003") == 0);
    TEST_ASSERT(groups[0].match_count == 1);
    TEST_ASSERT(groups[0].status_counts[1] == 1);
    TEST_ASSERT(groups[0].status_counts[0] == 0);
    TEST_ASSERT(groups[0].host_count == 1);
    TEST_ASSERT(cve_group_has_host(&groups[0], "Query Server"));
  }
  cmdb_cve_match_groups_free(groups);
  groups = NULL;

  (void)remove(linked_feed);
  (void)remove(unlinked_feed);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-query.cmdb");
}

static void test_cve_match_summary_product(const char *dir) {
  static const char *stamp = "2026-12-21T10:00:00Z";
  char db_path[4096];
  char feed_path[4096];
  char ci_id[37];
  char match_id[37] = "";
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_cve_match_filter_t filter;
  cmdb_cve_match_summary_t summary;
  cmdb_cve_match_group_t *groups = NULL;
  size_t group_count = 0;
  size_t group_total = 0;
  cmdb_cve_vendor_match_t *vendor_matches = NULL;
  size_t vendor_count = 0;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;

  db = test_create_db(dir, "cve-query-product.cmdb", db_path,
                      sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    return;
  }
  TEST_ASSERT(cve_create_ci(db, "Firewall", "Product Query", ci_id) == 0);
  test_path(feed_path, sizeof(feed_path), dir, "query-product.ndjson");
  TEST_ASSERT(cve_write_product_feed(feed_path, ci_id, 1, 0, "ok",
                                     NULL) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file_ex(db, feed_path, 1, stamp, NULL,
                                          &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  if (match_count == 1) {
    (void)cmdb_str_copy(match_id, sizeof(match_id), matches[0].id);
  }
  cmdb_cve_matches_free(matches);
  matches = NULL;

  memset(&filter, 0, sizeof(filter));
  TEST_ASSERT(cmdb_cve_matches_summary(db, &filter, &summary, &err) == 0);
  TEST_ASSERT(summary.active_matches == 1);
  TEST_ASSERT(summary.kev_matches == 1);
  TEST_ASSERT(summary.high_risk_matches == 1);
  TEST_ASSERT(summary.unlinked_matches == 0);
  TEST_ASSERT(summary.by_ci_count == 1);
  if (summary.by_ci_count == 1) {
    TEST_ASSERT(strcmp(summary.by_ci[0].ci_id, ci_id) == 0);
    TEST_ASSERT(summary.by_ci[0].match_count == 1);
  }
  cmdb_cve_matches_summary_free(&summary);

  memset(&filter, 0, sizeof(filter));
  filter.limit = 10;
  TEST_ASSERT(cmdb_cve_match_groups(db, &filter, &groups, &group_count,
                                    &group_total, &err) == 0);
  TEST_ASSERT(group_total == 1 && group_count == 1);
  if (group_count == 1) {
    TEST_ASSERT(strcmp(groups[0].cve_id, "CVE-2024-8888") == 0);
    TEST_ASSERT(groups[0].match_count == 1);
    TEST_ASSERT(groups[0].status_counts[0] == 1);
    TEST_ASSERT(groups[0].host_count == 1);
    TEST_ASSERT(cve_group_has_host(&groups[0], "Product Query"));
    TEST_ASSERT(groups[0].top_risk_score >= 65);
    TEST_ASSERT(strcmp(groups[0].top_risk_band, "high") == 0);
  }
  cmdb_cve_match_groups_free(groups);
  groups = NULL;

  TEST_ASSERT(cmdb_cve_vendor_matches_list(db, "nvd-cpe", &vendor_matches,
                                           &vendor_count, &err) == 0);
  TEST_ASSERT(vendor_count == 1);
  if (vendor_count == 1) {
    TEST_ASSERT(strcmp(vendor_matches[0].id, match_id) == 0);
    TEST_ASSERT(strcmp(vendor_matches[0].cve_id, "CVE-2024-8888") == 0);
    TEST_ASSERT(strcmp(vendor_matches[0].source_id, "nvd-cpe") == 0);
    TEST_ASSERT(strcmp(vendor_matches[0].package_name, "edge_1000") == 0);
  }
  cmdb_cve_vendor_matches_free(vendor_matches);
  vendor_matches = NULL;
  TEST_ASSERT(cmdb_cve_vendor_matches_list(db, "ubuntu:", &vendor_matches,
                                           &vendor_count, &err) == 0);
  TEST_ASSERT(vendor_count == 0);
  cmdb_cve_vendor_matches_free(vendor_matches);
  vendor_matches = NULL;
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_cve_vendor_matches_list(db, "", &vendor_matches,
                                           &vendor_count, &err) != 0);
  TEST_ASSERT(err.code == CMDB_ERR_INVALID_ARGUMENT);

  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve-query-product.cmdb");
}

void test_cve(void) {
  char *dir = test_temp_dir();
  char db_path[4096];
  char feed_path[4096];
  char csv_path[4096];
  char json_path[4096];
  char pdf_path[4096];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_t ubuntu_agent;
  cmdb_agent_t clean_agent;
  cmdb_agent_t fedora_agent;
  cmdb_agent_t debian_agent;
  cmdb_agent_app_t app;
  char apps[4][37];
  char feed_agent[37];
  cmdb_cve_source_t *sources = NULL;
  size_t source_count = 0;
  cmdb_cve_match_t *matches = NULL;
  size_t match_count = 0;
  cmdb_cve_advisory_t advisory;
  cmdb_cve_event_t *events = NULL;
  size_t event_count = 0;
  cmdb_cve_ci_assessment_t *assessments = NULL;
  size_t assessment_count = 0;
  const cmdb_cve_ci_assessment_t *item;
  char schema[32];
  int valid = 0;

  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  db = test_create_db(dir, "cve.cmdb", db_path, sizeof(db_path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    free(dir);
    return;
  }
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                   sizeof(schema), &err) == 0);
  TEST_ASSERT(strcmp(schema, "15") == 0);

  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Affected Server",
                            apps[0]) == 0);
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Clean Server",
                            apps[1]) == 0);
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Unassessed Server",
                            apps[2]) == 0);
  TEST_ASSERT(cve_create_ci(db, "Linux Server", "Fedora Server",
                            apps[3]) == 0);
  {
    char debian_ci[37];
    TEST_ASSERT(cve_create_ci(db, "Linux Server", "Debian Server",
                              debian_ci) == 0);
    cve_make_app(&app, "deb:glibc:amd64", "glibc", "2.36-9+deb12u3", "deb");
    TEST_ASSERT(cve_create_agent(db, "debian-host", "machine-debian",
                                 "Debian GNU/Linux 12 (bookworm)", "12",
                                 &app, 1, &debian_agent) == 0);
    TEST_ASSERT(cmdb_agent_link_ci(db, debian_agent.id, debian_ci, &err) == 0);
  }

  cve_make_app(&app, "deb:openssl:amd64", "openssl", "3.0.2-0ubuntu1.14",
               "deb");
  TEST_ASSERT(cve_create_agent(db, "ubuntu-host", "machine-ubuntu",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &ubuntu_agent) == 0);
  TEST_ASSERT(cmdb_agent_link_ci(db, ubuntu_agent.id, apps[0], &err) == 0);
  (void)cmdb_str_copy(feed_agent, sizeof(feed_agent), ubuntu_agent.id);

  cve_make_app(&app, "deb:bash:amd64", "bash", "5.2-2ubuntu1", "deb");
  TEST_ASSERT(cve_create_agent(db, "clean-host", "machine-clean",
                               "Ubuntu 24.04.1 LTS", "24.04", &app, 1,
                               &clean_agent) == 0);
  TEST_ASSERT(cmdb_agent_link_ci(db, clean_agent.id, apps[1], &err) == 0);

  cve_make_app(&app, "rpm:openssl:x86_64", "openssl", "3.0.0-1.fc43",
               "rpm");
  TEST_ASSERT(cve_create_agent(db, "fedora-host", "machine-fedora",
                               "Fedora Linux", "43", &app, 1,
                               &fedora_agent) == 0);
  TEST_ASSERT(cmdb_agent_link_ci(db, fedora_agent.id, apps[3], &err) == 0);

  test_path(feed_path, sizeof(feed_path), dir, "cve-feed.ndjson");
  /* A failed first sync marks supported CIs unassessed instead of clean. */
  TEST_ASSERT(cve_write_feed(feed_path, feed_agent, 0, "error",
                             "initial feed failure") == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file(db, feed_path, &err) == 0, err.message);
  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  TEST_ASSERT(assessment_count == 5);
  item = cve_find_assessment(assessments, assessment_count, apps[0]);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "Vulnerability feed sync failed for this platform") ==
                0);
  }
  item = cve_find_assessment(assessments, assessment_count, apps[1]);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "Vulnerability feed sync failed for this platform") ==
                0);
  }
  {
    size_t i;
    for (i = 0; i < assessment_count; i++) {
      TEST_ASSERT(strcmp(assessments[i].assessment, "affected") != 0);
    }
  }
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  TEST_ASSERT(cve_write_feed(feed_path, feed_agent, 1, "ok", NULL) == 0);
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file(db, feed_path, &err) == 0, err.message);

  TEST_ASSERT(cmdb_cve_sources_list(db, &sources, &source_count, &err) == 0);
  TEST_ASSERT(source_count == 1);
  if (source_count == 1) {
    TEST_ASSERT(strcmp(sources[0].id, "ubuntu:24.04") == 0);
    TEST_ASSERT(strcmp(sources[0].name, "Ubuntu 24.04 LTS") == 0);
    TEST_ASSERT(strcmp(sources[0].status, "ok") == 0);
    TEST_ASSERT(sources[0].advisory_count == 2);
    TEST_ASSERT(sources[0].match_count == 1);
    TEST_ASSERT(sources[0].duration_ms == 1234);
    TEST_ASSERT(strstr(sources[0].url, "security-metadata.canonical.com") !=
                NULL);
  }
  cmdb_cve_sources_free(sources);
  sources = NULL;

  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  if (match_count == 1) {
    TEST_ASSERT(cmdb_uuid_valid(matches[0].id));
    TEST_ASSERT(strcmp(matches[0].cve_id, "CVE-2024-0001") == 0);
    TEST_ASSERT(strcmp(matches[0].title, "OpenSSL test issue") == 0);
    TEST_ASSERT(strcmp(matches[0].severity, "high") == 0);
    TEST_ASSERT(matches[0].cvss_score > 8.79 && matches[0].cvss_score < 8.81);
    TEST_ASSERT(matches[0].kev == 1);
    TEST_ASSERT(matches[0].epss > 0.419 && matches[0].epss < 0.421);
    TEST_ASSERT(strcmp(matches[0].source_id, "ubuntu:24.04") == 0);
    TEST_ASSERT(strcmp(matches[0].source_name, "Ubuntu 24.04 LTS") == 0);
    TEST_ASSERT(strcmp(matches[0].agent_id, ubuntu_agent.id) == 0);
    TEST_ASSERT(strcmp(matches[0].agent_display_name, "ubuntu-host") == 0);
    TEST_ASSERT(strcmp(matches[0].hostname, "ubuntu-host") == 0);
    TEST_ASSERT(strcmp(matches[0].ci_id, apps[0]) == 0);
    TEST_ASSERT(strcmp(matches[0].ci_name, "Affected Server") == 0);
    TEST_ASSERT(strcmp(matches[0].ci_type_name, "Linux Server") == 0);
    TEST_ASSERT(strcmp(matches[0].package_name, "openssl") == 0);
    TEST_ASSERT(strcmp(matches[0].package_version, "3.0.2-0ubuntu1.14") == 0);
    TEST_ASSERT(strcmp(matches[0].package_source, "deb") == 0);
    TEST_ASSERT(strcmp(matches[0].source_package, "openssl") == 0);
    TEST_ASSERT(strcmp(matches[0].fixed_version, "3.0.2-0ubuntu1.15") == 0);
    TEST_ASSERT(strcmp(matches[0].confidence, "high") == 0);
    TEST_ASSERT(strstr(matches[0].evidence, "Ubuntu OVAL") != NULL);
    TEST_ASSERT(strcmp(matches[0].status, "open") == 0);
    TEST_ASSERT(matches[0].active == 1);
    TEST_ASSERT(matches[0].note[0] == '\0');
    TEST_ASSERT(matches[0].first_seen_at[0] != '\0');
    TEST_ASSERT(matches[0].last_seen_at[0] != '\0');
  }

  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-2024-0001", &advisory, &err) ==
              0);
  TEST_ASSERT(strcmp(advisory.title, "OpenSSL test issue") == 0);
  TEST_ASSERT(strcmp(advisory.description,
                     "A test vulnerability in OpenSSL.") == 0);
  TEST_ASSERT(strcmp(advisory.severity, "high") == 0);
  TEST_ASSERT(advisory.cvss_score > 8.79 && advisory.cvss_score < 8.81);
  TEST_ASSERT(strcmp(advisory.cvss_vector,
                     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 0);
  TEST_ASSERT(strcmp(advisory.published, "2026-01-02T00:00:00Z") == 0);
  TEST_ASSERT(strcmp(advisory.modified, "2026-01-03T00:00:00Z") == 0);
  TEST_ASSERT(advisory.kev == 1);
  TEST_ASSERT(strstr(advisory.references_json,
                     "https://ubuntu.com/security/CVE-2024-0001") != NULL);
  cmdb_cve_advisory_free(&advisory);
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_cve_advisory_get(db, "CVE-1999-0000", &advisory, &err) !=
              0);
  TEST_ASSERT(err.code == CMDB_ERR_NOT_FOUND);

  TEST_ASSERT(cmdb_cve_match_events(db, matches[0].id, &events, &event_count,
                                    &err) == 0);
  TEST_ASSERT(event_count == 1);
  if (event_count == 1) {
    TEST_ASSERT(strcmp(events[0].event_type, "imported") == 0);
    TEST_ASSERT(strcmp(events[0].old_status, "") == 0);
    TEST_ASSERT(strcmp(events[0].new_status, "open") == 0);
    TEST_ASSERT(strcmp(events[0].actor, "system:cve-sync") == 0);
  }
  cmdb_cve_events_free(events);
  events = NULL;

  TEST_ASSERT(cmdb_cve_assessments_list(db, &assessments,
                                        &assessment_count, &err) == 0);
  TEST_ASSERT(assessment_count == 5);
  item = cve_find_assessment(assessments, assessment_count, apps[0]);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "affected") == 0);
    TEST_ASSERT(item->reason[0] == '\0');
    TEST_ASSERT(item->match_count == 1);
    TEST_ASSERT(strcmp(item->agent_id, ubuntu_agent.id) == 0);
    TEST_ASSERT(strcmp(item->hostname, "ubuntu-host") == 0);
    TEST_ASSERT(strcmp(item->os_version, "24.04") == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, apps[1]);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "no_matches") == 0);
    TEST_ASSERT(strstr(item->reason, "No matching CVEs") != NULL);
    TEST_ASSERT(item->match_count == 0);
    TEST_ASSERT(strcmp(item->agent_id, clean_agent.id) == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, apps[2]);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason, "No active agent software inventory") ==
                0);
    TEST_ASSERT(item->agent_id[0] == '\0');
  }
  item = cve_find_assessment(assessments, assessment_count, apps[3]);
  TEST_ASSERT(item != NULL);
  if (item != NULL) {
    TEST_ASSERT(strcmp(item->assessment, "unassessed") == 0);
    TEST_ASSERT(strcmp(item->reason,
                       "No vulnerability feed synced for this platform") ==
                0);
    TEST_ASSERT(strcmp(item->agent_id, fedora_agent.id) == 0);
  }
  item = cve_find_assessment(assessments, assessment_count, apps[0]);
  cmdb_cve_assessments_free(assessments);
  assessments = NULL;

  /* Export formats include coverage of every CI and every active match. */
  test_path(csv_path, sizeof(csv_path), dir, "cve-report.csv");
  test_path(json_path, sizeof(json_path), dir, "cve-report.json");
  test_path(pdf_path, sizeof(pdf_path), dir, "cve-report.pdf");
  cmdb_error_clear(&err);
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_CSV, csv_path, &err) == 0);
  TEST_ASSERT(test_file_contains(
    csv_path,
    "ci_id,ci_name,ci_type,assessment,reason,agent,hostname,os_name,"
    "os_version,package_name,package_version,package_source,"
    "source_package,vendor,cpe,cwe,aliases,euvd_id,fixed_version,cve_id,"
    "severity,cvss_score,kev,epss,status,confidence,source_name,evidence,"
    "first_seen_at,last_seen_at,note"));
  TEST_ASSERT(test_file_contains(csv_path, "Affected Server,Linux Server,"
                                          "affected,,ubuntu-host,ubuntu-host,"
                                          "Ubuntu 24.04.1 LTS,24.04,openssl,"
                                          "3.0.2-0ubuntu1.14,deb,openssl,,,,,,"
                                          "3.0.2-0ubuntu1.15,CVE-2024-0001,"
                                          "high,8.8,true,0.42000,open,high"));
  TEST_ASSERT(test_file_contains(csv_path, "Clean Server,Linux Server,"
                                          "no_matches,No matching CVEs in "
                                          "synced sources,clean-host,"
                                          "clean-host,Ubuntu 24.04.1 LTS,"
                                          "24.04,"));
  TEST_ASSERT(test_file_contains(csv_path, "Unassessed Server,Linux Server,"
                                          "unassessed,No active agent "
                                          "software inventory"));
  TEST_ASSERT(test_file_contains(csv_path, "Fedora Server,Linux Server,"
                                          "unassessed,No vulnerability feed "
                                          "synced for this platform"));
  TEST_ASSERT(test_file_contains(csv_path, "Debian Server,Linux Server,"
                                          "unassessed,No vulnerability feed "
                                          "synced for this platform"));

  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_JSON, json_path, &err) ==
              0);
  {
    char *text = NULL;
    size_t text_len = 0;
    cJSON *root;
    cJSON *summary;
    cJSON *cis;
    cJSON *matches_json;
    cJSON *sources_json;
    cJSON *first_match;
    TEST_ASSERT(cmdb_file_read_all(json_path, 4u << 20, &text, &text_len,
                                   &err) == 0);
    TEST_ASSERT(text != NULL && text_len > 100);
    root = text != NULL ? cJSON_Parse(text) : NULL;
    TEST_ASSERT(root != NULL);
    if (root != NULL) {
      summary = cJSON_GetObjectItemCaseSensitive(root, "summary");
      TEST_ASSERT(cJSON_IsObject(summary));
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(summary, "ci_count")
                    ->valueint == 5);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(summary,
                    "affected_ci_count")->valueint == 1);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(summary,
                    "no_match_ci_count")->valueint == 1);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(summary,
                    "unassessed_ci_count")->valueint == 3);
      TEST_ASSERT(cJSON_GetObjectItemCaseSensitive(summary,
                    "active_match_count")->valueint == 1);
      cis = cJSON_GetObjectItemCaseSensitive(root, "cis");
      matches_json = cJSON_GetObjectItemCaseSensitive(root, "matches");
      sources_json = cJSON_GetObjectItemCaseSensitive(root, "sources");
      TEST_ASSERT(cJSON_IsArray(cis) && cJSON_GetArraySize(cis) == 5);
      TEST_ASSERT(cJSON_IsArray(matches_json) &&
                  cJSON_GetArraySize(matches_json) == 1);
      TEST_ASSERT(cJSON_IsArray(sources_json) &&
                  cJSON_GetArraySize(sources_json) == 1);
      if (cJSON_IsArray(matches_json) &&
          cJSON_GetArraySize(matches_json) == 1) {
        first_match = cJSON_GetArrayItem(matches_json, 0);
        TEST_ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(
          first_match, "kev")));
        TEST_ASSERT(strcmp(cJSON_GetObjectItemCaseSensitive(
          first_match, "fixed_version")->valuestring,
          "3.0.2-0ubuntu1.15") == 0);
      }
      cJSON_Delete(root);
    }
    free(text);
  }
  TEST_ASSERT(cmdb_export_save(db, CMDB_EXPORT_CVE_PDF, pdf_path, &err) == 0);
  TEST_ASSERT(test_file_contains(pdf_path, "%PDF-1.4"));
  TEST_ASSERT(test_file_contains(pdf_path, "cmdb-lite Vulnerability Report"));
  TEST_ASSERT(test_file_contains(pdf_path, "(CVE-2024-0001)"));
  TEST_ASSERT(test_file_contains(pdf_path, "(Affected Server)"));
  TEST_ASSERT(test_file_contains(pdf_path, "(unassessed)"));
  TEST_ASSERT(test_file_contains(pdf_path, "%%EOF"));
  test_cve_pdf_pagination(dir);

  /* Same feed again: unchanged matches must not create reappeared events. */
  TEST_ASSERT(cve_write_feed(feed_path, feed_agent, 1, "ok", NULL) == 0);
  cmdb_cve_matches_free(matches);
  matches = NULL;
  TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
              0);
  TEST_ASSERT(match_count == 1);
  {
    char match_id[37];
    TEST_ASSERT(cmdb_uuid_valid(matches[0].id));
    (void)cmdb_str_copy(match_id, sizeof(match_id), matches[0].id);
    cmdb_cve_matches_free(matches);
    matches = NULL;

    cmdb_audit_set_actor("analyst");
    TEST_ASSERT(cmdb_cve_match_set_status(db, match_id, "acknowledged",
                                          "Triaged by operations", &err) == 0);
    TEST_ASSERT(cmdb_audit_verify(db, &valid, &err) == 0);
    TEST_ASSERT(valid == 1);
    cmdb_error_clear(&err);
    TEST_ASSERT(cmdb_cve_match_set_status(db, match_id, "bogus", "", &err) !=
                0);
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count == 2);
    if (event_count == 2) {
      TEST_ASSERT(strcmp(events[1].event_type, "status") == 0);
      TEST_ASSERT(strcmp(events[1].actor, "analyst") == 0);
      TEST_ASSERT(strcmp(events[1].old_status, "open") == 0);
      TEST_ASSERT(strcmp(events[1].new_status, "acknowledged") == 0);
      TEST_ASSERT(strcmp(events[1].note, "Triaged by operations") == 0);
    }
    cmdb_cve_events_free(events);
    events = NULL;

    TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count == 2);
    cmdb_cve_events_free(events);
    events = NULL;
    TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
                0);
    TEST_ASSERT(match_count == 1);
    TEST_ASSERT(strcmp(matches[0].status, "acknowledged") == 0);
    TEST_ASSERT(strcmp(matches[0].note, "Triaged by operations") == 0);
    cmdb_cve_matches_free(matches);
    matches = NULL;

    /* A successful feed without the match resolves it and adds history. */
    TEST_ASSERT(cve_write_feed(feed_path, feed_agent, 0, "ok", NULL) == 0);
    TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
    TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
                0);
    TEST_ASSERT(match_count == 0);
    cmdb_cve_matches_free(matches);
    matches = NULL;
    TEST_ASSERT(cmdb_cve_matches_list(db, 1, &matches, &match_count, &err) ==
                0);
    TEST_ASSERT(match_count == 1);
    TEST_ASSERT(matches[0].active == 0);
    TEST_ASSERT(strcmp(matches[0].status, "resolved") == 0);
    cmdb_cve_matches_free(matches);
    matches = NULL;
    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count == 3);
    if (event_count == 3) {
      TEST_ASSERT(strcmp(events[2].event_type, "resolved") == 0);
      TEST_ASSERT(strcmp(events[2].old_status, "acknowledged") == 0);
      TEST_ASSERT(strcmp(events[2].new_status, "resolved") == 0);
    }
    cmdb_cve_events_free(events);
    events = NULL;

    /* Reappearing matches reopen resolved findings. */
    TEST_ASSERT(cve_write_feed(feed_path, feed_agent, 1, "ok", NULL) == 0);
    TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
    TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
                0);
    TEST_ASSERT(match_count == 1);
    TEST_ASSERT(matches[0].active == 1);
    TEST_ASSERT(strcmp(matches[0].status, "open") == 0);
    cmdb_cve_matches_free(matches);
    matches = NULL;
    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count == 4);
    if (event_count == 4) {
      TEST_ASSERT(strcmp(events[3].event_type, "reopened") == 0);
      TEST_ASSERT(strcmp(events[3].old_status, "resolved") == 0);
      TEST_ASSERT(strcmp(events[3].new_status, "open") == 0);
    }
    cmdb_cve_events_free(events);
    events = NULL;

    /* A failed sync records its error but keeps current matches. */
    TEST_ASSERT(cve_write_feed(feed_path, feed_agent, 0, "error",
                               "simulated feed failure") == 0);
    TEST_ASSERT(cmdb_cve_import_file(db, feed_path, &err) == 0);
    TEST_ASSERT(cmdb_cve_sources_list(db, &sources, &source_count, &err) ==
                0);
    TEST_ASSERT(source_count == 1);
    if (source_count == 1) {
      TEST_ASSERT(strcmp(sources[0].status, "error") == 0);
      TEST_ASSERT(strcmp(sources[0].last_error, "simulated feed failure") ==
                  0);
    }
    cmdb_cve_sources_free(sources);
    sources = NULL;
    TEST_ASSERT(cmdb_cve_matches_list(db, 0, &matches, &match_count, &err) ==
                0);
    TEST_ASSERT(match_count == 1);
    cmdb_cve_matches_free(matches);
    matches = NULL;
    TEST_ASSERT(cmdb_cve_match_events(db, match_id, &events, &event_count,
                                      &err) == 0);
    TEST_ASSERT(event_count == 4);
    cmdb_cve_events_free(events);
    events = NULL;
  }

  cmdb_cve_sources_free(sources);
  cmdb_cve_matches_free(matches);
  cmdb_cve_events_free(events);
  cmdb_cve_assessments_free(assessments);
  (void)remove(csv_path);
  (void)remove(json_path);
  (void)remove(pdf_path);
  (void)remove(feed_path);
  cmdb_db_close(db);
  test_cleanup_db(dir, "cve.cmdb");
  test_cve_products(dir);
  test_cve_cpe_mapping(dir);
  test_cve_enrichment(dir);
  test_cve_product_aliases(dir);
  test_cve_v11_migration(dir);
  test_cve_bulk_vendor_wont_fix(dir);
  test_cve_v12_migration(dir);
  test_cve_accepted_risk_history_vex(dir);
  test_cve_v13_migration(dir);
  test_cve_chunked_import(dir);
  test_cve_chunked_incremental_scope(dir);
  test_cve_chunked_product_stale(dir);
  test_cve_match_query_summary_groups(dir);
  test_cve_match_summary_product(dir);
  free(dir);
}
