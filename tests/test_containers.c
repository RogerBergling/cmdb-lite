#include "test.h"
#include "test_util.h"

#include "cmdb/agents.h"
#include "cmdb/ci.h"
#include "cmdb/containers.h"
#include "cmdb/cve.h"
#include "cmdb/sbom.h"
#include "cmdb/schema.h"
#include "cmdb/types.h"
#include "cmdb/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void containers_make_agent(cmdb_db_t *db, const char *name,
                                  char agent_id[37], cmdb_error_t *err) {
  char enrollment[CMDB_AGENT_TOKEN_LEN + 1];
  char token[CMDB_AGENT_TOKEN_LEN + 1];
  cmdb_agent_token_t enroll_record;
  cmdb_agent_facts_t facts;
  cmdb_agent_t agent;
  int reused = 0;

  TEST_ASSERT_MSG(cmdb_agent_token_create(db, name, "tester", 3600,
                                          enrollment, &enroll_record,
                                          err) == 0, err->message);
  memset(&facts, 0, sizeof(facts));
  (void)cmdb_str_copy(facts.display_name, sizeof(facts.display_name), name);
  (void)cmdb_str_copy(facts.hostname, sizeof(facts.hostname), name);
  (void)cmdb_str_copy(facts.machine_id, sizeof(facts.machine_id), name);
  (void)cmdb_str_copy(facts.os_family, sizeof(facts.os_family), "linux");
  (void)cmdb_str_copy(facts.os_name, sizeof(facts.os_name), "Ubuntu 24.04");
  (void)cmdb_str_copy(facts.os_version, sizeof(facts.os_version), "24.04");
  TEST_ASSERT_MSG(cmdb_agent_enroll(db, enrollment, &facts, token, &agent,
                                    &reused, err) == 0, err->message);
  (void)cmdb_str_copy(agent_id, 37, agent.id);
}

static void containers_make_ci(cmdb_db_t *db, const char *name,
                               char ci_id[37], cmdb_error_t *err) {
  cmdb_ci_type_t type;
  cmdb_ci_input_t input;

  TEST_ASSERT_MSG(cmdb_types_find_by_name(db, "Linux Server", &type,
                                          err) == 0, err->message);
  memset(&input, 0, sizeof(input));
  input.name = name;
  input.type_id = type.id;
  TEST_ASSERT_MSG(cmdb_ci_create(db, &input, ci_id, err) == 0, err->message);
}

static void containers_test_app(cmdb_agent_app_t *app, const char *key,
                                const char *name, const char *source,
                                const char *location) {
  memset(app, 0, sizeof(*app));
  (void)cmdb_str_copy(app->app_key, sizeof(app->app_key), key);
  (void)cmdb_str_copy(app->name, sizeof(app->name), name);
  (void)cmdb_str_copy(app->version, sizeof(app->version), "1.0");
  (void)cmdb_str_copy(app->source, sizeof(app->source), source);
  (void)cmdb_str_copy(app->install_location, sizeof(app->install_location),
                      location);
}

static const cmdb_container_t *containers_find(const cmdb_container_t *items,
                                               size_t count,
                                               const char *name) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(items[i].container_name, name) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

static const cmdb_artifact_t *artifacts_find(const cmdb_artifact_t *items,
                                             size_t count,
                                             const char *key) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (strcmp(items[i].artifact_key, key) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

void test_containers(void) {
  char *dir = test_temp_dir();
  char path[4096];
  char feed_path[4096];
  char schema[32];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_agent_facts_t facts;
  cmdb_agent_app_t apps[2];
  cmdb_agent_report_t report;
  char agent_id[37];
  char ci_id[37];
  char container_pk[37];
  cmdb_container_filter_t filter;
  cmdb_container_t *containers = NULL;
  size_t count = 0;
  size_t total = 0;
  const cmdb_container_t *container;
  cmdb_container_event_t *events = NULL;
  size_t event_count = 0;
  cmdb_artifact_filter_t afilter;
  cmdb_artifact_t *artifacts = NULL;
  size_t artifact_count = 0;
  size_t artifact_total = 0;
  const cmdb_artifact_t *artifact;
  cmdb_artifact_event_t *artifact_events = NULL;
  size_t artifact_event_count = 0;
  cmdb_sbom_import_result_t imported;
  static const char *sbom =
    "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\","
    "\"metadata\":{\"component\":{\"name\":\"web-api\"}},"
    "\"components\":[{\"name\":\"requests\",\"version\":\"2.19.0\","
    "\"purl\":\"pkg:pypi/requests@2.19.0\"}]}";
  static const char *docker_meta =
    "docker-meta:{\"container\":\"web\",\"container_id\":\"abcdef123456\","
    "\"image\":\"ubuntu:24.04\",\"repo\":\"ubuntu\",\"tag\":\"24.04\","
    "\"image_id\":\"sha256:abc\",\"image_digest\":\"sha256:abc\","
    "\"state\":\"running\",\"status\":\"Up 2 hours\","
    "\"compose_project\":\"shop\",\"compose_service\":\"web\","
    "\"k8s_namespace\":\"prod\",\"k8s_pod\":\"web-0\","
    "\"labels\":{\"com.docker.compose.project\":\"shop\"}}";
  static const char *docker_pkg =
    "docker-pkg:{\"container\":\"web\",\"image\":\"ubuntu:24.04\","
    "\"os_id\":\"ubuntu\",\"os_name\":\"Ubuntu 24.04\","
    "\"os_version\":\"24.04\",\"codename\":\"noble\",\"arch\":\"x86_64\"}";

  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  cmdb_error_clear(&err);
  db = test_create_db(dir, "containers.cmdb", path, sizeof(path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    free(dir);
    return;
  }
  TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                   sizeof(schema), &err) == 0);
  TEST_ASSERT(strcmp(schema, "15") == 0);

  memset(&facts, 0, sizeof(facts));
  (void)cmdb_str_copy(facts.display_name, sizeof(facts.display_name),
                      "docker-host");
  (void)cmdb_str_copy(facts.hostname, sizeof(facts.hostname), "docker-host");
  (void)cmdb_str_copy(facts.machine_id, sizeof(facts.machine_id),
                      "machine-docker-host");
  (void)cmdb_str_copy(facts.os_family, sizeof(facts.os_family), "linux");
  (void)cmdb_str_copy(facts.os_name, sizeof(facts.os_name), "Ubuntu 24.04");
  (void)cmdb_str_copy(facts.os_version, sizeof(facts.os_version), "24.04");
  containers_make_agent(db, "docker-host", agent_id, &err);
  containers_make_ci(db, "Docker Host CI", ci_id, &err);
  TEST_ASSERT_MSG(cmdb_agent_link_ci(db, agent_id, ci_id, &err) == 0,
                  err.message);

  containers_test_app(&apps[0], "docker:web", "ubuntu (web)", "docker",
                      docker_meta);
  containers_test_app(&apps[1], "docker:web:deb:openssl:amd64", "openssl",
                      "docker-deb", docker_pkg);
  TEST_ASSERT_MSG(cmdb_agent_report(db, agent_id, &facts, NULL, apps, 2, "",
                                    1, CMDB_AGENT_RETENTION_DAYS,
                                    CMDB_AGENT_RETENTION_REPORTS, &report,
                                    &err) == 0, err.message);

  test_path(feed_path, sizeof(feed_path), dir, "containers-cve.ndjson");
  {
    FILE *feed = fopen(feed_path, "wb");
    TEST_ASSERT(feed != NULL);
    if (feed != NULL) {
      TEST_ASSERT(fprintf(
        feed,
        "{\"type\":\"meta\",\"source_id\":\"nvd-cpe\","
        "\"name\":\"Container test\",\"kind\":\"nvd-cpe\","
        "\"url\":\"https://example.test/feed\",\"status\":\"ok\","
        "\"error\":\"\",\"synced_at\":\"2026-12-22T10:00:00Z\","
        "\"advisory_count\":1,\"match_count\":3,\"duration_ms\":1}\n"
        "{\"type\":\"advisory\",\"cve_id\":\"CVE-2026-9101\","
        "\"title\":\"Container vulnerability\","
        "\"description\":\"Test container package match.\","
        "\"severity\":\"high\",\"cvss_score\":7.5,"
        "\"cvss_vector\":\"\",\"published\":\"2026-01-01T00:00:00Z\","
        "\"modified\":\"\",\"kev\":false,\"epss\":0.1,"
        "\"references\":[],\"source_id\":\"nvd-cpe\"}\n"
        "{\"type\":\"match\",\"cve_id\":\"CVE-2026-9101\","
        "\"agent_id\":\"%s\",\"app_key\":\"docker:web\","
        "\"package_name\":\"ubuntu (web)\","
        "\"package_version\":\"24.04\",\"package_source\":\"docker\","
        "\"fixed_version\":\"\",\"confidence\":\"high\","
        "\"source_id\":\"nvd-cpe\"}\n"
        "{\"type\":\"match\",\"cve_id\":\"CVE-2026-9101\","
        "\"agent_id\":\"%s\","
        "\"app_key\":\"docker:web:deb:openssl:amd64\","
        "\"package_name\":\"openssl\",\"package_version\":\"3.0.2\","
        "\"package_source\":\"deb\",\"fixed_version\":\"3.0.3\","
        "\"confidence\":\"high\",\"source_id\":\"nvd-cpe\"}\n"
        "{\"type\":\"match\",\"cve_id\":\"CVE-2026-9101\","
        "\"agent_id\":\"%s\","
        "\"app_key\":\"docker:web2:deb:openssl:amd64\","
        "\"package_name\":\"openssl\",\"package_version\":\"3.0.2\","
        "\"package_source\":\"deb\",\"fixed_version\":\"3.0.3\","
        "\"confidence\":\"high\",\"source_id\":\"nvd-cpe\"}\n",
        agent_id, agent_id, agent_id) > 0);
      TEST_ASSERT(fclose(feed) == 0);
    }
  }
  cmdb_error_clear(&err);
  TEST_ASSERT_MSG(cmdb_cve_import_file(db, feed_path, &err) == 0, err.message);
  TEST_ASSERT_MSG(cmdb_db_exec(
                    db,
                    "UPDATE cve_matches SET status = 'vendor_wont_fix' "
                    "WHERE app_key = 'docker:web';",
                    &err) == 0,
                  err.message);

  memset(&filter, 0, sizeof(filter));
  TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                      &total, &err) == 0, err.message);
  TEST_ASSERT(count == 1 && total == 1);
  container = containers_find(containers, count, "web");
  TEST_ASSERT(container != NULL);
  if (container != NULL) {
    TEST_ASSERT(strcmp(container->agent_id, agent_id) == 0);
    TEST_ASSERT(strcmp(container->ci_id, ci_id) == 0);
    TEST_ASSERT(strcmp(container->container_id, "abcdef123456") == 0);
    TEST_ASSERT(strcmp(container->image_ref, "ubuntu:24.04") == 0);
    TEST_ASSERT(strcmp(container->image_digest, "sha256:abc") == 0);
    TEST_ASSERT(strcmp(container->state, "running") == 0);
    TEST_ASSERT(strcmp(container->os_name, "Ubuntu 24.04") == 0);
    TEST_ASSERT(strcmp(container->os_version, "24.04") == 0);
    TEST_ASSERT(strcmp(container->architecture, "x86_64") == 0);
    TEST_ASSERT(strcmp(container->compose_project, "shop") == 0);
    TEST_ASSERT(strcmp(container->compose_service, "web") == 0);
    TEST_ASSERT(strcmp(container->k8s_namespace, "prod") == 0);
    TEST_ASSERT(strcmp(container->k8s_pod, "web-0") == 0);
    TEST_ASSERT(strstr(container->labels_json, "com.docker.compose.project") !=
                NULL);
    TEST_ASSERT(container->app_count == 2);
    TEST_ASSERT(container->match_count == 2);
    TEST_ASSERT(container->actionable_match_count == 1);
    (void)cmdb_str_copy(container_pk, sizeof(container_pk), container->id);
    TEST_ASSERT(container->removed_at[0] == '\0');
  }
  cmdb_containers_free(containers);
  containers = NULL;
  (void)remove(feed_path);

  TEST_ASSERT_MSG(cmdb_container_events(db, container_pk, &events,
                                        &event_count, &err) == 0,
                  err.message);
  TEST_ASSERT(event_count == 1);
  if (event_count == 1) {
    TEST_ASSERT(strcmp(events[0].event_type, "added") == 0);
    TEST_ASSERT(strstr(events[0].detail, "abcdef123456") != NULL);
  }
  cmdb_container_events_free(events);
  events = NULL;

  /* Link a separate owner CI and verify filtering by owner. */
  {
    char owner_ci[37];
    containers_make_ci(db, "Web Service CI", owner_ci, &err);
    TEST_ASSERT_MSG(cmdb_container_link_ci(db, container_pk, owner_ci, &err) ==
                        0, err.message);
    memset(&filter, 0, sizeof(filter));
    (void)cmdb_str_copy(filter.ci_id, sizeof(filter.ci_id), owner_ci);
    TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                        &total, &err) == 0, err.message);
    TEST_ASSERT(count == 1);
    container = containers_find(containers, count, "web");
    TEST_ASSERT(container != NULL &&
                strcmp(container->owner_ci_id, owner_ci) == 0 &&
                strcmp(container->owner_ci_name, "Web Service CI") == 0);
    cmdb_containers_free(containers);
    containers = NULL;
    TEST_ASSERT(cmdb_container_link_ci(db, container_pk, "not-a-ci", &err) !=
                0);
    TEST_ASSERT(err.code == CMDB_ERR_INVALID_ARGUMENT);
    TEST_ASSERT(cmdb_container_link_ci(db,
                                       "11111111-1111-4111-8111-111111111111",
                                       owner_ci, &err) != 0);
  }

  /* A changed digest/state updates the record and history. */
  {
    static const char *changed_meta =
      "docker-meta:{\"container\":\"web\",\"container_id\":\"abcdef123456\","
      "\"image\":\"ubuntu:24.04\",\"repo\":\"ubuntu\",\"tag\":\"24.04\","
      "\"image_id\":\"sha256:def\",\"image_digest\":\"sha256:def\","
      "\"state\":\"exited\",\"status\":\"Exited (0)\","
      "\"compose_project\":\"shop\",\"compose_service\":\"web\","
      "\"k8s_namespace\":\"prod\",\"k8s_pod\":\"web-0\","
      "\"labels\":{\"com.docker.compose.project\":\"shop\"}}";
    containers_test_app(&apps[0], "docker:web", "ubuntu (web)", "docker",
                        changed_meta);
    TEST_ASSERT_MSG(cmdb_agent_report(db, agent_id, &facts, NULL, apps, 2, "",
                                      1, CMDB_AGENT_RETENTION_DAYS,
                                      CMDB_AGENT_RETENTION_REPORTS, &report,
                                      &err) == 0, err.message);
    memset(&filter, 0, sizeof(filter));
    TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                        &total, &err) == 0, err.message);
    container = containers_find(containers, count, "web");
    TEST_ASSERT(container != NULL &&
                strcmp(container->state, "exited") == 0 &&
                strcmp(container->image_digest, "sha256:def") == 0);
    cmdb_containers_free(containers);
    containers = NULL;
    TEST_ASSERT_MSG(cmdb_container_events(db, container_pk, &events,
                                          &event_count, &err) == 0,
                    err.message);
    TEST_ASSERT(event_count == 2);
    if (event_count == 2) {
      TEST_ASSERT(strcmp(events[0].event_type, "updated") == 0);
      TEST_ASSERT(strstr(events[0].detail, "sha256:def") != NULL);
    }
    cmdb_container_events_free(events);
    events = NULL;
  }

  /* A partial report does not remove containers absent from that report. */
  TEST_ASSERT_MSG(cmdb_agent_report(db, agent_id, &facts, NULL, NULL, 0, "",
                                    0, CMDB_AGENT_RETENTION_DAYS,
                                    CMDB_AGENT_RETENTION_REPORTS, &report,
                                    &err) == 0, err.message);
  memset(&filter, 0, sizeof(filter));
  TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                      &total, &err) == 0, err.message);
  TEST_ASSERT(count == 1);
  cmdb_containers_free(containers);
  containers = NULL;

  /* A complete report without the container marks it removed. */
  TEST_ASSERT_MSG(cmdb_agent_report(db, agent_id, &facts, NULL, NULL, 0, "",
                                    1, CMDB_AGENT_RETENTION_DAYS,
                                    CMDB_AGENT_RETENTION_REPORTS, &report,
                                    &err) == 0, err.message);
  memset(&filter, 0, sizeof(filter));
  TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                      &total, &err) == 0, err.message);
  TEST_ASSERT(count == 0 && total == 0);
  filter.include_removed = 1;
  TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                      &total, &err) == 0, err.message);
  container = containers_find(containers, count, "web");
  TEST_ASSERT(container != NULL && container->removed_at[0] != '\0');
  TEST_ASSERT(container != NULL && container->owner_ci_id[0] != '\0');
  cmdb_containers_free(containers);
  containers = NULL;

  /* Reappearing container restores the same row and preserves ownership. */
  TEST_ASSERT_MSG(cmdb_agent_report(db, agent_id, &facts, NULL, apps, 2, "",
                                    1, CMDB_AGENT_RETENTION_DAYS,
                                    CMDB_AGENT_RETENTION_REPORTS, &report,
                                    &err) == 0, err.message);
  memset(&filter, 0, sizeof(filter));
  TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                      &total, &err) == 0, err.message);
  TEST_ASSERT(count == 1 && total == 1);
  container = containers_find(containers, count, "web");
  TEST_ASSERT(container != NULL && strcmp(container->id, container_pk) == 0 &&
              container->removed_at[0] == '\0' &&
              container->owner_ci_id[0] != '\0');
  cmdb_containers_free(containers);
  containers = NULL;

  /* Deleting a CI clears an owner link via the schema trigger. */
  {
    cmdb_container_filter_t f;
    const cmdb_container_t *ownerless;
    char *owner_ci = NULL;
    cmdb_sbom_import_result_t tmp;
    TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, "web-api", sbom, &tmp,
                                     &err) == 0, err.message);
    memset(&f, 0, sizeof(f));
    f.include_removed = 1;
    TEST_ASSERT_MSG(cmdb_container_list(db, &f, &containers, &count, &total,
                                        &err) == 0, err.message);
    ownerless = containers_find(containers, count, "web");
    TEST_ASSERT(ownerless != NULL);
    if (ownerless != NULL) {
      owner_ci = cmdb_strdup(ownerless->owner_ci_id);
    }
    cmdb_containers_free(containers);
    containers = NULL;
    TEST_ASSERT(owner_ci != NULL && owner_ci[0] != '\0');
    if (owner_ci != NULL) {
      TEST_ASSERT_MSG(cmdb_ci_delete(db, owner_ci, &err) == 0, err.message);
      memset(&f, 0, sizeof(f));
      f.include_removed = 1;
      TEST_ASSERT_MSG(cmdb_container_list(db, &f, &containers, &count, &total,
                                          &err) == 0, err.message);
      ownerless = containers_find(containers, count, "web");
      TEST_ASSERT(ownerless != NULL && ownerless->owner_ci_id[0] == '\0');
      cmdb_containers_free(containers);
      containers = NULL;
      free(owner_ci);
    }
  }

  /* Artifact records track SBOM imports and their history. */
  memset(&afilter, 0, sizeof(afilter));
  TEST_ASSERT_MSG(cmdb_artifact_list(db, &afilter, &artifacts, &artifact_count,
                                     &artifact_total, &err) == 0,
                  err.message);
  TEST_ASSERT(artifact_count == 1 && artifact_total == 1);
  artifact = artifacts_find(artifacts, artifact_count, "web-api");
  TEST_ASSERT(artifact != NULL);
  if (artifact != NULL) {
    TEST_ASSERT(strcmp(artifact->ci_id, ci_id) == 0);
    TEST_ASSERT(strcmp(artifact->format, "cyclonedx") == 0);
    TEST_ASSERT(strcmp(artifact->spec_version, "1.5") == 0);
    TEST_ASSERT(strlen(artifact->content_checksum) == 64);
    TEST_ASSERT(artifact->component_count == 1);
    TEST_ASSERT(artifact->import_count == 1);
  }
  cmdb_artifacts_free(artifacts);
  artifacts = NULL;
  TEST_ASSERT_MSG(cmdb_sbom_import(db, ci_id, "web-api", sbom, &imported,
                                   &err) == 0, err.message);
  TEST_ASSERT(strcmp(imported.format, "cyclonedx") == 0);
  TEST_ASSERT(strlen(imported.content_checksum) == 64);
  TEST_ASSERT(strcmp(imported.spec_version, "1.5") == 0);
  memset(&afilter, 0, sizeof(afilter));
  TEST_ASSERT_MSG(cmdb_artifact_list(db, &afilter, &artifacts, &artifact_count,
                                     &artifact_total, &err) == 0,
                  err.message);
  artifact = artifacts_find(artifacts, artifact_count, "web-api");
  TEST_ASSERT(artifact != NULL && artifact->import_count == 2);
  if (artifact != NULL) {
    TEST_ASSERT_MSG(cmdb_artifact_events(db, artifact->id, &artifact_events,
                                         &artifact_event_count, &err) == 0,
                    err.message);
    TEST_ASSERT(artifact_event_count == 2);
    if (artifact_event_count == 2) {
      TEST_ASSERT(strcmp(artifact_events[0].event_type, "updated") == 0);
      TEST_ASSERT(strcmp(artifact_events[1].event_type, "imported") == 0);
      TEST_ASSERT(artifact_events[0].component_count == 1);
    }
    cmdb_artifact_events_free(artifact_events);
    artifact_events = NULL;
  }
  cmdb_artifacts_free(artifacts);
  artifacts = NULL;

  /* Deleting the host agent cascades container and container-event rows. */
  TEST_ASSERT_MSG(cmdb_agent_delete(db, agent_id, &err) == 0, err.message);
  memset(&filter, 0, sizeof(filter));
  filter.include_removed = 1;
  TEST_ASSERT_MSG(cmdb_container_list(db, &filter, &containers, &count,
                                      &total, &err) == 0, err.message);
  TEST_ASSERT(count == 0 && total == 0);
  cmdb_containers_free(containers);
  containers = NULL;
  TEST_ASSERT_MSG(cmdb_container_events(db, container_pk, &events,
                                        &event_count, &err) == 0,
                  err.message);
  TEST_ASSERT(event_count == 0);
  cmdb_container_events_free(events);
  events = NULL;

  cmdb_db_close(db);
  test_cleanup_db(dir, "containers.cmdb");
  free(dir);
}
