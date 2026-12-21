#ifndef CMDB_SBOM_H
#define CMDB_SBOM_H

#include "cmdb/db.h"
#include "cmdb/error.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CMDB_SBOM_MAX_CONTENT (32u * 1024u * 1024u)

typedef struct {
  char agent_id[37];
  char report_id[37];
  char ci_id[37];
  char artifact[256];
  char format[16];
  char spec_version[64];
  char content_checksum[65];
  size_t components;
  size_t added;
  size_t removed;
  size_t updated;
  size_t skipped;
} cmdb_sbom_import_result_t;

/* Imports a CycloneDX JSON or SPDX JSON SBOM document into a synthetic,
 * CI-linked inventory agent. Components are stored through the normal agent
 * report/history workflow and matched by the existing vulnerability sync. */
int cmdb_sbom_import(cmdb_db_t *db, const char *ci_id, const char *artifact,
                     const char *content, cmdb_sbom_import_result_t *out,
                     cmdb_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* CMDB_SBOM_H */
