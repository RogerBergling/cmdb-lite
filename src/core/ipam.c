#include "cmdb/ipam.h"

#include "cmdb/audit.h"
#include "cmdb/ci.h"
#include "cmdb/relationships.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <ws2tcpip.h>
#define ipam_inet_pton InetPtonA
#define ipam_inet_ntop InetNtopA
#else
#include <arpa/inet.h>
#define ipam_inet_pton inet_pton
#define ipam_inet_ntop inet_ntop
#endif

#define IPAM_WRITE_SAVEPOINT "ipam_write"

typedef struct {
  int family;
  unsigned char start[16];
  unsigned char end[16];
  size_t index;
} ipam_sort_key_t;

static int ipam_family_bits(int family) {
  return family == AF_INET ? 32 : 128;
}

static int ipam_family_bytes(int family) {
  return family == AF_INET ? 4 : 16;
}

static int ipam_text_valid(const char *value, size_t max_len, int required,
                           const char *label, char *out, size_t out_size,
                           cmdb_error_t *err) {
  const char *start;
  const char *end;
  size_t len;

  if (out == NULL || out_size == 0) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid %s buffer", label);
    return -1;
  }
  out[0] = '\0';
  if (value == NULL) {
    if (required) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION, "%s is required", label);
      return -1;
    }
    return 0;
  }
  start = value;
  while (*start == ' ' || *start == '\t') {
    start++;
  }
  end = start + strlen(start);
  while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
    end--;
  }
  len = (size_t)(end - start);
  if (required && len == 0) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "%s is required", label);
    return -1;
  }
  if (len >= out_size) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "%s is too long (maximum %zu bytes)", label, out_size - 1);
    return -1;
  }
  if (len > max_len) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "%s is too long (maximum %zu bytes)", label, max_len);
    return -1;
  }
  if (!cmdb_utf8_valid(start, len)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "%s is not valid UTF-8", label);
    return -1;
  }
  if (cmdb_has_control_chars(start)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "%s contains control characters", label);
    return -1;
  }
  (void)cmdb_str_copy_n(out, out_size, start, len);
  return 0;
}

static int ipam_parse_address(const char *text, int *family,
                              unsigned char address[16],
                              char normalized[CMDB_IPAM_MAX_ADDRESS],
                              cmdb_error_t *err) {
  char work[CMDB_IPAM_MAX_ADDRESS];
  int detected;
  const char *formatted;

  if (ipam_text_valid(text, CMDB_IPAM_MAX_ADDRESS - 1, 1, "IP address", work,
                      sizeof(work), err) != 0) {
    return -1;
  }
  if (strchr(work, '/') != NULL) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Use an address without a prefix in an IP range entry");
    return -1;
  }
  detected = strchr(work, ':') != NULL ? AF_INET6 : AF_INET;
  memset(address, 0, 16);
  if (ipam_inet_pton(detected, work, address) != 1) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid IP address");
    return -1;
  }
  formatted = ipam_inet_ntop(detected, address, normalized,
                             CMDB_IPAM_MAX_ADDRESS);
  if (formatted == NULL) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid IP address");
    return -1;
  }
  cmdb_ascii_lower(normalized);
  if (family != NULL) {
    *family = detected;
  }
  return 0;
}

static int ipam_parse_cidr(const char *text, int *family,
                           unsigned char network[16], int *prefix_out,
                           char normalized[CMDB_IPAM_MAX_CIDR],
                           cmdb_error_t *err) {
  char work[CMDB_IPAM_MAX_CIDR];
  char address_text[CMDB_IPAM_MAX_ADDRESS];
  char *slash;
  size_t address_len;
  size_t prefix_len;
  size_t i;
  int detected;
  int prefix;
  int bits;
  int bytes;
  unsigned char address[16];
  const char *formatted;

  if (ipam_text_valid(text, CMDB_IPAM_MAX_CIDR - 1, 1, "Subnet CIDR", work,
                      sizeof(work), err) != 0) {
    return -1;
  }
  slash = strchr(work, '/');
  if (slash != NULL && strchr(slash + 1, '/') != NULL) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "A subnet may contain at most one /prefix");
    return -1;
  }
  if (slash != NULL) {
    *slash = '\0';
    address_len = (size_t)(slash - work);
    prefix_len = strlen(slash + 1);
    if (prefix_len == 0 || prefix_len > 3) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CIDR prefix");
      return -1;
    }
    prefix = 0;
    for (i = 0; i < prefix_len; i++) {
      if (slash[1 + i] < '0' || slash[1 + i] > '9') {
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "CIDR prefix must be numeric");
        return -1;
      }
      prefix = prefix * 10 + (slash[1 + i] - '0');
    }
    if (prefix_len > 1 && slash[1] == '0') {
      cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid CIDR prefix");
      return -1;
    }
  } else {
    address_len = strlen(work);
    prefix = -1;
  }
  if (address_len == 0 || address_len >= sizeof(address_text)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid subnet CIDR");
    return -1;
  }
  (void)cmdb_str_copy_n(address_text, sizeof(address_text), work, address_len);
  detected = strchr(address_text, ':') != NULL ? AF_INET6 : AF_INET;
  bits = ipam_family_bits(detected);
  bytes = ipam_family_bytes(detected);
  if (prefix < 0) {
    prefix = bits;
  }
  if (prefix > bits) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "CIDR prefix must be between 0 and %d", bits);
    return -1;
  }
  memset(address, 0, sizeof(address));
  if (ipam_inet_pton(detected, address_text, address) != 1) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid subnet address");
    return -1;
  }
  for (i = 0; i < (size_t)bytes; i++) {
    size_t first_bit = i * 8;
    if ((int)first_bit >= prefix) {
      network[i] = 0;
    } else if ((int)(first_bit + 8) <= prefix) {
      network[i] = address[i];
    } else {
      int host_bits = prefix - (int)first_bit;
      network[i] = (unsigned char)(address[i] & (0xffu << (8 - host_bits)));
    }
  }
  formatted = ipam_inet_ntop(detected, network, normalized,
                             CMDB_IPAM_MAX_CIDR);
  if (formatted == NULL) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid subnet CIDR");
    return -1;
  }
  cmdb_ascii_lower(normalized);
  {
    size_t len = strlen(normalized);
    (void)snprintf(normalized + len, CMDB_IPAM_MAX_CIDR - len, "/%d", prefix);
  }
  if (family != NULL) {
    *family = detected;
  }
  if (prefix_out != NULL) {
    *prefix_out = prefix;
  }
  return 0;
}

static int ipam_in_network(int family, const unsigned char network[16],
                           int prefix, const unsigned char address[16]) {
  int bytes = ipam_family_bytes(family);
  int i;

  for (i = 0; i < bytes; i++) {
    int first_bit = i * 8;
    unsigned char mask;
    if (prefix >= first_bit + 8) {
      mask = 0xffu;
    } else if (prefix <= first_bit) {
      mask = 0x00u;
    } else {
      mask = (unsigned char)(0xffu << (8 - (prefix - first_bit)));
    }
    if ((address[i] & mask) != (network[i] & mask)) {
      return 0;
    }
  }
  return 1;
}

static int ipam_compare_address(int family, const unsigned char left[16],
                                const unsigned char right[16]) {
  return memcmp(left, right, (size_t)ipam_family_bytes(family));
}

static int ipam_subnet_cidr(cmdb_db_t *db, const char *subnet_id,
                            char cidr[CMDB_IPAM_MAX_CIDR],
                            cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || subnet_id == NULL ||
      !cmdb_uuid_valid(subnet_id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid subnet ID");
    return -1;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "SELECT cidr FROM ip_subnets WHERE id = ?;", -1,
                         &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read subnet");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, subnet_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    (void)cmdb_str_copy(cidr, CMDB_IPAM_MAX_CIDR,
                        (const char *)sqlite3_column_text(stmt, 0));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "Subnet not found");
    return -1;
  }
  return 0;
}

static int ipam_validate_ci(cmdb_db_t *db, const char *ci_id,
                            const char *label, cmdb_error_t *err) {
  int exists = 0;

  if (ci_id == NULL || ci_id[0] == '\0') {
    return 0;
  }
  if (!cmdb_uuid_valid(ci_id)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid %s ID", label);
    return -1;
  }
  if (cmdb_ci_exists(db, ci_id, &exists, err) != 0) {
    return -1;
  }
  if (!exists) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "%s not found", label);
    return -1;
  }
  return 0;
}

static int ipam_address_audit(cmdb_db_t *db, const char *action,
                              const char *id,
                              const cmdb_ip_address_input_t *input,
                              cmdb_error_t *err) {
  cJSON *detail = cJSON_CreateObject();
  char *json;
  int rc;

  if (detail == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create IP audit detail");
    return -1;
  }
  if (input != NULL) {
    cJSON_AddStringToObject(detail, "address", input->address != NULL
                                                 ? input->address
                                                 : "");
    cJSON_AddStringToObject(detail, "range_end", input->range_end != NULL
                                                  ? input->range_end
                                                  : "");
    cJSON_AddStringToObject(detail, "assignment",
                            input->assignment != NULL ? input->assignment : "");
    cJSON_AddStringToObject(detail, "ci_id",
                            input->ci_id != NULL ? input->ci_id : "");
    {
      cJSON *ports = cJSON_CreateArray();
      size_t i;
      if (ports != NULL) {
        for (i = 0; i < input->port_count; i++) {
          cJSON *number = cJSON_CreateNumber(input->ports[i]);
          if (number != NULL) {
            cJSON_AddItemToArray(ports, number);
          }
        }
        cJSON_AddItemToObject(detail, "ports", ports);
      }
    }
  }
  json = cJSON_PrintUnformatted(detail);
  cJSON_Delete(detail);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create IP audit detail");
    return -1;
  }
  rc = cmdb_audit_add(db, cmdb_audit_actor(), action, "ip_address", id, json,
                      err);
  free(json);
  return rc;
}

static int ipam_subnet_audit(cmdb_db_t *db, const char *action,
                             const char *id,
                             const cmdb_ip_subnet_input_t *input,
                             cmdb_error_t *err) {
  cJSON *detail = cJSON_CreateObject();
  char *json;
  int rc;

  if (detail == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create subnet audit detail");
    return -1;
  }
  if (input != NULL) {
    cJSON_AddStringToObject(detail, "name",
                            input->name != NULL ? input->name : "");
    cJSON_AddStringToObject(detail, "cidr",
                            input->cidr != NULL ? input->cidr : "");
  }
  json = cJSON_PrintUnformatted(detail);
  cJSON_Delete(detail);
  if (json == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot create subnet audit detail");
    return -1;
  }
  rc = cmdb_audit_add(db, cmdb_audit_actor(), action, "ip_subnet", id, json,
                      err);
  free(json);
  return rc;
}

static int ipam_subnet_duplicate(cmdb_db_t *db, const char *cidr,
                                 const char *exclude_id,
                                 cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT 1 FROM ip_subnets WHERE cidr = ? COLLATE NOCASE "
        "AND id <> ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot check subnet uniqueness");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, cidr, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, exclude_id != NULL ? exclude_id : "",
                    -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_CONFLICT,
                   "A subnet with that CIDR already exists");
    sqlite3_finalize(stmt);
    return 1;
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot check subnet uniqueness");
    return -1;
  }
  return 0;
}

static int ipam_address_duplicate(cmdb_db_t *db, const char *subnet_id,
                                  const char *address, const char *exclude_id,
                                  cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT 1 FROM ip_addresses WHERE subnet_id = ? "
        "AND address = ? COLLATE NOCASE AND id <> ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot check address uniqueness");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, subnet_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, address, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, exclude_id != NULL ? exclude_id : "",
                    -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_CONFLICT,
                   "That IP address is already in this subnet plan");
    sqlite3_finalize(stmt);
    return 1;
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot check address uniqueness");
    return -1;
  }
  return 0;
}

static int ipam_validate_subnet_input(cmdb_db_t *db,
                                      const cmdb_ip_subnet_input_t *input,
                                      char name[CMDB_IPAM_MAX_NAME],
                                      char cidr[CMDB_IPAM_MAX_CIDR],
                                      char gateway[CMDB_IPAM_MAX_ADDRESS],
                                      char vlan[CMDB_IPAM_MAX_VLAN],
                                      char description[CMDB_IPAM_MAX_DESCRIPTION],
                                      char network_ci_id[37],
                                      int *family, unsigned char network[16],
                                      int *prefix, cmdb_error_t *err) {
  int gateway_family;
  unsigned char gateway_address[16];
  char gateway_normalized[CMDB_IPAM_MAX_ADDRESS];

  if (input == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid subnet input");
    return -1;
  }
  if (ipam_text_valid(input->name, CMDB_IPAM_MAX_NAME - 1, 1, "Subnet name",
                      name, CMDB_IPAM_MAX_NAME, err) != 0 ||
      ipam_parse_cidr(input->cidr, family, network, prefix, cidr, err) != 0 ||
      ipam_text_valid(input->gateway, CMDB_IPAM_MAX_ADDRESS - 1, 0,
                      "Gateway", gateway, CMDB_IPAM_MAX_ADDRESS, err) != 0 ||
      ipam_text_valid(input->vlan, CMDB_IPAM_MAX_VLAN - 1, 0, "VLAN", vlan,
                      CMDB_IPAM_MAX_VLAN, err) != 0 ||
      ipam_text_valid(input->description, CMDB_IPAM_MAX_DESCRIPTION - 1, 0,
                      "Description", description, CMDB_IPAM_MAX_DESCRIPTION,
                      err) != 0 ||
      ipam_text_valid(input->network_ci_id, 36, 0, "Network CI",
                      network_ci_id, 37, err) != 0) {
    return -1;
  }
  if (ipam_validate_ci(db, network_ci_id, "Network CI", err) != 0) {
    return -1;
  }
  if (gateway[0] != '\0') {
    if (ipam_parse_address(gateway, &gateway_family, gateway_address,
                           gateway_normalized, err) != 0) {
      return -1;
    }
    if (gateway_family != *family) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "Gateway address family does not match the subnet");
      return -1;
    }
    if (!ipam_in_network(*family, network, *prefix, gateway_address)) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "Gateway must be inside the subnet");
      return -1;
    }
    (void)cmdb_str_copy(gateway, CMDB_IPAM_MAX_ADDRESS, gateway_normalized);
  }
  return 0;
}

static int ipam_validate_address_input(
  cmdb_db_t *db, const cmdb_ip_address_input_t *input,
  char address[CMDB_IPAM_MAX_ADDRESS], char range_end[CMDB_IPAM_MAX_ADDRESS],
  char assignment[16], char ci_id[37], char hostname[CMDB_IPAM_MAX_HOSTNAME],
  char description[CMDB_IPAM_MAX_DESCRIPTION], int *family,
  unsigned char start[16], unsigned char end[16], int *has_range,
  char subnet_id_out[37], cmdb_error_t *err) {
  char cidr[CMDB_IPAM_MAX_CIDR];
  char subnet_cidr[CMDB_IPAM_MAX_CIDR];
  char subnet_id[37];
  char normalized[CMDB_IPAM_MAX_ADDRESS];
  int subnet_family;
  int prefix;
  unsigned char network[16];
  unsigned char parsed_end[16];

  if (input == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid IP address input");
    return -1;
  }
  if (input->port_count > CMDB_IPAM_MAX_PORTS ||
      (input->port_count > 0 && input->ports == NULL)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "At most %u ports are allowed per IP address",
                   (unsigned)CMDB_IPAM_MAX_PORTS);
    return -1;
  }
  {
    size_t i;
    size_t j;
    for (i = 0; i < input->port_count; i++) {
      if (input->ports[i] < 1 || input->ports[i] > 65535) {
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "Ports must be between 1 and 65535");
        return -1;
      }
      for (j = 0; j < i; j++) {
        if (input->ports[j] == input->ports[i]) {
          cmdb_error_set(err, CMDB_ERR_VALIDATION,
                         "Each port may be listed only once");
          return -1;
        }
      }
    }
  }
  if (ipam_text_valid(input->subnet_id, 36, 1, "Subnet", subnet_id,
                      sizeof(subnet_id), err) != 0) {
    return -1;
  }
  if (ipam_subnet_cidr(db, subnet_id, subnet_cidr, err) != 0) {
    return -1;
  }
  if (ipam_parse_cidr(subnet_cidr, &subnet_family, network, &prefix, cidr,
                      err) != 0) {
    return -1;
  }
  if (ipam_parse_address(input->address, family, start, address, err) != 0) {
    return -1;
  }
  if (*family != subnet_family) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "IP address family does not match the subnet");
    return -1;
  }
  if (!ipam_in_network(*family, network, prefix, start)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "IP address must be inside the subnet");
    return -1;
  }
  *has_range = 0;
  range_end[0] = '\0';
  memset(end, 0, 16);
  if (input->range_end != NULL) {
    char end_work[CMDB_IPAM_MAX_ADDRESS];
    if (ipam_text_valid(input->range_end, CMDB_IPAM_MAX_ADDRESS - 1, 0,
                        "Range end", end_work, sizeof(end_work), err) != 0) {
      return -1;
    }
    if (end_work[0] != '\0') {
      int end_family;
      if (ipam_parse_address(end_work, &end_family, parsed_end, normalized,
                             err) != 0) {
        return -1;
      }
      if (end_family != *family) {
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "Range end family does not match the start address");
        return -1;
      }
      if (ipam_compare_address(*family, parsed_end, start) < 0) {
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "Range end must not be lower than the start address");
        return -1;
      }
      if (!ipam_in_network(*family, network, prefix, parsed_end)) {
        cmdb_error_set(err, CMDB_ERR_VALIDATION,
                       "Range end must be inside the subnet");
        return -1;
      }
      if (ipam_compare_address(*family, parsed_end, start) != 0) {
        (void)cmdb_str_copy(range_end, CMDB_IPAM_MAX_ADDRESS, normalized);
        memcpy(end, parsed_end, 16);
        *has_range = 1;
      }
    }
  }
  if (ipam_text_valid(input->assignment, 15, 1, "Assignment", assignment,
                      16, err) != 0) {
    return -1;
  }
  if (strcmp(assignment, CMDB_IPAM_ASSIGNMENT_DHCP) != 0 &&
      strcmp(assignment, CMDB_IPAM_ASSIGNMENT_RESERVATION) != 0 &&
      strcmp(assignment, CMDB_IPAM_ASSIGNMENT_STATIC) != 0) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "Assignment must be dhcp, reservation, or static");
    return -1;
  }
  if (ipam_text_valid(input->ci_id, 36, 0, "Linked CI", ci_id, 37, err) != 0 ||
      ipam_text_valid(input->hostname, CMDB_IPAM_MAX_HOSTNAME - 1, 0,
                      "Hostname", hostname, CMDB_IPAM_MAX_HOSTNAME, err) != 0 ||
      ipam_text_valid(input->description, CMDB_IPAM_MAX_DESCRIPTION - 1, 0,
                      "Description", description, CMDB_IPAM_MAX_DESCRIPTION,
                      err) != 0) {
    return -1;
  }
  if (ipam_validate_ci(db, ci_id, "Linked CI", err) != 0) {
    return -1;
  }
  (void)cmdb_str_copy(subnet_id_out, 37, subnet_id);
  return 0;
}

int cmdb_ipam_subnet_create(cmdb_db_t *db,
                            const cmdb_ip_subnet_input_t *input,
                            char out_id[37], cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char name[CMDB_IPAM_MAX_NAME];
  char cidr[CMDB_IPAM_MAX_CIDR];
  char gateway[CMDB_IPAM_MAX_ADDRESS];
  char vlan[CMDB_IPAM_MAX_VLAN];
  char description[CMDB_IPAM_MAX_DESCRIPTION];
  char network_ci_id[37];
  unsigned char network[16];
  int family;
  int prefix;
  char id[37];
  char now[21];
  int duplicate;
  int rc;

  if (db == NULL || out_id == NULL ||
      ipam_validate_subnet_input(db, input, name, cidr, gateway, vlan,
                                 description, network_ci_id, &family, network,
                                 &prefix, err) != 0) {
    return -1;
  }
  out_id[0] = '\0';
  duplicate = ipam_subnet_duplicate(db, cidr, NULL, err);
  if (duplicate != 0) {
    return -1;
  }
  if (cmdb_random_uuid(id) != 0) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate subnet ID");
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO ip_subnets(id, name, cidr, gateway, vlan, description, "
        "network_ci_id, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare subnet insert");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, name, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, cidr, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, gateway, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, vlan, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, network_ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    if (rc == SQLITE_CONSTRAINT_UNIQUE || rc == SQLITE_CONSTRAINT) {
      cmdb_error_set(err, CMDB_ERR_CONFLICT,
                     "A subnet with that CIDR already exists");
    } else {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot create subnet");
    }
    goto fail;
  }
  {
    cmdb_ip_subnet_input_t audit_input;
    audit_input.name = name;
    audit_input.cidr = cidr;
    audit_input.gateway = gateway;
    audit_input.vlan = vlan;
    audit_input.description = description;
    audit_input.network_ci_id = network_ci_id;
    if (ipam_subnet_audit(db, "create", id, &audit_input, err) != 0) {
      goto fail;
    }
  }
  if (cmdb_db_savepoint_release(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  (void)cmdb_str_copy(out_id, 37, id);
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, IPAM_WRITE_SAVEPOINT, NULL);
  return -1;
}

static int ipam_validate_existing_addresses(cmdb_db_t *db,
                                            const char *subnet_id,
                                            int family, int prefix,
                                            const unsigned char network[16],
                                            cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT address, range_end FROM ip_addresses WHERE subnet_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot validate existing subnet addresses");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, subnet_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    const char *address = (const char *)sqlite3_column_text(stmt, 0);
    const char *range_end = (const char *)sqlite3_column_text(stmt, 1);
    unsigned char parsed[16];
    char normalized[CMDB_IPAM_MAX_ADDRESS];
    int parsed_family;

    if (ipam_parse_address(address, &parsed_family, parsed, normalized,
                           err) != 0) {
      sqlite3_finalize(stmt);
      return -1;
    }
    if (parsed_family != family ||
        !ipam_in_network(family, network, prefix, parsed)) {
      cmdb_error_set(err, CMDB_ERR_CONFLICT,
                     "The new subnet would exclude an existing address");
      cmdb_error_set_detail(err, "%s", address != NULL ? address : "");
      sqlite3_finalize(stmt);
      return -1;
    }
    if (range_end != NULL && range_end[0] != '\0') {
      if (ipam_parse_address(range_end, &parsed_family, parsed, normalized,
                             err) != 0) {
        sqlite3_finalize(stmt);
        return -1;
      }
      if (parsed_family != family ||
          !ipam_in_network(family, network, prefix, parsed)) {
        cmdb_error_set(err, CMDB_ERR_CONFLICT,
                       "The new subnet would exclude an existing IP range");
        cmdb_error_set_detail(err, "%s - %s",
                              address != NULL ? address : "",
                              range_end != NULL ? range_end : "");
        sqlite3_finalize(stmt);
        return -1;
      }
    }
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE,
                   "Cannot validate existing subnet addresses");
    return -1;
  }
  return 0;
}

int cmdb_ipam_subnet_update(cmdb_db_t *db, const char *id,
                            const cmdb_ip_subnet_input_t *input,
                            cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char name[CMDB_IPAM_MAX_NAME];
  char cidr[CMDB_IPAM_MAX_CIDR];
  char gateway[CMDB_IPAM_MAX_ADDRESS];
  char vlan[CMDB_IPAM_MAX_VLAN];
  char description[CMDB_IPAM_MAX_DESCRIPTION];
  char network_ci_id[37];
  unsigned char network[16];
  int family;
  int prefix;
  int duplicate;
  char now[21];
  int rc;

  if (db == NULL || id == NULL || !cmdb_uuid_valid(id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid subnet ID");
    return -1;
  }
  if (ipam_validate_subnet_input(db, input, name, cidr, gateway, vlan,
                                 description, network_ci_id, &family, network,
                                 &prefix, err) != 0) {
    return -1;
  }
  duplicate = ipam_subnet_duplicate(db, cidr, id, err);
  if (duplicate != 0) {
    return -1;
  }
  if (ipam_validate_existing_addresses(db, id, family, prefix, network,
                                       err) != 0) {
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE ip_subnets SET name = ?, cidr = ?, gateway = ?, vlan = ?, "
        "description = ?, network_ci_id = ?, updated_at = ? WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare subnet update");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, cidr, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, gateway, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, vlan, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, network_ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 7, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    if (rc == SQLITE_CONSTRAINT_UNIQUE || rc == SQLITE_CONSTRAINT) {
      cmdb_error_set(err, CMDB_ERR_CONFLICT,
                     "A subnet with that CIDR already exists");
    } else {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot update subnet");
    }
    goto fail;
  }
  if (cmdb_db_changes(db) == 0) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "Subnet not found");
    goto fail;
  }
  {
    cmdb_ip_subnet_input_t audit_input;
    audit_input.name = name;
    audit_input.cidr = cidr;
    audit_input.gateway = gateway;
    audit_input.vlan = vlan;
    audit_input.description = description;
    audit_input.network_ci_id = network_ci_id;
    if (ipam_subnet_audit(db, "update", id, &audit_input, err) != 0) {
      goto fail;
    }
  }
  if (cmdb_db_savepoint_release(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, IPAM_WRITE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_ipam_subnet_delete(cmdb_db_t *db, const char *id,
                            cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || id == NULL || !cmdb_uuid_valid(id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid subnet ID");
    return -1;
  }
  if (cmdb_db_savepoint_begin(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "DELETE FROM ip_subnets WHERE id = ?;", -1, &stmt,
                         NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot delete subnet");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot delete subnet");
    goto fail;
  }
  if (cmdb_db_changes(db) == 0) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "Subnet not found");
    goto fail;
  }
  if (ipam_subnet_audit(db, "delete", id, NULL, err) != 0) {
    goto fail;
  }
  if (cmdb_db_savepoint_release(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, IPAM_WRITE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_ipam_subnets_list(cmdb_db_t *db, cmdb_ip_subnet_t **out,
                           size_t *count, cmdb_error_t *err) {
  sqlite3_stmt *counter = NULL;
  sqlite3_stmt *stmt = NULL;
  cmdb_ip_subnet_t *items;
  size_t total = 0;
  size_t index = 0;
  int rc;

  if (db == NULL || out == NULL || count == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid subnet list arguments");
    return -1;
  }
  *out = NULL;
  *count = 0;
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "SELECT count(*) FROM ip_subnets;", -1, &counter,
                         NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot count subnets");
    return -1;
  }
  if (sqlite3_step(counter) == SQLITE_ROW) {
    total = (size_t)sqlite3_column_int64(counter, 0);
  }
  sqlite3_finalize(counter);
  if (total == 0) {
    return 0;
  }
  items = cmdb_calloc(total, sizeof(*items));
  if (items == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot allocate subnet list");
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT s.id, s.name, s.cidr, s.gateway, s.vlan, s.description, "
        "       s.network_ci_id, COALESCE(nc.name, ''), "
        "       s.created_at, s.updated_at, "
        "       COUNT(a.id), "
        "       COALESCE(SUM(CASE WHEN a.assignment = 'dhcp' THEN 1 ELSE 0 END), 0), "
        "       COALESCE(SUM(CASE WHEN a.assignment = 'reservation' THEN 1 ELSE 0 END), 0), "
        "       COALESCE(SUM(CASE WHEN a.assignment = 'static' THEN 1 ELSE 0 END), 0), "
        "       COALESCE(SUM(CASE WHEN a.ci_id <> '' THEN 1 ELSE 0 END), 0) "
        "FROM ip_subnets s "
        "LEFT JOIN ip_addresses a ON a.subnet_id = s.id "
        "LEFT JOIN cis nc ON nc.id = s.network_ci_id "
        "GROUP BY s.id "
        "ORDER BY s.cidr COLLATE NOCASE, s.name COLLATE NOCASE;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare subnet list");
    free(items);
    return -1;
  }
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && index < total) {
    cmdb_ip_subnet_t *item = &items[index++];
    (void)cmdb_str_copy(item->id, sizeof(item->id),
                        (const char *)sqlite3_column_text(stmt, 0));
    (void)cmdb_str_copy(item->name, sizeof(item->name),
                        (const char *)sqlite3_column_text(stmt, 1));
    (void)cmdb_str_copy(item->cidr, sizeof(item->cidr),
                        (const char *)sqlite3_column_text(stmt, 2));
    (void)cmdb_str_copy(item->gateway, sizeof(item->gateway),
                        (const char *)sqlite3_column_text(stmt, 3));
    (void)cmdb_str_copy(item->vlan, sizeof(item->vlan),
                        (const char *)sqlite3_column_text(stmt, 4));
    (void)cmdb_str_copy(item->description, sizeof(item->description),
                        (const char *)sqlite3_column_text(stmt, 5));
    (void)cmdb_str_copy(item->network_ci_id, sizeof(item->network_ci_id),
                        (const char *)sqlite3_column_text(stmt, 6));
    (void)cmdb_str_copy(item->network_ci_name, sizeof(item->network_ci_name),
                        (const char *)sqlite3_column_text(stmt, 7));
    (void)cmdb_str_copy(item->created_at, sizeof(item->created_at),
                        (const char *)sqlite3_column_text(stmt, 8));
    (void)cmdb_str_copy(item->updated_at, sizeof(item->updated_at),
                        (const char *)sqlite3_column_text(stmt, 9));
    item->address_count = (size_t)sqlite3_column_int64(stmt, 10);
    item->dhcp_count = (size_t)sqlite3_column_int64(stmt, 11);
    item->reservation_count = (size_t)sqlite3_column_int64(stmt, 12);
    item->static_count = (size_t)sqlite3_column_int64(stmt, 13);
    item->assigned_count = (size_t)sqlite3_column_int64(stmt, 14);
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read subnets");
    free(items);
    return -1;
  }
  *out = items;
  *count = index;
  return 0;
}

void cmdb_ipam_subnets_free(cmdb_ip_subnet_t *subnets) {
  free(subnets);
}

static int ipam_sort_key_compare(const void *left, const void *right) {
  const ipam_sort_key_t *a = (const ipam_sort_key_t *)left;
  const ipam_sort_key_t *b = (const ipam_sort_key_t *)right;
  int cmp;

  if (a->family != b->family) {
    return a->family == AF_INET ? -1 : 1;
  }
  cmp = ipam_compare_address(a->family, a->start, b->start);
  if (cmp != 0) {
    return cmp;
  }
  return ipam_compare_address(a->family, a->end, b->end);
}

static int ipam_addresses_query(cmdb_db_t *db, const char *filter_column,
                                const char *filter_id,
                                cmdb_ip_address_t **out, size_t *count,
                                cmdb_error_t *err) {
  sqlite3_stmt *counter = NULL;
  sqlite3_stmt *stmt = NULL;
  sqlite3_stmt *ports_stmt = NULL;
  cmdb_ip_address_t *items;
  ipam_sort_key_t *keys;
  char sql[1024];
  size_t total = 0;
  size_t index = 0;
  size_t i;
  int rc;

  *out = NULL;
  *count = 0;
  (void)snprintf(sql, sizeof(sql),
                 "SELECT count(*) FROM ip_addresses WHERE %s = ?;",
                 filter_column);
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql, -1, &counter, NULL) !=
      SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot count IP addresses");
    return -1;
  }
  sqlite3_bind_text(counter, 1, filter_id, -1, SQLITE_TRANSIENT);
  if (sqlite3_step(counter) == SQLITE_ROW) {
    total = (size_t)sqlite3_column_int64(counter, 0);
  }
  sqlite3_finalize(counter);
  if (total == 0) {
    return 0;
  }
  items = cmdb_calloc(total, sizeof(*items));
  keys = cmdb_calloc(total, sizeof(*keys));
  if (items == NULL || keys == NULL) {
    free(items);
    free(keys);
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot allocate IP address list");
    return -1;
  }
  (void)snprintf(
    sql, sizeof(sql),
    "SELECT a.id, a.subnet_id, s.name, s.cidr, a.address, a.range_end, "
    "       a.assignment, a.ci_id, COALESCE(c.name, ''), "
    "       COALESCE(t.name, ''), a.hostname, a.description, "
    "       a.created_at, a.updated_at "
    "FROM ip_addresses a "
    "JOIN ip_subnets s ON s.id = a.subnet_id "
    "LEFT JOIN cis c ON c.id = a.ci_id "
    "LEFT JOIN ci_types t ON t.id = c.type_id "
    "WHERE a.%s = ?;",
    filter_column);
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db), sql, -1, &stmt, NULL) !=
          SQLITE_OK ||
      sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT port FROM ip_address_ports WHERE ip_address_id = ? "
        "ORDER BY port;",
        -1, &ports_stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare IP address list");
    sqlite3_finalize(stmt);
    sqlite3_finalize(ports_stmt);
    free(items);
    free(keys);
    return -1;
  }
  sqlite3_bind_text(stmt, 1, filter_id, -1, SQLITE_TRANSIENT);
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && index < total) {
    cmdb_ip_address_t *item = &items[index];
    int family;
    unsigned char parsed[16];
    char normalized[CMDB_IPAM_MAX_ADDRESS];

    (void)cmdb_str_copy(item->id, sizeof(item->id),
                        (const char *)sqlite3_column_text(stmt, 0));
    (void)cmdb_str_copy(item->subnet_id, sizeof(item->subnet_id),
                        (const char *)sqlite3_column_text(stmt, 1));
    (void)cmdb_str_copy(item->subnet_name, sizeof(item->subnet_name),
                        (const char *)sqlite3_column_text(stmt, 2));
    (void)cmdb_str_copy(item->subnet_cidr, sizeof(item->subnet_cidr),
                        (const char *)sqlite3_column_text(stmt, 3));
    (void)cmdb_str_copy(item->address, sizeof(item->address),
                        (const char *)sqlite3_column_text(stmt, 4));
    (void)cmdb_str_copy(item->range_end, sizeof(item->range_end),
                        (const char *)sqlite3_column_text(stmt, 5));
    (void)cmdb_str_copy(item->assignment, sizeof(item->assignment),
                        (const char *)sqlite3_column_text(stmt, 6));
    (void)cmdb_str_copy(item->ci_id, sizeof(item->ci_id),
                        (const char *)sqlite3_column_text(stmt, 7));
    (void)cmdb_str_copy(item->ci_name, sizeof(item->ci_name),
                        (const char *)sqlite3_column_text(stmt, 8));
    (void)cmdb_str_copy(item->ci_type_name, sizeof(item->ci_type_name),
                        (const char *)sqlite3_column_text(stmt, 9));
    (void)cmdb_str_copy(item->hostname, sizeof(item->hostname),
                        (const char *)sqlite3_column_text(stmt, 10));
    (void)cmdb_str_copy(item->description, sizeof(item->description),
                        (const char *)sqlite3_column_text(stmt, 11));
    (void)cmdb_str_copy(item->created_at, sizeof(item->created_at),
                        (const char *)sqlite3_column_text(stmt, 12));
    (void)cmdb_str_copy(item->updated_at, sizeof(item->updated_at),
                        (const char *)sqlite3_column_text(stmt, 13));
    sqlite3_reset(ports_stmt);
    sqlite3_clear_bindings(ports_stmt);
    sqlite3_bind_text(ports_stmt, 1, item->id, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(ports_stmt) == SQLITE_ROW &&
           item->port_count < CMDB_IPAM_MAX_PORTS) {
      item->ports[item->port_count++] = sqlite3_column_int(ports_stmt, 0);
    }
    if (ipam_parse_address(item->address, &family, parsed, normalized,
                           err) != 0) {
      sqlite3_finalize(stmt);
      sqlite3_finalize(ports_stmt);
      free(items);
      free(keys);
      return -1;
    }
    keys[index].family = family;
    memcpy(keys[index].start, parsed, 16);
    memset(keys[index].end, 0, 16);
    if (item->range_end[0] != '\0' &&
        ipam_parse_address(item->range_end, &family, parsed, normalized,
                           err) == 0) {
      memcpy(keys[index].end, parsed, 16);
    }
    keys[index].index = index;
    index++;
  }
  sqlite3_finalize(stmt);
  sqlite3_finalize(ports_stmt);
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read IP addresses");
    free(items);
    free(keys);
    return -1;
  }
  qsort(keys, index, sizeof(*keys), ipam_sort_key_compare);
  {
    cmdb_ip_address_t *sorted = cmdb_calloc(index > 0 ? index : 1,
                                            sizeof(*sorted));
    if (sorted == NULL) {
      free(items);
      free(keys);
      cmdb_error_set(err, CMDB_ERR_INTERNAL,
                     "Cannot allocate sorted IP address list");
      return -1;
    }
    for (i = 0; i < index; i++) {
      sorted[i] = items[keys[i].index];
    }
    free(items);
    free(keys);
    *out = sorted;
    *count = index;
  }
  return 0;
}

int cmdb_ipam_addresses_list(cmdb_db_t *db, const char *subnet_id,
                             cmdb_ip_address_t **out, size_t *count,
                             cmdb_error_t *err) {
  if (db == NULL || out == NULL || count == NULL || subnet_id == NULL ||
      !cmdb_uuid_valid(subnet_id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid address list arguments");
    return -1;
  }
  return ipam_addresses_query(db, "subnet_id", subnet_id, out, count, err);
}

int cmdb_ipam_addresses_for_ci(cmdb_db_t *db, const char *ci_id,
                               cmdb_ip_address_t **out, size_t *count,
                               cmdb_error_t *err) {
  if (db == NULL || out == NULL || count == NULL || ci_id == NULL ||
      !cmdb_uuid_valid(ci_id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid CI address list arguments");
    return -1;
  }
  return ipam_addresses_query(db, "ci_id", ci_id, out, count, err);
}

void cmdb_ipam_addresses_free(cmdb_ip_address_t *addresses) {
  free(addresses);
}

static int ipam_ports_replace(cmdb_db_t *db, const char *address_id,
                              const int *ports, size_t port_count,
                              const char *now, cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  size_t i;

  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "DELETE FROM ip_address_ports WHERE ip_address_id = ?;", -1, &stmt,
        NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot clear IP ports");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, address_id, -1, SQLITE_TRANSIENT);
  if (sqlite3_step(stmt) != SQLITE_DONE) {
    sqlite3_finalize(stmt);
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot clear IP ports");
    return -1;
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (port_count == 0) {
    return 0;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO ip_address_ports(id, ip_address_id, port, created_at) "
        "VALUES(?, ?, ?, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare IP port insert");
    return -1;
  }
  for (i = 0; i < port_count; i++) {
    char port_id[37];
    if (cmdb_random_uuid(port_id) != 0) {
      sqlite3_finalize(stmt);
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate port ID");
      return -1;
    }
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
    sqlite3_bind_text(stmt, 1, port_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, address_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, ports[i]);
    sqlite3_bind_text(stmt, 4, now, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) != SQLITE_DONE) {
      sqlite3_finalize(stmt);
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot save IP port");
      return -1;
    }
  }
  sqlite3_finalize(stmt);
  return 0;
}

static int ipam_subnet_network_ci(cmdb_db_t *db, const char *subnet_id,
                                  char out[37], cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  out[0] = '\0';
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "SELECT network_ci_id FROM ip_subnets WHERE id = ?;",
                         -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot read subnet network CI");
    return -1;
  }
  sqlite3_bind_text(stmt, 1, subnet_id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  if (rc == SQLITE_ROW) {
    (void)cmdb_str_copy(out, 37,
                        (const char *)sqlite3_column_text(stmt, 0));
  }
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "Subnet not found");
    return -1;
  }
  return 0;
}

/*
 * Convenience link: when an IP is assigned to a CI and the subnet names a
 * network CI, ensure a connects_to relationship between the two CIs. Failure
 * is intentionally non-fatal; the IP assignment is the primary operation.
 */
static void ipam_auto_connect(cmdb_db_t *db, const char *subnet_id,
                              const char *ci_id, const char *address,
                              const char *range_end) {
  cmdb_error_t rel_err;
  cmdb_relationship_type_t type;
  char network_ci_id[37];
  char description[300];
  char rel_id[37];
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (ci_id == NULL || ci_id[0] == '\0') {
    return;
  }
  cmdb_error_clear(&rel_err);
  if (ipam_subnet_network_ci(db, subnet_id, network_ci_id, &rel_err) != 0) {
    return;
  }
  if (network_ci_id[0] == '\0' || strcmp(network_ci_id, ci_id) == 0) {
    return;
  }
  if (cmdb_relationship_type_find(db, "connects_to", &type, &rel_err) != 0) {
    return;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "SELECT 1 FROM relationships WHERE source_id = ? AND target_id = ? "
        "AND type_id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    return;
  }
  sqlite3_bind_text(stmt, 1, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, network_ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, type.id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc == SQLITE_ROW) {
    return;
  }
  if (range_end != NULL && range_end[0] != '\0') {
    (void)snprintf(description, sizeof(description), "IP range %s - %s",
                   address, range_end);
  } else {
    (void)snprintf(description, sizeof(description), "IP %s", address);
  }
  (void)cmdb_relationship_create(db, ci_id, network_ci_id, type.id,
                                 description, rel_id, &rel_err);
}

int cmdb_ipam_address_create(cmdb_db_t *db,
                             const cmdb_ip_address_input_t *input,
                             char out_id[37], cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char address[CMDB_IPAM_MAX_ADDRESS];
  char range_end[CMDB_IPAM_MAX_ADDRESS];
  char assignment[16];
  char ci_id[37];
  char hostname[CMDB_IPAM_MAX_HOSTNAME];
  char description[CMDB_IPAM_MAX_DESCRIPTION];
  unsigned char start[16];
  unsigned char end[16];
  int family;
  int has_range;
  char subnet_id[37];
  char id[37];
  char now[21];
  int duplicate;
  int rc;

  if (db == NULL || out_id == NULL ||
      ipam_validate_address_input(db, input, address, range_end, assignment,
                                  ci_id, hostname, description, &family, start,
                                  end, &has_range, subnet_id, err) != 0) {
    return -1;
  }
  (void)end;
  (void)has_range;
  out_id[0] = '\0';
  duplicate = ipam_address_duplicate(db, subnet_id, address, NULL, err);
  if (duplicate != 0) {
    return -1;
  }
  if (cmdb_random_uuid(id) != 0) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot generate IP address ID");
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "INSERT INTO ip_addresses(id, subnet_id, address, range_end, "
        "assignment, ci_id, port, hostname, description, created_at, "
        "updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare IP address insert");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, subnet_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, address, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, range_end, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, assignment, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 6, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(stmt, 7, 0);
  sqlite3_bind_text(stmt, 8, hostname, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 11, now, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    if (rc == SQLITE_CONSTRAINT_UNIQUE || rc == SQLITE_CONSTRAINT) {
      cmdb_error_set(err, CMDB_ERR_CONFLICT,
                     "That IP address is already in this subnet plan");
    } else {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot create IP address");
    }
    goto fail;
  }
  if (ipam_ports_replace(db, id, input->ports, input->port_count, now,
                         err) != 0) {
    goto fail;
  }
  ipam_auto_connect(db, subnet_id, ci_id, address, range_end);
  {
    cmdb_ip_address_input_t audit_input = *input;
    audit_input.address = address;
    audit_input.range_end = range_end;
    audit_input.assignment = assignment;
    audit_input.ci_id = ci_id;
    if (ipam_address_audit(db, "create", id, &audit_input, err) != 0) {
      goto fail;
    }
  }
  if (cmdb_db_savepoint_release(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  (void)cmdb_str_copy(out_id, 37, id);
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, IPAM_WRITE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_ipam_address_update(cmdb_db_t *db, const char *id,
                             const cmdb_ip_address_input_t *input,
                             cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  char address[CMDB_IPAM_MAX_ADDRESS];
  char range_end[CMDB_IPAM_MAX_ADDRESS];
  char assignment[16];
  char ci_id[37];
  char hostname[CMDB_IPAM_MAX_HOSTNAME];
  char description[CMDB_IPAM_MAX_DESCRIPTION];
  unsigned char start[16];
  unsigned char end[16];
  int family;
  int has_range;
  char subnet_id[37];
  char now[21];
  int duplicate;
  int rc;

  if (db == NULL || id == NULL || !cmdb_uuid_valid(id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid IP address ID");
    return -1;
  }
  if (ipam_validate_address_input(db, input, address, range_end, assignment,
                                  ci_id, hostname, description, &family, start,
                                  end, &has_range, subnet_id, err) != 0) {
    return -1;
  }
  (void)end;
  (void)has_range;
  duplicate = ipam_address_duplicate(db, subnet_id, address, id, err);
  if (duplicate != 0) {
    return -1;
  }
  cmdb_iso8601_now(now);
  if (cmdb_db_savepoint_begin(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(
        cmdb_db_sqlite(db),
        "UPDATE ip_addresses SET subnet_id = ?, address = ?, range_end = ?, "
        "assignment = ?, ci_id = ?, port = ?, hostname = ?, description = ?, "
        "updated_at = ? WHERE id = ?;",
        -1, &stmt, NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot prepare IP address update");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, subnet_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, address, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 3, range_end, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, assignment, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 5, ci_id, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(stmt, 6, 0);
  sqlite3_bind_text(stmt, 7, hostname, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 8, description, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 9, now, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 10, id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    if (rc == SQLITE_CONSTRAINT_UNIQUE || rc == SQLITE_CONSTRAINT) {
      cmdb_error_set(err, CMDB_ERR_CONFLICT,
                     "That IP address is already in this subnet plan");
    } else {
      cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot update IP address");
    }
    goto fail;
  }
  if (cmdb_db_changes(db) == 0) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "IP address not found");
    goto fail;
  }
  if (ipam_ports_replace(db, id, input->ports, input->port_count, now,
                         err) != 0) {
    goto fail;
  }
  ipam_auto_connect(db, subnet_id, ci_id, address, range_end);
  {
    cmdb_ip_address_input_t audit_input = *input;
    audit_input.address = address;
    audit_input.range_end = range_end;
    audit_input.assignment = assignment;
    audit_input.ci_id = ci_id;
    if (ipam_address_audit(db, "update", id, &audit_input, err) != 0) {
      goto fail;
    }
  }
  if (cmdb_db_savepoint_release(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, IPAM_WRITE_SAVEPOINT, NULL);
  return -1;
}

int cmdb_ipam_address_delete(cmdb_db_t *db, const char *id,
                             cmdb_error_t *err) {
  sqlite3_stmt *stmt = NULL;
  int rc;

  if (db == NULL || id == NULL || !cmdb_uuid_valid(id)) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid IP address ID");
    return -1;
  }
  if (cmdb_db_savepoint_begin(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  if (sqlite3_prepare_v2(cmdb_db_sqlite(db),
                         "DELETE FROM ip_addresses WHERE id = ?;", -1, &stmt,
                         NULL) != SQLITE_OK) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot delete IP address");
    goto fail;
  }
  sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
  rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc != SQLITE_DONE) {
    cmdb_error_set(err, CMDB_ERR_DATABASE, "Cannot delete IP address");
    goto fail;
  }
  if (cmdb_db_changes(db) == 0) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "IP address not found");
    goto fail;
  }
  if (ipam_address_audit(db, "delete", id, NULL, err) != 0) {
    goto fail;
  }
  if (cmdb_db_savepoint_release(db, IPAM_WRITE_SAVEPOINT, err) != 0) {
    return -1;
  }
  return 0;

fail:
  if (stmt != NULL) {
    sqlite3_finalize(stmt);
  }
  (void)cmdb_db_savepoint_rollback(db, IPAM_WRITE_SAVEPOINT, NULL);
  return -1;
}
