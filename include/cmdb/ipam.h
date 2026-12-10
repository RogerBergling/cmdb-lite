#ifndef CMDB_IPAM_H
#define CMDB_IPAM_H

#include "cmdb/db.h"
#include "cmdb/error.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CMDB_IPAM_MAX_ADDRESS 64
#define CMDB_IPAM_MAX_CIDR 64
#define CMDB_IPAM_MAX_NAME 128
#define CMDB_IPAM_MAX_VLAN 64
#define CMDB_IPAM_MAX_HOSTNAME 256
#define CMDB_IPAM_MAX_DESCRIPTION 4096
#define CMDB_IPAM_MAX_PORTS 64
#define CMDB_IPAM_ASSIGNMENT_DHCP "dhcp"
#define CMDB_IPAM_ASSIGNMENT_RESERVATION "reservation"
#define CMDB_IPAM_ASSIGNMENT_STATIC "static"

typedef struct {
  char id[37];
  char name[CMDB_IPAM_MAX_NAME];
  char cidr[CMDB_IPAM_MAX_CIDR];
  char gateway[CMDB_IPAM_MAX_ADDRESS];
  char vlan[CMDB_IPAM_MAX_VLAN];
  char description[CMDB_IPAM_MAX_DESCRIPTION];
  char network_ci_id[37];
  char network_ci_name[256];
  size_t address_count;
  size_t dhcp_count;
  size_t reservation_count;
  size_t static_count;
  size_t assigned_count;
  char created_at[21];
  char updated_at[21];
} cmdb_ip_subnet_t;

typedef struct {
  char id[37];
  char subnet_id[37];
  char subnet_name[CMDB_IPAM_MAX_NAME];
  char subnet_cidr[CMDB_IPAM_MAX_CIDR];
  char address[CMDB_IPAM_MAX_ADDRESS];
  char range_end[CMDB_IPAM_MAX_ADDRESS];
  char assignment[16];
  char ci_id[37];
  char ci_name[256];
  char ci_type_name[128];
  int ports[CMDB_IPAM_MAX_PORTS];
  size_t port_count;
  char hostname[CMDB_IPAM_MAX_HOSTNAME];
  char description[CMDB_IPAM_MAX_DESCRIPTION];
  char created_at[21];
  char updated_at[21];
} cmdb_ip_address_t;

typedef struct {
  const char *name;
  const char *cidr;
  const char *gateway;
  const char *vlan;
  const char *description;
  const char *network_ci_id;
} cmdb_ip_subnet_input_t;

typedef struct {
  const char *subnet_id;
  const char *address;
  const char *range_end;
  const char *assignment;
  const char *ci_id;
  const int *ports;
  size_t port_count;
  const char *hostname;
  const char *description;
} cmdb_ip_address_input_t;

int cmdb_ipam_subnet_create(cmdb_db_t *db,
                            const cmdb_ip_subnet_input_t *input,
                            char out_id[37], cmdb_error_t *err);
int cmdb_ipam_subnet_update(cmdb_db_t *db, const char *id,
                            const cmdb_ip_subnet_input_t *input,
                            cmdb_error_t *err);
int cmdb_ipam_subnet_delete(cmdb_db_t *db, const char *id,
                            cmdb_error_t *err);
int cmdb_ipam_subnets_list(cmdb_db_t *db, cmdb_ip_subnet_t **out,
                           size_t *count, cmdb_error_t *err);
void cmdb_ipam_subnets_free(cmdb_ip_subnet_t *subnets);

int cmdb_ipam_address_create(cmdb_db_t *db,
                             const cmdb_ip_address_input_t *input,
                             char out_id[37], cmdb_error_t *err);
int cmdb_ipam_address_update(cmdb_db_t *db, const char *id,
                             const cmdb_ip_address_input_t *input,
                             cmdb_error_t *err);
int cmdb_ipam_address_delete(cmdb_db_t *db, const char *id,
                             cmdb_error_t *err);
int cmdb_ipam_addresses_list(cmdb_db_t *db, const char *subnet_id,
                             cmdb_ip_address_t **out, size_t *count,
                             cmdb_error_t *err);
int cmdb_ipam_addresses_for_ci(cmdb_db_t *db, const char *ci_id,
                               cmdb_ip_address_t **out, size_t *count,
                               cmdb_error_t *err);
void cmdb_ipam_addresses_free(cmdb_ip_address_t *addresses);

#ifdef __cplusplus
}
#endif

#endif /* CMDB_IPAM_H */
