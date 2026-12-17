#include "test.h"
#include "test_util.h"

#include "cmdb/ci.h"
#include "cmdb/ipam.h"
#include "cmdb/relationships.h"
#include "cmdb/schema.h"
#include "cmdb/types.h"
#include "cmdb/util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void ipam_subnet_input(cmdb_ip_subnet_input_t *input, const char *name,
                              const char *cidr, const char *gateway) {
  memset(input, 0, sizeof(*input));
  input->name = name;
  input->cidr = cidr;
  input->gateway = gateway;
  input->vlan = "30";
  input->description = "IP planner test subnet";
}

static int ipam_single_port_storage[1];

static void ipam_address_input(cmdb_ip_address_input_t *input,
                               const char *subnet_id, const char *address,
                               const char *range_end, const char *assignment,
                               const char *ci_id, int port,
                               const char *hostname) {
  memset(input, 0, sizeof(*input));
  input->subnet_id = subnet_id;
  input->address = address;
  input->range_end = range_end;
  input->assignment = assignment;
  input->ci_id = ci_id;
  input->ports = NULL;
  input->port_count = 0;
  if (port > 0) {
    ipam_single_port_storage[0] = port;
    input->ports = ipam_single_port_storage;
    input->port_count = 1;
  }
  input->hostname = hostname;
  input->description = "planner entry";
}

static const cmdb_ip_address_t *ipam_find(const cmdb_ip_address_t *items,
                                          size_t count, const char *address) {
  size_t i;
  for (i = 0; i < count; i++) {
    if (strcmp(items[i].address, address) == 0) {
      return &items[i];
    }
  }
  return NULL;
}

void test_ipam(void) {
  char *dir = test_temp_dir();
  char path[4096];
  char schema[32];
  cmdb_db_t *db;
  cmdb_error_t err;
  cmdb_ip_subnet_input_t subnet_input;
  cmdb_ip_address_input_t address_input;
  cmdb_ip_subnet_t *subnets = NULL;
  size_t subnet_count = 0;
  cmdb_ip_address_t *addresses = NULL;
  size_t address_count = 0;
  char v4_subnet[37];
  char v6_subnet[37];
  char v4_ci[37];
  char v4_net_ci[37];
  char v6_subnet_original[37];
  cmdb_ci_type_t type;
  cmdb_ci_input_t ci_input;
  cmdb_relationship_t *rels = NULL;
  size_t rel_count = 0;
  size_t rel_total = 0;
  cmdb_ip_address_t *ci_addresses = NULL;
  size_t ci_address_count = 0;

  TEST_ASSERT(dir != NULL);
  if (dir == NULL) {
    return;
  }
  cmdb_error_clear(&err);
  db = test_create_db(dir, "ipam.cmdb", path, sizeof(path));
  TEST_ASSERT(db != NULL);
  if (db == NULL) {
    free(dir);
    return;
  }
  TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                   sizeof(schema), &err) == 0);
  TEST_ASSERT(strcmp(schema, "12") == 0);

  ipam_subnet_input(&subnet_input, "Office LAN", "10.20.30.0/24",
                    "10.20.30.1");
  TEST_ASSERT_MSG(cmdb_ipam_subnet_create(db, &subnet_input, v4_subnet,
                                          &err) == 0, err.detail);
  TEST_ASSERT(strlen(v4_subnet) == 36);
  TEST_ASSERT_MSG(cmdb_ipam_subnet_create(db, &subnet_input, v6_subnet_original,
                                          &err) != 0,
                  "duplicate CIDR accepted");
  TEST_ASSERT(err.code == CMDB_ERR_CONFLICT);

  ipam_subnet_input(&subnet_input, "Bad gateway", "10.20.31.0/24",
                    "10.20.30.1");
  TEST_ASSERT_MSG(cmdb_ipam_subnet_create(db, &subnet_input,
                                          v6_subnet_original, &err) != 0,
                  "outside gateway accepted");
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

  ipam_subnet_input(&subnet_input, "Bad CIDR", "10.20.32.0/33", "");
  TEST_ASSERT_MSG(cmdb_ipam_subnet_create(db, &subnet_input,
                                          v6_subnet_original, &err) != 0,
                  "invalid prefix accepted");
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

  TEST_ASSERT_MSG(cmdb_ipam_subnets_list(db, &subnets, &subnet_count, &err) ==
                  0, err.message);
  TEST_ASSERT(subnet_count == 1);
  TEST_ASSERT(strcmp(subnets[0].name, "Office LAN") == 0);
  TEST_ASSERT(strcmp(subnets[0].cidr, "10.20.30.0/24") == 0);
  TEST_ASSERT(strcmp(subnets[0].gateway, "10.20.30.1") == 0);
  TEST_ASSERT(subnets[0].address_count == 0);
  cmdb_ipam_subnets_free(subnets);
  subnets = NULL;

  TEST_ASSERT(cmdb_types_find_by_name(db, "Linux Server", &type, &err) == 0);
  memset(&ci_input, 0, sizeof(ci_input));
  ci_input.name = "app01";
  ci_input.type_id = type.id;
  TEST_ASSERT_MSG(cmdb_ci_create(db, &ci_input, v4_ci, &err) == 0,
                  err.message);
  TEST_ASSERT(cmdb_types_find_by_name(db, "Network", &type, &err) == 0);
  memset(&ci_input, 0, sizeof(ci_input));
  ci_input.name = "office-network";
  ci_input.type_id = type.id;
  TEST_ASSERT_MSG(cmdb_ci_create(db, &ci_input, v4_net_ci, &err) == 0,
                  err.message);

  ipam_address_input(&address_input, v4_subnet, "10.20.30.10", "",
                     CMDB_IPAM_ASSIGNMENT_STATIC, v4_ci, 443, "app01");
  {
    int web_ports[] = {443, 80, 8080};
    address_input.ports = web_ports;
    address_input.port_count = 3;
    TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                             v6_subnet_original, &err) == 0,
                    err.detail);
  }

  ipam_address_input(&address_input, v4_subnet, "10.20.30.20", "",
                     CMDB_IPAM_ASSIGNMENT_RESERVATION, "", 0, "printer-1");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) == 0,
                  err.detail);

  ipam_address_input(&address_input, v4_subnet, "10.20.30.100",
                     "10.20.30.200", CMDB_IPAM_ASSIGNMENT_DHCP, "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) == 0,
                  err.detail);

  ipam_address_input(&address_input, v4_subnet, "10.20.31.10", "",
                     CMDB_IPAM_ASSIGNMENT_STATIC, "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) != 0,
                  "address outside subnet accepted");
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

  ipam_address_input(&address_input, v4_subnet, "10.20.30.150",
                     "10.20.30.140", CMDB_IPAM_ASSIGNMENT_DHCP, "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) != 0,
                  "reversed range accepted");
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

  ipam_address_input(&address_input, v4_subnet, "10.20.30.30", "",
                     "automatic", "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) != 0,
                  "invalid assignment accepted");
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);

  {
    int duplicate_ports[] = {80, 80};
    ipam_address_input(&address_input, v4_subnet, "10.20.30.31", "",
                       CMDB_IPAM_ASSIGNMENT_STATIC, "", 0, "");
    address_input.ports = duplicate_ports;
    address_input.port_count = 2;
    TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                             v6_subnet_original, &err) != 0,
                    "duplicate ports accepted");
    TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
  }

  ipam_address_input(&address_input, v4_subnet, "10.20.30.10", "",
                     CMDB_IPAM_ASSIGNMENT_STATIC, "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) != 0,
                  "duplicate address accepted");
  TEST_ASSERT(err.code == CMDB_ERR_CONFLICT);

  TEST_ASSERT_MSG(cmdb_ipam_addresses_list(db, v4_subnet, &addresses,
                                           &address_count, &err) == 0,
                  err.message);
  TEST_ASSERT(address_count == 3);
  if (address_count == 3) {
    TEST_ASSERT(strcmp(addresses[0].address, "10.20.30.10") == 0);
    TEST_ASSERT(strcmp(addresses[1].address, "10.20.30.20") == 0);
    TEST_ASSERT(strcmp(addresses[2].address, "10.20.30.100") == 0);
    TEST_ASSERT(strcmp(addresses[2].range_end, "10.20.30.200") == 0);
    TEST_ASSERT(strcmp(addresses[0].ci_name, "app01") == 0);
    TEST_ASSERT(strcmp(addresses[0].ci_type_name, "Linux Server") == 0);
    TEST_ASSERT(addresses[0].port_count == 3);
    TEST_ASSERT(addresses[0].ports[0] == 80);
    TEST_ASSERT(addresses[0].ports[1] == 443);
    TEST_ASSERT(addresses[0].ports[2] == 8080);
    TEST_ASSERT(strcmp(addresses[1].hostname, "printer-1") == 0);
  }

  TEST_ASSERT_MSG(cmdb_ipam_subnets_list(db, &subnets, &subnet_count, &err) ==
                  0, err.message);
  TEST_ASSERT(subnet_count == 1);
  TEST_ASSERT(subnets[0].address_count == 3);
  TEST_ASSERT(subnets[0].dhcp_count == 1);
  TEST_ASSERT(subnets[0].reservation_count == 1);
  TEST_ASSERT(subnets[0].static_count == 1);
  TEST_ASSERT(subnets[0].assigned_count == 1);
  cmdb_ipam_subnets_free(subnets);
  subnets = NULL;

  ipam_address_input(&address_input, v4_subnet, "10.20.30.11", "",
                     CMDB_IPAM_ASSIGNMENT_RESERVATION, "", 0, "app01-new");
  TEST_ASSERT_MSG(cmdb_ipam_address_update(db, addresses[0].id, &address_input,
                                           &err) == 0, err.detail);
  cmdb_ipam_addresses_free(addresses);
  addresses = NULL;
  TEST_ASSERT_MSG(cmdb_ipam_addresses_list(db, v4_subnet, &addresses,
                                           &address_count, &err) == 0,
                  err.message);
  TEST_ASSERT(address_count == 3);
  if (address_count == 3) {
    const cmdb_ip_address_t *updated = ipam_find(addresses, address_count,
                                                 "10.20.30.11");
    TEST_ASSERT(updated != NULL);
    TEST_ASSERT(strcmp(updated->assignment,
                       CMDB_IPAM_ASSIGNMENT_RESERVATION) == 0);
    TEST_ASSERT(updated->port_count == 0);
    TEST_ASSERT(updated->ci_id[0] == '\0');
    TEST_ASSERT(updated->created_at[0] != '\0');
    TEST_ASSERT(updated->updated_at[0] != '\0');
  }

  ipam_subnet_input(&subnet_input, "Office LAN", "10.20.30.0/25",
                    "10.20.30.1");
  TEST_ASSERT_MSG(cmdb_ipam_subnet_update(db, v4_subnet, &subnet_input,
                                          &err) != 0,
                  "subnet shrink excluded addresses");
  TEST_ASSERT(err.code == CMDB_ERR_CONFLICT);

  ipam_subnet_input(&subnet_input, "Office LAN", "10.20.30.0/24",
                    "10.20.30.254");
  subnet_input.network_ci_id = v4_net_ci;
  TEST_ASSERT_MSG(cmdb_ipam_subnet_update(db, v4_subnet, &subnet_input,
                                          &err) == 0, err.detail);
  TEST_ASSERT_MSG(cmdb_ipam_subnets_list(db, &subnets, &subnet_count, &err) ==
                  0, err.message);
  TEST_ASSERT(subnet_count == 1);
  TEST_ASSERT(strcmp(subnets[0].gateway, "10.20.30.254") == 0);
  TEST_ASSERT(strcmp(subnets[0].network_ci_id, v4_net_ci) == 0);
  TEST_ASSERT(strcmp(subnets[0].network_ci_name, "office-network") == 0);
  cmdb_ipam_subnets_free(subnets);
  subnets = NULL;

  ipam_address_input(&address_input, v4_subnet, "10.20.30.12", "",
                     CMDB_IPAM_ASSIGNMENT_STATIC, v4_ci, 8080, "app01");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) == 0,
                  err.detail);
  ipam_address_input(&address_input, v4_subnet, "10.20.30.13", "",
                     CMDB_IPAM_ASSIGNMENT_RESERVATION, v4_ci, 0, "app01-alt");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) == 0,
                  err.detail);

  TEST_ASSERT_MSG(cmdb_ipam_addresses_for_ci(db, v4_ci, &ci_addresses,
                                             &ci_address_count, &err) == 0,
                  err.message);
  TEST_ASSERT(ci_address_count == 2);
  if (ci_address_count == 2) {
    TEST_ASSERT(strcmp(ci_addresses[0].subnet_name, "Office LAN") == 0);
    TEST_ASSERT(strcmp(ci_addresses[0].subnet_cidr, "10.20.30.0/24") == 0);
  }
  cmdb_ipam_addresses_free(ci_addresses);
  ci_addresses = NULL;

  TEST_ASSERT_MSG(cmdb_relationship_list(db, v4_ci, 100, 0, &rels, &rel_count,
                                         &rel_total, &err) == 0, err.message);
  TEST_ASSERT(rel_count == 1);
  if (rel_count == 1) {
    TEST_ASSERT(strcmp(rels[0].type_name, "connects_to") == 0);
    TEST_ASSERT(strcmp(rels[0].target_id, v4_net_ci) == 0);
  }
  cmdb_relationship_free_list(rels, rel_count);
  rels = NULL;

  TEST_ASSERT_MSG(cmdb_ci_delete(db, v4_ci, &err) == 0, err.message);
  cmdb_ipam_addresses_free(addresses);
  addresses = NULL;
  TEST_ASSERT_MSG(cmdb_ipam_addresses_list(db, v4_subnet, &addresses,
                                           &address_count, &err) == 0,
                  err.message);
  TEST_ASSERT(address_count == 5);
  if (address_count == 5) {
    const cmdb_ip_address_t *unlinked = ipam_find(addresses, address_count,
                                                  "10.20.30.12");
    TEST_ASSERT(unlinked != NULL);
    TEST_ASSERT(unlinked->ci_id[0] == '\0');
    TEST_ASSERT(unlinked->ci_name[0] == '\0');
  }
  cmdb_ipam_addresses_free(addresses);
  addresses = NULL;

  TEST_ASSERT_MSG(cmdb_ci_delete(db, v4_net_ci, &err) == 0, err.message);
  TEST_ASSERT_MSG(cmdb_ipam_subnets_list(db, &subnets, &subnet_count, &err) ==
                  0, err.message);
  TEST_ASSERT(subnet_count == 1);
  TEST_ASSERT(subnets[0].network_ci_id[0] == '\0');
  cmdb_ipam_subnets_free(subnets);
  subnets = NULL;

  ipam_subnet_input(&subnet_input, "IPv6 lab", "2001:db8:10::/64",
                    "2001:db8:10::1");
  TEST_ASSERT_MSG(cmdb_ipam_subnet_create(db, &subnet_input, v6_subnet,
                                          &err) == 0, err.detail);
  ipam_address_input(&address_input, v6_subnet, "2001:db8:10::10", "",
                     CMDB_IPAM_ASSIGNMENT_STATIC, "", 0, "v6-host");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) == 0,
                  err.detail);
  ipam_address_input(&address_input, v6_subnet, "2001:db8:10::100",
                     "2001:db8:10::1ff", CMDB_IPAM_ASSIGNMENT_DHCP, "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) == 0,
                  err.detail);
  ipam_address_input(&address_input, v6_subnet, "2001:db8:11::10", "",
                     CMDB_IPAM_ASSIGNMENT_STATIC, "", 0, "");
  TEST_ASSERT_MSG(cmdb_ipam_address_create(db, &address_input,
                                           v6_subnet_original, &err) != 0,
                  "IPv6 address outside subnet accepted");
  TEST_ASSERT(err.code == CMDB_ERR_VALIDATION);
  TEST_ASSERT_MSG(cmdb_ipam_addresses_list(db, v6_subnet, &addresses,
                                           &address_count, &err) == 0,
                  err.message);
  TEST_ASSERT(address_count == 2);
  if (address_count == 2) {
    TEST_ASSERT(strcmp(addresses[0].address, "2001:db8:10::10") == 0);
    TEST_ASSERT(strcmp(addresses[1].address, "2001:db8:10::100") == 0);
    TEST_ASSERT(strcmp(addresses[1].range_end, "2001:db8:10::1ff") == 0);
  }
  cmdb_ipam_addresses_free(addresses);
  addresses = NULL;

  TEST_ASSERT_MSG(cmdb_ipam_subnet_delete(db, v6_subnet, &err) == 0,
                  err.message);
  TEST_ASSERT_MSG(cmdb_ipam_addresses_list(db, v6_subnet, &addresses,
                                           &address_count, &err) == 0,
                  err.message);
  TEST_ASSERT(address_count == 0);
  cmdb_ipam_addresses_free(addresses);
  addresses = NULL;
  TEST_ASSERT_MSG(cmdb_ipam_subnet_delete(db, v6_subnet, &err) != 0,
                  "missing subnet deleted");
  TEST_ASSERT(err.code == CMDB_ERR_NOT_FOUND);

  /* Simulate a v7 database: ports still use the legacy column and the ports
   * table is absent. Opening it must create the v8 tables and move the port. */
  TEST_ASSERT_MSG(cmdb_db_exec(
                    db,
                    "UPDATE ip_addresses SET port = 9090 "
                    "WHERE address = '10.20.30.11';"
                    "DELETE FROM ip_address_ports;"
                    "DROP TRIGGER IF EXISTS trg_ip_address_ci_delete;"
                    "DROP TRIGGER IF EXISTS trg_ip_subnet_ci_delete;"
                    "DROP TABLE ip_address_ports;",
                    &err) == 0, err.detail);
  TEST_ASSERT(cmdb_schema_meta_set(db, "schema_version", "7", &err) == 0);
  cmdb_db_close(db);
  db = test_open_db(path);
  TEST_ASSERT(db != NULL);
  if (db != NULL) {
    TEST_ASSERT(cmdb_schema_meta_get(db, "schema_version", schema,
                                     sizeof(schema), &err) == 0);
    TEST_ASSERT(strcmp(schema, "12") == 0);
    TEST_ASSERT_MSG(cmdb_ipam_addresses_list(db, v4_subnet, &addresses,
                                             &address_count, &err) == 0,
                    err.message);
    if (address_count > 0) {
      const cmdb_ip_address_t *migrated = ipam_find(addresses, address_count,
                                                    "10.20.30.11");
      TEST_ASSERT(migrated != NULL);
      TEST_ASSERT(migrated->port_count == 1);
      TEST_ASSERT(migrated->ports[0] == 9090);
    }
    cmdb_ipam_addresses_free(addresses);
    addresses = NULL;
    ipam_subnet_input(&subnet_input, "Migration LAN", "192.0.2.0/24",
                      "192.0.2.1");
    TEST_ASSERT_MSG(cmdb_ipam_subnet_create(db, &subnet_input, v6_subnet,
                                            &err) == 0, err.detail);
  }

  cmdb_db_close(db);
  test_cleanup_db(dir, "ipam.cmdb");
  free(dir);
}
