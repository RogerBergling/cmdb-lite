#include "cmdb/sbom.h"

#include "cmdb/agents.h"
#include "cmdb/audit.h"
#include "cmdb/ci.h"
#include "cmdb/containers.h"
#include "cmdb/crypto.h"
#include "cmdb/util.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SBOM_MAX_COMPONENTS CMDB_AGENT_MAX_APPS
#define SBOM_MAX_PURL_BYTES 2048u
#define SBOM_MAX_DEPTH 16

typedef struct {
  char type[32];
  char namespace[384];
  char name[384];
  char version[256];
  char arch[32];
  char distro[128];
} sbom_purl_t;

typedef struct {
  cmdb_agent_app_t *items;
  size_t count;
  size_t capacity;
  size_t skipped;
  char format[16];
  char spec_version[64];
  char suggested_artifact[256];
  char os_name[128];
  char os_version[128];
  int os_set;
} sbom_parse_t;

static const char *sbom_json_str(cJSON *obj, const char *key) {
  cJSON *item;

  if (obj == NULL || key == NULL || !cJSON_IsObject(obj)) {
    return "";
  }
  item = cJSON_GetObjectItemCaseSensitive(obj, key);
  if (item == NULL || !cJSON_IsString(item) || item->valuestring == NULL) {
    return "";
  }
  return item->valuestring;
}

static int sbom_ascii_nieq(const char *left, const char *right, size_t len) {
  size_t i;

  for (i = 0; i < len; i++) {
    unsigned char a = (unsigned char)left[i];
    unsigned char b = (unsigned char)right[i];
    if (a >= 'A' && a <= 'Z') {
      a = (unsigned char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = (unsigned char)(b - 'A' + 'a');
    }
    if (a != b) {
      return 0;
    }
  }
  return 1;
}

static int sbom_ascii_ieq(const char *left, const char *right) {
  size_t left_len;
  size_t right_len;

  if (left == NULL || right == NULL) {
    return left == right;
  }
  left_len = strlen(left);
  right_len = strlen(right);
  if (left_len != right_len) {
    return 0;
  }
  return sbom_ascii_nieq(left, right, left_len);
}

static size_t sbom_utf8_char_len(unsigned char c) {
  if ((c & 0xE0) == 0xC0) {
    return 2;
  }
  if ((c & 0xF0) == 0xE0) {
    return 3;
  }
  if ((c & 0xF8) == 0xF0) {
    return 4;
  }
  return 1;
}

/* Copies a string into an agent field, collapsing ASCII control/whitespace
 * runs into single spaces and trimming edges. */
static void sbom_field_copy(char *dst, size_t dst_size, const char *src) {
  size_t used = 0;
  size_t i = 0;
  int pending_space = 0;

  if (dst == NULL || dst_size == 0) {
    return;
  }
  dst[0] = '\0';
  if (src == NULL) {
    return;
  }
  while (src[i] != '\0') {
    unsigned char c = (unsigned char)src[i];
    size_t char_len;

    if (c < 0x20 || c == 0x7F || c == ' ') {
      if (used > 0) {
        pending_space = 1;
      }
      i++;
      continue;
    }
    if (pending_space) {
      if (used + 1 >= dst_size) {
        break;
      }
      dst[used++] = ' ';
      pending_space = 0;
    }
    char_len = sbom_utf8_char_len(c);
    if (used + char_len >= dst_size) {
      break;
    }
    {
      size_t j;
      for (j = 0; j < char_len; j++) {
        if (src[i + j] == '\0') {
          char_len = j;
          break;
        }
      }
      if (char_len == 0 || used + char_len >= dst_size) {
        break;
      }
      memcpy(dst + used, src + i, char_len);
      used += char_len;
      i += char_len;
    }
  }
  dst[used] = '\0';
}

static int sbom_text_valid(const char *value, size_t max_len) {
  size_t len;

  if (value == NULL) {
    return 0;
  }
  len = strlen(value);
  if (len == 0 || len > max_len) {
    return 0;
  }
  if (!cmdb_utf8_valid(value, len) || cmdb_has_control_chars(value)) {
    return 0;
  }
  return 1;
}

static int sbom_hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static int sbom_percent_decode(const char *src, size_t src_len, char *dst,
                               size_t dst_size) {
  size_t i = 0;
  size_t used = 0;

  if (dst == NULL || dst_size == 0) {
    return -1;
  }
  dst[0] = '\0';
  while (i < src_len) {
    unsigned char c = (unsigned char)src[i];

    if (c == '%') {
      int hi;
      int lo;
      if (i + 2 >= src_len) {
        return -1;
      }
      hi = sbom_hex_value(src[i + 1]);
      lo = sbom_hex_value(src[i + 2]);
      if (hi < 0 || lo < 0) {
        return -1;
      }
      c = (unsigned char)((hi << 4) | lo);
      i += 3;
    } else {
      i++;
    }
    if (c < 0x20 || c == 0x7F) {
      return -1;
    }
    if (used + 1 >= dst_size) {
      return -1;
    }
    dst[used++] = (char)c;
  }
  dst[used] = '\0';
  if (!cmdb_utf8_valid(dst, used)) {
    return -1;
  }
  return 0;
}

static void sbom_purl_qualifiers(const char *src, size_t src_len,
                                 sbom_purl_t *out) {
  size_t pos = 0;

  while (pos < src_len) {
    size_t end = pos;
    size_t eq = (size_t)-1;
    size_t at;
    char key[64];
    char value[512];

    while (end < src_len && src[end] != '&') {
      end++;
    }
    for (at = pos; at < end; at++) {
      if (src[at] == '=') {
        eq = at;
        break;
      }
    }
    if (eq != (size_t)-1) {
      if (sbom_percent_decode(src + pos, eq - pos, key, sizeof(key)) == 0 &&
          sbom_percent_decode(src + eq + 1, end - eq - 1, value,
                              sizeof(value)) == 0) {
        if (sbom_ascii_ieq(key, "arch")) {
          sbom_field_copy(out->arch, sizeof(out->arch), value);
        } else if (sbom_ascii_ieq(key, "distro")) {
          sbom_field_copy(out->distro, sizeof(out->distro), value);
        }
      }
    }
    pos = end < src_len ? end + 1 : end;
  }
}

static int sbom_parse_purl(const char *input, sbom_purl_t *out) {
  const char *start;
  const char *end;
  const char *slash;
  const char *rest;
  const char *frag;
  const char *query = NULL;
  const char *at = NULL;
  const char *scan;
  const char *path_end;
  const char *version_start = NULL;
  size_t version_len = 0;
  size_t type_len;
  size_t path_len;
  char decoded_path[768];
  char *last_slash;
  size_t i;

  memset(out, 0, sizeof(*out));
  if (input == NULL || input[0] == '\0') {
    return -1;
  }
  start = input;
  while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
    start++;
  }
  end = start + strlen(start);
  while (end > start &&
         (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' ||
          end[-1] == '\n')) {
    end--;
  }
  if ((size_t)(end - start) < 5 || end - start > SBOM_MAX_PURL_BYTES ||
      !sbom_ascii_nieq(start, "pkg:", 4)) {
    return -1;
  }
  rest = start + 4;
  slash = memchr(rest, '/', (size_t)(end - rest));
  if (slash == NULL || slash == rest) {
    return -1;
  }
  type_len = (size_t)(slash - rest);
  if (type_len >= sizeof(out->type)) {
    return -1;
  }
  for (i = 0; i < type_len; i++) {
    unsigned char c = (unsigned char)rest[i];
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c - 'A' + 'a');
    }
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
          c == '+' || c == '-')) {
      return -1;
    }
    out->type[i] = (char)c;
  }
  out->type[type_len] = '\0';
  rest = slash + 1;
  frag = memchr(rest, '#', (size_t)(end - rest));
  if (frag == NULL) {
    frag = end;
  }
  for (scan = rest; scan < frag; scan++) {
    if (*scan == '?') {
      query = scan;
      break;
    }
  }
  path_end = query != NULL ? query : frag;
  if (path_end <= rest) {
    return -1;
  }
  for (scan = rest; scan < path_end; scan++) {
    if (*scan == '@') {
      at = scan;
    }
  }
  if (at != NULL && at > rest) {
    version_start = at + 1;
    version_len = (size_t)(path_end - (at + 1));
    path_end = at;
  }
  path_len = (size_t)(path_end - rest);
  if (path_len == 0 ||
      sbom_percent_decode(rest, path_len, decoded_path,
                          sizeof(decoded_path)) != 0) {
    return -1;
  }
  if (decoded_path[0] == '/' ||
      strstr(decoded_path, "//") != NULL) {
    return -1;
  }
  last_slash = strrchr(decoded_path, '/');
  if (last_slash == NULL) {
    if (strlen(decoded_path) >= sizeof(out->name)) {
      return -1;
    }
    (void)cmdb_str_copy(out->name, sizeof(out->name), decoded_path);
  } else {
    if (last_slash[1] == '\0') {
      return -1;
    }
    {
      size_t ns_len = (size_t)(last_slash - decoded_path);
      if (ns_len >= sizeof(out->namespace) ||
          strlen(last_slash + 1) >= sizeof(out->name)) {
        return -1;
      }
      memcpy(out->namespace, decoded_path, ns_len);
      out->namespace[ns_len] = '\0';
      (void)cmdb_str_copy(out->name, sizeof(out->name), last_slash + 1);
    }
  }
  if (out->name[0] == '\0' ||
      (out->namespace[0] == '\0' && last_slash != NULL)) {
    return -1;
  }
  if (version_start != NULL && version_len > 0) {
    if (sbom_percent_decode(version_start, version_len, out->version,
                            sizeof(out->version)) != 0) {
      return -1;
    }
  }
  if (query != NULL && query + 1 < frag) {
    sbom_purl_qualifiers(query + 1, (size_t)(frag - (query + 1)), out);
  }
  return 0;
}

static void sbom_join_parts(char *dst, size_t dst_size,
                            const char *left, const char *separator,
                            const char *right) {
  size_t used = 0;
  size_t part_len;
  size_t sep_len;

  if (dst == NULL || dst_size == 0) {
    return;
  }
  dst[0] = '\0';
  if (left != NULL && left[0] != '\0') {
    part_len = strlen(left);
    if (part_len >= dst_size) {
      part_len = dst_size - 1;
    }
    memcpy(dst, left, part_len);
    used = part_len;
  }
  if (separator != NULL && used > 0) {
    sep_len = strlen(separator);
    if (used + sep_len >= dst_size) {
      dst[used < dst_size ? used : dst_size - 1] = '\0';
      return;
    }
    memcpy(dst + used, separator, sep_len);
    used += sep_len;
  }
  if (right != NULL) {
    part_len = strlen(right);
    if (part_len >= dst_size - used) {
      part_len = dst_size - used - 1;
    }
    memcpy(dst + used, right, part_len);
    used += part_len;
  }
  dst[used] = '\0';
}

static void sbom_apply_distro(sbom_parse_t *parse, const char *raw) {
  char cleaned[128];
  char lower[128];
  char prefix[64];
  char version[96];
  const char *digit;
  size_t i;
  size_t prefix_len;
  const char *display = NULL;

  if (parse->os_set || raw == NULL || raw[0] == '\0') {
    return;
  }
  sbom_field_copy(cleaned, sizeof(cleaned), raw);
  if (cleaned[0] == '\0') {
    return;
  }
  for (i = 0; cleaned[i] != '\0' && i + 1 < sizeof(lower); i++) {
    unsigned char c = (unsigned char)cleaned[i];
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c - 'A' + 'a');
    }
    lower[i] = (char)c;
  }
  lower[i] = '\0';
  if (strstr(lower, "tumbleweed") != NULL) {
    (void)snprintf(parse->os_name, sizeof(parse->os_name), "openSUSE Tumbleweed");
    parse->os_version[0] = '\0';
    parse->os_set = 1;
    return;
  }
  digit = lower;
  while (*digit != '\0' && (*digit < '0' || *digit > '9')) {
    digit++;
  }
  if (*digit == '\0') {
    return;
  }
  prefix_len = (size_t)(digit - lower);
  while (prefix_len > 0 &&
         (lower[prefix_len - 1] == '-' || lower[prefix_len - 1] == '_' ||
          lower[prefix_len - 1] == ' ' || lower[prefix_len - 1] == '/')) {
    prefix_len--;
  }
  if (prefix_len == 0 || prefix_len >= sizeof(prefix)) {
    return;
  }
  memcpy(prefix, lower, prefix_len);
  prefix[prefix_len] = '\0';
  (void)cmdb_str_copy(version, sizeof(version), digit);
  for (i = 0; version[i] != '\0'; i++) {
    if (!((version[i] >= '0' && version[i] <= '9') || version[i] == '.')) {
      version[i] = '\0';
      break;
    }
  }
  while (i > 0 && version[i - 1] == '.') {
    version[i - 1] = '\0';
  }
  if (version[0] == '\0') {
    return;
  }
  if (strcmp(prefix, "ubuntu") == 0) {
    display = "Ubuntu";
  } else if (strcmp(prefix, "debian") == 0) {
    display = "Debian GNU/Linux";
  } else if (strcmp(prefix, "alpine") == 0) {
    display = "Alpine Linux v";
  } else if (strcmp(prefix, "fedora") == 0) {
    display = "Fedora Linux";
  } else if (strcmp(prefix, "rhel") == 0 || strcmp(prefix, "redhat") == 0 ||
             strcmp(prefix, "red-hat") == 0) {
    display = "Red Hat Enterprise Linux";
  } else if (strcmp(prefix, "almalinux") == 0) {
    display = "AlmaLinux";
  } else if (strcmp(prefix, "rocky") == 0 ||
             strcmp(prefix, "rockylinux") == 0) {
    display = "Rocky Linux";
  } else if (strcmp(prefix, "opensuse") == 0 ||
             strcmp(prefix, "opensuse-leap") == 0) {
    display = "openSUSE Leap";
  } else if (strcmp(prefix, "sles") == 0 || strcmp(prefix, "suse") == 0) {
    display = "SLES";
  } else {
    return;
  }
  if (strcmp(prefix, "alpine") == 0) {
    (void)snprintf(parse->os_name, sizeof(parse->os_name), "Alpine Linux v%s",
                   version);
  } else {
    (void)snprintf(parse->os_name, sizeof(parse->os_name), "%s %s", display,
                   version);
  }
  (void)cmdb_str_copy(parse->os_version, sizeof(parse->os_version), version);
  parse->os_set = 1;
}

static int sbom_make_app_key(char out[256], const char *source,
                             const char *name, cmdb_error_t *err) {
  char raw[1024];
  int written;
  char hash[65];

  written = snprintf(raw, sizeof(raw), "sbom:%s:%s", source, name);
  if (written < 0) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build SBOM component key");
    return -1;
  }
  if ((size_t)written < 256) {
    (void)cmdb_str_copy(out, 256, raw);
    return 0;
  }
  if (cmdb_crypto_hash_hex(raw, strlen(raw), hash, err) != 0) {
    return -1;
  }
  (void)snprintf(out, 256, "sbom:%s", hash);
  return 0;
}

static int sbom_add_app(sbom_parse_t *parse, const char *source,
                        const char *name, const char *version,
                        const char *publisher, const char *location,
                        const char *architecture, cmdb_error_t *err) {
  cmdb_agent_app_t app;
  char raw_name[512];
  char raw_version[256];

  sbom_field_copy(raw_name, sizeof(raw_name), name);
  sbom_field_copy(raw_version, sizeof(raw_version), version);
  if (raw_name[0] == '\0' || raw_version[0] == '\0') {
    parse->skipped++;
    return 0;
  }
  if (parse->count >= SBOM_MAX_COMPONENTS) {
    cmdb_error_set(err, CMDB_ERR_LIMIT,
                   "SBOM exceeds the %u component limit",
                   (unsigned int)SBOM_MAX_COMPONENTS);
    return -1;
  }
  memset(&app, 0, sizeof(app));
  sbom_field_copy(app.name, sizeof(app.name), raw_name);
  sbom_field_copy(app.version, sizeof(app.version), raw_version);
  sbom_field_copy(app.source, sizeof(app.source), source);
  if (app.source[0] == '\0') {
    (void)cmdb_str_copy(app.source, sizeof(app.source), "sbom");
  }
  sbom_field_copy(app.publisher, sizeof(app.publisher), publisher);
  sbom_field_copy(app.source_package, sizeof(app.source_package), app.name);
  sbom_field_copy(app.source_version, sizeof(app.source_version), app.version);
  sbom_field_copy(app.architecture, sizeof(app.architecture), architecture);
  sbom_field_copy(app.install_location, sizeof(app.install_location), location);
  if (sbom_make_app_key(app.app_key, app.source, app.name, err) != 0) {
    return -1;
  }
  if (parse->count == parse->capacity) {
    size_t next = parse->capacity == 0 ? 16 : parse->capacity * 2;
    if (next > SBOM_MAX_COMPONENTS) {
      next = SBOM_MAX_COMPONENTS;
    }
    parse->items = cmdb_realloc(parse->items, next * sizeof(*parse->items));
    parse->capacity = next;
  }
  parse->items[parse->count++] = app;
  return 0;
}

static int sbom_add_component(sbom_parse_t *parse, const char *component_name,
                              const char *component_version,
                              const char *component_purl,
                              const char *component_publisher,
                              const char *component_group,
                              cmdb_error_t *err) {
  sbom_purl_t purl;
  char mapped_source[32] = "sbom";
  char mapped_name[512] = "";
  char fallback_name[512] = "";
  char fallback_version[256] = "";
  char location[1024] = "";
  char arch[32] = "";
  char publisher[256] = "";
  const char *used_name = "";
  const char *used_version = "";
  int have_purl = 0;

  if (component_publisher != NULL && component_publisher[0] != '\0' &&
      cmdb_utf8_valid(component_publisher, strlen(component_publisher))) {
    sbom_field_copy(publisher, sizeof(publisher), component_publisher);
  }
  if (component_group != NULL && component_group[0] != '\0' &&
      cmdb_utf8_valid(component_group, strlen(component_group))) {
    char group[384];
    char name[512];
    sbom_field_copy(group, sizeof(group), component_group);
    if (component_name != NULL &&
        cmdb_utf8_valid(component_name, strlen(component_name))) {
      sbom_field_copy(name, sizeof(name), component_name);
    } else {
      name[0] = '\0';
    }
    if (name[0] != '\0') {
      sbom_join_parts(fallback_name, sizeof(fallback_name), group, "/", name);
    }
  }
  if (fallback_name[0] == '\0' && component_name != NULL &&
      cmdb_utf8_valid(component_name, strlen(component_name))) {
    sbom_field_copy(fallback_name, sizeof(fallback_name), component_name);
  }
  if (component_version != NULL &&
      cmdb_utf8_valid(component_version, strlen(component_version))) {
    sbom_field_copy(fallback_version, sizeof(fallback_version),
                    component_version);
  }

  if (component_purl != NULL && component_purl[0] != '\0' &&
      strlen(component_purl) <= SBOM_MAX_PURL_BYTES &&
      cmdb_utf8_valid(component_purl, strlen(component_purl)) &&
      sbom_parse_purl(component_purl, &purl) == 0) {
    have_purl = 1;
    sbom_field_copy(arch, sizeof(arch), purl.arch);
    if (strcmp(purl.type, "pypi") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "pypi");
      sbom_join_parts(mapped_name, sizeof(mapped_name), "", "", purl.name);
    } else if (strcmp(purl.type, "npm") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "npm");
      sbom_join_parts(mapped_name, sizeof(mapped_name), purl.namespace, "/",
                      purl.name);
    } else if (strcmp(purl.type, "gem") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "rubygems");
      sbom_join_parts(mapped_name, sizeof(mapped_name), "", "", purl.name);
    } else if (strcmp(purl.type, "composer") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "packagist");
      sbom_join_parts(mapped_name, sizeof(mapped_name), purl.namespace, "/",
                      purl.name);
    } else if (strcmp(purl.type, "golang") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "golang");
      sbom_join_parts(mapped_name, sizeof(mapped_name), purl.namespace, "/",
                      purl.name);
    } else if (strcmp(purl.type, "cargo") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "cargo");
      sbom_join_parts(mapped_name, sizeof(mapped_name), "", "", purl.name);
    } else if (strcmp(purl.type, "maven") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "maven");
      sbom_join_parts(mapped_name, sizeof(mapped_name), purl.namespace, ":",
                      purl.name);
    } else if (strcmp(purl.type, "nuget") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "nuget");
      sbom_join_parts(mapped_name, sizeof(mapped_name), "", "", purl.name);
    } else if (strcmp(purl.type, "deb") == 0 ||
               strcmp(purl.type, "apk") == 0 ||
               strcmp(purl.type, "rpm") == 0) {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), purl.type);
      sbom_join_parts(mapped_name, sizeof(mapped_name), "", "", purl.name);
      if (purl.distro[0] != '\0') {
        sbom_apply_distro(parse, purl.distro);
      } else if (purl.namespace[0] != '\0') {
        sbom_apply_distro(parse, purl.namespace);
      }
    } else {
      (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "sbom");
      sbom_join_parts(mapped_name, sizeof(mapped_name), purl.namespace, "/",
                      purl.name);
    }
    if (mapped_name[0] != '\0') {
      sbom_field_copy(location + 5, sizeof(location) - 5, component_purl);
      if (location[5] != '\0') {
        location[0] = 's';
        location[1] = 'b';
        location[2] = 'o';
        location[3] = 'm';
        location[4] = ':';
      } else {
        location[0] = '\0';
      }
    }
  }
  if (mapped_source[0] != '\0' && mapped_name[0] != '\0') {
    if (strcmp(mapped_source, "sbom") != 0 || have_purl) {
      used_name = mapped_name;
      used_version = purl.version[0] != '\0' ? purl.version : fallback_version;
    }
  }
  if (used_name[0] == '\0') {
    (void)cmdb_str_copy(mapped_source, sizeof(mapped_source), "sbom");
    used_name = fallback_name;
    used_version = fallback_version;
  }
  if (used_name[0] == '\0' || used_version[0] == '\0') {
    parse->skipped++;
    return 0;
  }
  return sbom_add_app(parse, mapped_source, used_name, used_version, publisher,
                      location, arch, err);
}

static int sbom_cyclonedx_components(sbom_parse_t *parse, cJSON *array,
                                     int depth, cmdb_error_t *err) {
  cJSON *item;

  if (array == NULL || cJSON_IsNull(array)) {
    return 0;
  }
  if (!cJSON_IsArray(array)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION,
                   "CycloneDX components must be an array");
    return -1;
  }
  cJSON_ArrayForEach(item, array) {
    cJSON *nested;
    if (!cJSON_IsObject(item)) {
      continue;
    }
    if (sbom_add_component(parse, sbom_json_str(item, "name"),
                           sbom_json_str(item, "version"),
                           sbom_json_str(item, "purl"),
                           sbom_json_str(item, "publisher"),
                           sbom_json_str(item, "group"), err) != 0) {
      return -1;
    }
    nested = cJSON_GetObjectItemCaseSensitive(item, "components");
    if (nested != NULL && depth < SBOM_MAX_DEPTH) {
      if (sbom_cyclonedx_components(parse, nested, depth + 1, err) != 0) {
        return -1;
      }
    }
  }
  return 0;
}

static const char *sbom_spdx_purl(cJSON *pkg) {
  const char *top = sbom_json_str(pkg, "purl");
  cJSON *refs;
  cJSON *ref;

  if (top[0] != '\0') {
    return top;
  }
  refs = cJSON_GetObjectItemCaseSensitive(pkg, "externalRefs");
  if (!cJSON_IsArray(refs)) {
    return "";
  }
  cJSON_ArrayForEach(ref, refs) {
    const char *kind;
    const char *locator;
    if (!cJSON_IsObject(ref)) {
      continue;
    }
    kind = sbom_json_str(ref, "referenceType");
    if (!sbom_ascii_ieq(kind, "purl")) {
      continue;
    }
    locator = sbom_json_str(ref, "referenceLocator");
    if (locator[0] == '\0') {
      locator = sbom_json_str(ref, "locator");
    }
    if (locator[0] != '\0') {
      return locator;
    }
  }
  return "";
}

static const char *sbom_spdx_actor(const char *value) {
  const char *colon;
  size_t prefix_len;

  if (value == NULL || value[0] == '\0') {
    return "";
  }
  colon = strchr(value, ':');
  if (colon == NULL) {
    return value;
  }
  prefix_len = (size_t)(colon - value);
  while (prefix_len > 0 && value[prefix_len - 1] == ' ') {
    prefix_len--;
  }
  if ((prefix_len == 12 && sbom_ascii_nieq(value, "Organization", 12)) ||
      (prefix_len == 6 && sbom_ascii_nieq(value, "Person", 6))) {
    const char *rest = colon + 1;
    while (*rest == ' ') {
      rest++;
    }
    return rest;
  }
  return value;
}

static int sbom_spdx_packages(sbom_parse_t *parse, cJSON *packages,
                              cmdb_error_t *err) {
  cJSON *pkg;
  cJSON *array = packages;

  if (array == NULL || cJSON_IsNull(array)) {
    return 0;
  }
  if (!cJSON_IsArray(array)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "SPDX packages must be an array");
    return -1;
  }
  cJSON_ArrayForEach(pkg, array) {
    const char *publisher;
    if (!cJSON_IsObject(pkg)) {
      continue;
    }
    publisher = sbom_json_str(pkg, "supplier");
    if (publisher[0] == '\0') {
      publisher = sbom_json_str(pkg, "originator");
    }
    publisher = sbom_spdx_actor(publisher);
    if (sbom_add_component(parse, sbom_json_str(pkg, "name"),
                           sbom_json_str(pkg, "versionInfo"),
                           sbom_spdx_purl(pkg), publisher, "", err) != 0) {
      return -1;
    }
  }
  return 0;
}

static void sbom_suggest_artifact(sbom_parse_t *parse, const char *candidate) {
  if (parse->suggested_artifact[0] != '\0' || candidate == NULL ||
      candidate[0] == '\0') {
    return;
  }
  if (!cmdb_utf8_valid(candidate, strlen(candidate))) {
    return;
  }
  sbom_field_copy(parse->suggested_artifact, sizeof(parse->suggested_artifact),
                  candidate);
}

static int sbom_detect_format(cJSON *root, sbom_parse_t *parse,
                              cmdb_error_t *err) {
  const char *bom;
  const char *spdx;

  bom = sbom_json_str(root, "bomFormat");
  if (sbom_ascii_ieq(bom, "CycloneDX")) {
    (void)cmdb_str_copy(parse->format, sizeof(parse->format), "cyclonedx");
    return 0;
  }
  spdx = sbom_json_str(root, "spdxVersion");
  if (spdx[0] != '\0') {
    (void)cmdb_str_copy(parse->format, sizeof(parse->format), "spdx");
    return 0;
  }
  cmdb_error_set(err, CMDB_ERR_VALIDATION,
                 "JSON is not a CycloneDX or SPDX SBOM");
  return -1;
}

static int sbom_parse_cyclonedx(cJSON *root, sbom_parse_t *parse,
                                cmdb_error_t *err) {
  cJSON *metadata;
  cJSON *component = NULL;
  cJSON *nested;

  (void)cmdb_str_copy(parse->spec_version, sizeof(parse->spec_version),
                      sbom_json_str(root, "specVersion"));
  metadata = cJSON_GetObjectItemCaseSensitive(root, "metadata");
  if (metadata != NULL && cJSON_IsObject(metadata)) {
    component = cJSON_GetObjectItemCaseSensitive(metadata, "component");
    if (component != NULL && cJSON_IsObject(component)) {
      sbom_suggest_artifact(parse, sbom_json_str(component, "name"));
    }
  }
  if (sbom_cyclonedx_components(
        parse, cJSON_GetObjectItemCaseSensitive(root, "components"), 0,
        err) != 0) {
    return -1;
  }
  if (component != NULL && cJSON_IsObject(component)) {
    nested = cJSON_GetObjectItemCaseSensitive(component, "components");
    if (nested != NULL) {
      if (sbom_cyclonedx_components(parse, nested, 1, err) != 0) {
        return -1;
      }
    }
  }
  return 0;
}

static int sbom_parse_spdx(cJSON *root, sbom_parse_t *parse,
                           cmdb_error_t *err) {
  const char *name;

  name = sbom_json_str(root, "name");
  if (name[0] != '\0') {
    sbom_suggest_artifact(parse, name);
  } else {
    sbom_suggest_artifact(parse, sbom_json_str(root, "documentNamespace"));
  }
  (void)cmdb_str_copy(parse->spec_version, sizeof(parse->spec_version),
                      sbom_json_str(root, "spdxVersion"));
  return sbom_spdx_packages(
    parse, cJSON_GetObjectItemCaseSensitive(root, "packages"), err);
}

static int sbom_app_compare(const void *left, const void *right) {
  const cmdb_agent_app_t *a = (const cmdb_agent_app_t *)left;
  const cmdb_agent_app_t *b = (const cmdb_agent_app_t *)right;

  return strcmp(a->app_key, b->app_key);
}

static void sbom_dedupe_apps(sbom_parse_t *parse) {
  size_t i;
  size_t write = 0;

  if (parse->count < 2) {
    return;
  }
  qsort(parse->items, parse->count, sizeof(*parse->items), sbom_app_compare);
  for (i = 0; i < parse->count; i++) {
    if (write > 0 &&
        strcmp(parse->items[write - 1].app_key,
               parse->items[i].app_key) == 0) {
      continue;
    }
    if (write != i) {
      parse->items[write] = parse->items[i];
    }
    write++;
  }
  parse->count = write;
}

static void sbom_audit(cmdb_db_t *db, const cmdb_sbom_import_result_t *result) {
  cJSON *detail;
  char *json;

  detail = cJSON_CreateObject();
  if (detail == NULL) {
    return;
  }
  cJSON_AddStringToObject(detail, "artifact", result->artifact);
  cJSON_AddStringToObject(detail, "ci_id", result->ci_id);
  cJSON_AddStringToObject(detail, "format", result->format);
  cJSON_AddStringToObject(detail, "report_id", result->report_id);
  cJSON_AddNumberToObject(detail, "components", (double)result->components);
  cJSON_AddNumberToObject(detail, "added", (double)result->added);
  cJSON_AddNumberToObject(detail, "removed", (double)result->removed);
  cJSON_AddNumberToObject(detail, "updated", (double)result->updated);
  cJSON_AddNumberToObject(detail, "skipped", (double)result->skipped);
  json = cJSON_PrintUnformatted(detail);
  cJSON_Delete(detail);
  if (json != NULL) {
    (void)cmdb_audit_add(db, cmdb_audit_actor(), "import-sbom", "agent",
                         result->agent_id, json, NULL);
    free(json);
  }
}

int cmdb_sbom_import(cmdb_db_t *db, const char *ci_id, const char *artifact,
                     const char *content, cmdb_sbom_import_result_t *out,
                     cmdb_error_t *err) {
  cJSON *root = NULL;
  sbom_parse_t parse;
  cmdb_sbom_import_result_t result;
  cmdb_agent_facts_t facts;
  cmdb_agent_report_t report;
  char content_hash[65];
  char artifact_buf[256];
  char machine_seed[512];
  char machine_hash[65];
  char machine_id[128];
  char format_label[96];
  char agent_id[37] = "";
  char os_name[128];
  char os_version[128];
  char artifact_seed[256];
  size_t seed_len;
  int created = 0;
  int exists = 0;
  int format_display;

  if (out != NULL) {
    memset(out, 0, sizeof(*out));
  }
  if (db == NULL || ci_id == NULL || content == NULL || content[0] == '\0' ||
      out == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT,
                   "Invalid SBOM import arguments");
    return -1;
  }
  if (strlen(content) > CMDB_SBOM_MAX_CONTENT) {
    cmdb_error_set(err, CMDB_ERR_LIMIT,
                   "SBOM exceeds the %u byte limit",
                   (unsigned int)CMDB_SBOM_MAX_CONTENT);
    return -1;
  }
  if (!cmdb_uuid_valid(ci_id)) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "CI ID must be a valid UUID");
    return -1;
  }
  if (cmdb_ci_exists(db, ci_id, &exists, err) != 0) {
    return -1;
  }
  if (!exists) {
    cmdb_error_set(err, CMDB_ERR_NOT_FOUND, "CI not found");
    return -1;
  }
  if (artifact != NULL && artifact[0] != '\0') {
    if (!sbom_text_valid(artifact, 255)) {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "SBOM artifact must be 1-255 characters without control characters");
      return -1;
    }
    sbom_field_copy(artifact_buf, sizeof(artifact_buf), artifact);
    if (artifact_buf[0] == '\0') {
      cmdb_error_set(err, CMDB_ERR_VALIDATION,
                     "SBOM artifact must not be blank");
      return -1;
    }
  } else {
    artifact_buf[0] = '\0';
  }
  if (cmdb_crypto_hash_hex(content, strlen(content), content_hash, err) != 0) {
    return -1;
  }
  root = cJSON_Parse(content);
  if (root == NULL) {
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Invalid SBOM JSON");
    return -1;
  }
  if (!cJSON_IsObject(root)) {
    cJSON_Delete(root);
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "SBOM must be a JSON object");
    return -1;
  }
  memset(&parse, 0, sizeof(parse));
  if (sbom_detect_format(root, &parse, err) != 0) {
    cJSON_Delete(root);
    return -1;
  }
  if (strcmp(parse.format, "cyclonedx") == 0) {
    if (sbom_parse_cyclonedx(root, &parse, err) != 0) {
      cJSON_Delete(root);
      free(parse.items);
      return -1;
    }
  } else {
    if (sbom_parse_spdx(root, &parse, err) != 0) {
      cJSON_Delete(root);
      free(parse.items);
      return -1;
    }
  }
  cJSON_Delete(root);
  root = NULL;
  sbom_dedupe_apps(&parse);
  if (artifact_buf[0] == '\0') {
    if (parse.suggested_artifact[0] != '\0') {
      sbom_field_copy(artifact_buf, sizeof(artifact_buf),
                      parse.suggested_artifact);
    }
    if (artifact_buf[0] == '\0') {
      (void)snprintf(artifact_seed, sizeof(artifact_seed), "sbom-%.12s",
                     content_hash);
      sbom_field_copy(artifact_buf, sizeof(artifact_buf), artifact_seed);
    }
  }
  if (artifact_buf[0] == '\0') {
    free(parse.items);
    cmdb_error_set(err, CMDB_ERR_VALIDATION, "Cannot determine SBOM artifact");
    return -1;
  }
  memset(&result, 0, sizeof(result));
  (void)cmdb_str_copy(result.ci_id, sizeof(result.ci_id), ci_id);
  (void)cmdb_str_copy(result.artifact, sizeof(result.artifact), artifact_buf);
  (void)cmdb_str_copy(result.format, sizeof(result.format), parse.format);
  (void)cmdb_str_copy(result.spec_version, sizeof(result.spec_version),
                      parse.spec_version);
  (void)cmdb_str_copy(result.content_checksum, sizeof(result.content_checksum),
                      content_hash);
  result.components = parse.count;
  result.skipped = parse.skipped;

  seed_len = strlen(ci_id);
  memcpy(machine_seed, ci_id, seed_len);
  machine_seed[seed_len++] = '\0';
  {
    size_t artifact_len = strlen(artifact_buf);
    memcpy(machine_seed + seed_len, artifact_buf, artifact_len);
    seed_len += artifact_len;
  }
  if (cmdb_crypto_hash_hex(machine_seed, seed_len, machine_hash, err) != 0) {
    free(parse.items);
    return -1;
  }
  (void)snprintf(machine_id, sizeof(machine_id), "sbom:%.32s", machine_hash);

  memset(&facts, 0, sizeof(facts));
  (void)cmdb_str_copy(facts.display_name, sizeof(facts.display_name),
                      artifact_buf);
  (void)cmdb_str_copy(facts.hostname, sizeof(facts.hostname), artifact_buf);
  (void)cmdb_str_copy(facts.machine_id, sizeof(facts.machine_id), machine_id);
  (void)cmdb_str_copy(facts.os_family, sizeof(facts.os_family), "sbom");
  if (parse.os_set) {
    (void)cmdb_str_copy(os_name, sizeof(os_name), parse.os_name);
    (void)cmdb_str_copy(os_version, sizeof(os_version), parse.os_version);
  } else {
    format_display = strcmp(parse.format, "cyclonedx") == 0;
    (void)cmdb_str_copy(os_name, sizeof(os_name),
                        format_display ? "CycloneDX SBOM" : "SPDX SBOM");
    (void)cmdb_str_copy(os_version, sizeof(os_version), parse.spec_version);
  }
  sbom_field_copy(facts.os_name, sizeof(facts.os_name), os_name);
  sbom_field_copy(facts.os_version, sizeof(facts.os_version), os_version);
  {
    const char *label = strcmp(parse.format, "cyclonedx") == 0
                          ? "CycloneDX"
                          : "SPDX";
    if (parse.spec_version[0] != '\0') {
      (void)snprintf(format_label, sizeof(format_label), "%s %s", label,
                     parse.spec_version);
    } else {
      (void)cmdb_str_copy(format_label, sizeof(format_label), label);
    }
    sbom_field_copy(facts.agent_version, sizeof(facts.agent_version),
                    format_label);
  }
  if (cmdb_agent_import_upsert(db, &facts, ci_id, agent_id, &created,
                               err) != 0) {
    free(parse.items);
    return -1;
  }
  if (cmdb_agent_report(db, agent_id, &facts, NULL, parse.items, parse.count,
                        "", 1, CMDB_AGENT_RETENTION_DAYS,
                        CMDB_AGENT_RETENTION_REPORTS, &report, err) != 0) {
    if (created) {
      cmdb_error_t cleanup_err;
      cmdb_error_clear(&cleanup_err);
      (void)cmdb_agent_delete(db, agent_id, &cleanup_err);
    }
    free(parse.items);
    return -1;
  }
  if (cmdb_artifact_record_import(
        db, agent_id, ci_id, artifact_buf, result.format, result.spec_version,
        result.content_checksum, result.components, result.skipped, err) != 0) {
    if (created) {
      cmdb_error_t cleanup_err;
      cmdb_error_clear(&cleanup_err);
      (void)cmdb_agent_delete(db, agent_id, &cleanup_err);
    }
    free(parse.items);
    return -1;
  }
  free(parse.items);
  (void)cmdb_str_copy(result.agent_id, sizeof(result.agent_id), agent_id);
  (void)cmdb_str_copy(result.report_id, sizeof(result.report_id), report.id);
  result.added = report.added_count;
  result.removed = report.removed_count;
  result.updated = report.updated_count;
  sbom_audit(db, &result);
  *out = result;
  return 0;
}
