#include "cmdb/pdf.h"

#include "cmdb/util.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PDF_PAGE_WIDTH 841.89
#define PDF_PAGE_HEIGHT 595.28
#define PDF_MARGIN 24.0
#define PDF_ROW_HEIGHT 14.0
#define PDF_BOTTOM_LIMIT 30.0
#define PDF_HEADER_Y 512.0
#define PDF_HEADER_BASELINE 518.0
#define PDF_FIRST_ROW_BASELINE 500.0

static size_t pdf_utf8_decode(const unsigned char *text, size_t len,
                              unsigned int *out) {
  unsigned char c;
  if (len == 0) {
    *out = 0;
    return 0;
  }
  c = text[0];
  if (c < 0x80) {
    *out = c;
    return 1;
  }
  if ((c & 0xe0) == 0xc0 && len >= 2 && (text[1] & 0xc0) == 0x80) {
    *out = ((unsigned int)(c & 0x1f) << 6) | (unsigned int)(text[1] & 0x3f);
    return 2;
  }
  if ((c & 0xf0) == 0xe0 && len >= 3 && (text[1] & 0xc0) == 0x80 &&
      (text[2] & 0xc0) == 0x80) {
    *out = ((unsigned int)(c & 0x0f) << 12) |
           ((unsigned int)(text[1] & 0x3f) << 6) |
           (unsigned int)(text[2] & 0x3f);
    return 3;
  }
  if ((c & 0xf8) == 0xf0 && len >= 4 && (text[1] & 0xc0) == 0x80 &&
      (text[2] & 0xc0) == 0x80 && (text[3] & 0xc0) == 0x80) {
    *out = ((unsigned int)(c & 0x07) << 18) |
           ((unsigned int)(text[1] & 0x3f) << 12) |
           ((unsigned int)(text[2] & 0x3f) << 6) |
           (unsigned int)(text[3] & 0x3f);
    return 4;
  }
  *out = '?';
  return 1;
}

static void pdf_append_byte(cmdb_strbuf_t *sb, unsigned char c) {
  char text[2];
  text[0] = (char)c;
  text[1] = '\0';
  cmdb_strbuf_append_n(sb, text, 1);
}

static void pdf_append_string(cmdb_strbuf_t *sb, const char *text,
                              int max_chars) {
  const unsigned char *data;
  size_t len;
  size_t pos = 0;
  size_t total = 0;
  size_t keep;
  size_t written = 0;
  int truncated;

  if (text == NULL) {
    text = "";
  }
  data = (const unsigned char *)text;
  len = strlen(text);
  while (pos < len) {
    unsigned int cp = 0;
    size_t used = pdf_utf8_decode(data + pos, len - pos, &cp);
    if (used == 0) {
      break;
    }
    pos += used;
    total++;
  }
  if (max_chars < 1) {
    max_chars = 1;
  }
  truncated = total > (size_t)max_chars;
  keep = truncated ? (size_t)(max_chars > 3 ? max_chars - 3 : 0) : total;

  cmdb_strbuf_append(sb, "(");
  pos = 0;
  while (pos < len && written < keep) {
    unsigned int cp = 0;
    size_t used = pdf_utf8_decode(data + pos, len - pos, &cp);
    if (used == 0) {
      break;
    }
    pos += used;
    written++;
    if (cp >= 32 && cp <= 126) {
      if (cp == '(' || cp == ')' || cp == '\\') {
        pdf_append_byte(sb, '\\');
      }
      pdf_append_byte(sb, (unsigned char)cp);
    } else if (cp >= 160 && cp <= 255) {
      pdf_append_byte(sb, (unsigned char)cp);
    } else {
      pdf_append_byte(sb, '?');
    }
  }
  if (truncated) {
    cmdb_strbuf_append(sb, "...");
  }
  cmdb_strbuf_append(sb, ")");
}

static int pdf_chars_for_width(double width, double font_size) {
  int count = (int)(width / (font_size * 0.52));
  if (count < 1) {
    count = 1;
  }
  return count;
}

static void pdf_draw_text(cmdb_strbuf_t *sb, const char *font, double size,
                          double x, double y, const char *text,
                          double max_width) {
  cmdb_strbuf_appendf(sb, "BT /%s %.2f Tf 1 0 0 1 %.2f %.2f Tm ", font, size,
                      x, y);
  pdf_append_string(sb, text, pdf_chars_for_width(max_width, size));
  cmdb_strbuf_append(sb, " Tj ET\n");
}

static void pdf_draw_single_line(cmdb_strbuf_t *sb, double y, double width) {
  cmdb_strbuf_appendf(sb, "0.75 G 0.4 w %.2f %.2f m %.2f %.2f l S 0 G\n",
                      PDF_MARGIN, y, PDF_MARGIN + width, y);
}

static cmdb_strbuf_t *pdf_new_page(const char *title, const char *subtitle,
                                   const char *const *headers,
                                   const double *widths,
                                   size_t column_count, size_t page_number) {
  cmdb_strbuf_t *page = cmdb_malloc(sizeof(*page));
  double total_width = 0;
  double x = PDF_MARGIN;
  size_t column;

  if (page == NULL) {
    return NULL;
  }
  cmdb_strbuf_init(page);
  for (column = 0; column < column_count; column++) {
    total_width += widths[column];
  }
  cmdb_strbuf_appendf(page, "0.15 g %.2f %.2f %.2f %.2f re f 0 g\n",
                      PDF_MARGIN, PDF_PAGE_HEIGHT - 58.0, total_width, 34.0);
  pdf_draw_text(page, "F2", 16.0, PDF_MARGIN + 4.0,
                PDF_PAGE_HEIGHT - 39.0, title, total_width - 8.0);
  pdf_draw_text(page, "F1", 8.0, PDF_MARGIN + 4.0,
                PDF_PAGE_HEIGHT - 52.0, subtitle, total_width - 8.0);
  cmdb_strbuf_appendf(page, "0.92 g %.2f %.2f %.2f %.2f re f 0 g\n",
                      PDF_MARGIN, PDF_HEADER_Y, total_width, 18.0);
  for (column = 0; column < column_count; column++) {
    pdf_draw_text(page, "F2", 7.5, x + 2.0, PDF_HEADER_BASELINE,
                  headers[column], widths[column] - 4.0);
    x += widths[column];
  }
  pdf_draw_single_line(page, PDF_HEADER_Y, total_width);
  cmdb_strbuf_appendf(
    page,
    "BT /F1 7.0 Tf 1 0 0 1 %.2f 16.00 Tm (Page %zu) Tj ET\n",
    PDF_MARGIN, page_number);
  return page;
}

int cmdb_pdf_write_report(const char *path, const char *title,
                          const char *subtitle, const char *const *headers,
                          const double *widths, size_t column_count,
                          const char *const *cells, size_t row_count,
                          cmdb_error_t *err) {
  cmdb_strbuf_t **pages = NULL;
  size_t page_count = 0;
  size_t page_capacity = 0;
  size_t row;
  double total_width = 0;
  cmdb_strbuf_t output;
  char **objects = NULL;
  size_t *lengths = NULL;
  size_t object_count;
  size_t *offsets = NULL;
  size_t i;
  size_t column;
  double x = PDF_MARGIN;
  double y = PDF_FIRST_ROW_BASELINE;
  cmdb_strbuf_t *page = NULL;

  if (path == NULL || path[0] == '\0' || title == NULL ||
      headers == NULL || widths == NULL || column_count == 0) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid PDF report");
    return -1;
  }
  if (row_count > 0 && cells == NULL) {
    cmdb_error_set(err, CMDB_ERR_INVALID_ARGUMENT, "Invalid PDF report rows");
    return -1;
  }
  for (column = 0; column < column_count; column++) {
    total_width += widths[column];
  }
  if (total_width > PDF_PAGE_WIDTH - 2.0 * PDF_MARGIN + 0.5) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "PDF table is too wide");
    return -1;
  }
  for (row = 0; row < row_count; row++) {
    if (page == NULL || y < PDF_BOTTOM_LIMIT) {
      page = pdf_new_page(title, subtitle, headers, widths, column_count,
                          page_count + 1);
      if (page == NULL) {
        goto fail;
      }
      if (page_count == page_capacity) {
        size_t next = page_capacity == 0 ? 8 : page_capacity * 2;
        pages = cmdb_realloc(pages, next * sizeof(*pages));
        page_capacity = next;
      }
      pages[page_count++] = page;
      x = PDF_MARGIN;
      y = PDF_FIRST_ROW_BASELINE;
    }
    x = PDF_MARGIN;
    for (column = 0; column < column_count; column++) {
      const char *value = cells[row * column_count + column];
      pdf_draw_text(page, "F1", 7.5, x + 2.0, y, value != NULL ? value : "",
                    widths[column] - 4.0);
      x += widths[column];
    }
    y -= PDF_ROW_HEIGHT;
    pdf_draw_single_line(page, y + 9.0, total_width);
  }
  if (page == NULL) {
    page = pdf_new_page(title, subtitle, headers, widths, column_count, 1);
    if (page == NULL) {
      goto fail;
    }
    if (page_count == page_capacity) {
      size_t next = page_capacity == 0 ? 8 : page_capacity * 2;
      pages = cmdb_realloc(pages, next * sizeof(*pages));
      page_capacity = next;
    }
    pages[page_count++] = page;
    pdf_draw_text(page, "F1", 9.0, PDF_MARGIN + 4.0,
                  PDF_FIRST_ROW_BASELINE, "No rows to display.", total_width);
  }

  object_count = 4 + page_count * 2;
  objects = cmdb_calloc(object_count, sizeof(*objects));
  lengths = cmdb_calloc(object_count, sizeof(*lengths));
  offsets = cmdb_calloc(object_count + 1, sizeof(*offsets));
  if (objects == NULL || lengths == NULL || offsets == NULL) {
    cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot allocate PDF objects");
    goto fail;
  }
  objects[0] = cmdb_strdup("<< /Type /Catalog /Pages 2 0 R >>");
  {
    cmdb_strbuf_t pages_obj;
    cmdb_strbuf_init(&pages_obj);
    cmdb_strbuf_append(&pages_obj, "<< /Type /Pages /Kids [");
    for (i = 0; i < page_count; i++) {
      cmdb_strbuf_appendf(&pages_obj, "%zu 0 R ", 5 + i * 2);
    }
    cmdb_strbuf_appendf(&pages_obj, "] /Count %zu >>", page_count);
    objects[1] = cmdb_strbuf_steal(&pages_obj);
  }
  objects[2] = cmdb_strdup("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  objects[3] = cmdb_strdup("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");
  for (i = 0; i < page_count; i++) {
    cmdb_strbuf_t page_obj;
    cmdb_strbuf_t content_obj;
    size_t page_id = 5 + i * 2;
    size_t content_id = page_id + 1;
    cmdb_strbuf_init(&page_obj);
    cmdb_strbuf_appendf(
      &page_obj,
      "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] "
      "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
      "/Contents %zu 0 R >>",
      PDF_PAGE_WIDTH, PDF_PAGE_HEIGHT, content_id);
    objects[page_id - 1] = cmdb_strbuf_steal(&page_obj);
    cmdb_strbuf_init(&content_obj);
    cmdb_strbuf_appendf(&content_obj, "<< /Length %zu >>\nstream\n",
                        pages[i]->len);
    cmdb_strbuf_append_n(&content_obj, pages[i]->data, pages[i]->len);
    cmdb_strbuf_append(&content_obj, "\nendstream");
    objects[content_id - 1] = cmdb_strbuf_steal(&content_obj);
  }
  for (i = 0; i < object_count; i++) {
    if (objects[i] == NULL) {
      cmdb_error_set(err, CMDB_ERR_INTERNAL, "Cannot build PDF object");
      goto fail;
    }
    lengths[i] = strlen(objects[i]);
  }
  cmdb_strbuf_init(&output);
  cmdb_strbuf_append(&output, "%PDF-1.4\n");
  pdf_append_byte(&output, '%');
  pdf_append_byte(&output, 0xe2);
  pdf_append_byte(&output, 0xe3);
  pdf_append_byte(&output, 0xcf);
  pdf_append_byte(&output, 0xd3);
  cmdb_strbuf_append(&output, "\n");
  for (i = 0; i < object_count; i++) {
    offsets[i + 1] = output.len;
    cmdb_strbuf_appendf(&output, "%zu 0 obj\n", i + 1);
    cmdb_strbuf_append_n(&output, objects[i], lengths[i]);
    cmdb_strbuf_append(&output, "\nendobj\n");
  }
  offsets[0] = output.len;
  cmdb_strbuf_appendf(&output, "xref\n0 %zu\n", object_count + 1);
  cmdb_strbuf_append(&output, "0000000000 65535 f \n");
  for (i = 1; i <= object_count; i++) {
    cmdb_strbuf_appendf(&output, "%010zu 00000 n \n", offsets[i]);
  }
  cmdb_strbuf_appendf(&output,
                      "trailer\n<< /Size %zu /Root 1 0 R >>\nstartxref\n%zu\n"
                      "%%%%EOF\n",
                      object_count + 1, offsets[0]);
  if (cmdb_file_write_atomic(path, output.data, output.len, 0600, err) != 0) {
    cmdb_strbuf_free(&output);
    goto fail;
  }
  cmdb_strbuf_free(&output);
  for (i = 0; i < page_count; i++) {
    cmdb_strbuf_free(pages[i]);
    free(pages[i]);
  }
  free(pages);
  for (i = 0; i < object_count; i++) {
    free(objects[i]);
  }
  free(objects);
  free(lengths);
  free(offsets);
  return 0;

fail:
  if (pages != NULL) {
    for (i = 0; i < page_count; i++) {
      if (pages[i] != NULL) {
        cmdb_strbuf_free(pages[i]);
        free(pages[i]);
      }
    }
    free(pages);
  }
  if (objects != NULL) {
    for (i = 0; i < object_count; i++) {
      free(objects[i]);
    }
    free(objects);
  }
  free(lengths);
  free(offsets);
  return -1;
}
