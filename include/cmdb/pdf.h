#ifndef CMDB_PDF_H
#define CMDB_PDF_H

#include "cmdb/error.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Writes a simple landscape A4 table report with a title, subtitle, and
 * column headings. cells is row-major with column_count entries per row. */
int cmdb_pdf_write_report(const char *path, const char *title,
                          const char *subtitle, const char *const *headers,
                          const double *widths, size_t column_count,
                          const char *const *cells, size_t row_count,
                          cmdb_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* CMDB_PDF_H */
