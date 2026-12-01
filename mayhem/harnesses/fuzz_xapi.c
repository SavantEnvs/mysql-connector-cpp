/* XAPI (C) client on the fake X Protocol server: canned AuthenticateOk, then the fuzz
   bytes are the server's replies to one SQL statement. Every column is read with every
   getter (xapi/result.cc, xapi/mysqlx.cc), then the next result set. */
#include <stdint.h>
#include <stddef.h>
#include <mysqlx/xapi.h>

const char *fz_server_start(const uint8_t *data, size_t size);
void fz_server_finish(void);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *url = fz_server_start(data, size);
  mysqlx_error_t *err = NULL;
  mysqlx_session_t *sess = mysqlx_get_session_from_url(url, &err);
  if (!sess) {
    if (err) mysqlx_free(err);
    fz_server_finish();
    return 0;
  }
  mysqlx_result_t *res = mysqlx_sql(sess, "select 1", MYSQLX_NULL_TERMINATED);
  if (res) {
    do {
      uint32_t cols = mysqlx_column_get_count(res);
      for (uint32_t i = 0; i < cols; ++i) {
        (void)mysqlx_column_get_type(res, i);
        (void)mysqlx_column_get_name(res, i);
        (void)mysqlx_column_get_collation(res, i);
      }
      mysqlx_row_t *row;
      while ((row = mysqlx_row_fetch_one(res)) != NULL) {
        for (uint32_t i = 0; i < cols; ++i) {
          char buf[256];
          size_t len = sizeof buf;
          int64_t s; uint64_t u; float f; double d;
          (void)mysqlx_get_bytes(row, i, 0, buf, &len);
          len = sizeof buf;
          (void)mysqlx_get_bytes(row, i, 1, buf, &len);
          (void)mysqlx_get_sint(row, i, &s);
          (void)mysqlx_get_uint(row, i, &u);
          (void)mysqlx_get_float(row, i, &f);
          (void)mysqlx_get_double(row, i, &d);
        }
      }
      mysqlx_error_t *w;
      while ((w = mysqlx_result_next_warning(res)) != NULL) {
        (void)mysqlx_error_message(w);
        (void)mysqlx_error_num(w);
      }
    } while (mysqlx_next_result(res) == RESULT_OK);
  }
  mysqlx_session_close(sess);
  fz_server_finish();
  return 0;
}
