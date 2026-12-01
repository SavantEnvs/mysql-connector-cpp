// mysqlx::Session result reading after a canned successful handshake. The fake server
// answers the handshake (compression CapabilitiesSet Ok when compression is on, then
// AuthenticateOk), then the fuzz bytes are its replies to one statement: result-set
// metadata, rows, notices/warnings, FetchDone, StmtExecuteOk, and compressed frames.
// Reaches cdk/protocol/mysqlx/rset.cc, cdk/mysqlx/result.cc, cdk/core/codec.cc and
// devapi/result.cc value decoding.
//
// data[0]: bits 0-1 compression (as fuzz_session), bits 2-3 statement kind
// (SQL / collection find / table select / SQL); data[1..]: server replies.
#include <cstdint>
#include <sstream>
#include <mysqlx/xdevapi.h>
#include "fake_server.h"
#include "devapi_consume.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  fz::FakeServer &srv = fz::server();
  static const char *algs[] = {nullptr, "lz4_message", "zstd_stream", "deflate_stream"};
  const char *alg = algs[data[0] & 3];
  int kind = (data[0] >> 2) & 3;
  std::string uri = "mysqlx://u:p@(" + srv.path + ")/db?connection-attributes=false&compression=";
  uri += alg ? std::string("required&compression-algorithms=") + alg : "disabled";

  std::string stream;
  if (alg) stream += fz::frame(fz::kOk);  // compression CapabilitiesSet accepted
  stream += fz::frame(fz::kAuthOk);
  stream.append((const char *)data + 1, size - 1);

  srv.start(std::move(stream));
  try {
    mysqlx::Session sess(uri);
    std::ostringstream os;
    if (kind == 1) {
      mysqlx::DocResult res = sess.getSchema("db").getCollection("c").find().execute();
      for (mysqlx::DbDoc d : res.fetchAll()) {
        fz::consume_value(mysqlx::Value(d), os);
        os << d;
      }
      for (auto w : res.getWarnings()) os << w.getCode() << w.getMessage();
    } else if (kind == 2) {
      mysqlx::RowResult res = sess.getSchema("db").getTable("t").select().execute();
      unsigned n = res.getColumnCount();
      for (unsigned i = 0; i < n; ++i) os << res.getColumn(i).getColumnLabel();
      for (mysqlx::Row r : res.fetchAll())
        for (unsigned i = 0; i < r.colCount(); ++i) fz::consume_value(r[i], os);
    } else {
      mysqlx::SqlResult res = sess.sql("select 1").execute();
      fz::consume_rows(res, os);
    }
  } catch (const mysqlx::Error &) {
  } catch (const std::exception &) {
  }
  srv.finish();
  return 0;
}
