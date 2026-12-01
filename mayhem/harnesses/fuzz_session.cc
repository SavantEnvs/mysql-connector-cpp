// mysqlx::Session against a fake X Protocol server: the fuzz input is the raw byte stream
// the "server" sends, from the first byte of the handshake on. Reaches frame header/size
// validation and compressed-frame handling (cdk/protocol/mysqlx/protocol.cc,
// protocol_compression.cc), capability/auth replies and result decoding.
//
// data[0]: bits 0-1 select compression (disabled / lz4_message / zstd_stream /
// deflate_stream, the last three with compression=required); data[1..]: server stream.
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
  std::string uri = "mysqlx://u:p@(" + srv.path + ")/db?connection-attributes=false&compression=";
  uri += alg ? std::string("required&compression-algorithms=") + alg : "disabled";

  srv.start(std::string((const char *)data + 1, size - 1));
  try {
    mysqlx::Session sess(uri);
    std::ostringstream os;
    mysqlx::SqlResult res = sess.sql("select 1").execute();
    fz::consume_rows(res, os);
  } catch (const mysqlx::Error &) {
  } catch (const std::exception &) {
  }
  srv.finish();
  return 0;
}
