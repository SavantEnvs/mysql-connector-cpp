// C-callable glue for fuzz_xapi.c around the shared fake server.
#include <cstdint>
#include <string>
#include "fake_server.h"

static std::string g_url;

extern "C" const char *fz_server_start(const uint8_t *data, size_t size) {
  fz::FakeServer &srv = fz::server();
  g_url = "mysqlx://u:p@(" + srv.path + ")/db?connection-attributes=false&compression=disabled";
  srv.start(fz::frame(fz::kAuthOk) + std::string((const char *)data, size));
  return g_url.c_str();
}

extern "C" void fz_server_finish(void) { fz::server().finish(); }
