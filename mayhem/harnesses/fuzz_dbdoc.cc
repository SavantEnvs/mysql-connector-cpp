// mysqlx::DbDoc built from a JSON string (devapi/document.cc -> cdk/parser/json_parser.cc),
// then every field walked and the document printed back.
#include <cstdint>
#include <sstream>
#include <mysqlx/xdevapi.h>
#include "devapi_consume.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  try {
    mysqlx::DbDoc doc(std::string((const char *)data, size));
    std::ostringstream os;
    fz::consume_value(mysqlx::Value(doc), os);
    os << doc;
  } catch (const mysqlx::Error &) {
  } catch (const std::exception &) {
  }
  return 0;
}
