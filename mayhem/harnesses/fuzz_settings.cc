// Connection settings parsing without connecting: mysqlx::SessionSettings(uri)
// (cdk/parser/uri_parser.cc, common/session.cc option validation) and
// mysqlx::ClientSettings(uri, json) (pooling-options JSON). Input: "<uri>\0<json>".
#include <cstdint>
#include <cstring>
#include <sstream>
#include <mysqlx/xdevapi.h>

using mysqlx::SessionOption;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *p = (const char *)data;
  const char *nul = (const char *)memchr(p, 0, size);
  std::string uri(p, nul ? (size_t)(nul - p) : size);
  std::string json = nul ? std::string(nul + 1, size - (nul - p) - 1) : std::string("{}");
  std::ostringstream os;
  try {
    mysqlx::SessionSettings s(uri);
    for (auto o : {SessionOption::HOST, SessionOption::PORT, SessionOption::SOCKET,
                   SessionOption::USER, SessionOption::PWD, SessionOption::DB,
                   SessionOption::SSL_MODE, SessionOption::SSL_CA, SessionOption::AUTH,
                   SessionOption::CONNECT_TIMEOUT, SessionOption::CONNECTION_ATTRIBUTES,
                   SessionOption::COMPRESSION, SessionOption::COMPRESSION_ALGORITHMS,
                   SessionOption::PRIORITY}) {
      if (s.has_option(o)) os << s.find(o);
    }
  } catch (const mysqlx::Error &) {
  } catch (const std::exception &) {
  }
  try {
    mysqlx::ClientSettings c(uri, json.c_str());
    os << c.has_option(mysqlx::ClientOption::POOL_MAX_SIZE);
  } catch (const mysqlx::Error &) {
  } catch (const std::exception &) {
  }
  return 0;
}
