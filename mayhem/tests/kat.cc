// Known-answer functional test for mysql-connector-cpp, through the public X DevAPI.
// Each check prints "PASS <name>" or "FAIL <name>"; mayhem/test.sh counts them.
// Checks: JSON document parsing, connection-URI parsing, and decoding a canned
// result set (int + string columns) served by the fake X Protocol server, plus the
// rejection of malformed frames (zero-length and oversized frame headers).
#include <cstdio>
#include <string>
#include <mysqlx/xdevapi.h>
#include "fake_server.h"

using namespace mysqlx;

static int g_fail = 0;
static void check(bool ok, const char *name) {
  printf("%s %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) ++g_fail;
}

static std::string varint(uint64_t v) {
  std::string s;
  while (v >= 0x80) { s.push_back((char)(v | 0x80)); v >>= 7; }
  s.push_back((char)v);
  return s;
}
static std::string field_bytes(int no, const std::string &b) {
  return varint((uint64_t)(no << 3 | 2)) + varint(b.size()) + b;
}
static std::string field_varint(int no, uint64_t v) {
  return varint((uint64_t)(no << 3)) + varint(v);
}

static std::string uri_for(const fz::FakeServer &srv) {
  return "mysqlx://u:p@(" + srv.path + ")/db?connection-attributes=false&compression=disabled";
}

int main() {
  // 1. JSON documents
  try {
    DbDoc d(std::string("{\"a\": 42, \"b\": \"xyz\", \"c\": [1, 2, 3], \"d\": {\"e\": true}}"));
    check(d.hasField("a") && d["a"].get<int>() == 42, "dbdoc_int");
    check(d["b"].get<std::string>() == "xyz", "dbdoc_string");
    check(d["c"].elementCount() == 3 && d["c"][2].get<int>() == 3, "dbdoc_array");
    check(d["d"].getType() == Value::DOCUMENT && DbDoc(d["d"])["e"].get<bool>(), "dbdoc_subdoc");
    check(!d.hasField("zz"), "dbdoc_missing_field");
  } catch (const std::exception &e) {
    printf("exception: %s\n", e.what());
    check(false, "dbdoc");
  }
  {
    bool threw = false;
    try { DbDoc bad(std::string("{\"a\": ")); bad.hasField("a"); } catch (const Error &) { threw = true; }
    check(threw, "dbdoc_rejects_truncated");
  }

  // 2. connection URI
  try {
    SessionSettings s("mysqlx://alice:secret@db.example:33070/shop?ssl-mode=disabled");
    check(s.find(SessionOption::HOST).get<std::string>() == "db.example", "uri_host");
    check(s.find(SessionOption::PORT).get<unsigned>() == 33070, "uri_port");
    check(s.find(SessionOption::USER).get<std::string>() == "alice", "uri_user");
    check(s.find(SessionOption::PWD).get<std::string>() == "secret", "uri_pwd");
    check(s.find(SessionOption::DB).get<std::string>() == "shop", "uri_db");
  } catch (const std::exception &e) {
    printf("exception: %s\n", e.what());
    check(false, "uri");
  }
  {
    bool threw = false;
    try { SessionSettings bad("mysqlx://u@host:99999999/"); } catch (const Error &) { threw = true; }
    check(threw, "uri_rejects_bad_port");
  }

  fz::FakeServer &srv = fz::server();

  // 3. canned result set: columns a SINT, s BYTES; one row (-7, "hi")
  {
    std::string stream = fz::frame(fz::kAuthOk);
    stream += fz::frame(12, field_varint(1, 1) + field_bytes(2, "a"));
    stream += fz::frame(12, field_varint(1, 7) + field_bytes(2, "s"));
    stream += fz::frame(13, field_bytes(1, varint(13)) + field_bytes(1, std::string("hi\0", 3)));
    stream += fz::frame(14);
    stream += fz::frame(17);
    srv.start(stream);
    try {
      Session sess(uri_for(srv));
      SqlResult res = sess.sql("select a, s from t").execute();
      check(res.getColumnCount() == 2, "result_column_count");
      check(res.getColumn(0).getColumnLabel() == "a" && res.getColumn(1).getColumnLabel() == "s",
            "result_column_names");
      Row r = res.fetchOne();
      check(bool(r) && r[0].get<int>() == -7, "result_sint_value");
      check(bool(r) && r[1].get<std::string>() == "hi", "result_string_value");
      check(!res.fetchOne(), "result_single_row");
    } catch (const std::exception &e) {
      printf("exception: %s\n", e.what());
      check(false, "result");
    }
    srv.finish();
  }

  // 4. malformed frames are rejected with an error
  const std::string bad_frames[] = {
      std::string("\x00\x00\x00\x00\x04", 5),          // zero-length header
      std::string("\xff\xff\xff\x7f\x04", 5),          // oversized frame
  };
  int i = 0;
  for (const auto &bad : bad_frames) {
    srv.start(bad);
    bool threw = false;
    try { Session sess(uri_for(srv)); } catch (const Error &) { threw = true; }
    srv.finish();
    std::string name = "rejects_malformed_frame_" + std::to_string(i++);
    check(threw, name.c_str());
  }

  printf("KAT done, %d failed\n", g_fail);
  return g_fail ? 1 : 0;
}
