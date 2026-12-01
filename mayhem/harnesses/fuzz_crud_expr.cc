// CRUD expression strings through the public DevAPI: Collection.find/modify/remove and
// Table.select/update with fuzzed criteria, projections, sort and set expressions. The
// strings are parsed when the statement is sent (cdk/parser/expr_parser.cc, tokenizer.cc,
// common/op_impl.h, cdk/protocol/mysqlx/crud.cc), so the harness opens a session on the
// fake server first (canned AuthenticateOk; the statement's reply is EOF).
//
// data[0] selects the clause; data[1..] is the expression text.
#include <cstdint>
#include <mysqlx/xdevapi.h>
#include "fake_server.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  fz::FakeServer &srv = fz::server();
  std::string uri = "mysqlx://u:p@(" + srv.path + ")/db?connection-attributes=false&compression=disabled";
  std::string expr((const char *)data + 1, size - 1);
  int which = data[0] % 10;

  srv.start(fz::frame(fz::kAuthOk));
  try {
    mysqlx::Session sess(uri);
    mysqlx::Schema db = sess.getSchema("db");
    mysqlx::Collection coll = db.getCollection("c");
    mysqlx::Table tbl = db.getTable("t");
    switch (which) {
      case 0: coll.find(expr).execute(); break;
      case 1: coll.find().fields(expr).execute(); break;
      case 2: coll.find().sort(expr).execute(); break;
      case 3: coll.find().groupBy(expr).having("true").execute(); break;
      case 4: coll.modify("true").set("$.a", mysqlx::expr(expr)).execute(); break;
      case 5: coll.modify("true").unset(expr).execute(); break;
      case 6: coll.remove(expr).execute(); break;
      case 7: tbl.select(expr).execute(); break;
      case 8: tbl.select().where(expr).orderBy(expr).execute(); break;
      default: tbl.update().set("a", mysqlx::expr(expr)).where("true").execute(); break;
    }
  } catch (const mysqlx::Error &) {
  } catch (const std::exception &) {
  }
  srv.finish();
  return 0;
}
