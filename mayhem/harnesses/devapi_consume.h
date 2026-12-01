// Shared helpers: consume a DevAPI result completely (metadata, every value, warnings).
#pragma once
#include <mysqlx/xdevapi.h>
#include <sstream>

namespace fz {

static inline void consume_value(const mysqlx::Value &v, std::ostream &os, int depth = 0) {
  if (depth > 32) return;
  switch (v.getType()) {
    case mysqlx::Value::DOCUMENT: {
      mysqlx::DbDoc d = v;
      for (auto f : d) {
        os << f;
        consume_value(d[f], os, depth + 1);
      }
      break;
    }
    case mysqlx::Value::ARRAY:
      for (const auto &e : v) consume_value(e, os, depth + 1);
      break;
    case mysqlx::Value::RAW: {
      auto b = v.getRawBytes();
      os << b.size();
      break;
    }
    default:
      os << v;
  }
}

template <class R>
static inline void consume_rows(R &res, std::ostream &os) {
  do {
    if (res.hasData()) {
      unsigned n = res.getColumnCount();
      for (unsigned i = 0; i < n; ++i) {
        const mysqlx::Column &c = res.getColumn(i);
        os << c.getColumnLabel() << c.getColumnName() << c.getTableName()
           << c.getSchemaName() << (int)c.getType() << c.getLength()
           << c.getFractionalDigits() << c.isNumberSigned() << c.isPadded();
        try { os << c.getCollationName() << c.getCharacterSetName(); } catch (...) {}
      }
      for (mysqlx::Row r : res.fetchAll()) {
        for (unsigned i = 0; i < r.colCount(); ++i) consume_value(r[i], os);
      }
    }
    os << res.getAffectedItemsCount();
    for (auto w : res.getWarnings()) os << w.getCode() << w.getMessage();
  } while (res.nextResult());
}

}  // namespace fz
