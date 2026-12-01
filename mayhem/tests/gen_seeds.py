#!/usr/bin/env python3
"""Regenerate the committed seed corpora under mayhem/<target>/testsuite/.

X Protocol frame: 4-byte little-endian length (type byte + payload), type byte, protobuf.
Server message types: Ok=0 Error=1 AuthOk=4 Notice=11 ColumnMetaData=12 Row=13
FetchDone=14 FetchDoneMoreResultsets=16 StmtExecuteOk=17 Compression=19.
"""
import os, struct, sys, zlib

def varint(v):
    out = b""
    while v >= 0x80:
        out += bytes([(v & 0x7f) | 0x80]); v >>= 7
    return out + bytes([v])

def fb(no, b): return varint(no << 3 | 2) + varint(len(b)) + b
def fv(no, v): return varint(no << 3) + varint(v)
def zz(v): return (v << 1) ^ (v >> 63)
def frame(t, p=b""): return struct.pack("<I", len(p) + 1) + bytes([t]) + p

OK, AUTHOK = frame(0), frame(4)
def meta(t, name, **kw):
    p = fv(1, t) + fb(2, name)
    if "coll" in kw: p += fv(8, kw["coll"])
    if "frac" in kw: p += fv(9, kw["frac"])
    if "ctype" in kw: p += fv(12, kw["ctype"])
    return frame(12, p)
def row(*cols): return frame(13, b"".join(fb(1, c) for c in cols))

# warning notice (Frame type=1 Warning, scope LOCAL)
warning = frame(11, fv(1, 1) + fv(2, 2) + fb(3, fv(1, 2) + fv(2, 1287) + fb(3, b"deprecated")))
rows_rs = (meta(1, b"a") + meta(2, b"u") + meta(7, b"s", coll=255) + meta(5, b"d") + meta(6, b"f")
           + meta(18, b"dec") + meta(12, b"dt") + meta(15, b"set") + meta(17, b"bit")
           + row(varint(zz(-7)), varint(99), b"hi\0", struct.pack("<d", 1.5), struct.pack("<f", 2.5),
                 b"\x02\x12\x34\x5c", varint(2024) + varint(5) + varint(17) + varint(10),
                 varint(1) + b"a" + varint(1) + b"b", varint(5))
           + warning + frame(14) + frame(17))
json_rs = meta(7, b"doc", ctype=2) + row(b'{"_id": "1", "a": [1, {"b": null}], "c": 1.5}\0') + frame(14) + frame(17)
multi_rs = meta(1, b"x") + row(varint(2)) + frame(16) + meta(7, b"y") + row(b"z\0") + frame(14) + frame(17)
err = frame(1, fv(1, 1) + fv(2, 1064) + fb(3, b"42000") + fb(4, b"syntax error"))

def compressed(inner, alg):
    if alg == "deflate":
        c = zlib.compressobj(); data = c.compress(inner) + c.flush(zlib.Z_SYNC_FLUSH)
    else:
        return None
    return frame(19, fv(1, len(inner)) + fv(2, 1) + fb(4, data))

out = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def put(target, name, data):
    d = os.path.join(out, target.replace("_", "-"), "testsuite"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, name), "wb").write(data)

results = {"rows": rows_rs, "json": json_rs, "multi": multi_rs, "error": err}
# fuzz_session: whole server stream
put("fuzz_session", "plain_rows", b"\x00" + AUTHOK + rows_rs)
put("fuzz_session", "auth_continue", b"\x00" + frame(3, fb(1, b"12345678901234567890")) + AUTHOK + rows_rs)
put("fuzz_session", "zero_len_frame", b"\x00" + bytes(4) + b"\x04")
put("fuzz_session", "oversize_frame", b"\x00" + b"\xff\xff\xff\x7f\x04")
put("fuzz_session", "lz4_caps_ok", b"\x01" + OK + AUTHOK + rows_rs)
put("fuzz_session", "deflate_compressed", b"\x03" + OK + AUTHOK + compressed(rows_rs, "deflate"))
put("fuzz_session", "auth_error", b"\x00" + frame(1, fv(1, 2) + fv(2, 1045) + fb(3, b"28000") + fb(4, b"denied")))
# fuzz_result: replies after the canned handshake; data[0] bits 2-3 = statement kind
for k, kind in ((0, "sql"), (1, "find"), (2, "select")):
    for name, rs in results.items():
        put("fuzz_result", f"{kind}_{name}", bytes([k << 2]) + rs)
put("fuzz_result", "sql_deflate", bytes([3]) + compressed(rows_rs, "deflate"))
put("fuzz_result", "sql_lz4_plain", bytes([1]) + rows_rs)
# fuzz_xapi: replies after the canned handshake
for name, rs in results.items():
    put("fuzz_xapi", name, rs)
# fuzz_crud_expr: data[0] = clause, rest = expression
exprs = [(0, b"name == 'x' and age > 3 or $.a.b[2] in [1,2,3]"), (1, b"name, age * 2 as dbl, JSON_LENGTH($.arr) as n"),
         (2, b"age desc, name asc"), (3, b"cat"), (4, b"$.a + 1 - :param"), (5, b"$.x.y[*]"),
         (6, b"_id = 'abc' && !(flag) || x LIKE '%y%' ESCAPE '!'"), (7, b"a, b + c as s, CAST(d AS SIGNED)"),
         (8, b"a BETWEEN 1 AND 10 AND b IS NOT NULL"), (9, b"col->'$.k' + interval 1 day"),
         (0, b"{'a': [1, 2.5e3, true, null, \"s\"], 'b': {'c': -0x1f}}"), (0, b"`weird col` overlaps [1]")]
for i, (k, e) in enumerate(exprs):
    put("fuzz_crud_expr", f"expr_{i}", bytes([k]) + e)
# fuzz_dbdoc
docs = [b'{"a": 1, "b": "x", "c": [1, 2.5, -3e10, true, false, null], "d": {"e": {"f": "\\u00e9\\n"}}}',
        b'{"_id": "00005e1ab8f5", "arr": [], "obj": {}, "big": 18446744073709551615, "neg": -9223372036854775808}',
        b'{"k": "\\ud83d\\ude00", "nested": [[[[{"x": [1]}]]]]}']
for i, d in enumerate(docs):
    put("fuzz_dbdoc", f"doc_{i}", d)
# fuzz_settings: "<uri>\0<pooling json>"
uris = [b"mysqlx://user:pass@host:33060/db?ssl-mode=required&connect-timeout=1000\0{\"pooling\": {\"enabled\": true, \"maxSize\": 10, \"queueTimeout\": 100}}",
        b"mysqlx://u%40x:p%3A@[(address=[::1]:33060,priority=50),(address=127.0.0.1,priority=100)]/s?compression=preferred&compression-algorithms=[lz4_message,zstd]\0{}",
        b"mysqlx://u@(%2Ftmp%2Fmysqlx.sock)/db?connection-attributes=[a=1,b]&auth=SHA256_MEMORY&ssl-ca=(/x/ca.pem)\0{\"pooling\": {\"maxIdleTime\": 5}}",
        b"mysqlx+srv://u:p@_mysqlx._tcp.example.com/db?tls-versions=[TLSv1.2]&tls-ciphersuites=[a,b]\0"]
for i, u in enumerate(uris):
    put("fuzz_settings", f"uri_{i}", u)
