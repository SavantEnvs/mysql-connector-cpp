#!/usr/bin/env bash
#
# mayhem/build.sh — build the mysql-connector-cpp fuzz harnesses and the functional test.
#
# 1) Connector/C++ (X DevAPI + XAPI + CDK, with its bundled protobuf/zlib/lz4/zstd/rapidjson)
#    as one static library, instrumented: $SANITIZER_FLAGS + SanCov + DWARF 3 -> mayhem/build-fuzz
# 2) every harness in mayhem/harnesses, as a libFuzzer binary and a -standalone reproducer -> mayhem/out
# 3) the same library with normal flags -> mayhem/build-test, and the known-answer test
#    mayhem/tests/kat.cc linked against it -> mayhem/out/kat (run by mayhem/test.sh)
# Everything the build needs is in the checkout (cdk/extra) or the base image; no network.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
M="$SRC/mayhem"
OUT="$M/out"
mkdir -p "$OUT"

# Library flags go in through CFLAGS/CXXFLAGS: upstream's CMake "bootstrap" step re-runs a
# nested configure and loads its cache as INTERNAL, which silently discards -DCMAKE_CXX_FLAGS;
# the environment reaches the nested configure too. Build type None: no -DNDEBUG (keep upstream
# asserts) and no plain -g (DWARF 5).
lib_build() {  # <build dir> <C/C++ flags>
  CFLAGS="$2" CXXFLAGS="$2" cmake -S "$SRC" -B "$1" -DBUILD_STATIC=ON -DWITH_TESTS=OFF \
    -DWITH_JDBC=OFF -DCMAKE_BUILD_TYPE=None
  cmake --build "$1" -j"$MAYHEM_JOBS" --target connector
}

# 1) instrumented library
# UBSan's vptr check is relaxed (only that check; ASan and the rest of UBSan stay halting):
# cdk's opaque_impl<X> stores every connection impl through a cast to an unrelated _Impl type
# (cdk/include/mysql/cdk/foundation/opaque_impl.i:86), which trips -fsanitize=vptr on every
# Session before a single server byte is read.
UBSAN_RELAX=""
case "$SANITIZER_FLAGS" in *undefined*|*vptr*) UBSAN_RELAX="-fno-sanitize=vptr" ;; esac
SANITIZER_FLAGS="$SANITIZER_FLAGS $UBSAN_RELAX"
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"
lib_build "$M/build-fuzz" "$FUZZ_FLAGS"
LIB=$(find "$M/build-fuzz" -name 'libmysqlcppconnx-static.a' -print -quit)
[ -n "$LIB" ] || { echo "libmysqlcppconnx-static.a not built" >&2; exit 1; }

INC=(-DSTATIC_CONCPP -I"$SRC/include" -I"$M/build-fuzz/include" -I"$M/build-fuzz/include/mysqlx" -I"$M/harnesses")
LIBS=(-lssl -lcrypto -lresolv -lpthread)

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$M/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) harnesses: <name> <sources...>
harness() {
  local name="$1"; shift
  local objs=()
  for s in "$@"; do
    local o="$OUT/${name}.$(basename "$s").o"
    case "$s" in
      *.c) $CC $FUZZ_FLAGS "${INC[@]}" -c "$s" -o "$o" ;;
      *)   $CXX -std=c++17 $FUZZ_FLAGS "${INC[@]}" -c "$s" -o "$o" ;;
    esac
    objs+=("$o")
  done
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${objs[@]}" "$OUT/lsan_off.o" \
    "$LIB" "${LIBS[@]}" -o "$OUT/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "${objs[@]}" "$OUT/lsan_off.o" \
    "$LIB" "${LIBS[@]}" -o "$OUT/$name-standalone"
}
H="$M/harnesses"
harness fuzz_session   "$H/fuzz_session.cc"
harness fuzz_result    "$H/fuzz_result.cc"
harness fuzz_crud_expr "$H/fuzz_crud_expr.cc"
harness fuzz_dbdoc     "$H/fuzz_dbdoc.cc"
harness fuzz_settings  "$H/fuzz_settings.cc"
harness fuzz_xapi      "$H/fuzz_xapi.c" "$H/fuzz_xapi_server.cc"

# 3) normal-flags library + known-answer test
lib_build "$M/build-test" "-O2 $COVERAGE_FLAGS"
TLIB=$(find "$M/build-test" -name 'libmysqlcppconnx-static.a' -print -quit)
[ -n "$TLIB" ] || { echo "test libmysqlcppconnx-static.a not built" >&2; exit 1; }
$CXX -std=c++17 -O1 $COVERAGE_FLAGS -DSTATIC_CONCPP -I"$SRC/include" -I"$M/build-test/include" \
  -I"$M/build-test/include/mysqlx" -I"$M/harnesses" "$M/tests/kat.cc" "$TLIB" "${LIBS[@]}" \
  -o "$OUT/kat"
