#!/usr/bin/env bash
#
# mayhem/build.sh — builds mod_wsgi.so twice and the HTTP driver that feeds it requests:
#   mayhem/out/       fuzz build: mod_wsgi.so + wsgi_http (afl-clang-fast, $SANITIZER_FLAGS, DWARF 3)
#   mayhem/out-test/  oracle build for mayhem/test.sh: the same sources with normal flags
# The module is loaded by the distro Apache httpd (apt apache2), which wsgi_http starts per input.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export AFL_QUIET=1

cd "$SRC"
M="$SRC/mayhem"
SOURCES=(src/server/mod_wsgi.c src/server/wsgi_*.c)
INCLUDES="-I$(apxs -q INCLUDEDIR) $(apr-1-config --includes --cppflags) $(apu-1-config --includes) $(python3-config --includes)"
PYLIBS="$(python3-config --ldflags --embed)"

# The sanitizer runtime httpd must preload: the distro apache2 binary is not instrumented, so the
# instrumented module needs the shared runtime loaded first (the driver sets LD_PRELOAD for httpd).
SAN_RT=""
SAN_LINK=""
case " $SANITIZER_FLAGS " in
  *address*) SAN_RT="$($CC -print-file-name=libclang_rt.asan-x86_64.so)"; SAN_LINK="-shared-libasan" ;;
  *undefined*) SAN_RT="$($CC -print-file-name=libclang_rt.ubsan_standalone-x86_64.so)"; SAN_LINK="-shared-libsan" ;;
esac

# afl-clang-fast links its coverage runtime into executables only; the module needs its own copy
# (it maps the fuzzer's shared coverage map from __AFL_SHM_ID, which httpd inherits from the driver).
# -Bsymbolic binds the module's coverage callbacks to that copy rather than to the same-named
# symbols of the preloaded sanitizer runtime.
AFL_RT=/usr/lib/afl/afl-compiler-rt.o
[ -f "$AFL_RT" ] || { echo "missing $AFL_RT (afl++ from the base image)" >&2; exit 1; }

# build_module <outdir> <compile cc> <extra link objects> <cflags...>
# The link step uses $CC: afl-clang-fast drops its own runtime object from a -shared link.
build_module() {
  local out="$1" cc="$2" extra="$3"; shift 3
  mkdir -p "$out/obj"
  printf '%s\n' "${SOURCES[@]}" | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'f="{}"; exec "$0" "$@" -fPIC '"$INCLUDES"' -c "$f" -o "'"$out"'/obj/$(basename "$f" .c).o"' "$cc" "$@"
  "$CC" "$@" -shared "$out"/obj/*.o $extra $PYLIBS -o "$out/mod_wsgi.so"
}

# 1) Fuzz build: mod_wsgi itself instrumented (AFL edges + ASan/UBSan), and the driver.
build_module "$M/out" afl-clang-fast "$AFL_RT -Wl,-Bsymbolic" $SANITIZER_FLAGS $DEBUG_FLAGS $SAN_LINK
# The fuzzed code is in mod_wsgi.so inside the httpd child, which writes its edges into the
# fuzzer's shared coverage map (httpd inherits __AFL_SHM_ID). The fuzzer sizes that map from the
# driver's own edge count, so the driver links a block of empty, never-called functions that only
# make its map as large as the module's (MAP_PAD edges; the module has about 18k today).
MAP_PAD=32768
awk -v n="$MAP_PAD" 'BEGIN { for (i = 0; i < n; i++) printf "__attribute__((used)) void wsgi_map_pad_%d(void) {}\n", i }' \
  > "$M/out/map_pad.c"
afl-clang-fast -O0 -c "$M/out/map_pad.c" -o "$M/out/map_pad.o"
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -DASAN_RUNTIME="\"$SAN_RT\"" \
  "$M/harness/wsgi_http_driver.c" "$M/lsan_off.c" "$M/out/map_pad.o" -o "$M/out/wsgi_http"

# 2) Oracle build for test.sh: normal flags, no sanitizers, no fuzzer instrumentation.
build_module "$M/out-test" "$CC" "" -O1 $COVERAGE_FLAGS
"$CC" -O1 $COVERAGE_FLAGS "$M/harness/wsgi_http_driver.c" -o "$M/out-test/wsgi_http"

ls -l "$M/out/mod_wsgi.so" "$M/out/wsgi_http" "$M/out-test/mod_wsgi.so" "$M/out-test/wsgi_http"
