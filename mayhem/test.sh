#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Functional suite: real HTTP requests through the distro Apache httpd with the oracle build of
# mod_wsgi (mayhem/out-test, normal flags) loaded, each response checked for known content
# (request body echo through wsgi.input, environ built by mod_wsgi, chunked decoding, start_response
# handling, dispatch-script routing, trusted proxy header rewriting, daemon-mode proxying).
DRIVER="$SRC/mayhem/out-test/wsgi_http"
[ -x "$DRIVER" ] || { echo "missing $DRIVER (run mayhem/build.sh)" >&2; emit_ctrf mod_wsgi-http 0 1; exit 1; }
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
passed=0; failed=0

# check <name> <variant> <request (printf format)> <expected substring>...
check() {
  local name="$1" variant="$2" req="$3"; shift 3
  printf "$req" > "$work/req"
  if ! "$DRIVER" "$variant" "$work/req" > "$work/out" 2> "$work/err"; then
    echo "FAIL $name: driver exited non-zero"; sed -n 1,20p "$work/err"; failed=$((failed+1)); return
  fi
  local want
  for want in "$@"; do
    if ! grep -qF -- "$want" "$work/out"; then
      echo "FAIL $name: missing '$want'"; sed -n 1,30p "$work/out"; failed=$((failed+1)); return
    fi
  done
  echo "PASS $name"; passed=$((passed+1))
}

H='Host: example.org\r\nConnection: close\r\n'
check get-environ embedded "GET /plain/x?a=1 HTTP/1.1\r\n${H}X-Foo: bar\r\n\r\n" \
  "HTTP/1.1 200 OK" "REQUEST_METHOD=GET" "PATH_INFO=/plain/x" "QUERY_STRING=a=1" "HTTP_X_FOO=bar" "HTTP_HOST=example.org" "body=;end"
check post-read embedded "POST /read HTTP/1.1\r\n${H}Content-Length: 11\r\n\r\nhello world" "CONTENT_LENGTH=11" "body=hello world;end"
check post-readline embedded "POST /readline HTTP/1.1\r\n${H}Content-Length: 12\r\n\r\nline1\nline2\n" "body=line1
line2
;end"
check post-readlines embedded "POST /readlines HTTP/1.1\r\n${H}Content-Length: 4\r\n\r\na\nb\n" "body=a
b
;end"
check post-chunks embedded "POST /chunks HTTP/1.1\r\n${H}Content-Length: 20\r\n\r\n0123456789abcdefghij" "body=0123456789abcdefghij;end"
check chunked embedded "POST /iterate HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n" "body=hello world;end"
check status-header embedded "GET /x?status=201+Made&header=X-Out:yes HTTP/1.1\r\n${H}\r\n" "HTTP/1.1 201 Made" "X-Out: yes"
check bad-status embedded "GET /x?status=abc HTTP/1.1\r\n${H}\r\n" "HTTP/1.1 500 Internal Server Error"
check write-gen-file embedded "GET /x?write HTTP/1.1\r\n${H}\r\n" "QUERY_STRING=write" ";end"
check file-wrapper embedded "GET /x?file HTTP/1.1\r\n${H}\r\n" "QUERY_STRING=file" ";end"
check dispatch-default dispatch "GET /x HTTP/1.1\r\n${H}\r\n" "mod_wsgi.callable_object=application" "body=;end"
check dispatch-missing dispatch "GET /x?co-missing HTTP/1.1\r\n${H}\r\n" "HTTP/1.1 404 Not Found"
check dispatch-raise dispatch "GET /x?pg-raise HTTP/1.1\r\n${H}\r\n" "HTTP/1.1 500"
check proxy-basic proxy "GET /basic HTTP/1.1\r\n${H}X-Forwarded-For: 10.1.2.3\r\nX-Forwarded-Proto: https\r\n\r\n" \
  "REMOTE_ADDR=10.1.2.3" "wsgi.url_scheme=https"
check proxy-untrusted proxy "GET /untrusted HTTP/1.1\r\n${H}X-Forwarded-For: 10.1.2.3\r\n\r\n" "REMOTE_ADDR=127.0.0.1"
check daemon-post daemon "POST /read HTTP/1.1\r\n${H}Content-Length: 5\r\n\r\nabcde" "mod_wsgi.process_group=fuzz" "body=abcde;end"

check auth-basic-ok auth "GET /basic/x HTTP/1.1\r\n${H}Authorization: Basic c3B5OnNlY3JldA==\r\n\r\n" "HTTP/1.1 200 OK" "HTTP_AUTHORIZATION=Basic c3B5OnNlY3JldA=="
check auth-basic-bad auth "GET /basic/x HTTP/1.1\r\n${H}Authorization: Basic c3B5Ondyb25n\r\n\r\n" "HTTP/1.1 401 Unauthorized"
check auth-group-denied auth "GET /group/x HTTP/1.1\r\n${H}Authorization: Basic Y2l0aXplbjpzZWNyZXQ=\r\n\r\n" "HTTP/1.1 401"
check access-deny auth "GET /access/deny HTTP/1.1\r\n${H}\r\n" "HTTP/1.1 403 Forbidden"
check config-ok config "WSGIDaemonProcess d processes=2 threads=3\nWSGIProcessGroup d\n" "Syntax OK"
check config-bad-option config "WSGIDaemonProcess d bogus=1\n" "Invalid option to WSGI daemon process definition"
check config-filtered config "LoadModule x /nonexistent.so\nWSGIScriptReloading Off\n" "Syntax OK"

emit_ctrf mod_wsgi-http "$passed" "$failed"
