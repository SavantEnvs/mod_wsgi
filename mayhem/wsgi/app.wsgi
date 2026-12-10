# WSGI app for the mod_wsgi fuzz targets and mayhem/test.sh. It is stateless: the response
# depends only on the request. PATH_INFO picks how wsgi.input is consumed and how the response
# is produced, so request bytes reach the input, environ and output code paths of mod_wsgi.
import io

KEYS = ("REQUEST_METHOD", "SCRIPT_NAME", "PATH_INFO", "QUERY_STRING", "CONTENT_TYPE",
        "CONTENT_LENGTH", "SERVER_PROTOCOL", "REMOTE_ADDR", "HTTP_HOST", "wsgi.url_scheme",
        "mod_wsgi.process_group", "mod_wsgi.application_group", "mod_wsgi.callable_object")


def read_body(environ, mode):
    inp = environ["wsgi.input"]
    if mode == "readline":
        out = []
        while True:
            line = inp.readline(64)
            if not line:
                break
            out.append(line)
        return b"".join(out)
    if mode == "readlines":
        return b"".join(inp.readlines())
    if mode == "iterate":
        return b"".join(iter(inp))
    if mode == "chunks":
        out = []
        while True:
            c = inp.read(7)
            if not c:
                break
            out.append(c)
        return b"".join(out)
    return inp.read()


def application(environ, start_response):
    parts = environ.get("PATH_INFO", "").strip("/").split("/")
    mode = parts[0] if parts else ""
    if mode == "__probe":
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    body = read_body(environ, mode)
    lines = []
    for k in KEYS:
        if k in environ:
            lines.append("%s=%s" % (k, environ[k]))
    for k in sorted(environ):
        if k.startswith("HTTP_") and k != "HTTP_HOST":
            lines.append("%s=%s" % (k, environ[k]))
    head = ("\n".join(lines) + "\nbody=").encode("utf-8", "backslashreplace")
    payload = head + body + b";end\n"

    # The query string picks the response style (status/headers from the request reach
    # start_response's validation, the rest the output paths).
    q = environ.get("QUERY_STRING", "")
    headers = [("Content-Type", "text/plain")]
    status = "200 OK"
    for item in q.split("&"):
        if item.startswith("status="):
            status = item[7:].replace("+", " ")
        elif item.startswith("header="):
            name, _, value = item[7:].partition(":")
            headers.append((name, value))
    write = start_response(status, headers)
    if "write" in q:
        write(payload)
        return []
    if "gen" in q:
        return (payload[i:i + 4096] for i in range(0, len(payload), 4096))
    if "file" in q:
        return environ["wsgi.file_wrapper"](io.BytesIO(payload), 4096)
    return [payload]
