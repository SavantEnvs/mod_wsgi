# WSGIDispatchScript for the "dispatch" fuzz target: each callout derives its answer from the
# request, so the request picks which branch of mod_wsgi's dispatch handling runs.


def _pick(environ):
    return environ.get("QUERY_STRING", "")


def process_group(environ):
    q = _pick(environ)
    if "pg-none" in q:
        return None
    if "pg-int" in q:
        return 1
    if "pg-raise" in q:
        raise RuntimeError("process_group")
    return ""


def application_group(environ):
    q = _pick(environ)
    if "ag-none" in q:
        return None
    if "ag-int" in q:
        return 2
    if "ag-raise" in q:
        raise RuntimeError("application_group")
    if "ag-host" in q:
        return environ.get("HTTP_HOST", "")
    if "ag-sub" in q:
        return "sub"
    return ""


def callable_object(environ):
    q = _pick(environ)
    if "co-none" in q:
        return None
    if "co-int" in q:
        return 3
    if "co-raise" in q:
        raise RuntimeError("callable_object")
    if "co-missing" in q:
        return "missing_callable"
    return "application"
