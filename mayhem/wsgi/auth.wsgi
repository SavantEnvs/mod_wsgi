# Auth callouts for the "auth" fuzz target (modelled on tests/wsgi/authnz.wsgi). The answers
# depend on the user name and password only, and include the non-boolean and raising cases
# mod_wsgi has to handle.
import hashlib

USERS = {"spy": "secret", "citizen": "secret"}
GROUPS = {"spy": ["secret-agents"]}


def check_password(environ, user, password):
    if user == "raise":
        raise RuntimeError("check_password")
    if user == "int":
        return 1
    if user == "str":
        return "yes"
    expected = USERS.get(user)
    if expected is None:
        return None
    return password == expected


def get_realm_hash(environ, user, realm):
    if user == "raise":
        raise RuntimeError("get_realm_hash")
    if user == "bytes":
        return b"0" * 32
    if user == "short":
        return "abc"
    password = USERS.get(user)
    if password is None:
        return None
    return hashlib.md5(("%s:%s:%s" % (user, realm, password)).encode("utf-8")).hexdigest()


def groups_for_user(environ, user):
    if user == "raise":
        raise RuntimeError("groups_for_user")
    if user == "notalist":
        return 5
    if user == "byteslist":
        return [b"secret-agents", 7]
    return GROUPS.get(user, [])


def allow_access(environ, host):
    path = environ.get("PATH_INFO", "") + environ.get("QUERY_STRING", "")
    if "raise" in path:
        raise RuntimeError("allow_access")
    if "none" in path:
        return None
    if "int" in path:
        return 7
    return "deny" not in path
