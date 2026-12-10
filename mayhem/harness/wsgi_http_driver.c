/*
 * wsgi_http_driver — file-input driver: one input file = the raw bytes of one HTTP/1.x client
 * connection, delivered to a real Apache httpd (`apache2 -X`, single process) that has the
 * sanitized mod_wsgi.so loaded. This is mod_wsgi's real entry point: Apache parses the request and
 * hands it to mod_wsgi's hooks (wsgi_hook_handler, access/auth hooks, the daemon handler).
 *
 *   wsgi_http_driver <variant> <input-file>
 *
 * <variant> selects mayhem/wsgi/<variant>.conf (which mod_wsgi features the server turns on).
 * Per input: a fresh scratch dir under $TMPDIR, a fresh httpd, the input sent on one connection,
 * the response copied to stdout, then a probe request proves the server survived the input.
 * The driver abort()s when httpd (or a mod_wsgi daemon process) died or logged a sanitizer report,
 * so the fuzzer records the crash; the report itself is copied from httpd's error log to stderr.
 *
 * Nothing is kept across inputs: every input gets a new server process and a new scratch dir.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <libgen.h>
#include <limits.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef HTTPD_BIN
#define HTTPD_BIN "/usr/sbin/apache2"
#endif
#ifndef HTTPD_MODULES
#define HTTPD_MODULES "/usr/lib/apache2/modules"
#endif
/* Shared ASan runtime to preload into httpd when mod_wsgi.so is ASan-instrumented ("" = none). */
#ifndef ASAN_RUNTIME
#define ASAN_RUNTIME ""
#endif

static char scratch[PATH_MAX];

static int rm_cb(const char *p, const struct stat *sb, int flag, struct FTW *ftw) {
    (void)sb; (void)flag; (void)ftw;
    remove(p);
    return 0;
}

static void cleanup(void) {
    if (scratch[0]) nftw(scratch, rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 4096, n = 0;
    char *buf = malloc(cap + 1);
    size_t r;
    while ((r = fread(buf + n, 1, cap - n, f)) > 0) {
        n += r;
        if (n == cap) { cap *= 2; buf = realloc(buf, cap + 1); }
    }
    fclose(f);
    buf[n] = 0;
    *len = n;
    return buf;
}

static int free_port(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    socklen_t l = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) < 0 || getsockname(s, (struct sockaddr *)&a, &l) < 0) {
        perror("free_port");
        exit(2);
    }
    close(s);
    return ntohs(a.sin_port);
}

static int dial(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) return s;
    close(s);
    return -1;
}

/* Send buf, half-close, read the whole reply into out (may be NULL). Returns bytes read. */
static size_t exchange(int s, const char *buf, size_t len, FILE *out, char *first, size_t firstlen) {
    size_t off = 0, got = 0;
    while (off < len) {
        ssize_t w = write(s, buf + off, len - off);
        if (w <= 0) break; /* server closed early: still read what it said */
        off += (size_t)w;
    }
    shutdown(s, SHUT_WR);
    char rb[8192];
    ssize_t r;
    while ((r = read(s, rb, sizeof(rb))) > 0) {
        if (first && got < firstlen) {
            size_t c = (size_t)r < firstlen - got ? (size_t)r : firstlen - got;
            memcpy(first + got, rb, c);
        }
        if (out) fwrite(rb, 1, (size_t)r, out);
        got += (size_t)r;
    }
    close(s);
    return got;
}

static int log_has_crash(const char *log) {
    static const char *pat[] = {"Sanitizer", "runtime error:", "exit signal", "has died", "Segmentation fault", NULL};
    for (int i = 0; pat[i]; i++)
        if (strstr(log, pat[i])) return 1;
    return 0;
}

/*
 * "config" variant: the input is an Apache configuration fragment, checked with `apache2 -t`, so
 * mod_wsgi's directive handlers parse it. Only lines whose directive belongs to mod_wsgi (WSGI*,
 * <WSGI...>) or opens/closes a section they can sit in are kept: the rest of httpd's directives
 * (LoadModule, Include, piped logs...) are not mod_wsgi's input and could load or run other code.
 * A line continued with a trailing backslash is dropped too, since httpd would join it with the
 * next line and bypass the filter.
 */
static int allowed_line(const char *l, size_t n) {
    static const char *ok[] = {"WSGI", "<WSGI", "</WSGI", "<Location", "</Location", "<VirtualHost",
                               "</VirtualHost", "<Directory", "</Directory", "<Files", "</Files", "#", NULL};
    size_t e = n;
    while (e > 0 && (l[e - 1] == ' ' || l[e - 1] == '\t' || l[e - 1] == '\r')) e--;
    if (e > 0 && l[e - 1] == '\\') return 0;
    if (memchr(l, 0, n)) return 0;
    size_t b = 0;
    while (b < n && (l[b] == ' ' || l[b] == '\t')) b++;
    if (b == e) return 1;
    for (int i = 0; ok[i]; i++) {
        size_t k = strlen(ok[i]);
        if (e - b >= k && strncasecmp(l + b, ok[i], k) == 0) return 1;
    }
    return 0;
}

static void write_config_fragment(const char *path, const char *in, size_t len) {
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); exit(2); }
    size_t i = 0;
    while (i < len) {
        const char *nl = memchr(in + i, '\n', len - i);
        size_t n = nl ? (size_t)(nl - (in + i)) : len - i;
        if (allowed_line(in + i, n)) {
            fwrite(in + i, 1, n, f);
            fputc('\n', f);
        }
        i += n + 1;
    }
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <variant> <input-file>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);

    size_t inlen = 0;
    char *input = slurp(argv[2], &inlen);
    if (!input) { perror(argv[2]); return 2; }

    /* <exe dir>/mod_wsgi.so and <exe dir>/../wsgi/<variant>.conf */
    char exe[PATH_MAX], bindir[PATH_MAX], wsgidir[PATH_MAX], conf[PATH_MAX], log[PATH_MAX];
    ssize_t el = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (el < 0) { perror("readlink"); return 2; }
    exe[el] = 0;
    snprintf(bindir, sizeof(bindir), "%s", dirname(exe));
    snprintf(wsgidir, sizeof(wsgidir), "%s/../wsgi", bindir);
    char *rw = realpath(wsgidir, NULL);
    if (!rw) { perror(wsgidir); return 2; }
    snprintf(wsgidir, sizeof(wsgidir), "%s", rw);
    free(rw);

    const char *tmp = getenv("TMPDIR");
    snprintf(scratch, sizeof(scratch), "%s/wsgi-fuzz-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(scratch)) { perror("mkdtemp"); return 2; }
    atexit(cleanup);

    uid_t run_uid = geteuid();
    gid_t run_gid = getegid();
    if (run_uid == 0) {
        struct stat ws;
        run_uid = run_gid = 65534;
        if (stat(wsgidir, &ws) == 0 && ws.st_uid != 0) { run_uid = ws.st_uid; run_gid = ws.st_gid; }
        if (chown(scratch, run_uid, run_gid) != 0) { perror("chown"); return 2; }
    }

    int port = free_port();
    snprintf(conf, sizeof(conf), "%s/httpd.conf", scratch);
    snprintf(log, sizeof(log), "%s/error.log", scratch);
    int config_mode = strcmp(argv[1], "config") == 0;
    char frag[PATH_MAX];
    if (config_mode) {
        snprintf(frag, sizeof(frag), "%s/input.conf", scratch);
        write_config_fragment(frag, input, inlen);
    } else {
        snprintf(frag, sizeof(frag), "%s/%s.conf", wsgidir, argv[1]);
    }
    FILE *cf = fopen(conf, "w");
    if (!cf) { perror(conf); return 2; }
    fprintf(cf,
            "Define WSGI_DIR %s\n"
            "Define RUN_DIR %s\n"
            "Define MODULES_DIR %s\n"
            "ServerRoot %s\n"
            "ServerName localhost\n"
            "Listen 127.0.0.1:%d\n"
            "PidFile %s/httpd.pid\n"
            "ErrorLog %s\n"
            "LogLevel warn\n"
            "DefaultRuntimeDir %s\n"
            "Mutex file:%s default\n"
            "LoadModule mpm_prefork_module %s/mod_mpm_prefork.so\n"
            "LoadModule authz_core_module %s/mod_authz_core.so\n"
            "LoadModule wsgi_module %s/mod_wsgi.so\n"
            /*
             * httpd (and mod_wsgi daemon processes) switch to User/Group when started as root, and
             * the compiled-in default is uid -1, which makes every daemon process exit with
             * "Unable to set group id". Run as the identity the fuzzer started us with, or, when
             * that is root (which httpd refuses to serve as), as the owner of the wsgi/ dir.
             */
            "User #%u\n"
            "Group #%u\n"
            "KeepAlive Off\n"
            "Timeout 10\n"
            "WSGISocketPrefix %s/wsgi\n"
            "<Directory />\n  Require all granted\n</Directory>\n"
            "Include %s\n",
            wsgidir, scratch, HTTPD_MODULES, scratch, port, scratch, log, scratch, scratch, HTTPD_MODULES, HTTPD_MODULES,
            bindir, (unsigned)run_uid, (unsigned)run_gid, scratch, frag);
    fclose(cf);

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 2; }
    if (pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        /* Close everything but stdio: the fuzzer's fork-server descriptors must not leak into httpd. */
        for (int fd = 3; fd < 1024; fd++) close(fd);
        if (ASAN_RUNTIME[0]) {
            setenv("LD_PRELOAD", ASAN_RUNTIME, 1);
            /*
             * Every request hits Adapter_environ's memcmp(key, "mod_wsgi.x-", 11) on environ keys
             * shorter than 11 bytes (an upstream over-read that ASan's strict memcmp check reports
             * on every input, wsgi_adapter.c). Keep the fuzzer's options and only switch ASan to
             * checking the bytes memcmp actually compares, so the target can fuzz past it.
             */
            const char *o = getenv("ASAN_OPTIONS");
            char opts[4096];
            snprintf(opts, sizeof(opts), "%s%sstrict_memcmp=0", o && *o ? o : "", o && *o ? ":" : "");
            setenv("ASAN_OPTIONS", opts, 1);
        }
        if (config_mode) {
            /* httpd reports configuration errors (and sanitizer reports) on stderr: keep them. */
            int lf = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (lf >= 0) { dup2(lf, 2); close(lf); }
            execl(HTTPD_BIN, "apache2", "-t", "-f", conf, (char *)NULL);
        } else {
            execl(HTTPD_BIN, "apache2", "-X", "-f", conf, (char *)NULL);
        }
        perror("exec " HTTPD_BIN);
        _exit(127);
    }
    setpgid(pid, pid);

    int status = 0;
    if (config_mode) {
        waitpid(pid, &status, 0);
        size_t ll = 0;
        char *l = slurp(log, &ll);
        if (l) fwrite(l, 1, ll, stdout);
        fflush(stdout);
        if (WIFSIGNALED(status) || (l && log_has_crash(l))) {
            fprintf(stderr, "mod_wsgi crashed checking this configuration\n%s\n", l ? l : "");
            fflush(stderr);
            cleanup();
            scratch[0] = 0;
            abort();
        }
        free(l);
        free(input);
        return 0;
    }

    /* Wait until httpd listens (or died during startup — a setup failure, not an input result). */
    int s = -1;
    struct timespec nap = {0, 2 * 1000 * 1000};
    while ((s = dial(port)) < 0) {
        if (waitpid(pid, &status, WNOHANG) == pid) {
            size_t ll = 0;
            char *l = slurp(log, &ll);
            fprintf(stderr, "httpd failed to start (status %d)\n%s\n", status, l ? l : "");
            return 2;
        }
        nanosleep(&nap, NULL);
    }

    exchange(s, input, inlen, stdout, NULL, 0);
    fflush(stdout);

    /* Probe: under -X the server handles one connection at a time, so a reply here means it finished
     * the fuzzed request (including request-pool cleanup) and is still alive. */
    char first[8] = {0};
    int alive = 0;
    if ((s = dial(port)) >= 0) {
        static const char probe[] = "GET /__probe HTTP/1.0\r\nHost: localhost\r\n\r\n";
        exchange(s, probe, sizeof(probe) - 1, NULL, first, sizeof(first) - 1);
        alive = strncmp(first, "HTTP/", 5) == 0;
    }

    kill(-pid, SIGKILL);
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);

    size_t ll = 0;
    char *l = slurp(log, &ll);
    if (!alive || (l && log_has_crash(l))) {
        fprintf(stderr, "mod_wsgi/httpd crashed on this input (server %s)\n--- httpd error log ---\n%s\n",
                alive ? "alive, but logged a fault" : "died", l ? l : "");
        fflush(stderr);
        cleanup();
        scratch[0] = 0;
        abort();
    }
    free(l);
    free(input);
    return 0;
}
