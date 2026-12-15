// tlsfront: modern TLS front-end for the KX II's built-in TLS 1.0 web server.
// One request per connection, one process per connection (threads crash on this platform); key and self-signed cert are generated in memory.
// usage: tlsfront <listen-port> <backend-ip> <backend-port> <logfile|-> <cert-ip> <cert-dns>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define HMAX 16384
#define MAXCONN 16
#define SMAX 4094   // session message incl. length must fit in PIPE_BUF to stay atomic
static SSL_CTX *sctx, *cctx;
static SSL_SESSION *bsess;
static int sp[2];       // children report new backend sessions to the parent
static struct sockaddr_in baddr;

static void die(const char *m) {
    fprintf(stderr, "fatal: %s (%s)\n", m, strerror(errno));
    ERR_print_errors_fp(stderr);
    exit(1);
}

static void report(SSL_SESSION *n) {   // NULL tells the parent to forget its session
    unsigned char m[2 + SMAX], *p = m + 2;
    int l = n ? i2d_SSL_SESSION(n, NULL) : 0;
    if (l < 0 || l > SMAX) return;
    if (l) i2d_SSL_SESSION(n, &p);
    m[0] = (unsigned char)(l >> 8); m[1] = (unsigned char)l;
    if (write(sp[1], m, (size_t)l + 2) < 0) return;
}

static int new_bsess(SSL *s, SSL_SESSION *n) { (void)s; report(n); return 0; }

static void collect(void) {
    unsigned char m[SMAX]; const unsigned char *p = m;
    if (read(sp[0], m, 2) != 2) return;
    int l = m[0] << 8 | m[1];
    if (l > SMAX || (l && read(sp[0], m, (size_t)l) != l)) return;
    SSL_SESSION_free(bsess);
    bsess = l ? d2i_SSL_SESSION(NULL, &p, l) : NULL;
    ERR_clear_error();
}

static void make_cert(const char *ip, const char *dns) {
    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509 *x = X509_new();
    unsigned char r[8], fp[32]; unsigned int n; char san[256]; uint64_t ser;
    if (!k || !x || RAND_bytes(r, 8) != 1) die("keygen");
    memcpy(&ser, r, 8);
    X509_set_version(x, 2);
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), ser >> 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -86400);
    X509_gmtime_adj(X509_getm_notAfter(x), 90L * 86400);
    X509_set_pubkey(x, k);
    X509_NAME *nm = X509_NAME_new();
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)dns, -1, -1, 0);
    X509_set_subject_name(x, nm); X509_set_issuer_name(x, nm); X509_NAME_free(nm);
    snprintf(san, sizeof san, "DNS:%s,IP:%s", dns, ip);
    X509V3_CTX c; X509V3_set_ctx_nodb(&c); X509V3_set_ctx(&c, x, x, NULL, NULL, 0);
    int nids[] = { NID_subject_alt_name, NID_basic_constraints, NID_ext_key_usage };
    const char *v[] = { san, "critical,CA:FALSE", "serverAuth" };
    for (int i = 0; i < 3; i++) {
        X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &c, nids[i], v[i]);
        if (!e || !X509_add_ext(x, e, -1)) die("cert extension");
        X509_EXTENSION_free(e);
    }
    if (!X509_sign(x, k, EVP_sha256())) die("cert sign");
    if (SSL_CTX_use_certificate(sctx, x) != 1 || SSL_CTX_use_PrivateKey(sctx, k) != 1) die("use cert");
    X509_digest(x, EVP_sha256(), fp, &n);
    printf("cert SHA256 ");
    for (unsigned i = 0; i < n; i++) printf("%s%02X", i ? ":" : "", fp[i]);
    printf("\n"); fflush(stdout);
    X509_free(x); EVP_PKEY_free(k);
}

static int wr(SSL *s, const char *b, size_t n) {
    size_t w;
    return n == 0 || (SSL_write_ex(s, b, n, &w) == 1 && w == n);
}

// Read through the blank line. Returns total bytes, sets *hl to header length incl. blank line.
static size_t read_head(SSL *s, char *b, size_t *hl) {
    size_t n = 0, r;
    while (n < HMAX) {
        if (SSL_read_ex(s, b + n, HMAX - n, &r) != 1) return 0;
        size_t from = n > 3 ? n - 3 : 0;
        n += r; b[n] = 0;
        char *e = strstr(b + from, "\r\n\r\n");
        if (e) { *hl = (size_t)(e - b) + 4; return n; }
        if (memchr(b, 0, n)) return 0; // NUL inside the headers
    }
    return 0;
}

static int is(const char *l, const char *name) { return !strncasecmp(l, name, strlen(name)); }

// Parse a Content-Length value strictly; -1 if malformed.
static long long clen(const char *p) {
    long long v = 0; int d = 0;
    while (*p == ' ' || *p == '\t') p++;
    for (; *p >= '0' && *p <= '9'; p++, d++) { if (d > 15) return -1; v = v * 10 + (*p - '0'); }
    while (*p == ' ' || *p == '\t') p++;
    return d && !*p ? v : -1;
}

// Copy headers from b to out, forcing Connection: close. Requests keep browser headers;
// responses have absolute redirects to the stock server made relative.
static int rewrite(char *b, size_t hl, char *out, size_t *ol, long long *cl, int resp) {
    size_t o = 0; int first = 1, has_loc;
    *cl = -1;
    b[hl - 2] = 0;
    for (char *l = b, *e; (e = strstr(l, "\r\n")); l = e + 2) {
        *e = 0; has_loc = 0;
        if (strpbrk(l, "\r\n")) return 0;
        if (!first) {
            if (*l == ' ' || *l == '\t') return 0;
            if (is(l, "connection:") || is(l, "keep-alive:") || is(l, "proxy-connection:") || is(l, "upgrade:")) continue;
            if (is(l, "content-length:")) {
                if (*cl != -1 || (*cl = clen(l + 15)) < 0) return 0;
            }
            if (!resp && (is(l, "transfer-encoding:") || is(l, "expect:"))) return 0;
            if (resp && is(l, "location:")) {
                char *p = l + 9; while (*p == ' ') p++;
                if (is(p, "https://") || is(p, "http://")) {
                    char *path = strchr(strstr(p, "://") + 3, '/');
                    o += (size_t)sprintf(out + o, "Location: %s\r\n", path ? path : "/");
                    has_loc = 1;
                }
            }
        }
        if (!has_loc) { size_t n = strlen(l); memcpy(out + o, l, n); memcpy(out + o + n, "\r\n", 2); o += n + 2; }
        if (first) { memcpy(out + o, "Connection: close\r\n", 19); o += 19; first = 0; }
    }
    memcpy(out + o, "\r\n", 2); *ol = o + 2;
    return !first;
}

static void timeouts(int fd, int sec) {
    struct timeval tv = { sec, 0 }; int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

static void fail(SSL *c, const char *why) {
    char b[256];
    int n = snprintf(b, sizeof b, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\ntlsfront: %s\n", why);
    wr(c, b, (size_t)n);
}

static void serve(SSL *c) {
    char *b = malloc(HMAX + 1), *o = malloc(HMAX + 256);
    SSL *s = NULL; int bfd = -1; size_t n, hl, ol, r; long long cl; int head;
    if (!b || !o) goto out;
    if (!(n = read_head(c, b, &hl))) goto out;
    head = !strncmp(b, "HEAD ", 5);
    size_t extra = n - hl;
    char save[2] = { b[hl - 2], b[hl - 1] };
    if (!rewrite(b, hl, o, &ol, &cl, 0)) { fail(c, "unsupported request"); goto out; }
    b[hl - 2] = save[0]; b[hl - 1] = save[1];

    if ((bfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) goto out;
    timeouts(bfd, 120);
    if (connect(bfd, (struct sockaddr *)&baddr, sizeof baddr) || !(s = SSL_new(cctx))) { fail(c, "backend connect failed"); goto out; }
    SSL_set_fd(s, bfd);
    if (bsess) SSL_set_session(s, bsess);
    if (SSL_connect(s) != 1) {
        fprintf(stderr, "backend TLS: %s\n", ERR_reason_error_string(ERR_peek_error()));
        report(NULL);
        fail(c, "backend TLS failed"); goto out;
    }
    if (!wr(s, o, ol)) { fail(c, "backend write failed"); goto out; }
    long long left = cl > 0 ? cl : 0;
    if ((long long)extra > left) extra = (size_t)left;
    if (!wr(s, b + hl, extra)) goto out;
    left -= (long long)extra;
    while (left > 0) {
        if (SSL_read_ex(c, b, left < HMAX ? (size_t)left : HMAX, &r) != 1 || !wr(s, b, r)) goto out;
        left -= (long long)r;
    }
    if (!(n = read_head(s, b, &hl))) { fail(c, "bad backend response"); goto out; }
    extra = n - hl;
    save[0] = b[hl - 2]; save[1] = b[hl - 1];
    if (!rewrite(b, hl, o, &ol, &cl, 1)) { fail(c, "bad backend headers"); goto out; }
    b[hl - 2] = save[0]; b[hl - 1] = save[1];
    if (!wr(c, o, ol) || head) goto out;
    if (!wr(c, b + hl, extra)) goto out;
    left = cl >= 0 ? cl - (long long)extra : -1;
    errno = 0;
    while (left && SSL_read_ex(s, b, HMAX, &r) == 1) {
        if (!wr(c, b, r)) { fprintf(stderr, "client went away: %s\n", strerror(errno)); goto out; }
        if (left > 0) left = left > (long long)r ? left - (long long)r : 0;
    }
    if (left > 0) fprintf(stderr, "backend response short by %lld bytes: %s\n", left, strerror(errno));
out:
    if (s) { if (SSL_is_init_finished(s)) SSL_shutdown(s); SSL_free(s); }
    if (bfd >= 0) close(bfd);
    free(b); free(o);
}

static void conn(int fd) {
    timeouts(fd, 30);
    SSL *c = SSL_new(sctx);
    if (c) {
        SSL_set_fd(c, fd);
        if (SSL_accept(c) == 1) {
            serve(c);
            ERR_clear_error();
            SSL_shutdown(c);
        }
    }
    shutdown(fd, SHUT_WR);
}

int main(int argc, char **argv) {
    if (argc != 7) { fprintf(stderr, "usage: %s port backend-ip backend-port log cert-ip cert-dns\n", argv[0]); return 2; }
    signal(SIGPIPE, SIG_IGN); signal(SIGHUP, SIG_IGN);
    int one = 1, l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)atoi(argv[1]));
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 32)) die("listen");
    baddr.sin_family = AF_INET; baddr.sin_port = htons((unsigned short)atoi(argv[3]));
    if (inet_pton(AF_INET, argv[2], &baddr.sin_addr) != 1) die("backend address");
    // The KX II treats connections from 127.0.0.1 as its Local Console Port. Never proxy into that.
    if ((ntohl(baddr.sin_addr.s_addr) >> 24) == 127 || !baddr.sin_addr.s_addr) {
        fprintf(stderr, "refusing loopback backend: use the LAN address\n"); return 2;
    }

    if (strcmp(argv[4], "-")) {                       // detach from the telnet session
        int f = open(argv[4], O_WRONLY | O_CREAT | O_TRUNC, 0600), z = open("/dev/null", O_RDONLY);
        if (f < 0 || z < 0) die("log");
        pid_t p = fork();
        if (p < 0) die("fork");
        if (p) { printf("pid %d\n", (int)p); return 0; }
        setsid(); dup2(z, 0); dup2(f, 1); dup2(f, 2);
        int m = open("/proc/self/oom_adj", O_WRONLY); // if memory runs out, kill us, not the KVM
        if (m >= 0) { if (write(m, "15", 2) < 0) perror("oom_adj"); close(m); }
        if (nice(5) == -1 && errno) perror("nice");
    }

    if (!(sctx = SSL_CTX_new(TLS_server_method())) || !(cctx = SSL_CTX_new(TLS_client_method()))) die("ctx");
    SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(sctx, "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256");
    if (!SSL_CTX_set_ciphersuites(sctx, "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")) die("suites");
    if (!SSL_CTX_set1_groups_list(sctx, "X25519:P-256")) die("groups");
    SSL_CTX_set_options(sctx, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_id_context(sctx, (const unsigned char *)"kx2", 3);
    SSL_CTX_set_num_tickets(sctx, 1);
    SSL_CTX_set_mode(sctx, SSL_MODE_RELEASE_BUFFERS);

    // This hop never leaves the device: the stock server offers nothing better than TLS 1.0 / RSA / AES-CBC.
    SSL_CTX_set_security_level(cctx, 0);
    SSL_CTX_set_min_proto_version(cctx, TLS1_VERSION);
    SSL_CTX_set_max_proto_version(cctx, TLS1_VERSION);
    if (!SSL_CTX_set_cipher_list(cctx, "AES128-SHA:AES256-SHA:@SECLEVEL=0")) die("backend ciphers");
    SSL_CTX_set_options(cctx, SSL_OP_LEGACY_SERVER_CONNECT | SSL_OP_IGNORE_UNEXPECTED_EOF);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(cctx, new_bsess);

    make_cert(argv[5], argv[6]);
    if (pipe(sp)) die("pipe");
    printf("listening on %s, %s\n", argv[1], OpenSSL_version(OPENSSL_VERSION)); fflush(stdout);
    for (int kids = 0;;) {
        int st; pid_t p;
        while (kids > 0 && (p = waitpid(-1, &st, WNOHANG)) > 0) {
            kids--;
            if (WIFSIGNALED(st)) fprintf(stderr, "child killed by signal %d\n", WTERMSIG(st));
        }
        struct pollfd pf[2] = { { sp[0], POLLIN, 0 }, { l, POLLIN, 0 } };
        if (poll(pf, kids < MAXCONN ? 2 : 1, kids ? 200 : 5000) <= 0) continue;
        if (pf[0].revents & POLLIN) collect();
        if (kids >= MAXCONN || !(pf[1].revents & POLLIN)) continue;
        int fd = accept(l, NULL, NULL);
        if (fd < 0) { usleep(50000); continue; }
        if ((p = fork()) == 0) { close(l); close(sp[0]); conn(fd); _exit(0); }
        if (p > 0) kids++; else perror("fork");
        close(fd);
    }
}
