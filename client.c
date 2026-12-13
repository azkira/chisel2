/* ============================================================================
 * client.c — SOCKS5 + reverse-forward tunnel client
 *
 *   -L [spec]   bind a local SOCKS acceptor  (spec = addr[:port] or port)
 *               bare -L == 127.0.0.1:1080
 *   -D mode     local | server — who opens the outbound connection
 *   -t/-r       register a listener on the server, forwarded back to us
 *
 * channel ids: 0x0000..0x3FFF client-allocated, 0x4000.. server-allocated
 * ==========================================================================*/
#include "opsec.h"

#define ROLE_LOCAL  0     /* visitor is a local client; we own it + parse SOCKS */
#define ROLE_REMOTE 1     /* visitor arrived on a server listener               */
#define DIAL_LOCAL  1     /* client opens the target connection                 */
#define DIAL_SERVER 2     /* server opens it after M_DIAL                       */

#define MAX_CH     192    /* FD_SETSIZE is 512; two sockets per channel */
#define ID_SELF    0x0000
#define ID_SELF_HI 0x4000
#define PEND_MAX   16384
#define IO_BUF     8192
#define KILL_PORT  9999

typedef struct {
    char     host[128];
    int      port;
    char     socks_bind[64];
    int      socks_port;
    int      use_local;
    int      dialmode;
    char     fwd_host[128];
    int      fwd_port;
    char     path[64];
    char     token[128];
    int      keepalive_ms, ping_timeout_ms;
    int      quiet;
} cfg_t;

typedef struct {
    int      used;
    uint16_t id;
    int      role;
    int      dial;
    sock_t   vis;                 /* local visitor socket        */
    sock_t   up;                  /* target socket (DIAL_LOCAL)  */
    socks_t  sk;
    int      sk_active;           /* still parsing a SOCKS request */
    int      awaiting;            /* M_DIAL sent, waiting for M_DIALOK */
    unsigned char pend[PEND_MAX];
    int      pend_len;
    int      vis_eof, up_eof, eof_sent;
} chan_t;

/* ---------- globals ---------- */
static cfg_t    C;
static chan_t  *CH;
static uint64_t R;
static uint16_t next_cid  = ID_SELF;
static sock_t   socks_ls  = INVALID_SOCK;
static sock_t   kill_sock = INVALID_SOCK;
static volatile int g_kill = 0;
static char     fwd_target_host[128];
static int      fwd_target_port = 0;

/* ============================ config ============================ */
static char *trim_ws(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

static void cfg_defaults(cfg_t *c) {
    snprintf(c->host, sizeof c->host, "127.0.0.1");
    c->port = 8001;
    snprintf(c->socks_bind, sizeof c->socks_bind, "127.0.0.1");
    c->socks_port = 1080;
    c->use_local  = 0;
    c->dialmode   = DIAL_SERVER;
    snprintf(c->fwd_host, sizeof c->fwd_host, "127.0.0.1");
    c->fwd_port = 0;
    snprintf(c->path, sizeof c->path, "/");
    c->token[0] = '\0';
    c->keepalive_ms    = 25000;
    c->ping_timeout_ms = 60000;
    c->quiet = 0;
}

static void cfg_set(cfg_t *c, const char *k, const char *v) {
    if      (!strcmp(k, "host"))         snprintf(c->host, sizeof c->host, "%s", v);
    else if (!strcmp(k, "port"))         c->port = atoi(v);
    else if (!strcmp(k, "socks_bind") || !strcmp(k, "bind"))
                                         snprintf(c->socks_bind, sizeof c->socks_bind, "%s", v);
    else if (!strcmp(k, "socks_port"))   c->socks_port = atoi(v);
    else if (!strcmp(k, "use_local"))    c->use_local = atoi(v) ? 1 : 0;
    else if (!strcmp(k, "dialmode")) {
        c->dialmode = (!strcmp(v, "local") || !strcmp(v, "1")) ? DIAL_LOCAL : DIAL_SERVER;
    }
    else if (!strcmp(k, "fwd_host"))     snprintf(c->fwd_host, sizeof c->fwd_host, "%s", v);
    else if (!strcmp(k, "fwd_port"))     c->fwd_port = atoi(v);
    else if (!strcmp(k, "path"))         snprintf(c->path, sizeof c->path, "%s", v);
    else if (!strcmp(k, "token"))        snprintf(c->token, sizeof c->token, "%s", v);
    else if (!strcmp(k, "keepalive"))    c->keepalive_ms = atoi(v);
    else if (!strcmp(k, "ping_timeout")) c->ping_timeout_ms = atoi(v);
    else if (!strcmp(k, "quiet"))        c->quiet = atoi(v);
}

static void cfg_file(cfg_t *c, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "warn: cannot open config %s\n", path);
        return;
    }
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char *p = trim_ws(line);
        if (*p == '#' || !*p) continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = trim_ws(p);
        char *val = trim_ws(eq + 1);
        if (*key) cfg_set(c, key, val);
    }
    fclose(f);
}

static void parse_socks_spec(cfg_t *c, const char *spec) {
    c->use_local = 1;
    if (!spec || !*spec) return;
    const char *colon = strrchr(spec, ':');
    if (colon) {
        size_t n = (size_t)(colon - spec);
        if (n < sizeof c->socks_bind) {
            memcpy(c->socks_bind, spec, n);
            c->socks_bind[n] = '\0';
        }
        c->socks_port = atoi(colon + 1);
    } else if (spec[0] >= '0' && spec[0] <= '9') {
        c->socks_port = atoi(spec);
    } else {
        snprintf(c->socks_bind, sizeof c->socks_bind, "%s", spec);
    }
}

static void parse_fwd_target(const char *spec, int def_port,
                             char *host, size_t hcap, int *port) {
    *port = def_port;
    if (spec[0] == '[') {
        const char *rb = strchr(spec + 1, ']');
        if (rb) {
            size_t len = (size_t)(rb - (spec + 1));
            if (len >= hcap) len = hcap - 1;
            memcpy(host, spec + 1, len);
            host[len] = '\0';
            if (rb[1] == ':' && rb[2]) *port = atoi(rb + 2);
            return;
        }
    }
    const char *first_colon = strchr(spec, ':');
    const char *last_colon  = strrchr(spec, ':');
    if (first_colon && first_colon == last_colon && first_colon[1]) {
        size_t len = (size_t)(first_colon - spec);
        if (len >= hcap) len = hcap - 1;
        memcpy(host, spec, len);
        host[len] = '\0';
        *port = atoi(first_colon + 1);
    } else {
        snprintf(host, hcap, "%s", spec);
    }
}

static void usage(const char *p) {
    printf("usage: %s [options]\n", p);
    printf("  -H host    server host                 (KENARI_HOST,   def 127.0.0.1)\n");
    printf("  -P port    server websocket port       (KENARI_PORT,   def 8001)\n");
    printf("  -L [spec]  bind a local SOCKS acceptor (KENARI_SOCKS)\n");
    printf("             spec = addr[:port] or port;  bare -L = 127.0.0.1:1080\n");
    printf("  -D mode    local | server, who dials   (KENARI_DIAL,   def server)\n");
    printf("  -t host    target of a server-side forward (KENARI_FWD)\n");
    printf("  -r port    port of a server-side forward (KENARI_FWDPORT)\n");
    printf("  -u path    websocket path                (def /)\n");
    printf("  -a token   shared auth token\n");
    printf("  -k ms      keepalive ping interval       (def 25000)\n");
    printf("  -T ms      ping timeout -> reconnect     (def 60000)\n");
    printf("  -C file    config file (key=value lines)\n");
    printf("  -q         quiet\n");
    printf("  --no-pad --no-frag --no-sub   disable opsec dressing\n");
    printf("  -h         this help\n");
    printf("kill: Ctrl+Alt+K (Win) / q+Enter / connect 127.0.0.1:%d\n", KILL_PORT);
}

static void parse_args(int argc, char **argv) {
    cfg_defaults(&C);
    const char *e;
    if ((e = getenv("KENARI_HOST")))    cfg_set(&C, "host", e);
    if ((e = getenv("KENARI_PORT")))    cfg_set(&C, "port", e);
    if ((e = getenv("KENARI_SOCKS")))   parse_socks_spec(&C, e);
    if ((e = getenv("KENARI_DIAL")))    cfg_set(&C, "dialmode", e);
    if ((e = getenv("KENARI_FWD")))     cfg_set(&C, "fwd_host", e);
    if ((e = getenv("KENARI_FWDPORT"))) cfg_set(&C, "fwd_port", e);
    if ((e = getenv("KENARI_PATH")))    cfg_set(&C, "path", e);
    if ((e = getenv("KENARI_TOKEN")))   cfg_set(&C, "token", e);
    if ((e = getenv("KENARI_QUIET")))   cfg_set(&C, "quiet", e);

    for (int i = 1; i < argc; i++) {
        const char *a    = argv[i];
        int         need = (i + 1 < argc);
        if      (!strcmp(a, "-H") && need) cfg_set(&C, "host", argv[++i]);
        else if (!strcmp(a, "-P") && need) cfg_set(&C, "port", argv[++i]);
        else if (!strcmp(a, "-t") && need) cfg_set(&C, "fwd_host", argv[++i]);
        else if (!strcmp(a, "-r") && need) cfg_set(&C, "fwd_port", argv[++i]);
        else if (!strcmp(a, "-u") && need) cfg_set(&C, "path", argv[++i]);
        else if (!strcmp(a, "-a") && need) cfg_set(&C, "token", argv[++i]);
        else if (!strcmp(a, "-k") && need) cfg_set(&C, "keepalive", argv[++i]);
        else if (!strcmp(a, "-T") && need) cfg_set(&C, "ping_timeout", argv[++i]);
        else if (!strcmp(a, "-C") && need) cfg_file(&C, argv[++i]);
        else if (!strcmp(a, "-b") && need) cfg_set(&C, "socks_bind", argv[++i]);
        else if (!strcmp(a, "-p") && need) cfg_set(&C, "socks_port", argv[++i]);
        else if (!strcmp(a, "-D") && need) cfg_set(&C, "dialmode", argv[++i]);
        else if (!strcmp(a, "-L")) {
            if (need && argv[i + 1][0] != '-') parse_socks_spec(&C, argv[++i]);
            else parse_socks_spec(&C, NULL);
        }
        else if (!strcmp(a, "-q")) C.quiet = 1;
        else if (!strcmp(a, "--no-pad"))  PROF.pad = 0;
        else if (!strcmp(a, "--no-frag")) PROF.fragment = 0;
        else if (!strcmp(a, "--no-sub"))  PROF.subproto = 0;
        else if (!strcmp(a, "-h")) { usage(argv[0]); exit(0); }
        else { fprintf(stderr, "unknown option: %s\n", a); usage(argv[0]); exit(1); }
    }
    PROF.path            = C.path;
    PROF.keepalive_ms    = C.keepalive_ms;
    PROF.ping_timeout_ms = C.ping_timeout_ms;
    opsec_set_quiet(C.quiet);
    if (C.port <= 0) { fprintf(stderr, "bad server port\n"); exit(1); }
    if (C.socks_port <= 0) C.use_local = 0;
    if (C.fwd_port < 0) C.fwd_port = 0;
}

/* ============================ kill switch ============================ */
#ifdef _WIN32
  static int kill_init(void) { return RegisterHotKey(NULL, 1, MOD_CONTROL | MOD_ALT, 'K'); }
  static void kill_pump(void) {
      MSG m;
      while (PeekMessage(&m, NULL, 0, 0, PM_REMOVE))
          if (m.message == WM_HOTKEY && (int)m.wParam == 1) g_kill = 1;
  }
#else
  static void on_sig(int s) { (void)s; g_kill = 1; }
  static void kill_pump(void) {
      if (!isatty(0)) return;
      fd_set F;
      FD_ZERO(&F); FD_SET(0, &F);
      struct timeval tv = {0, 0};
      if (select(1, &F, NULL, NULL, &tv) > 0) {
          char ch;
          if (read(0, &ch, 1) == 1 && (ch == 'q' || ch == 'Q')) g_kill = 1;
      }
  }
#endif

static void sleep_wait(int ms) {
    int elapsed = 0;
    while (elapsed < ms && !g_kill) {
        kill_pump();
        if (kill_sock != INVALID_SOCK) {
            fd_set F;
            FD_ZERO(&F);
            FD_SET(kill_sock, &F);
            struct timeval tv = {0, 0};
            if (select((int)kill_sock + 1, &F, NULL, NULL, &tv) > 0 &&
                FD_ISSET(kill_sock, &F)) {
                sock_t kc = accept(kill_sock, NULL, NULL);
                if (kc != INVALID_SOCK) CLOSE_SOCKET(kc);
                g_kill = 1;
                break;
            }
        }
        int step = ms - elapsed;
        if (step > 100) step = 100;
        sleep_ms_(step);
        elapsed += step;
    }
}

/* ============================ channel helpers ============================ */
static chan_t *ch_alloc(void) {
    for (int i = 0; i < MAX_CH; i++) if (!CH[i].used) return &CH[i];
    return NULL;
}

static chan_t *ch_find(uint16_t id) {
    for (int i = 0; i < MAX_CH; i++) if (CH[i].used && CH[i].id == id) return &CH[i];
    return NULL;
}

static void ch_reset(chan_t *c, uint16_t id, int role, int dial) {
    memset(c, 0, sizeof *c);
    c->used = 1; c->id = id; c->role = role; c->dial = dial;
    c->vis = INVALID_SOCK; c->up = INVALID_SOCK;
    c->sk_active = 0; c->awaiting = 0; c->pend_len = 0;
    c->vis_eof = c->up_eof = c->eof_sent = 0;
}

static uint16_t ch_new_id(void) {
    uint16_t span = (uint16_t)(ID_SELF_HI - ID_SELF - 1);
    for (uint16_t t = 0; t < span; t++) {
        uint16_t v = (uint16_t)(ID_SELF + 1 + ((next_cid++) % span));
        if (!ch_find(v)) return v;
    }
    return (uint16_t)(ID_SELF + 1);
}

static int ch_write_vis(chan_t *c, const unsigned char *d, int n) {
    if (c->vis == INVALID_SOCK) return -1;
    return send_all(c->vis, (const char *)d, n);
}

static int ch_write_up(chan_t *c, const unsigned char *d, int n) {
    if (c->up == INVALID_SOCK) return -1;
    return send_all(c->up, (const char *)d, n);
}

static void ch_drop(chan_t *c, sock_t tun, crypt_t *cr) {
    if (!c->used) return;
    uint16_t id = c->id;
    int notify = (c->role == ROLE_REMOTE || c->dial == DIAL_SERVER);
    if (c->vis != INVALID_SOCK) CLOSE_SOCKET(c->vis);
    if (c->up  != INVALID_SOCK) CLOSE_SOCKET(c->up);
    c->vis = c->up = INVALID_SOCK;
    c->used = 0;
    if (notify) send_msg(tun, &R, &PROF, cr, M_CLOSE, id, NULL, 0);
}

/* visitor bytes -> target (directly, or through the tunnel); -2 = tunnel fatal */
static int ch_to_target(chan_t *c, sock_t tun, crypt_t *cr, const unsigned char *d, int n) {
    if (c->dial == DIAL_LOCAL) return ch_write_up(c, d, n);
    if (c->awaiting) {                              /* buffer until M_DIALOK */
        int room = PEND_MAX - c->pend_len;
        int w = (n < room) ? n : room;
        if (w > 0) { memcpy(c->pend + c->pend_len, d, (size_t)w); c->pend_len += w; }
        if (w < n) LOG("  ch %u: pend full, %d bytes dropped\n", c->id, n - w);
        return 0;
    }
    int off = 0;
    while (off < n) {
        int chunk = n - off;
        int max = WS_MAXFRAME - 512;
        if (chunk > max) chunk = max;
        if (send_msg(tun, &R, &PROF, cr, M_DATA, c->id, d + off, chunk) < 0) return -2;
        off += chunk;
    }
    return 0;
}

static int ch_flush(chan_t *c, sock_t tun, crypt_t *cr) {
    if (c->pend_len <= 0) return 0;
    unsigned char p[PEND_MAX];
    int n = c->pend_len;
    memcpy(p, c->pend, (size_t)n);
    c->pend_len = 0;
    return ch_to_target(c, tun, cr, p, n);
}

static int ch_request_dial(chan_t *c, const char *host, int port, sock_t tun, crypt_t *cr) {
    unsigned char req[280];
    int hl = (int)strlen(host);
    if (hl > 259) hl = 259;
    int o = 0;
    req[o++] = (unsigned char)hl;
    memcpy(req + o, host, (size_t)hl); o += hl;
    req[o++] = (unsigned char)(port & 0xFF);
    req[o++] = (unsigned char)(port >> 8);
    c->awaiting = 1;
    return send_msg(tun, &R, &PROF, cr, M_DIAL, c->id, req, o);
}

/* ============================ local acceptor ============================ */
static void socks_listen_init(void) {
    if (!C.use_local) return;
    socks_ls = socket(AF_INET, SOCK_STREAM, 0);
    if (socks_ls == INVALID_SOCK) return;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    if (inet_pton(AF_INET, C.socks_bind, &a.sin_addr) != 1)
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)C.socks_port);
    int one = 1;
    setsockopt(socks_ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    if (bind(socks_ls, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(socks_ls, 64) != 0) {
        CLOSE_SOCKET(socks_ls);
        socks_ls = INVALID_SOCK;
        fprintf(stderr, "cannot bind socks %s:%d\n", C.socks_bind, C.socks_port);
        return;
    }
    LOG("socks acceptor on %s:%d (dial: %s)\n", C.socks_bind, C.socks_port,
        C.dialmode == DIAL_LOCAL ? "local" : "server");
}

/* ============================ handshake ============================ */
static int ws_handshake(sock_t fd, uint64_t *st) {
    unsigned char k16[16];
    char key[32], req[1536];
    for (int i = 0; i < 16; i++) k16[i] = (unsigned char)prng32(st);
    b64(k16, 16, key);
    const char *ua = UA_POOL[prng32(st) % 4];
    int n = 0;
#define APP(...) do { \
    int rem = (int)sizeof(req) - n; \
    if (rem <= 1) return -1; \
    int t = snprintf(req + n, (size_t)rem, __VA_ARGS__); \
    if (t < 0 || t >= rem) return -1; \
    n += t; \
} while (0)
    APP("GET %s HTTP/1.1\r\n", PROF.path);
    if (prng32(st) & 1) { APP("User-Agent: %s\r\n", ua); APP("Host: %s:%d\r\n", C.host, C.port); }
    else                { APP("Host: %s:%d\r\n", C.host, C.port); APP("User-Agent: %s\r\n", ua); }
    APP("Connection: Upgrade\r\nUpgrade: websocket\r\n");
    APP("Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", key);
    if (PROF.subproto) APP("Sec-WebSocket-Protocol: %s\r\n", "http/1.1");
    APP("Accept: */*\r\nAccept-Language: en-US,en;q=0.9\r\n"
        "Cache-Control: no-cache\r\nPragma: no-cache\r\n\r\n");
#undef APP
    if (send_all(fd, req, n) < 0) return -1;

    char resp[4096];
    int got = 0;
    while (got < (int)sizeof(resp) - 1) {
        int r = (int)recv(fd, resp + got, 1, 0);
#ifndef _WIN32
        if (r < 0 && errno == EINTR) continue;
#endif
        if (r <= 0) return -1;
        got += r;
        resp[got] = '\0';
        if (got >= 4 && strcmp(resp + got - 4, "\r\n\r\n") == 0) break;
    }
    if (strncmp(resp, "HTTP/1.1 101", 12) != 0) return -1;
    char *p = stristr(resp, "Sec-WebSocket-Accept:");
    if (!p) return -1;
    p += 21;
    while (*p == ' ' || *p == '\t') p++;
    char concat[160];
    snprintf(concat, sizeof concat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    unsigned char dg[20];
    char exp[32];
    sha1((const unsigned char *)concat, strlen(concat), dg);
    b64(dg, 20, exp);
    return (strncmp(p, exp, 28) == 0) ? 0 : -1;
}

/* ============================ session ============================ */
/* 0 = ended, 1 = killed, -1 = connect/handshake failed, -2 = auth rejected */
static int run_session(void) {
    accum_t A;
    crypt_t cr;
    unsigned char out[WS_MAXFRAME];
    uint8_t op = 0, tag = 0;
    uint16_t id = 0;
    int r;

    memset(&A,  0, sizeof A);
    memset(&cr, 0, sizeof cr);          /* active == 0 -> plaintext phase */
    if (accum_init(&A, WS_MAXFRAME + 256) != 0) return -1;

    sock_t fd = tcp_connect(C.host, C.port);
    if (fd == INVALID_SOCK) { accum_free(&A); return -1; }
    sock_nodelay(fd);
    prng_seed(&R);

    if (ws_handshake(fd, &R) < 0) { accum_free(&A); CLOSE_SOCKET(fd); return -1; }

    /* cosmetic banner exchange */
    {
        const char *bn = SSH_POOL[prng32(&R) % 3];
        if (ws_send_opsec(fd, &R, &PROF, (const unsigned char *)bn,
                          (int)strlen(bn), 0x1) < 0 ||
            ws_recv_data(fd, &R, &A, &op) < 1) {
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
    }

    /* auth (always exchanged pre-key) */
    {
        if (send_msg(fd, &R, &PROF, &cr, M_AUTH, 0,
                     (const unsigned char *)C.token, (int)strlen(C.token)) < 0) {
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        r = recv_msg_wait(fd, &R, &A, &cr, &tag, &id, out, (int)sizeof out);
        if (r < 1 || tag != M_ACK) {
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        if (out[0] != 0) {
            LOG("auth rejected\n");
            accum_free(&A); CLOSE_SOCKET(fd); return -2;
        }
    }

    /* ECDH P-256: [1][X][Y] on the wire */
    {
        unsigned char priv[256], X[32], Y[32], PX[32], PY[32], shared[32];
        int privLen = 0;
        if (ec_gen(priv, sizeof priv, &privLen, X, Y) < 0) {
            memzero(priv, sizeof priv);
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        unsigned char pub[65];
        pub[0] = 1;
        memcpy(pub + 1,  X, 32);
        memcpy(pub + 33, Y, 32);
        if (ws_send_opsec(fd, &R, &PROF, pub, 65, 0x1) < 0) {
            memzero(priv, sizeof priv);
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        r = ws_recv_data(fd, &R, &A, &op);
        if (r < 1 || (r - 1 - (int)A.buf[0]) != 65 || A.buf[1] != 1) {
            memzero(priv, sizeof priv);
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        memcpy(PX, A.buf + 2,  32);
        memcpy(PY, A.buf + 34, 32);
        if (ec_agree(priv, privLen, PX, PY, shared) < 0) {
            memzero(priv, sizeof priv);
            memzero(shared, sizeof shared);
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        crypt_init(&cr, shared, 0);
        memzero(priv, sizeof priv);
        memzero(shared, sizeof shared);
    }

    /* fresh channel table */
    for (int i = 0; i < MAX_CH; i++) {
        CH[i].used = 0;
        CH[i].vis  = INVALID_SOCK;
        CH[i].up   = INVALID_SOCK;
    }
    next_cid = ID_SELF;

    /* listeners on the server */
    if (C.fwd_port > 0) {
        unsigned char op2[320];
        int o = 0;
        int hl = (int)strlen(fwd_target_host);
        if (hl > 259) hl = 259;
        op2[o++] = (unsigned char)(C.fwd_port & 0xFF);
        op2[o++] = (unsigned char)(C.fwd_port >> 8);
        op2[o++] = KIND_FWD;
        op2[o++] = (unsigned char)hl;
        memcpy(op2 + o, fwd_target_host, (size_t)hl); o += hl;
        op2[o++] = (unsigned char)(fwd_target_port & 0xFF);
        op2[o++] = (unsigned char)(fwd_target_port >> 8);
        if (send_msg(fd, &R, &PROF, &cr, M_OPEN, 0, op2, o) < 0) {
            memzero(&cr, sizeof cr); accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
    }
    if (!C.use_local && C.socks_port > 0) {
        unsigned char op2[6];
        op2[0] = (unsigned char)(C.socks_port & 0xFF);
        op2[1] = (unsigned char)(C.socks_port >> 8);
        op2[2] = KIND_SOCKS;
        op2[3] = 0;
        op2[4] = 0;
        op2[5] = 0;
        if (send_msg(fd, &R, &PROF, &cr, M_OPEN, 0, op2, 6) < 0) {
            memzero(&cr, sizeof cr); accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
    }

    LOG("tunnel up: %s:%d  socks=%s:%d (%s)  fwd=%s:%d\n",
        C.host, C.port,
        C.use_local ? C.socks_bind : C.host, C.socks_port,
        C.use_local ? "local acceptor" : "server acceptor",
        fwd_target_host, C.fwd_port);

    uint64_t last_rx = mono_ms(), last_ping = last_rx;
    int ka_jit = (int)(prng32(&R) % 3000);
    int rc = 0;

    while (!g_kill) {
        kill_pump();
        if (g_kill) { rc = 1; break; }

        fd_set R_;
        FD_ZERO(&R_);
        int maxfd = -1;
#ifdef _WIN32
  #define FDADD(s) do { if ((s) != INVALID_SOCK) { \
                       FD_SET((s), &R_); \
                       if ((int)(s) > maxfd) maxfd = (int)(s); } } while (0)
#else
  #define FDADD(s) do { if ((s) >= 0 && (s) < FD_SETSIZE) { \
                       FD_SET((s), &R_); \
                       if ((int)(s) > maxfd) maxfd = (int)(s); } } while (0)
#endif
        FDADD(fd);
        FDADD(socks_ls);
        FDADD(kill_sock);
        for (int i = 0; i < MAX_CH; i++) {
            if (!CH[i].used) continue;
            if (CH[i].vis != INVALID_SOCK && !CH[i].vis_eof) FDADD(CH[i].vis);
            if (CH[i].up  != INVALID_SOCK && !CH[i].up_eof)  FDADD(CH[i].up);
        }
#undef FDADD
        if (maxfd < 0) break;

        struct timeval tv = { 0, 250000 };
        int sr = select(maxfd + 1, &R_, NULL, NULL, &tv);
        uint64_t now = mono_ms();

        if (sr < 0) {
#ifdef _WIN32
            break;
#else
            if (errno == EINTR) continue;
            break;
#endif
        }

        if (sr == 0) {
            if (PROF.ping_timeout_ms &&
                now - last_rx > (uint64_t)PROF.ping_timeout_ms) {
                LOG("ping timeout\n");
                break;
            }
            if (PROF.keepalive_ms &&
                now - last_ping >= (uint64_t)(PROF.keepalive_ms + ka_jit)) {
                last_ping = now;
                if (ws_send_opsec(fd, &R, &PROF, NULL, 0, 0x9) < 0) break;
            }
            continue;
        }

        /* ---------- kill port ---------- */
        if (kill_sock != INVALID_SOCK && FD_ISSET(kill_sock, &R_)) {
            sock_t kc = accept(kill_sock, NULL, NULL);
            if (kc != INVALID_SOCK) CLOSE_SOCKET(kc);
            g_kill = 1;
            rc = 1;
            break;
        }

        /* ---------- new local visitors ---------- */
        if (socks_ls != INVALID_SOCK && FD_ISSET(socks_ls, &R_)) {
            sock_t cs = accept(socks_ls, NULL, NULL);
            if (cs != INVALID_SOCK) {
                sock_nodelay(cs);
                chan_t *c = ch_alloc();
                if (!c) {
                    CLOSE_SOCKET(cs);
                } else {
                    uint16_t cid = ch_new_id();
                    ch_reset(c, cid, ROLE_LOCAL, C.dialmode);
                    c->vis = cs;
                    c->sk_active = 1;
                    socks_init(&c->sk);
                    if (C.dialmode == DIAL_SERVER) {
                        if (send_msg(fd, &R, &PROF, &cr, M_CHAN, cid, NULL, 0) < 0) goto cleanup;
                    }
                }
            }
        }

        /* ---------- tunnel ---------- */
        if (FD_ISSET(fd, &R_)) {
            r = recv_msg(fd, &R, &A, &cr, &tag, &id, out, (int)sizeof out);
            if (r == -1) break;
            last_rx = now;
            if (r >= 0) {
                chan_t *c = ch_find(id);

                if (tag == M_ACK) {
                    if (r >= 1 && out[0] != 0) LOG("server refused listener/channel\n");

                } else if (tag == M_NEW) {                 /* visitor on a server listener */
                    int kind = (r >= 1) ? out[0] : KIND_SOCKS;
                    chan_t *nc = ch_alloc();
                    if (!nc) {
                        if (send_msg(fd, &R, &PROF, &cr, M_CLOSE, id, NULL, 0) < 0) goto cleanup;
                    } else {
                        ch_reset(nc, id, ROLE_REMOTE, DIAL_LOCAL);
                        if (kind == KIND_FWD && C.fwd_port > 0) {
                            nc->up = tcp_connect(fwd_target_host, fwd_target_port);
                            if (nc->up == INVALID_SOCK) ch_drop(nc, fd, &cr);
                        } else {
                            nc->sk_active = 1;
                            socks_init(&nc->sk);
                        }
                    }

                } else if (tag == M_DIALOK) {
                    if (c) {
                        c->awaiting = 0;
                        if (r >= 1 && out[0] == 0) {
                            int dport = (r >= 3) ? (out[1] | ((int)out[2] << 8)) : c->sk.port;
                            unsigned char rep[10] = {
                                5, 0, 0, 1, 0, 0, 0, 0,
                                (unsigned char)(dport >> 8), (unsigned char)(dport & 0xFF)
                            };
                            if (c->role == ROLE_LOCAL) {
                                if (ch_write_vis(c, rep, 10) < 0) { ch_drop(c, fd, &cr); }
                                else if (ch_flush(c, fd, &cr) < 0) { goto cleanup; }
                            } else {
                                if (ch_flush(c, fd, &cr) < 0) goto cleanup;
                            }
                        } else {
                            LOG("  ch %u: server could not reach %s:%d\n",
                                c->id, c->sk.host, c->sk.port);
                            if (c->role == ROLE_LOCAL) {
                                unsigned char rep[10] = { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 };
                                ch_write_vis(c, rep, 10);
                            }
                            ch_drop(c, fd, &cr);
                        }
                    }

                } else if (tag == M_DATA) {
                    if (c) {
                        if (c->role == ROLE_LOCAL) {
                            if (ch_write_vis(c, out, r) < 0) ch_drop(c, fd, &cr);
                        } else {
                            if (c->sk_active) {
                                int act = socks_feed(&c->sk, out, r);
                                if (act & SF_BAD) {
                                    ch_drop(c, fd, &cr);
                                } else {
                                    if (act & SF_METHOD) {
                                        if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id,
                                                     c->sk.mrep, 2) < 0) goto cleanup;
                                    }
                                    if (act & SF_UAUTH) {
                                        unsigned char uok[2] = { 1, 0 };
                                        if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id,
                                                     uok, 2) < 0) goto cleanup;
                                    }
                                    if (act & SF_DIAL) {
                                        c->sk_active = 0;
                                        c->up = tcp_connect(c->sk.host, c->sk.port);
                                        socks_bind_report(&c->sk, c->up);
                                        if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id,
                                                     c->sk.rep, 10) < 0) goto cleanup;
                                        if (c->up == INVALID_SOCK) {
                                            ch_drop(c, fd, &cr);
                                        } else if (c->sk.body_len > 0) {
                                            if (ch_write_up(c, c->sk.buf + c->sk.body_at,
                                                            c->sk.body_len) < 0) {
                                                ch_drop(c, fd, &cr);
                                            }
                                        }
                                    }
                                }
                            } else if (r > 0) {
                                int tr = ch_to_target(c, fd, &cr, out, r);
                                if (tr == -2) goto cleanup;
                                if (tr < 0) ch_drop(c, fd, &cr);
                            }
                        }
                    }

                } else if (tag == M_EOF) {
                    if (c) {
                        if (c->role == ROLE_LOCAL) {
                            c->up_eof = 1;
                            if (c->vis != INVALID_SOCK) shutdown(c->vis, SHUT_WR_S);
                            if (c->vis_eof) ch_drop(c, fd, &cr);
                        } else {
                            c->vis_eof = 1;
                            if (c->up != INVALID_SOCK) shutdown(c->up, SHUT_WR_S);
                            if (c->up_eof) ch_drop(c, fd, &cr);
                        }
                    }

                } else if (tag == M_CLOSE) {
                    if (c) {
                        if (c->vis != INVALID_SOCK) CLOSE_SOCKET(c->vis);
                        if (c->up  != INVALID_SOCK) CLOSE_SOCKET(c->up);
                        c->vis = c->up = INVALID_SOCK;
                        c->used = 0;
                    }

                } else if (tag == M_ERR) {
                    LOG("server error\n");
                    break;
                }
            }
        }

        /* ---------- per channel ---------- */
        for (int i = 0; i < MAX_CH; i++) {
            chan_t *c = &CH[i];
            if (!c->used) continue;

            /* target -> visitor / tunnel */
            if (c->up != INVALID_SOCK && !c->up_eof && FD_ISSET(c->up, &R_)) {
                unsigned char buf[IO_BUF];
                int n = (int)recv(c->up, (char *)buf, sizeof buf, 0);
                if (n > 0) {
                    if (c->role == ROLE_LOCAL) {
                        if (ch_write_vis(c, buf, n) < 0) { ch_drop(c, fd, &cr); continue; }
                    } else {
                        int off = 0;
                        while (off < n) {
                            int chunk = n - off;
                            int max = WS_MAXFRAME - 512;
                            if (chunk > max) chunk = max;
                            if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id, buf + off, chunk) < 0)
                                goto cleanup;
                            off += chunk;
                        }
                    }
                } else if (n < 0) {
                    ch_drop(c, fd, &cr);
                    continue;
                } else {
                    c->up_eof = 1;
                    if (c->role == ROLE_REMOTE && !c->eof_sent) {
                        c->eof_sent = 1;
                        if (send_msg(fd, &R, &PROF, &cr, M_EOF, c->id, NULL, 0) < 0) goto cleanup;
                    }
                    if (c->role == ROLE_LOCAL && c->vis != INVALID_SOCK)
                        shutdown(c->vis, SHUT_WR_S);
                    if (c->vis_eof) { ch_drop(c, fd, &cr); continue; }
                }
            }

            /* visitor -> target / tunnel */
            if (c->role != ROLE_LOCAL || c->vis == INVALID_SOCK || c->vis_eof) continue;
            if (!FD_ISSET(c->vis, &R_)) continue;

            unsigned char buf[IO_BUF];
            int n = (int)recv(c->vis, (char *)buf, sizeof buf, 0);
            if (n > 0) {
                if (c->sk_active) {
                    int act = socks_feed(&c->sk, buf, n);
                    if (act & SF_BAD) { ch_drop(c, fd, &cr); continue; }
                    if (act & SF_METHOD) {
                        if (ch_write_vis(c, c->sk.mrep, 2) < 0) { ch_drop(c, fd, &cr); continue; }
                    }
                    if (act & SF_UAUTH) {
                        unsigned char uok[2] = { 1, 0 };
                        if (ch_write_vis(c, uok, 2) < 0) { ch_drop(c, fd, &cr); continue; }
                    }
                    if (!(act & SF_DIAL)) continue;          /* need more bytes */
                    c->sk_active = 0;

                    if (c->dial == DIAL_LOCAL) {
                        c->up = tcp_connect(c->sk.host, c->sk.port);
                        socks_bind_report(&c->sk, c->up);
                        if (ch_write_vis(c, c->sk.rep, 10) < 0 || c->up == INVALID_SOCK) {
                            if (c->up == INVALID_SOCK)
                                LOG("  ch %u: dial %s:%d failed\n", c->id, c->sk.host, c->sk.port);
                            ch_drop(c, fd, &cr);
                            continue;
                        }
                        if (c->sk.body_len > 0 &&
                            ch_write_up(c, c->sk.buf + c->sk.body_at, c->sk.body_len) < 0) {
                            ch_drop(c, fd, &cr);
                            continue;
                        }
                    } else {
                        if (ch_request_dial(c, c->sk.host, c->sk.port, fd, &cr) < 0) goto cleanup;
                        if (c->sk.body_len > 0) {
                            int w = (c->sk.body_len > PEND_MAX) ? PEND_MAX : c->sk.body_len;
                            memcpy(c->pend, c->sk.buf + c->sk.body_at, (size_t)w);
                            c->pend_len = w;
                        }
                    }
                    continue;
                }
                int tr = ch_to_target(c, fd, &cr, buf, n);
                if (tr == -2) goto cleanup;
                if (tr < 0) { ch_drop(c, fd, &cr); continue; }
            } else if (n < 0) {
                ch_drop(c, fd, &cr);
            } else {
                c->vis_eof = 1;
                if (c->dial == DIAL_LOCAL) {
                    if (c->up != INVALID_SOCK) shutdown(c->up, SHUT_WR_S);
                } else {
                    if (!c->eof_sent) {
                        c->eof_sent = 1;
                        if (send_msg(fd, &R, &PROF, &cr, M_EOF, c->id, NULL, 0) < 0) goto cleanup;
                    }
                }
                if (c->up_eof) ch_drop(c, fd, &cr);
            }
        }
    }

cleanup:
    for (int i = 0; i < MAX_CH; i++)
        if (CH[i].used) {
            if (CH[i].vis != INVALID_SOCK) CLOSE_SOCKET(CH[i].vis);
            if (CH[i].up  != INVALID_SOCK) CLOSE_SOCKET(CH[i].up);
            CH[i].vis = CH[i].up = INVALID_SOCK;
            CH[i].used = 0;
        }
    memzero(&cr, sizeof cr);
    accum_free(&A);
    CLOSE_SOCKET(fd);
    return rc;
}

/* ============================ main ============================ */
int main(int argc, char **argv) {
    parse_args(argc, argv);
    parse_fwd_target(C.fwd_host, C.fwd_port,
                     fwd_target_host, sizeof fwd_target_host, &fwd_target_port);

    CH = (chan_t *)calloc((size_t)MAX_CH, sizeof(chan_t));
    if (!CH) return 1;
    for (int i = 0; i < MAX_CH; i++) CH[i].vis = CH[i].up = INVALID_SOCK;

    int ae = aes_selftest();
    int ee = ec_selftest();
    if (ae) LOG("warning: AES-256 self-test failed\n");
    if (ee) LOG("warning: ECDH self-test failed (see [ec] lines above)\n");
    if (!ae && !ee) LOG("crypto self-tests ok\n");

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            free(CH);
            fprintf(stderr, "WSAStartup failed\n");
            return 1;
        }
    }
    kill_init();
#else
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#endif
    srand((unsigned)time(NULL));

    kill_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (kill_sock != INVALID_SOCK) {
        struct sockaddr_in ka;
        memset(&ka, 0, sizeof ka);
        ka.sin_family      = AF_INET;
        ka.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ka.sin_port        = htons((unsigned short)KILL_PORT);
        int one = 1;
        setsockopt(kill_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
        if (bind(kill_sock, (struct sockaddr *)&ka, sizeof ka) != 0 || listen(kill_sock, 1) != 0) {
            CLOSE_SOCKET(kill_sock);
            kill_sock = INVALID_SOCK;
        }
    }

    socks_listen_init();               /* outlives reconnects */

    prng_seed(&R);
    sleep_wait((int)(prng32(&R) % 4000));   /* de-herd */

    int attempt = 0;
    int exit_code = 0;
    while (!g_kill) {
        int r = run_session();
        if (r == 1 || g_kill) break;
        if (r == -2) { exit_code = 1; break; }
        if (r == 0) attempt = 0; else if (attempt < 24) attempt++;
        uint32_t base = 1000u << (attempt > 20 ? 20 : attempt);
        if (base > 300000u) base = 300000u;
        sleep_wait((int)(base / 3 + prng32(&R) % (base + base / 2)));
    }

    if (socks_ls  != INVALID_SOCK) CLOSE_SOCKET(socks_ls);
    if (kill_sock != INVALID_SOCK) CLOSE_SOCKET(kill_sock);
    free(CH);
#ifdef _WIN32
    UnregisterHotKey(NULL, 1);
    WSACleanup();
#endif
    return exit_code;
}
