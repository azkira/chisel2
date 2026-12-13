/* ============================================================================
 * client.c — SOCKS5 + reverse-remote tunnel client
 *
 *   -R [spec]   register a reverse remote on the server (repeatable)
 *               '' | socks | socks[:port] | host[:port] | lport=host[:port]
 *               append @addr to override where the server binds it
 *   -B addr     default bind address for -R remotes
 *   -L [spec]   bind a local SOCKS acceptor        (independent of -R)
 *   -D mode     local | server — who dials local-acceptor connections
 *   -t/-r       sugar: one KIND_FWD remote (same as -R lport=host:port)
 *
 *   UDP: the client owns the datagram socket and remembers the destination
 *   per channel. The server relays opaque bytes and never parses UDP.
 *
 * channel ids: 0x0000..0x3FFF client-allocated, 0x4000.. server-allocated
 * ==========================================================================*/
#include "opsec.h"

#define ROLE_LOCAL  0     /* visitor is a local client; we own it + parse SOCKS */
#define ROLE_REMOTE 1     /* visitor arrived on a server listener               */
#define DIAL_LOCAL  1     /* client opens the target connection                 */
#define DIAL_SERVER 2     /* server opens it after M_DIAL                      */

#define MAX_CH     160    /* 3 sockets per channel; FD_SETSIZE is 512          */
#define MAX_REV    8
#define ID_SELF    0x0000
#define ID_SELF_HI 0x4000
#define PEND_MAX   16384
#define IO_BUF     8192
#define KILL_PORT  9999
#define UDP_IDLE_MS 60000

typedef struct {
    char     host[128];
    int      port;
    char     socks_bind[64];
    int      socks_port;
    int      use_local;
    int      dialmode;
    char     fwd_host[128];
    int      fwd_port;
    char     rev_bind[64];        /* -B, default for remotes with no @addr   */
    int      udp;                 /* 0 = SOCKS remotes are TCP only          */
    char     path[64];
    char     token[128];
    int      keepalive_ms, ping_timeout_ms;
    int      quiet;
} cfg_t;

typedef struct {
    int      kind, listen, tport;
    char     host[128], bind[64];
} rev_t;

typedef struct {
    int      used;
    uint16_t id;
    int      role;
    int      dial;
    sock_t   vis;                 /* visitor socket        */
    sock_t   up;                  /* target socket (DIAL_LOCAL)  */
    sock_t   udp;                 /* UDP relay (client-side or remote peer)  */
    sock_t   udp_up;              /* UDP target socket (ROLE_LOCAL+DIAL_LOCAL)*/
    uint16_t udp_port;            /* relay port reported to the visitor      */
    uint64_t last_udp_rx;
    int      udp_open;
    int      udp_from_set;
    int      frag_logged;
    struct sockaddr_in udp_from;
    socks_t  sk;
    int      sk_active;
    int      awaiting;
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
    c->fwd_port   = 0;
    c->rev_bind[0] = '\0';
    c->udp = 1;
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
    else if (!strcmp(k, "rev_bind") || !strcmp(k, "rbind"))
                                         snprintf(c->rev_bind, sizeof c->rev_bind, "%s", v);
    else if (!strcmp(k, "use_local"))    c->use_local = atoi(v) ? 1 : 0;
    else if (!strcmp(k, "dialmode"))     c->dialmode = (!strcmp(v, "local") || !strcmp(v, "1"))
                                                     ? DIAL_LOCAL : DIAL_SERVER;
    else if (!strcmp(k, "fwd_host"))     snprintf(c->fwd_host, sizeof c->fwd_host, "%s", v);
    else if (!strcmp(k, "fwd_port"))     c->fwd_port = atoi(v);
    else if (!strcmp(k, "udp"))          c->udp = atoi(v) ? 1 : 0;
    else if (!strcmp(k, "path"))         snprintf(c->path, sizeof c->path, "%s", v);
    else if (!strcmp(k, "token"))        snprintf(c->token, sizeof c->token, "%s", v);
    else if (!strcmp(k, "keepalive"))    c->keepalive_ms = atoi(v);
    else if (!strcmp(k, "ping_timeout")) c->ping_timeout_ms = atoi(v);
    else if (!strcmp(k, "quiet"))        c->quiet = atoi(v);
}

static void cfg_file(cfg_t *c, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "warn: cannot open config %s\n", path); return; }
    char line[256];
    while (fgets(line, sizeof line, f)) {
        char *p = trim_ws(line);
        if (*p == '#' || !*p) continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = trim_ws(p), *val = trim_ws(eq + 1);
        if (*key) cfg_set(c, key, val);
    }
    fclose(f);
}

/* ---------- remote (-R) list ---------- */
static rev_t REV[MAX_REV];
static int   nrev = 0;

static rev_t *rev_add(int kind, int listen, const char *host, int tport, const char *bind) {
    if (nrev >= MAX_REV) {
        fprintf(stderr, "warn: -R limit %d reached, ignoring\n", MAX_REV);
        return NULL;
    }
    rev_t *r = &REV[nrev++];
    memset(r, 0, sizeof *r);
    r->kind = kind; r->listen = listen; r->tport = tport;
    if (host && *host) snprintf(r->host, sizeof r->host, "%s", host);
    snprintf(r->bind, sizeof r->bind, "%s", (bind && *bind) ? bind : C.rev_bind);
    return r;
}

static int only_digits(const char *s) {
    if (!s || !*s) return 0;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return 0;
    return 1;
}

static void parse_fwd_target(const char *spec, int def_port,
                             char *host, size_t hcap, int *port) {
    *port = def_port;
    if (!spec || !*spec) { host[0] = '\0'; return; }
    if (spec[0] == '[') {
        const char *rb = strchr(spec + 1, ']');
        if (rb) {
            size_t len = (size_t)(rb - (spec + 1));
            if (len >= hcap) len = hcap - 1;
            memcpy(host, spec + 1, len); host[len] = '\0';
            if (rb[1] == ':' && rb[2]) *port = atoi(rb + 2);
            return;
        }
    }
    const char *fc = strchr(spec, ':');
    const char *lc = strrchr(spec, ':');
    if (fc && fc == lc && fc[1]) {
        size_t len = (size_t)(fc - spec);
        if (len >= hcap) len = hcap - 1;
        memcpy(host, spec, len); host[len] = '\0';
        *port = atoi(fc + 1);
    } else {
        snprintf(host, hcap, "%s", spec);
    }
}

/* socks | socks:<p> | socks@<addr> | socks:<p>@<addr> | <host>[:tp] | <lport>=<host>[:tp] */
static void parse_rev_spec(const char *spec) {
    char  buf[192], bind[64];
    bind[0] = '\0';
    snprintf(buf, sizeof buf, "%s", spec ? spec : "");
    char *at = strrchr(buf, '@');
    if (at) { *at = '\0'; snprintf(bind, sizeof bind, "%s", at + 1); }

    if (!*buf || !strcmp(buf, "socks")) { rev_add(KIND_SOCKS, 1080, NULL, 0, bind); return; }
    if (!strncmp(buf, "socks:", 6)) {
        int p = atoi(buf + 6);
        rev_add(KIND_SOCKS, p > 0 ? p : 0, NULL, 0, bind);
        return;
    }
    if (!strcmp(buf, "udp")) {
        fprintf(stderr, "note: -R udp -> socks with udp relay\n");
        rev_add(KIND_SOCKS, 1080, NULL, 0, bind);
        return;
    }

    char *eq = strchr(buf, '=');
    if (eq) {
        int lp = atoi(buf);
        char h[128]; int tp = 0;
        parse_fwd_target(eq + 1, lp, h, sizeof h, &tp);
        if (lp <= 0 || !h[0] || tp <= 0) { fprintf(stderr, "bad -R: %s\n", spec); return; }
        rev_add(KIND_FWD, lp, h, tp, bind);
        return;
    }
    if (only_digits(buf)) { rev_add(KIND_SOCKS, atoi(buf), NULL, 0, bind); return; }

    char h[128]; int tp = 0;
    parse_fwd_target(buf, 0, h, sizeof h, &tp);
    if (tp <= 0) { fprintf(stderr, "bad -R: %s (want host:port)\n", spec); return; }
    rev_add(KIND_FWD, tp, h, tp, bind);        /* chisel-like: R:host:port */
}

/* -t/-r and the old bare defaults collapse into the same list */
static void build_remotes(void) {
    if (nrev > 0) return;
    if (C.fwd_port > 0) {
        char h[128]; int tp = 0;
        parse_fwd_target(C.fwd_host, C.fwd_port, h, sizeof h, &tp);
        rev_add(KIND_FWD, C.fwd_port, h, tp, C.rev_bind);
        return;
    }
    rev_add(KIND_SOCKS, C.socks_port, NULL, 0, C.rev_bind);
}

static void parse_socks_spec(cfg_t *c, const char *spec) {
    c->use_local = 1;
    if (!spec || !*spec) return;
    const char *colon = strrchr(spec, ':');
    if (colon) {
        size_t n = (size_t)(colon - spec);
        if (n < sizeof c->socks_bind) { memcpy(c->socks_bind, spec, n); c->socks_bind[n] = '\0'; }
        c->socks_port = atoi(colon + 1);
    } else if (spec[0] >= '0' && spec[0] <= '9') {
        c->socks_port = atoi(spec);
    } else {
        snprintf(c->socks_bind, sizeof c->socks_bind, "%s", spec);
    }
}

/* ============================ usage / args ============================ */
static const char *prog_name(const char *argv0) {
    static char base[128];
    const char *p = argv0 ? argv0 : "chisel2 client";
    const char *s = strrchr(p, '\\');
    const char *s2 = strrchr(p, '/');
    if (s2 && (!s || s2 > s)) s = s2;
    if (s) p = s + 1;
    size_t n = strlen(p);
    if (n > 4 && (!strcmp(p + n - 4, ".exe") || !strcmp(p + n - 4, ".EXE"))) n -= 4;
    if (n >= sizeof base) n = sizeof base - 1;
    memcpy(base, p, n); base[n] = '\0';
    if (!strncmp(base, "client", 6)) snprintf(base, sizeof base, "chisel2 client");
    if (!*base) snprintf(base, sizeof base, "chisel2 client");
    return base;
}

static void usage(const char *argv0) {
    printf("usage: %s [options]\n", prog_name(argv0));
    printf("  -H host    server host                 (KENARI_HOST,   def 127.0.0.1)\n");
    printf("  -P port    server websocket port       (KENARI_PORT,   def 8001)\n");
    printf("  -R [spec]  reverse remote on the server (repeatable, max %d)\n", MAX_REV);
    printf("             '' | socks | socks[:port] | host[:port] | lport=host[:port]\n");
    printf("             append @addr to override the server bind address\n");
    printf("             no -R at all => one socks remote on :1080\n");
    printf("  -B addr    default bind address for -R remotes (KENARI_RBIND)\n");
    printf("  -L [spec]  bind a local SOCKS acceptor (KENARI_SOCKS)\n");
    printf("             spec = addr[:port] or port;  bare -L = 127.0.0.1:1080\n");
    printf("  -D mode    local | server, who dials   (KENARI_DIAL,   def server)\n");
    printf("  -t host    sugar: target host of a forward (KENARI_FWD)\n");
    printf("  -r port    sugar: port of a forward        (KENARI_FWDPORT)\n");
    printf("  -u path    websocket path                (def /)\n");
    printf("  -a token   shared auth token             (KENARI_TOKEN)\n");
    printf("  -k ms      keepalive ping interval       (def 25000)\n");
    printf("  -T ms      ping timeout -> reconnect     (def 60000)\n");
    printf("  -C file    config file (key=value lines)\n");
    printf("  -q         quiet\n");
    printf("  --no-pad --no-frag --no-sub   disable opsec dressing\n");
    printf("  --no-udp   SOCKS remotes accept TCP CONNECT only\n");
    printf("  -h, --help this help\n");
    printf("\nkeys:  Ctrl+Alt+K (Win) / q+Enter / connect 127.0.0.1:%d\n", KILL_PORT);
    printf("\nexamples:\n");
    printf("  %s -H 10.10.14.5 -P 9001 -a s3cr3t -R socks\n", prog_name(argv0));
    printf("  %s -H 10.10.14.5 -R socks@127.0.0.1 -R 3389=127.0.0.1:3389\n", prog_name(argv0));
    printf("  %s -H 10.10.14.5 -R socks:1081 -L 127.0.0.1:1081 -D local\n", prog_name(argv0));
}

static void parse_args(int argc, char **argv) {
    cfg_defaults(&C);

    /* --help is position-independent and exits 0, on stdout */
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-help")) {
            usage(argv[0]); exit(0);
        }

    const char *e;
    if ((e = getenv("KENARI_HOST")))    cfg_set(&C, "host", e);
    if ((e = getenv("KENARI_PORT")))    cfg_set(&C, "port", e);
    if ((e = getenv("KENARI_SOCKS")))   parse_socks_spec(&C, e);
    if ((e = getenv("KENARI_DIAL")))    cfg_set(&C, "dialmode", e);
    if ((e = getenv("KENARI_FWD")))     cfg_set(&C, "fwd_host", e);
    if ((e = getenv("KENARI_FWDPORT"))) cfg_set(&C, "fwd_port", e);
    if ((e = getenv("KENARI_RBIND")))   cfg_set(&C, "rev_bind", e);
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
        else if (!strcmp(a, "-B") && need) cfg_set(&C, "rev_bind", argv[++i]);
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
        else if (!strcmp(a, "-R")) {
            if (need && argv[i + 1][0] != '-') parse_rev_spec(argv[++i]);
            else parse_rev_spec(NULL);
        }
        else if (!strcmp(a, "-q")) C.quiet = 1;
        else if (!strcmp(a, "--no-pad"))  PROF.pad = 0;
        else if (!strcmp(a, "--no-frag")) PROF.fragment = 0;
        else if (!strcmp(a, "--no-sub"))  PROF.subproto = 0;
        else if (!strcmp(a, "--no-udp"))  C.udp = 0;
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
    build_remotes();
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
            fd_set F; FD_ZERO(&F); FD_SET(kill_sock, &F);
            struct timeval tv = {0, 0};
            if (select((int)kill_sock + 1, &F, NULL, NULL, &tv) > 0 && FD_ISSET(kill_sock, &F)) {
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
    c->vis = c->up = c->udp = c->udp_up = INVALID_SOCK;
    c->udp_port = 0;
    c->udp_open = 0; c->udp_from_set = 0; c->frag_logged = 0; c->last_udp_rx = 0;
    memset(&c->udp_from, 0, sizeof c->udp_from);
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
    if (c->vis    != INVALID_SOCK) CLOSE_SOCKET(c->vis);
    if (c->up     != INVALID_SOCK) CLOSE_SOCKET(c->up);
    if (c->udp    != INVALID_SOCK) CLOSE_SOCKET(c->udp);
    if (c->udp_up != INVALID_SOCK) CLOSE_SOCKET(c->udp_up);
    c->vis = c->up = c->udp = c->udp_up = INVALID_SOCK;
    c->used = 0;
    if (notify) send_msg(tun, &R, &PROF, cr, M_CLOSE, id, NULL, 0);
}

/* visitor bytes -> target (directly, or through the tunnel); -2 = tunnel fatal */
static int ch_to_target(chan_t *c, sock_t tun, crypt_t *cr, const unsigned char *d, int n) {
    if (c->dial == DIAL_LOCAL) return ch_write_up(c, d, n);
    if (c->awaiting) {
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

/* M_DIAL: [u8 cmd][u8 hlen][host][u16 port] */
static int ch_request_dial(chan_t *c, int cmd, const char *host, int port,
                           sock_t tun, crypt_t *cr) {
    unsigned char req[288];
    int hl = (int)strlen(host);
    if (hl > 255) hl = 255;
    int o = 0;
    req[o++] = (unsigned char)cmd;
    req[o++] = (unsigned char)hl;
    if (hl > 0) { memcpy(req + o, host, (size_t)hl); o += hl; }
    req[o++] = (unsigned char)(port & 0xFF);
    req[o++] = (unsigned char)(port >> 8);
    c->awaiting = 1;
    return send_msg(tun, &R, &PROF, cr, M_DIAL, c->id, req, o);
}

/* ============================ UDP ============================ */
/* Parse RFC1928 FRAG/ATYP/DST.ADDR/DST.PORT out of an app datagram.
   Returns payload pointer/length; 0 on frag>0, -1 on unparseable.       */
static int udp_split(const unsigned char *d, int n, char *host, int hcap,
                     int *port, const unsigned char **body, int *blen) {
    if (n < 4 || hcap < 2) return -1;
    if (d[2] != 0) return 0;                     /* fragmentation: drop */
    int atyp = d[3], extra;
    if (atyp == 0x01) {
        if (n < 10) return -1;
        snprintf(host, (size_t)hcap, "%u.%u.%u.%u", d[4], d[5], d[6], d[7]);
        extra = 6;
    } else if (atyp == 0x03) {
        if (n < 5) return -1;
        int hl = d[4];
        if (n < 4 + 1 + hl + 2) return -1;
        int cp = (hl > hcap - 1) ? hcap - 1 : hl;
        if (cp > 0) memcpy(host, d + 5, (size_t)cp);
        host[cp] = '\0';
        extra = 1 + hl + 2;
    } else if (atyp == 0x04) {
        if (n < 22) return -1;
        int o = 0;
        for (int i = 0; i < 8; i++) {
            if (i && o < hcap - 1) host[o++] = ':';
            unsigned v = ((unsigned)d[4 + i*2] << 8) | d[4 + i*2 + 1];
            int w = snprintf(host + o, (size_t)(hcap - o), "%x", v);
            if (w > 0) o += w;
        }
        host[o] = '\0';
        extra = 18;
    } else {
        return -1;
    }
    *port = ((int)d[4 + extra - 2] << 8) | d[4 + extra - 1];
    *body = d + 4 + extra;
    *blen = n - (4 + extra);
    return 1;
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
    LOG("local socks acceptor on %s:%d (dial: %s)\n", C.socks_bind, C.socks_port,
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
    memset(&cr, 0, sizeof cr);
    if (accum_init(&A, WS_MAXFRAME + 256) != 0) return -1;

    sock_t fd = tcp_connect(C.host, C.port);
    if (fd == INVALID_SOCK) { accum_free(&A); return -1; }
    sock_nodelay(fd);
    prng_seed(&R);

    if (ws_handshake(fd, &R) < 0) { accum_free(&A); CLOSE_SOCKET(fd); return -1; }

    {
        const char *bn = SSH_POOL[prng32(&R) % 3];
        if (ws_send_opsec(fd, &R, &PROF, (const unsigned char *)bn,
                          (int)strlen(bn), 0x1) < 0 ||
            ws_recv_data(fd, &R, &A, &op) < 1) {
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
    }

    {
        if (send_msg(fd, &R, &PROF, &cr, M_AUTH, 0,
                     (const unsigned char *)C.token, (int)strlen(C.token)) < 0) {
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        r = recv_msg_wait(fd, &R, &A, &cr, &tag, &id, out, (int)sizeof out);
        if (r < 1 || tag != M_ACK) { accum_free(&A); CLOSE_SOCKET(fd); return -1; }
        if (out[0] != 0) {
            LOG("auth rejected\n");
            accum_free(&A); CLOSE_SOCKET(fd); return -2;
        }
    }

    {
        unsigned char priv[256], X[32], Y[32], PX[32], PY[32], shared[32];
        int privLen = 0;
        if (ec_gen(priv, sizeof priv, &privLen, X, Y) < 0) {
            memzero(priv, sizeof priv); accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        unsigned char pub[65];
        pub[0] = 1; memcpy(pub + 1, X, 32); memcpy(pub + 33, Y, 32);
        if (ws_send_opsec(fd, &R, &PROF, pub, 65, 0x1) < 0) {
            memzero(priv, sizeof priv); accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        r = ws_recv_data(fd, &R, &A, &op);
        if (r < 1 || (r - 1 - (int)A.buf[0]) != 65 || A.buf[1] != 1) {
            memzero(priv, sizeof priv); accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        memcpy(PX, A.buf + 2,  32);
        memcpy(PY, A.buf + 34, 32);
        if (ec_agree(priv, privLen, PX, PY, shared) < 0) {
            memzero(priv, sizeof priv); memzero(shared, sizeof shared);
            accum_free(&A); CLOSE_SOCKET(fd); return -1;
        }
        crypt_init(&cr, shared, 0);
        memzero(priv, sizeof priv); memzero(shared, sizeof shared);
    }

    for (int i = 0; i < MAX_CH; i++) {
        CH[i].used = 0;
        CH[i].vis = CH[i].up = CH[i].udp = CH[i].udp_up = INVALID_SOCK;
    }
    next_cid = ID_SELF;

    /* ---------- register reverse remotes ---------- */
    {
        int failed = 0;
        for (int i = 0; i < nrev; i++) {
            unsigned char op2[384];
            remote_t rm;
            rm.kind  = REV[i].kind;
            rm.lport = REV[i].listen;
            rm.tport = REV[i].tport;
            snprintf(rm.host, sizeof rm.host, "%s", REV[i].host);
            snprintf(rm.bind, sizeof rm.bind, "%s", REV[i].bind);
            int plen = remote_pack(&rm, op2, (int)sizeof op2, 1);
            if (plen < 0 || send_msg(fd, &R, &PROF, &cr, M_OPEN, 0, op2, plen) < 0) {
                memzero(&cr, sizeof cr); accum_free(&A); CLOSE_SOCKET(fd); return -1;
            }
            r = recv_msg_wait(fd, &R, &A, &cr, &tag, &id, out, (int)sizeof out);
            if (r < 1 || tag != M_ACK || out[0] != 0) {
                LOG("  remote :%d (%s%s%s) refused\n",
                    REV[i].listen,
                    REV[i].kind == KIND_SOCKS ? "socks" : "fwd",
                    REV[i].host[0] ? " -> " : "", REV[i].host[0] ? REV[i].host : "");
                failed++;
            } else if (r >= 3) {
                int bnd = (int)(out[1] | (out[2] << 8));
                (void)bnd;
                LOG("  remote :%d bound (bind=%s%s)\n", bnd,
                    REV[i].bind[0] ? REV[i].bind : "server default",
                    REV[i].bind[0] ? "" : " (no @addr)");
            }
        }
        if (failed == nrev && nrev > 0) {
            LOG("no remote accepted; check -B / server -f\n");
        }
    }

#ifndef OPSEC_QUIET
    {
        char line[512];
        int o = 0;
        line[o] = '\0';
        LOG("tunnel up: %s:%d", C.host, C.port);
        for (int i = 0; i < nrev && o < (int)sizeof line - 40; i++) {
            o += snprintf(line + o, sizeof line - (size_t)o, "  %s :%d",
                          REV[i].kind == KIND_SOCKS ? "socks" : "fwd", REV[i].listen);
        }
        if (C.use_local)
            o += snprintf(line + o, sizeof line - (size_t)o, "  local-socks %s:%d",
                          C.socks_bind, C.socks_port);
        LOG("%s\n", line);
        (void)o;
    }
#endif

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
  #define FDADD(s) do { if ((s) != INVALID_SOCK && R_.fd_count < FD_SETSIZE) { \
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
            if (CH[i].udp    != INVALID_SOCK)                FDADD(CH[i].udp);
            if (CH[i].udp_up != INVALID_SOCK)                FDADD(CH[i].udp_up);
        }
#undef FDADD
        if (maxfd < 0) break;
#ifdef _WIN32
        if (R_.fd_count >= FD_SETSIZE) {
            LOG("warn: fd budget exceeded (%u); raising FD_SETSIZE or lowering MAX_CH\n",
                (unsigned)R_.fd_count);
        }
#endif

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
            if (PROF.ping_timeout_ms && now - last_rx > (uint64_t)PROF.ping_timeout_ms) {
                LOG("ping timeout\n");
                break;
            }
            if (PROF.keepalive_ms &&
                now - last_ping >= (uint64_t)(PROF.keepalive_ms + ka_jit)) {
                last_ping = now;
                if (ws_send_opsec(fd, &R, &PROF, NULL, 0, 0x9) < 0) break;
            }
            /* UDP idle reaper */
            for (int i = 0; i < MAX_CH; i++) {
                chan_t *c = &CH[i];
                if (!c->used || c->udp == INVALID_SOCK) continue;
                if (c->last_udp_rx == 0) { c->last_udp_rx = now; continue; }
                if (now - c->last_udp_rx < UDP_IDLE_MS) continue;
                LOG("  ch %u: udp association idle\n", c->id);
                CLOSE_SOCKET(c->udp);
                c->udp = INVALID_SOCK;
                if (c->udp_up != INVALID_SOCK) { CLOSE_SOCKET(c->udp_up); c->udp_up = INVALID_SOCK; }
                if (c->role == ROLE_REMOTE || c->dial == DIAL_SERVER)
                    send_msg(fd, &R, &PROF, &cr, M_EOF, c->id, NULL, 0);
                ch_drop(c, fd, &cr);
            }
            continue;
        }

        /* ---------- kill port ---------- */
        if (kill_sock != INVALID_SOCK && FD_ISSET(kill_sock, &R_)) {
            sock_t kc = accept(kill_sock, NULL, NULL);
            if (kc != INVALID_SOCK) CLOSE_SOCKET(kc);
            g_kill = 1; rc = 1;
            break;
        }

        /* ---------- new local visitors ---------- */
        if (socks_ls != INVALID_SOCK && FD_ISSET(socks_ls, &R_)) {
            sock_t cs = accept(socks_ls, NULL, NULL);
            if (cs != INVALID_SOCK) {
                sock_nodelay(cs);
                chan_t *c = ch_alloc();
                if (!c) CLOSE_SOCKET(cs);
                else {
                    uint16_t cid = ch_new_id();
                    ch_reset(c, cid, ROLE_LOCAL, C.dialmode);
                    c->vis = cs;
                    c->sk_active = 1;
                    socks_init(&c->sk);
                    if (C.dialmode == DIAL_SERVER)
                        if (send_msg(fd, &R, &PROF, &cr, M_CHAN, cid, NULL, 0) < 0) goto cleanup;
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

                } else if (tag == M_NEW) {
                    remote_t rm;
                    if (remote_unpack(&rm, out, r) != 0) continue;
                    chan_t *nc = ch_alloc();
                    if (!nc) {
                        send_msg(fd, &R, &PROF, &cr, M_CLOSE, id, NULL, 0);
                    } else {
                        ch_reset(nc, id, ROLE_REMOTE, DIAL_LOCAL);
                        if (rm.kind == KIND_FWD) {
                            nc->up = tcp_connect(rm.host, rm.tport);
                            if (nc->up == INVALID_SOCK) {
                                LOG("  ch %u: forward target %s:%d unreachable\n",
                                    id, rm.host, rm.tport);
                                ch_drop(nc, fd, &cr);
                            }
                        } else {
                            nc->sk_active = 1;
                            socks_init(&nc->sk);
                        }
                    }

                } else if (tag == M_DIALOK) {
                    if (!c) continue;
                    c->awaiting = 0;
                    int ok   = (r >= 1) ? out[0] : 5;
                    int cmd  = (r >= 4) ? out[3] : CMD_TCP;
                    int dport = (r >= 3) ? (out[1] | ((int)out[2] << 8)) : c->sk.port;

                    if (ok == 0 && cmd == CMD_UDP) {
                        int rp = (r >= 3) ? (out[1] | ((int)out[2] << 8)) : 0;
                        if (c->role == ROLE_REMOTE) {
                            c->udp = socket(AF_INET, SOCK_DGRAM, 0);
                            if (c->udp != INVALID_SOCK) {
                                struct sockaddr_in ua;
                                memset(&ua, 0, sizeof ua);
                                ua.sin_family = AF_INET;
                                ua.sin_addr.s_addr = INADDR_ANY;
                                ua.sin_port = htons(0);
                                if (bind(c->udp, (struct sockaddr *)&ua, sizeof ua) != 0) {
                                    CLOSE_SOCKET(c->udp); c->udp = INVALID_SOCK;
                                }
                            }
                            unsigned char ip[4] = { 0, 0, 0, 0 };
                            if (r >= 8) {
                                memcpy(ip, out + 4, 4);
                            } else {
                                const char *ra = NULL;
                                for (int i = 0; i < nrev; i++)
                                    if (REV[i].bind[0]) { ra = REV[i].bind; break; }
                                if (!ra) ra = C.host;
                                struct in_addr ia;
                                if (ra && inet_pton(AF_INET, ra, &ia) == 1)
                                    memcpy(ip, &ia, 4);
                            }
                            unsigned char rep[10] = {
                                5, (unsigned char)(c->udp == INVALID_SOCK ? 5 : 0),
                                0, 1, ip[0], ip[1], ip[2], ip[3],
                                (unsigned char)(rp >> 8), (unsigned char)(rp & 0xFF)
                            };
                            if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id, rep, 10) < 0)
                                goto cleanup;
                            if (c->udp == INVALID_SOCK) { ch_drop(c, fd, &cr); continue; }
                            c->udp_port = (uint16_t)rp;
                            c->udp_open = 1;
                            c->last_udp_rx = now;
                        } else {
                            c->udp = socket(AF_INET, SOCK_DGRAM, 0);
                            unsigned char ip[4] = { 0, 0, 0, 0 };
                            uint16_t lport = 0;
                            if (c->udp != INVALID_SOCK) {
                                struct sockaddr_in ua;
                                memset(&ua, 0, sizeof ua);
                                ua.sin_family = AF_INET;
                                if (inet_pton(AF_INET, C.socks_bind, &ua.sin_addr) != 1)
                                    ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                                ua.sin_port = htons(0);
                                if (bind(c->udp, (struct sockaddr *)&ua, sizeof ua) == 0) {
                                    struct sockaddr_in ga;
                                    socklen_t gl = sizeof ga;
                                    if (getsockname(c->udp, (struct sockaddr *)&ga, &gl) == 0)
                                        lport = ntohs(ga.sin_port);
                                    struct sockaddr_in va;
                                    socklen_t vl = sizeof va;
                                    if (c->vis != INVALID_SOCK &&
                                        getsockname(c->vis, (struct sockaddr *)&va, &vl) == 0 &&
                                        va.sin_family == AF_INET) {
                                        memcpy(ip, &va.sin_addr, 4);
                                    } else {
                                        memcpy(ip, &ua.sin_addr, 4);
                                    }
                                } else {
                                    CLOSE_SOCKET(c->udp); c->udp = INVALID_SOCK;
                                }
                            }
                            unsigned char rep[10] = {
                                5, (unsigned char)(c->udp == INVALID_SOCK ? 5 : 0),
                                0, 1, ip[0], ip[1], ip[2], ip[3],
                                (unsigned char)(lport >> 8), (unsigned char)(lport & 0xFF)
                            };
                            ch_write_vis(c, rep, 10);
                            if (c->udp == INVALID_SOCK) { ch_drop(c, fd, &cr); continue; }
                            c->udp_port = lport;
                            c->udp_open = 1;
                            c->last_udp_rx = now;
                        }
                        continue;
                    }

                    if (ok != 0) {
                        LOG("  ch %u: server could not reach %s:%d\n",
                            c->id, c->sk.host, c->sk.port);
                        if (c->role == ROLE_LOCAL) {
                            unsigned char rep[10] = { 5, 5, 0, 1, 0,0,0,0, 0, 0 };
                            ch_write_vis(c, rep, 10);
                        }
                        ch_drop(c, fd, &cr);
                        continue;
                    }

                    /* TCP success */
                    unsigned char rep[10] = {
                        5, 0, 0, 1, 0,0,0,0,
                        (unsigned char)(dport >> 8), (unsigned char)(dport & 0xFF)
                    };
                    if (c->role == ROLE_LOCAL) {
                        if (ch_write_vis(c, rep, 10) < 0) { ch_drop(c, fd, &cr); }
                        else if (ch_flush(c, fd, &cr) < 0) goto cleanup;
                    } else {
                        if (ch_flush(c, fd, &cr) < 0) goto cleanup;
                    }

                } else if (tag == M_DATA) {
                    if (c) {
                        if (c->udp_open) {
                            /* ignore unexpected TCP data on UDP-associated channel */
                        } else if (c->role == ROLE_LOCAL) {
                            if (ch_write_vis(c, out, r) < 0) ch_drop(c, fd, &cr);
                        } else if (c->sk_active) {
                            int act = socks_feed(&c->sk, out, r);
                            if (act & SF_BAD) {
                                ch_drop(c, fd, &cr);
                            } else {
                                if (act & SF_METHOD)
                                    if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id,
                                                 c->sk.mrep, 2) < 0) goto cleanup;
                                if (act & SF_UAUTH) {
                                    unsigned char uok[2] = { 1, 0 };
                                    if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id,
                                                 uok, 2) < 0) goto cleanup;
                                }
                                if (act & SF_DIAL) {
                                    c->sk_active = 0;
                                    if (c->sk.uassoc) {
                                        if (!C.udp) {
                                            LOG("  ch %u: udp refused (--no-udp)\n", c->id);
                                            unsigned char rep[10] = { 5, 1, 0, 1, 0,0,0,0,0,0 };
                                            send_msg(fd, &R, &PROF, &cr, M_DATA, c->id, rep, 10);
                                            ch_drop(c, fd, &cr);
                                        } else {
                                            if (ch_request_dial(c, CMD_UDP, c->sk.host,
                                                                c->sk.port, fd, &cr) < 0)
                                                goto cleanup;
                                        }
                                    } else {
                                        c->up = tcp_connect(c->sk.host, c->sk.port);
                                        socks_bind_report(&c->sk, c->up);
                                        if (send_msg(fd, &R, &PROF, &cr, M_DATA, c->id,
                                                     c->sk.rep, 10) < 0) goto cleanup;
                                        if (c->up == INVALID_SOCK) {
                                            ch_drop(c, fd, &cr);
                                        } else if (c->sk.body_len > 0) {
                                            if (ch_write_up(c, c->sk.buf + c->sk.body_at,
                                                            c->sk.body_len) < 0)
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

                } else if (tag == M_UDATA) {
                    if (c && c->udp_open && c->udp != INVALID_SOCK && r > 0) {
                        c->last_udp_rx = now;
                        if (c->role == ROLE_REMOTE) {
                            char dh[260]; int dprt = 0;
                            const unsigned char *bd = NULL; int bdl = 0;
                            int sp = udp_split(out, r, dh, (int)sizeof dh, &dprt, &bd, &bdl);
                            if (sp == 0) {
                                if (!c->frag_logged) {
                                    c->frag_logged = 1;
                                    LOG("  ch %u: dropping udp frag>0 datagrams\n", c->id);
                                }
                            } else if (sp == 1 && bdl > 0) {
                                struct sockaddr_in dst;
                                if (udp_resolve_v4(dh, dprt, &dst) == 0)
                                    udp_sendto(c->udp, (const char *)bd, bdl, &dst);
                            }
                        } else {
                            if (c->udp_from_set)
                                udp_sendto(c->udp, (const char *)out, r, &c->udp_from);
                        }
                    }

                } else if (tag == M_EOF) {
                    if (c) {
                        if (c->udp_open) {
                            CLOSE_SOCKET(c->udp); c->udp = INVALID_SOCK;
                            if (c->udp_up != INVALID_SOCK) { CLOSE_SOCKET(c->udp_up); c->udp_up = INVALID_SOCK; }
                            ch_drop(c, fd, &cr);
                        } else if (c->role == ROLE_LOCAL) {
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
                        if (c->vis    != INVALID_SOCK) CLOSE_SOCKET(c->vis);
                        if (c->up     != INVALID_SOCK) CLOSE_SOCKET(c->up);
                        if (c->udp    != INVALID_SOCK) CLOSE_SOCKET(c->udp);
                        if (c->udp_up != INVALID_SOCK) CLOSE_SOCKET(c->udp_up);
                        c->vis = c->up = c->udp = c->udp_up = INVALID_SOCK;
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

            /* ---- UDP socket readable ---- */
            if (c->udp != INVALID_SOCK && FD_ISSET(c->udp, &R_)) {
                unsigned char dbuf[IO_BUF];
                struct sockaddr_in from;
                int n = udp_recvfrom(c->udp, (char *)dbuf, (int)sizeof dbuf, &from);
                if (n > 0) {
                    c->last_udp_rx = now;
                    if (c->role == ROLE_REMOTE) {
                        unsigned char pack[IO_BUF + 10];
                        pack[0] = 0; pack[1] = 0; pack[2] = 0; pack[3] = 1;
                        memcpy(pack + 4, &from.sin_addr, 4);
                        memcpy(pack + 8, &from.sin_port, 2);
                        memcpy(pack + 10, dbuf, (size_t)n);
                        if (send_msg(fd, &R, &PROF, &cr, M_UDATA, c->id, pack, 10 + n) < 0)
                            goto cleanup;
                    } else {
                        c->udp_from = from;
                        c->udp_from_set = 1;
                        char dh[260]; int dprt = 0;
                        const unsigned char *bd = NULL; int bdl = 0;
                        int sp = udp_split(dbuf, n, dh, (int)sizeof dh, &dprt, &bd, &bdl);
                        if (sp == 0) {
                            if (!c->frag_logged) {
                                c->frag_logged = 1;
                                LOG("  ch %u: dropping udp frag>0 datagrams\n", c->id);
                            }
                        } else if (sp == 1 && bdl > 0) {
                            if (c->dial == DIAL_LOCAL && c->udp_up != INVALID_SOCK) {
                                struct sockaddr_in dst;
                                if (udp_resolve_v4(dh, dprt, &dst) == 0)
                                    udp_sendto(c->udp_up, (const char *)bd, bdl, &dst);
                            } else {
                                unsigned char pack[IO_BUF + 260];
                                int hl = (int)strlen(dh);
                                if (hl > 255) hl = 255;
                                int o = 0;
                                pack[o++] = (unsigned char)hl;
                                if (hl) { memcpy(pack + o, dh, (size_t)hl); o += hl; }
                                pack[o++] = (unsigned char)(dprt & 0xFF);
                                pack[o++] = (unsigned char)(dprt >> 8);
                                int max_bd = (int)sizeof pack - o;
                                int max_ws = WS_MAXFRAME - 1 - MSG_HDR - o;
                                if (max_bd > max_ws) max_bd = max_ws;
                                if (bdl > max_bd) bdl = max_bd;
                                if (bdl > 0) memcpy(pack + o, bd, (size_t)bdl);
                                if (send_msg(fd, &R, &PROF, &cr, M_UDATA, c->id, pack, o + bdl) < 0)
                                    goto cleanup;
                            }
                        }
                    }
                }
            }

            /* ---- target UDP -> local SOCKS visitor (DIAL_LOCAL) ---- */
            if (c->udp_up != INVALID_SOCK && FD_ISSET(c->udp_up, &R_)) {
                unsigned char dbuf[IO_BUF];
                struct sockaddr_in from;
                int n = udp_recvfrom(c->udp_up, (char *)dbuf, (int)sizeof dbuf, &from);
                if (n > 0 && c->udp != INVALID_SOCK && c->udp_from_set) {
                    unsigned char pack[IO_BUF + 10];
                    pack[0] = 0; pack[1] = 0; pack[2] = 0; pack[3] = 1;
                    memcpy(pack + 4, &from.sin_addr, 4);
                    memcpy(pack + 8, &from.sin_port, 2);
                    memcpy(pack + 10, dbuf, (size_t)n);
                    udp_sendto(c->udp, (const char *)pack, 10 + n, &c->udp_from);
                    c->last_udp_rx = now;
                }
            }

            /* ---- target -> visitor / tunnel ---- */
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

            /* ---- visitor -> target / tunnel ---- */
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
                    if (!(act & SF_DIAL)) continue;
                    c->sk_active = 0;

                    if (c->sk.uassoc) {
                        if (!C.udp) {
                            unsigned char rep[10] = { 5, 1, 0, 1, 0,0,0,0,0,0 };
                            ch_write_vis(c, rep, 10);
                            ch_drop(c, fd, &cr);
                            continue;
                        }
                        if (c->dial == DIAL_LOCAL) {
                            c->udp = socket(AF_INET, SOCK_DGRAM, 0);
                            c->udp_up = socket(AF_INET, SOCK_DGRAM, 0);
                            unsigned char ip[4] = { 0, 0, 0, 0 };
                            uint16_t lport = 0;
                            int ok = 0;
                            if (c->udp != INVALID_SOCK && c->udp_up != INVALID_SOCK) {
                                struct sockaddr_in ua, upa;
                                memset(&ua, 0, sizeof ua);
                                ua.sin_family = AF_INET;
                                if (inet_pton(AF_INET, C.socks_bind, &ua.sin_addr) != 1)
                                    ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                                ua.sin_port = htons(0);
                                memset(&upa, 0, sizeof upa);
                                upa.sin_family = AF_INET;
                                upa.sin_addr.s_addr = INADDR_ANY;
                                upa.sin_port = htons(0);
                                if (bind(c->udp, (struct sockaddr *)&ua, sizeof ua) == 0 &&
                                    bind(c->udp_up, (struct sockaddr *)&upa, sizeof upa) == 0) {
                                    struct sockaddr_in ga;
                                    socklen_t gl = sizeof ga;
                                    if (getsockname(c->udp, (struct sockaddr *)&ga, &gl) == 0)
                                        lport = ntohs(ga.sin_port);
                                    struct sockaddr_in va;
                                    socklen_t vl = sizeof va;
                                    if (c->vis != INVALID_SOCK &&
                                        getsockname(c->vis, (struct sockaddr *)&va, &vl) == 0 &&
                                        va.sin_family == AF_INET) {
                                        memcpy(ip, &va.sin_addr, 4);
                                    } else {
                                        memcpy(ip, &ua.sin_addr, 4);
                                    }
                                    ok = 1;
                                }
                            }
                            if (!ok) {
                                if (c->udp    != INVALID_SOCK) { CLOSE_SOCKET(c->udp);    c->udp    = INVALID_SOCK; }
                                if (c->udp_up != INVALID_SOCK) { CLOSE_SOCKET(c->udp_up); c->udp_up = INVALID_SOCK; }
                            }
                            unsigned char rep[10] = {
                                5, (unsigned char)(ok ? 0 : 5), 0, 1,
                                ip[0], ip[1], ip[2], ip[3],
                                (unsigned char)(lport >> 8), (unsigned char)(lport & 0xFF)
                            };
                            ch_write_vis(c, rep, 10);
                            if (!ok) { ch_drop(c, fd, &cr); continue; }
                            c->udp_port = lport;
                            c->udp_open = 1;
                            c->last_udp_rx = now;
                        } else {
                            if (ch_request_dial(c, CMD_UDP, c->sk.host, c->sk.port, fd, &cr) < 0)
                                goto cleanup;
                        }
                        continue;
                    }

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
                        if (ch_request_dial(c, CMD_TCP, c->sk.host, c->sk.port, fd, &cr) < 0)
                            goto cleanup;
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
                if (c->udp_open) {
                    if (c->dial == DIAL_SERVER && !c->eof_sent) {
                        c->eof_sent = 1;
                        if (send_msg(fd, &R, &PROF, &cr, M_EOF, c->id, NULL, 0) < 0) goto cleanup;
                    }
                    ch_drop(c, fd, &cr);
                    continue;
                }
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
            if (CH[i].vis    != INVALID_SOCK) CLOSE_SOCKET(CH[i].vis);
            if (CH[i].up     != INVALID_SOCK) CLOSE_SOCKET(CH[i].up);
            if (CH[i].udp    != INVALID_SOCK) CLOSE_SOCKET(CH[i].udp);
            if (CH[i].udp_up != INVALID_SOCK) CLOSE_SOCKET(CH[i].udp_up);
            CH[i].vis = CH[i].up = CH[i].udp = CH[i].udp_up = INVALID_SOCK;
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

    CH = (chan_t *)calloc((size_t)MAX_CH, sizeof(chan_t));
    if (!CH) return 1;
    for (int i = 0; i < MAX_CH; i++)
        CH[i].vis = CH[i].up = CH[i].udp = CH[i].udp_up = INVALID_SOCK;

    int ae = aes_selftest();
    int ee = ec_selftest();
    if (ae) LOG("warning: AES-256 self-test failed\n");
    if (ee) LOG("warning: ECDH self-test failed (see [ec] lines above)\n");
    if (!ae && !ee) LOG("crypto self-tests ok\n");

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { free(CH); fprintf(stderr, "WSAStartup failed\n"); return 1; }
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
        ka.sin_family = AF_INET;
        ka.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ka.sin_port = htons((unsigned short)KILL_PORT);
        int one = 1;
        setsockopt(kill_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
        if (bind(kill_sock, (struct sockaddr *)&ka, sizeof ka) != 0 ||
            listen(kill_sock, 1) != 0) {
            CLOSE_SOCKET(kill_sock); kill_sock = INVALID_SOCK;
        }
    }

    socks_listen_init();               /* outlives reconnects */

    prng_seed(&R);
    sleep_wait((int)(prng32(&R) % 4000));

    int attempt = 0, exit_code = 0;
    while (!g_kill) {
        int r = run_session();
        if (r == 1 || g_kill) break;
        if (r == -2) { exit_code = 1; break; }
        if (r == 0) attempt = 0; else if (attempt < 24) attempt++;
        uint32_t base = 1000u << (attempt > 20 ? 20 : attempt);
        if (base > 300000u) base = 300000u;
        sleep_wait((int)(base / 3 + prng32(&R) % (base + base / 2)));
    }

    if (socks_ls != INVALID_SOCK) CLOSE_SOCKET(socks_ls);
    if (kill_sock != INVALID_SOCK) CLOSE_SOCKET(kill_sock);
    free(CH);
#ifdef _WIN32
    UnregisterHotKey(NULL, 1);
    WSACleanup();
#endif
    return exit_code;
}
