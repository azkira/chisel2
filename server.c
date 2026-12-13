/* ============================================================================
 * server.c — websocket front
 *   thread per session; per-session listeners and channels.
 *   The server never parses SOCKS: it binds what M_OPEN asks for, dials what
 *   M_DIAL asks for, and relays M_UDATA payloads opaquely.
 * ==========================================================================*/
#include "opsec.h"

#define MAX_CH      160    /* 3 sockets per channel; FD_SETSIZE is 512        */
#define MAX_LST     16
#define ID_SRV      0x4000
#define IO_BUF      8192
#define KILL_PORT   9998
#define UDP_IDLE_MS 60000

typedef struct {
    char     bind[64];
    int      port;
    char     fwd[64];
    char     path[64];
    char     token[128];
    int      keepalive_ms, ping_timeout_ms;
    int      quiet;
} scfg_t;

typedef struct {
    sock_t   s;
    uint16_t port;
    uint8_t  kind;
    char     thost[128];
    int      tport;
    char     bind[64];
    int      used;
} lst_t;

typedef struct {
    sock_t   s;                    /* INVALID_SOCK until M_DIAL dialed it     */
    sock_t   udp;                  /* UDP relay socket, port 0 (ephemeral)    */
    uint16_t udp_port;
    uint16_t id;
    uint64_t last_udp_rx;
    struct sockaddr_in udp_peer;
    int      udp_peer_set;
    char     lbind[64];
    int      used;
    int      vis_eof, tun_eof;
    int      frag_logged;
} sch_t;

typedef struct {
    sock_t   fd;
    int      id;
    uint64_t st;
    uint16_t srv_seq;
    crypt_t  cr;
    accum_t  acc;
    sch_t    ch[MAX_CH];
    lst_t    lst[MAX_LST];
} sess_t;

static scfg_t SC;
static sock_t kill_sock = INVALID_SOCK;
static volatile int g_kill = 0;
static volatile long live_sessions = 0;
static int next_sess = 1;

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

static void cfg_defaults(scfg_t *c) {
    snprintf(c->bind, sizeof c->bind, "0.0.0.0");
    c->port = 8001;
    c->fwd[0] = '\0';
    snprintf(c->path, sizeof c->path, "/");
    c->token[0] = '\0';
    c->keepalive_ms = 25000;
    c->ping_timeout_ms = 60000;
    c->quiet = 0;
}

static void cfg_set(scfg_t *c, const char *k, const char *v) {
    if      (!strcmp(k, "bind"))         snprintf(c->bind, sizeof c->bind, "%s", v);
    else if (!strcmp(k, "port"))         c->port = atoi(v);
    else if (!strcmp(k, "fwd"))          snprintf(c->fwd, sizeof c->fwd, "%s", v);
    else if (!strcmp(k, "path"))         snprintf(c->path, sizeof c->path, "%s", v);
    else if (!strcmp(k, "token"))        snprintf(c->token, sizeof c->token, "%s", v);
    else if (!strcmp(k, "keepalive"))    c->keepalive_ms = atoi(v);
    else if (!strcmp(k, "ping_timeout")) c->ping_timeout_ms = atoi(v);
    else if (!strcmp(k, "quiet"))        c->quiet = atoi(v);
}

static void cfg_file(scfg_t *c, const char *path) {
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

/* ============================ usage / args ============================ */
static const char *prog_name(const char *argv0) {
    static char base[128];
    const char *p = argv0 ? argv0 : "chisel2 server";
    const char *s = strrchr(p, '\\');
    const char *s2 = strrchr(p, '/');
    if (s2 && (!s || s2 > s)) s = s2;
    if (s) p = s + 1;
    size_t n = strlen(p);
    if (n > 4 && (!strcmp(p + n - 4, ".exe") || !strcmp(p + n - 4, ".EXE"))) n -= 4;
    if (n >= sizeof base) n = sizeof base - 1;
    memcpy(base, p, n); base[n] = '\0';
    if (!strncmp(base, "server", 6)) snprintf(base, sizeof base, "chisel2 server");
    if (!*base) snprintf(base, sizeof base, "chisel2 server");
    return base;
}

static void usage(const char *argv0) {
    printf("usage: %s [options]\n", prog_name(argv0));
    printf("  -b addr    listen address            (KENARI_BIND,  def 0.0.0.0)\n");
    printf("  -p port    listen port               (KENARI_PORT,  def 8001)\n");
    printf("  -f addr    default bind address for client remotes (KENARI_FWD)\n");
    printf("             an \"@addr\" in a client -R spec overrides this\n");
    printf("  -u path    websocket path              (KENARI_PATH)\n");
    printf("  -a token   required auth token         (KENARI_TOKEN)\n");
    printf("  -k ms      keepalive ping interval     (def 25000)\n");
    printf("  -T ms      ping timeout                (def 60000)\n");
    printf("  -C file    config file\n");
    printf("  -q         quiet\n");
    printf("  --no-pad --no-frag --no-sub   disable opsec dressing\n");
    printf("  -h, --help this help\n");
    printf("\nkeys:  Ctrl+Alt+K (Win) / q+Enter / connect 127.0.0.1:%d\n", KILL_PORT);
    printf("\nexamples:\n");
    printf("  %s -b 0.0.0.0 -p 9001 -a s3cr3t\n", prog_name(argv0));
    printf("  %s -p 9001 -f 127.0.0.1 -q          # remotes on loopback only\n", prog_name(argv0));
}

static void parse_args(int argc, char **argv) {
    cfg_defaults(&SC);

    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-help")) { usage(argv[0]); exit(0); }

    const char *e;
    if ((e = getenv("KENARI_BIND")))  cfg_set(&SC, "bind", e);
    if ((e = getenv("KENARI_PORT")))  cfg_set(&SC, "port", e);
    if ((e = getenv("KENARI_FWD")))   cfg_set(&SC, "fwd", e);
    if ((e = getenv("KENARI_PATH")))  cfg_set(&SC, "path", e);
    if ((e = getenv("KENARI_TOKEN"))) cfg_set(&SC, "token", e);
    if ((e = getenv("KENARI_QUIET"))) cfg_set(&SC, "quiet", e);

    for (int i = 1; i < argc; i++) {
        const char *a    = argv[i];
        int         need = (i + 1 < argc);
        if      (!strcmp(a, "-b") && need) cfg_set(&SC, "bind", argv[++i]);
        else if (!strcmp(a, "-p") && need) cfg_set(&SC, "port", argv[++i]);
        else if (!strcmp(a, "-f") && need) cfg_set(&SC, "fwd", argv[++i]);
        else if (!strcmp(a, "-u") && need) cfg_set(&SC, "path", argv[++i]);
        else if (!strcmp(a, "-a") && need) cfg_set(&SC, "token", argv[++i]);
        else if (!strcmp(a, "-k") && need) cfg_set(&SC, "keepalive", argv[++i]);
        else if (!strcmp(a, "-T") && need) cfg_set(&SC, "ping_timeout", argv[++i]);
        else if (!strcmp(a, "-C") && need) cfg_file(&SC, argv[++i]);
        else if (!strcmp(a, "-q")) SC.quiet = 1;
        else if (!strcmp(a, "--no-pad"))  PROF.pad = 0;
        else if (!strcmp(a, "--no-frag")) PROF.fragment = 0;
        else if (!strcmp(a, "--no-sub"))  PROF.subproto = 0;
        else if (!strcmp(a, "-h")) { usage(argv[0]); exit(0); }
        else { fprintf(stderr, "unknown option: %s\n", a); usage(argv[0]); exit(1); }
    }

    PROF.path            = SC.path;
    PROF.keepalive_ms    = SC.keepalive_ms;
    PROF.ping_timeout_ms = SC.ping_timeout_ms;
    opsec_set_quiet(SC.quiet);
    if (SC.port <= 0) { fprintf(stderr, "bad port\n"); exit(1); }
}

/* ============================ kill switch ============================ */
#ifdef _WIN32
  static int kill_init(void) { return RegisterHotKey(NULL, 2, MOD_CONTROL | MOD_ALT, 'K'); }
  static void kill_pump(void) {
      MSG m;
      while (PeekMessage(&m, NULL, 0, 0, PM_REMOVE))
          if (m.message == WM_HOTKEY && (int)m.wParam == 2) g_kill = 1;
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

/* ============================ channels ============================ */
static sch_t *ch_find(sess_t *S, uint16_t id) {
    for (int i = 0; i < MAX_CH; i++) if (S->ch[i].used && S->ch[i].id == id) return &S->ch[i];
    return NULL;
}

static sch_t *ch_alloc(sess_t *S) {
    for (int i = 0; i < MAX_CH; i++) if (!S->ch[i].used) return &S->ch[i];
    return NULL;
}

static uint16_t srv_new_id(sess_t *S) {
    for (int t = 0; t < 0x3FFF; t++) {
        uint16_t v = (uint16_t)(ID_SRV + (S->srv_seq++ & 0x3FFF));
        if (!ch_find(S, v)) return v;
    }
    return (uint16_t)ID_SRV;
}

static void ch_close(sess_t *S, sch_t *c) {
    if (!c->used) return;
    uint16_t id = c->id;
    if (c->s   != INVALID_SOCK) CLOSE_SOCKET(c->s);
    if (c->udp != INVALID_SOCK) CLOSE_SOCKET(c->udp);
    c->s = c->udp = INVALID_SOCK;
    c->used = 0;
    send_msg(S->fd, &S->st, &PROF, &S->cr, M_CLOSE, id, NULL, 0);
}

/* ============================ handshake ============================ */
static int path_matches(const char *req, const char *path) {
    if (strncmp(req, "GET ", 4) != 0) return 0;
    size_t plen = strlen(path);
    if (strncmp(req + 4, path, plen) != 0) return 0;
    char after = req[4 + plen];
    return (after == ' ' || after == '?');
}

static int sess_handshake(sess_t *S) {
    char req[4096];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
#ifdef _WIN32
        int r = recv(S->fd, req + got, (int)(sizeof(req) - 1 - (size_t)got), 0);
#else
        int r = (int)recv(S->fd, req + got, (size_t)(sizeof(req) - 1 - (size_t)got), 0);
        if (r < 0 && errno == EINTR) continue;
#endif
        if (r <= 0) return -1;
        got += r;
        req[got] = '\0';
        if (strstr(req, "\r\n\r\n")) break;
    }
    if (got <= 0) return -1;

    if (!path_matches(req, PROF.path) || !stristr(req, "Upgrade: websocket")) {
        const char *page =
            "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n"
            "Content-Length: 49\r\nConnection: close\r\n\r\n"
            "<!doctype html><title>ok</title><body>ok</body>\r\n";
        send_all(S->fd, page, (int)strlen(page));
        return -2;
    }

    int offered = (stristr(req, "Sec-WebSocket-Protocol:") != NULL);
    char *key = stristr(req, "Sec-WebSocket-Key:");
    if (!key) return -1;
    key += 18;
    while (*key == ' ' || *key == '\t') key++;
    char *end = strstr(key, "\r\n");
    if (!end) return -1;
    size_t klen = (size_t)(end - key);
    while (klen > 0 && (key[klen - 1] == ' ' || key[klen - 1] == '\t')) klen--;
    if (klen == 0 || klen >= 128) return -1;
    char wskey[128];
    memcpy(wskey, key, klen);
    wskey[klen] = '\0';

    char concat[200];
    snprintf(concat, sizeof concat, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", wskey);
    unsigned char dg[20];
    char acc[32];
    sha1((const unsigned char *)concat, strlen(concat), dg);
    b64(dg, 20, acc);

    char date[80];
    http_date(date, sizeof date);
    char resp[640];
    int n = offered
        ? snprintf(resp, sizeof resp,
            "HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nDate: %s\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: http/1.1\r\n\r\n",
            date, acc)
        : snprintf(resp, sizeof resp,
            "HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nDate: %s\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\n", date, acc);
    if (send_all(S->fd, resp, n) < 0) return -1;

    uint8_t op;
    if (ws_recv_data(S->fd, &S->st, &S->acc, &op) < 1) return -1;
    {
        const char *bn = SSH_POOL[prng32(&S->st) % 3];
        if (ws_send_opsec(S->fd, &S->st, &PROF, (const unsigned char *)bn,
                          (int)strlen(bn), 0x1) < 0) return -1;
    }

    {
        unsigned char out[512];
        uint8_t tag = 0;
        uint16_t id = 0;
        int r = recv_msg_wait(S->fd, &S->st, &S->acc, &S->cr, &tag, &id, out, (int)sizeof out);
        if (r < 0 || tag != M_AUTH) { memzero(out, sizeof out); return -1; }
        int ok = 1;
        if (SC.token[0]) {
            size_t elen = strlen(SC.token);
            ok = ((size_t)r == elen && ct_memcmp(out, SC.token, elen) == 0);
        }
        memzero(out, sizeof out);
        unsigned char ack[3] = { (unsigned char)(ok ? 0 : 1), 0, 0 };
        if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_ACK, 0, ack, 3) < 0) return -1;
        if (!ok) return -1;
    }

    {
        int r = ws_recv_data(S->fd, &S->st, &S->acc, &op);
        if (r < 1) return -1;
        int pad  = S->acc.buf[0];
        int plen = r - 1 - pad;
        if (plen != 65 || S->acc.buf[1] != 1) return -1;
        unsigned char PX[32], PY[32];
        memcpy(PX, S->acc.buf + 2,  32);
        memcpy(PY, S->acc.buf + 34, 32);

        unsigned char priv[256], X[32], Y[32], shared[32];
        int privLen = 0;
        if (ec_gen(priv, sizeof priv, &privLen, X, Y) < 0) { memzero(priv, sizeof priv); return -1; }
        unsigned char pub[65];
        pub[0] = 1; memcpy(pub + 1, X, 32); memcpy(pub + 33, Y, 32);
        if (ws_send_opsec(S->fd, &S->st, &PROF, pub, 65, 0x1) < 0 ||
            ec_agree(priv, privLen, PX, PY, shared) < 0) {
            memzero(priv, sizeof priv); memzero(shared, sizeof shared); return -1;
        }
        crypt_init(&S->cr, shared, 1);
        memzero(priv, sizeof priv); memzero(shared, sizeof shared);
    }
    return 0;
}

/* ============================ tunnel ============================ */
static void sess_tunnel(sess_t *S) {
    uint64_t last_rx = mono_ms(), last_ping = last_rx;
    int ka_jit = (int)(prng32(&S->st) % 3000);
    unsigned char out[WS_MAXFRAME];
    uint8_t tag = 0;
    uint16_t id = 0;

    while (!g_kill) {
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
        FDADD(S->fd);
        for (int i = 0; i < MAX_LST; i++)
            if (S->lst[i].used && S->lst[i].s != INVALID_SOCK) FDADD(S->lst[i].s);
        for (int i = 0; i < MAX_CH; i++) {
            sch_t *c = &S->ch[i];
            if (!c->used) continue;
            /* NOTE: no c->s test — a UDP-only channel has none */
            if (c->s   != INVALID_SOCK && !c->vis_eof) FDADD(c->s);
            if (c->udp != INVALID_SOCK)                 FDADD(c->udp);
        }
#undef FDADD
        if (maxfd < 0) break;
#ifdef _WIN32
        if (R_.fd_count >= FD_SETSIZE)
            LOG("warn: sess %d fd budget exceeded (%u)\n", S->id, (unsigned)R_.fd_count);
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
            if (PROF.ping_timeout_ms && now - last_rx > (uint64_t)PROF.ping_timeout_ms) break;
            if (PROF.keepalive_ms &&
                now - last_ping >= (uint64_t)(PROF.keepalive_ms + ka_jit)) {
                last_ping = now;
                if (ws_send_opsec(S->fd, &S->st, &PROF, NULL, 0, 0x9) < 0) break;
            }
            for (int i = 0; i < MAX_CH; i++) {
                sch_t *c = &S->ch[i];
                if (!c->used || c->udp == INVALID_SOCK) continue;
                if (c->last_udp_rx == 0) { c->last_udp_rx = now; continue; }
                if (now - c->last_udp_rx < UDP_IDLE_MS) continue;
                LOG("  sess %d ch %u: udp association idle\n", S->id, c->id);
                CLOSE_SOCKET(c->udp);
                c->udp = INVALID_SOCK;
                send_msg(S->fd, &S->st, &PROF, &S->cr, M_EOF, c->id, NULL, 0);
                ch_close(S, c);
            }
            continue;
        }

        /* ---------- tunnel ---------- */
        if (FD_ISSET(S->fd, &R_)) {
            int r = recv_msg(S->fd, &S->st, &S->acc, &S->cr, &tag, &id, out, (int)sizeof out);
            if (r == -1) break;
            last_rx = now;
            if (r >= 0) {

                if (tag == M_OPEN) {
                    remote_t rm;
                    if (remote_unpack(&rm, out, r) != 0) continue;

                    int slot = -1;
                    for (int i = 0; i < MAX_LST; i++) if (!S->lst[i].used) { slot = i; break; }
                    int ok = 0;
                    uint16_t bound_port = (uint16_t)rm.lport;
                    if (slot >= 0) {
                        sock_t l = socket(AF_INET, SOCK_STREAM, 0);
                        if (l != INVALID_SOCK) {
                            struct sockaddr_in la;
                            memset(&la, 0, sizeof la);
                            la.sin_family = AF_INET;
                            /* per-remote bind wins, then -f, then -b */
                            const char *ba = rm.bind[0] ? rm.bind
                                             : (SC.fwd[0] ? SC.fwd : SC.bind);
                            if (inet_pton(AF_INET, ba, &la.sin_addr) != 1)
                                la.sin_addr.s_addr = INADDR_ANY;
                            la.sin_port = htons((unsigned short)rm.lport);
                            int one = 1;
                            setsockopt(l, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
                            if (bind(l, (struct sockaddr *)&la, sizeof la) == 0 &&
                                listen(l, 64) == 0) {
                                if (bound_port == 0) {
                                    struct sockaddr_in ga;
                                    socklen_t gl = sizeof(ga);
                                    if (getsockname(l, (struct sockaddr *)&ga, &gl) == 0)
                                        bound_port = ntohs(ga.sin_port);
                                }
                                sock_nodelay(l);
                                S->lst[slot].s     = l;
                                S->lst[slot].port  = bound_port;
                                S->lst[slot].kind  = (uint8_t)rm.kind;
                                snprintf(S->lst[slot].thost, sizeof S->lst[slot].thost,
                                         "%s", rm.host);
                                S->lst[slot].tport = rm.tport;
                                snprintf(S->lst[slot].bind, sizeof S->lst[slot].bind,
                                         "%s", rm.bind);
                                S->lst[slot].used = 1;
                                ok = 1;
                                LOG("  sess %d owns :%d (%s%s%s%s)\n", S->id, bound_port,
                                    rm.kind == KIND_SOCKS ? "socks" : "fwd",
                                    rm.host[0] ? " -> " : "",
                                    rm.host[0] ? rm.host : "",
                                    rm.tport ? "" : "");
                                if (rm.host[0]) LOG("    target %s:%d  bind=%s\n",
                                                    rm.host, rm.tport,
                                                    rm.bind[0] ? rm.bind : "server default");
                            } else {
                                CLOSE_SOCKET(l);
                                LOG("  sess %d: :%d refused (in use? bind=%s)\n",
                                    S->id, rm.lport,
                                    rm.bind[0] ? rm.bind : "server default");
                            }
                        }
                    } else {
                        LOG("  sess %d: listener table full\n", S->id);
                    }

                    unsigned char ack[4] = {
                        (unsigned char)(ok ? 0 : 1),
                        (unsigned char)(bound_port & 0xFF),
                        (unsigned char)(bound_port >> 8),
                        (unsigned char)rm.kind
                    };
                    if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_ACK, 0, ack, 4) < 0) goto done;

                } else if (tag == M_CHAN) {
                    sch_t *c = ch_alloc(S);
                    unsigned char ack[3];
                    if (!c) {
                        ack[0] = 1;
                    } else {
                        c->used = 1; c->id = id;
                        c->s = INVALID_SOCK; c->udp = INVALID_SOCK;
                        c->udp_port = 0; c->last_udp_rx = 0; c->frag_logged = 0;
                        memset(&c->udp_peer, 0, sizeof c->udp_peer);
                        c->udp_peer_set = 0;
                        c->lbind[0] = '\0';
                        c->vis_eof = c->tun_eof = 0;
                        ack[0] = 0;
                    }
                    ack[1] = (unsigned char)(id & 0xFF);
                    ack[2] = (unsigned char)(id >> 8);
                    if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_ACK, 0, ack, 3) < 0) goto done;

                } else if (tag == M_DIAL) {
                    sch_t *c = ch_find(S, id);
                    if (!c || r < 4) continue;
                    int cmd = out[0];
                    int hl  = out[1];
                    if (2 + hl + 2 > r) continue;
                    char host[280] = "";
                    int copy_hl = hl < (int)sizeof host - 1 ? hl : (int)sizeof host - 1;
                    if (copy_hl > 0) memcpy(host, out + 2, (size_t)copy_hl);
                    host[copy_hl] = '\0';
                    int port = (int)(out[2 + hl] | ((uint16_t)out[3 + hl] << 8));

                    if (cmd == CMD_UDP) {
                        const char *ba = (c->id >= ID_SRV)
                                         ? (c->lbind[0] ? c->lbind : (SC.fwd[0] ? SC.fwd : SC.bind))
                                         : "0.0.0.0";
                        sock_t u = socket(AF_INET, SOCK_DGRAM, 0);
                        int ok = 0;
                        unsigned char bnd_ip[4] = { 0, 0, 0, 0 };
                        c->udp_port = 0;
                        memset(&c->udp_peer, 0, sizeof c->udp_peer);
                        c->udp_peer_set = 0;
                        if (u != INVALID_SOCK) {
                            struct sockaddr_in ua;
                            memset(&ua, 0, sizeof ua);
                            ua.sin_family = AF_INET;
                            if (c->id >= ID_SRV) {
                                if (inet_pton(AF_INET, ba, &ua.sin_addr) != 1)
                                    ua.sin_addr.s_addr = INADDR_ANY;
                            } else {
                                ua.sin_addr.s_addr = INADDR_ANY;
                            }
                            ua.sin_port = htons(0);
                            int one = 1;
                            setsockopt(u, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
                            if (bind(u, (struct sockaddr *)&ua, sizeof ua) == 0) {
                                struct sockaddr_in ga;
                                socklen_t gl = sizeof ga;
                                if (getsockname(u, (struct sockaddr *)&ga, &gl) == 0) {
                                    if (c->udp != INVALID_SOCK) CLOSE_SOCKET(c->udp);
                                    c->udp      = u;
                                    c->udp_port = ntohs(ga.sin_port);
                                    ok = 1;
                                    if (c->id >= ID_SRV) {
                                        struct sockaddr_in sa;
                                        socklen_t sl = sizeof sa;
                                        if (c->s != INVALID_SOCK &&
                                            getsockname(c->s, (struct sockaddr *)&sa, &sl) == 0 &&
                                            sa.sin_family == AF_INET) {
                                            memcpy(bnd_ip, &sa.sin_addr, 4);
                                        } else {
                                            memcpy(bnd_ip, &ua.sin_addr, 4);
                                        }
                                    }
                                }
                            }
                        }
                        if (!ok && u != INVALID_SOCK) CLOSE_SOCKET(u);
                        if (ok) c->last_udp_rx = mono_ms();

                        unsigned char ack[8] = {
                            (unsigned char)(ok ? 0 : 5),
                            (unsigned char)(c->udp_port & 0xFF),
                            (unsigned char)(c->udp_port >> 8),
                            CMD_UDP,
                            bnd_ip[0], bnd_ip[1], bnd_ip[2], bnd_ip[3]
                        };
                        if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_DIALOK, id, ack, 8) < 0)
                            goto done;
                        if (!ok) LOG("  sess %d ch %u: udp relay bind on %s failed\n",
                                     S->id, id, ba);
                        else LOG("  sess %d ch %u -> udp relay :%d\n", S->id, id, c->udp_port);
                        continue;
                    }

                    /* TCP */
                    if (c->s != INVALID_SOCK) { CLOSE_SOCKET(c->s); c->s = INVALID_SOCK; }
                    c->s = tcp_connect(host, port);
                    unsigned char ack[4] = {
                        (unsigned char)((c->s != INVALID_SOCK) ? 0 : 5),
                        (unsigned char)(port & 0xFF),
                        (unsigned char)(port >> 8),
                        CMD_TCP
                    };
                    if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_DIALOK, id, ack, 4) < 0)
                        goto done;
                    if (c->s == INVALID_SOCK) {
                        LOG("  sess %d ch %u: dial %s:%d failed\n", S->id, id, host, port);
                        if (c->tun_eof) ch_close(S, c);
                    } else {
                        LOG("  sess %d ch %u -> %s:%d\n", S->id, id, host, port);
                    }

                } else if (tag == M_DATA) {
                    sch_t *c = ch_find(S, id);
                    if (c && c->s != INVALID_SOCK && r > 0) {
                        if (send_all(c->s, (const char *)out, r) < 0) ch_close(S, c);
                    }

                } else if (tag == M_UDATA) {
                    sch_t *c = ch_find(S, id);
                    if (c && c->udp != INVALID_SOCK && r > 0) {
                        if (c->id >= ID_SRV) {
                            if (c->udp_peer_set &&
                                udp_sendto(c->udp, (const char *)out, r, &c->udp_peer) < 0)
                                LOG("  sess %d ch %u: udp relay send failed\n", S->id, c->id);
                        } else if (r >= 3) {
                            int hl = out[0];
                            if (1 + hl + 2 <= r) {
                                char host[260];
                                int cp = hl < (int)sizeof host - 1 ? hl : (int)sizeof host - 1;
                                if (cp > 0) memcpy(host, out + 1, (size_t)cp);
                                host[cp] = '\0';
                                int port = (int)(out[1 + hl] | ((uint16_t)out[2 + hl] << 8));
                                const unsigned char *payload = out + 3 + hl;
                                int plen = r - (3 + hl);
                                struct sockaddr_in dst;
                                if (plen > 0 && udp_resolve_v4(host, port, &dst) == 0) {
                                    if (udp_sendto(c->udp, (const char *)payload, plen, &dst) < 0)
                                        LOG("  sess %d ch %u: udp target send failed\n", S->id, c->id);
                                }
                            }
                        }
                        c->last_udp_rx = mono_ms();
                    }

                } else if (tag == M_EOF) {
                    sch_t *c = ch_find(S, id);
                    if (c) {
                        c->tun_eof = 1;
                        if (c->udp != INVALID_SOCK && c->s == INVALID_SOCK) {
                            CLOSE_SOCKET(c->udp); c->udp = INVALID_SOCK;
                            ch_close(S, c);
                        } else if (c->s != INVALID_SOCK) {
                            shutdown(c->s, SHUT_WR_S);
                            if (c->vis_eof) ch_close(S, c);
                        }
                    }

                } else if (tag == M_CLOSE) {
                    sch_t *c = ch_find(S, id);
                    if (c) {
                        if (c->s   != INVALID_SOCK) CLOSE_SOCKET(c->s);
                        if (c->udp != INVALID_SOCK) CLOSE_SOCKET(c->udp);
                        c->s = c->udp = INVALID_SOCK;
                        c->used = 0;
                    }
                }
            }
        }

        /* ---------- visitors on our listeners ---------- */
        for (int i = 0; i < MAX_LST; i++) {
            lst_t *L = &S->lst[i];
            if (!L->used || L->s == INVALID_SOCK || !FD_ISSET(L->s, &R_)) continue;
            sock_t cs = accept(L->s, NULL, NULL);
            if (cs == INVALID_SOCK) continue;
            sock_nodelay(cs);
            sch_t *c = ch_alloc(S);
            if (!c) { CLOSE_SOCKET(cs); continue; }
            uint16_t cid = srv_new_id(S);
            c->id = cid; c->s = cs; c->udp = INVALID_SOCK;
            c->udp_port = 0; c->last_udp_rx = 0; c->frag_logged = 0;
            memset(&c->udp_peer, 0, sizeof c->udp_peer);
            c->udp_peer_set = 0;
            snprintf(c->lbind, sizeof c->lbind, "%s", L->bind);
            c->vis_eof = c->tun_eof = 0;
            c->used = 1;

            remote_t rm;
            unsigned char buf[384];
            rm.kind  = (int)L->kind;
            rm.lport = (int)L->port;
            rm.tport = L->tport;
            snprintf(rm.host, sizeof rm.host, "%s", L->thost);
            rm.bind[0] = '\0';
            int plen = remote_pack(&rm, buf, (int)sizeof buf, 0);
            if (plen < 0) { CLOSE_SOCKET(cs); c->used = 0; continue; }
            if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_NEW, cid, buf, plen) < 0) goto done;
        }

        /* ---------- target / visitor -> tunnel ---------- */
        for (int i = 0; i < MAX_CH; i++) {
            sch_t *c = &S->ch[i];
            if (!c->used || c->vis_eof) continue;

            /* ---- udp relay -> client ---- */
            if (c->udp != INVALID_SOCK && FD_ISSET(c->udp, &R_)) {
                unsigned char dbuf[IO_BUF];
                struct sockaddr_in src;
                int n = udp_recvfrom(c->udp, (char *)dbuf, (int)sizeof dbuf, &src);
                if (n > 0) {
                    c->last_udp_rx = now;
                    if (c->id >= ID_SRV) {
                        c->udp_peer = src;
                        c->udp_peer_set = 1;
                        if (n >= 4) {
                            if (dbuf[2] != 0 && !c->frag_logged) {
                                c->frag_logged = 1;
                                LOG("  sess %d ch %u: dropping udp frag>0 datagrams\n", S->id, c->id);
                            }
                            if (dbuf[2] == 0) {
                                if (send_msg(S->fd, &S->st, &PROF, &S->cr,
                                             M_UDATA, c->id, dbuf, n) < 0) goto done;
                            }
                        }
                    } else {
                        unsigned char pack[IO_BUF + 10];
                        pack[0] = 0; pack[1] = 0; pack[2] = 0; pack[3] = 1;
                        memcpy(pack + 4, &src.sin_addr, 4);
                        memcpy(pack + 8, &src.sin_port, 2);
                        memcpy(pack + 10, dbuf, (size_t)n);
                        if (send_msg(S->fd, &S->st, &PROF, &S->cr,
                                     M_UDATA, c->id, pack, 10 + n) < 0) goto done;
                    }
                }
            }

            if (c->s == INVALID_SOCK) continue;
            if (!FD_ISSET(c->s, &R_)) continue;

            unsigned char buf[IO_BUF];
            int n = (int)recv(c->s, (char *)buf, sizeof buf, 0);
            if (n > 0) {
                int off = 0;
                while (off < n) {
                    int chunk = n - off;
                    int max = WS_MAXFRAME - 512;
                    if (chunk > max) chunk = max;
                    if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_DATA, c->id, buf + off, chunk) < 0)
                        goto done;
                    off += chunk;
                }
            } else if (n < 0) {
                ch_close(S, c);
            } else {
                c->vis_eof = 1;
                if (c->udp != INVALID_SOCK) {
                    CLOSE_SOCKET(c->udp);
                    c->udp = INVALID_SOCK;
                    if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_EOF, c->id, NULL, 0) < 0) goto done;
                    ch_close(S, c);
                    continue;
                }
                if (send_msg(S->fd, &S->st, &PROF, &S->cr, M_EOF, c->id, NULL, 0) < 0) goto done;
                if (c->tun_eof) ch_close(S, c);
            }
        }
    }
done:
    return;
}

/* ============================ session lifecycle ============================ */
static void sess_free(sess_t *S) {
    for (int i = 0; i < MAX_CH; i++) {
        if (S->ch[i].s   != INVALID_SOCK) CLOSE_SOCKET(S->ch[i].s);
        if (S->ch[i].udp != INVALID_SOCK) CLOSE_SOCKET(S->ch[i].udp);
        S->ch[i].s = S->ch[i].udp = INVALID_SOCK;
        S->ch[i].udp_peer_set = 0;
        S->ch[i].lbind[0] = '\0';
        S->ch[i].used = 0;
    }
    for (int i = 0; i < MAX_LST; i++)
        if (S->lst[i].s != INVALID_SOCK) { CLOSE_SOCKET(S->lst[i].s); S->lst[i].used = 0; }
    accum_free(&S->acc);
    if (S->fd != INVALID_SOCK) CLOSE_SOCKET(S->fd);
    memzero(&S->cr, sizeof S->cr);
    free(S);
    atomic_dec(&live_sessions);
}

THREAD_FN(session_main, arg) {
    sess_t *S = (sess_t *)arg;
    int rc = sess_handshake(S);
    if (rc == 0) {
        LOG("=== session %d up (aes-256), %ld live ===\n", S->id, live_sessions);
        sess_tunnel(S);
        LOG("=== session %d ended ===\n", S->id);
    } else if (rc == -1) {
        LOG("=== session %d: handshake failed ===\n", S->id);
    }
    sess_free(S);
    THREAD_RET;
}

/* ============================ main ============================ */
int main(int argc, char **argv) {
    parse_args(argc, argv);

    int ae = aes_selftest();
    int ee = ec_selftest();
    if (ae) LOG("warning: AES-256 self-test failed\n");
    if (ee) LOG("warning: ECDH self-test failed (see [ec] lines above)\n");
    if (!ae && !ee) LOG("crypto self-tests ok\n");

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            fprintf(stderr, "WSAStartup failed\n"); return 1;
        }
    }
    kill_init();
#else
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#endif
    srand((unsigned)time(NULL));

    sock_t ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls == INVALID_SOCK) return 1;
    struct sockaddr_in la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET;
    if (inet_pton(AF_INET, SC.bind, &la.sin_addr) != 1) la.sin_addr.s_addr = INADDR_ANY;
    la.sin_port = htons((unsigned short)SC.port);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    if (bind(ls, (struct sockaddr *)&la, sizeof la) != 0 || listen(ls, 32) != 0) {
        fprintf(stderr, "bind/listen failed on %s:%d\n", SC.bind, SC.port);
        CLOSE_SOCKET(ls);
        return 1;
    }
    LOG("server: ws://%s:%d%s  fwd-bind=%s  auth=%s\n",
        SC.bind, SC.port, SC.path,
        SC.fwd[0] ? SC.fwd : "any",
        SC.token[0] ? "yes" : "no");

    kill_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (kill_sock != INVALID_SOCK) {
        struct sockaddr_in ka;
        memset(&ka, 0, sizeof ka);
        ka.sin_family      = AF_INET;
        ka.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ka.sin_port        = htons((unsigned short)KILL_PORT);
        setsockopt(kill_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
        if (bind(kill_sock, (struct sockaddr *)&ka, sizeof ka) != 0 ||
            listen(kill_sock, 1) != 0) {
            CLOSE_SOCKET(kill_sock); kill_sock = INVALID_SOCK;
        }
    }

    while (!g_kill) {
        kill_pump();
        if (g_kill) break;

        fd_set F;
        FD_ZERO(&F);
        int maxfd = (int)ls;
        FD_SET(ls, &F);
        if (kill_sock != INVALID_SOCK) {
#ifndef _WIN32
            if (kill_sock < FD_SETSIZE)
#endif
            {
                FD_SET(kill_sock, &F);
                if ((int)kill_sock > maxfd) maxfd = (int)kill_sock;
            }
        }
        struct timeval tv = { 0, 250000 };
        int sr = select(maxfd + 1, &F, NULL, NULL, &tv);
        if (sr < 0) {
#ifdef _WIN32
            break;
#else
            if (errno == EINTR) continue;
            break;
#endif
        }
        if (sr == 0) continue;

        if (kill_sock != INVALID_SOCK && FD_ISSET(kill_sock, &F)) {
            sock_t kc = accept(kill_sock, NULL, NULL);
            if (kc != INVALID_SOCK) CLOSE_SOCKET(kc);
            g_kill = 1;
            break;
        }
        if (!FD_ISSET(ls, &F)) continue;

        sock_t fd = accept(ls, NULL, NULL);
        if (fd == INVALID_SOCK) continue;
        sock_nodelay(fd);

        sess_t *S = (sess_t *)calloc(1, sizeof *S);
        if (!S) { CLOSE_SOCKET(fd); continue; }
        S->fd = fd;
        S->id = next_sess++;
        if (accum_init(&S->acc, WS_MAXFRAME + 256) != 0) { CLOSE_SOCKET(fd); free(S); continue; }
        prng_seed(&S->st);
        for (int i = 0; i < MAX_CH; i++) {
            S->ch[i].s = INVALID_SOCK; S->ch[i].udp = INVALID_SOCK;
            S->ch[i].udp_peer_set = 0; S->ch[i].lbind[0] = '\0'; S->ch[i].used = 0;
        }
        for (int i = 0; i < MAX_LST; i++) { S->lst[i].s = INVALID_SOCK; S->lst[i].used = 0; }
        atomic_inc(&live_sessions);

        if (thread_spawn_detached(session_main, S) != 0) {
            LOG("spawn failed for session %d\n", S->id);
            sess_free(S);
        }
    }

    CLOSE_SOCKET(ls);
    if (kill_sock != INVALID_SOCK) CLOSE_SOCKET(kill_sock);
    for (int i = 0; i < 20 && live_sessions > 0; i++) sleep_ms_(50);
#ifdef _WIN32
    UnregisterHotKey(NULL, 2);
    WSACleanup();
#endif
    return 0;
}
