/* ============================================================================
 * opsec.h — shared layer
 *   prng  sha1 sha256  AES-256  ECDH P-256
 *   websocket framing (random mask + padding + fragmentation)
 *   encrypted message codec  SOCKS5 request parser
 * Windows: ws2_32 + bcrypt + user32.   POSIX: -lcrypto -lpthread
 * ==========================================================================*/
#ifndef OPSEC_H
#define OPSEC_H

#ifdef _WIN32
  #ifndef _CRT_SECURE_NO_WARNINGS
    #define _CRT_SECURE_NO_WARNINGS
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef FD_SETSIZE
    #define FD_SETSIZE 512
  #endif
#else
  #ifndef _POSIX_C_SOURCE
    #define _POSIX_C_SOURCE 200809L
  #endif
  #ifdef __APPLE__
    #ifndef _DARWIN_C_SOURCE
      #define _DARWIN_C_SOURCE
    #endif
  #endif
  #ifndef OPENSSL_SUPPRESS_DEPRECATED
    #define OPENSSL_SUPPRESS_DEPRECATED
  #endif
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>

#ifdef __GNUC__
  #define UNUSED_FN __attribute__((unused))
#else
  #define UNUSED_FN
#endif

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <bcrypt.h>
  #include <process.h>
  #pragma comment(lib, "ws2_32.lib")
  #pragma comment(lib, "bcrypt.lib")
  #pragma comment(lib, "user32.lib")
  #ifndef BCRYPT_KDF_RAW_SECRET
    #define BCRYPT_KDF_RAW_SECRET L"TRUNCATE"
  #endif
  #ifndef BCRYPT_KDF_SP80056A_CONCAT
    #define BCRYPT_KDF_SP80056A_CONCAT L"SP80056A_CONCAT"
  #endif
  #ifndef BCRYPT_KDF_HASH
    #define BCRYPT_KDF_HASH L"HASH"
  #endif
  typedef SOCKET sock_t;
  #define INVALID_SOCK INVALID_SOCKET
  #define CLOSE_SOCKET(s) closesocket(s)
  #define SHUT_WR_S SD_SEND
  #define THREAD_FN(name, arg) static unsigned __stdcall name(void *arg)
  #define THREAD_RET return 0
  UNUSED_FN static inline int thread_spawn_detached(unsigned (__stdcall *fn)(void *), void *arg) {
      uintptr_t h = _beginthreadex(NULL, 0, fn, arg, 0, NULL);
      if (!h) return -1;
      CloseHandle((HANDLE)h);
      return 0;
  }
  UNUSED_FN static inline long atomic_inc(volatile long *v) { return InterlockedIncrement(v); }
  UNUSED_FN static inline long atomic_dec(volatile long *v) { return InterlockedDecrement(v); }
#else
  #include <signal.h>
  #include <sys/socket.h>
  #include <sys/select.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <pthread.h>
  #include <openssl/ec.h>
  #include <openssl/ecdh.h>
  #include <openssl/bn.h>
  #include <openssl/obj_mac.h>
  #include <openssl/rand.h>
  typedef int sock_t;
  #define INVALID_SOCK (-1)
  #define CLOSE_SOCKET(s) close(s)
  #define SHUT_WR_S SHUT_WR
  #define THREAD_FN(name, arg) static void *name(void *arg)
  #define THREAD_RET return NULL
  UNUSED_FN static inline int thread_spawn_detached(void *(*fn)(void *), void *arg) {
      pthread_t th;
      if (pthread_create(&th, NULL, fn, arg) != 0) return -1;
      pthread_detach(th);
      return 0;
  }
  UNUSED_FN static inline long atomic_inc(volatile long *v) { return __sync_add_and_fetch(v, 1); }
  UNUSED_FN static inline long atomic_dec(volatile long *v) { return __sync_sub_and_fetch(v, 1); }
#endif

UNUSED_FN static inline void sleep_s_(int s) {
#ifdef _WIN32
    Sleep((DWORD)s * 1000);
#else
    sleep((unsigned)s);
#endif
}

UNUSED_FN static inline void sleep_ms_(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec t;
    t.tv_sec  = ms / 1000;
    t.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&t, NULL);
#endif
}

/* ---------- diagnostics ---------- */
#ifdef OPSEC_DIAG
  #define EC_DIAG(...) do { printf(__VA_ARGS__); fflush(stdout); } while (0)
#else
  #define EC_DIAG(...) ((void)0)
#endif

#ifdef OPSEC_QUIET
  UNUSED_FN static inline void opsec_set_quiet(int q) { (void)q; }
  #define LOG(...) ((void)0)
#else
  static int opsec_verbose = 1;
  UNUSED_FN static inline void opsec_set_quiet(int q) { opsec_verbose = q ? 0 : 1; }
  #define LOG(...) do { if (opsec_verbose) { printf(__VA_ARGS__); fflush(stdout); } } while (0)
#endif

/* ================= opsec profile ================= */
typedef struct {
    const char *path;
    int subproto;          /* 0 = never send Sec-WebSocket-Protocol */
    int pad;               /* bucket-pad frames to a 64-byte grid   */
    int fragment;          /* randomly split large frames           */
    int keepalive_ms;      /* outbound ping interval, 0 = off       */
    int ping_timeout_ms;   /* quiet for this long -> reconnect      */
} profile_t;

static profile_t PROF = { "/", 0, 1, 1, 25000, 60000 };

static const char *UA_POOL[] = {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    NULL
};

static const char *SSH_POOL[] = {
    "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
    "SSH-2.0-dropbear_2024.86",
    NULL
};

/* ================= security / prng / clock ================= */
UNUSED_FN static inline void memzero(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}

UNUSED_FN static inline int ct_memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    unsigned char diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(pa[i] ^ pb[i]);
    return diff != 0;
}

UNUSED_FN static inline uint64_t mono_ms(void) {
#ifdef _WIN32
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (uint64_t)(c.QuadPart / f.QuadPart) * 1000ULL
         + (uint64_t)((c.QuadPart % f.QuadPart) * 1000ULL / f.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

UNUSED_FN static inline uint32_t prng32(uint64_t *st) {
    uint64_t z = (*st += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return (uint32_t)(z >> 32);
}

UNUSED_FN static inline void prng_seed(uint64_t *st) {
    uint64_t r = 0;
#ifdef _WIN32
    BCryptGenRandom(NULL, (PUCHAR)&r, sizeof(r), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
    if (RAND_bytes((unsigned char *)&r, sizeof(r)) != 1) r = 0;
#endif
    uint64_t s = r
               ^ mono_ms()
               ^ (uint64_t)time(NULL)
               ^ ((uint64_t)(uintptr_t)st << 20)
               ^ ((uint64_t)(uintptr_t)UA_POOL << 8)
               ^ ((uint64_t)rand() * 0x100000001B3ull);
    *st = s ? s : 0x9E3779B97F4A7C15ull;
}

/* ================= text helpers ================= */
UNUSED_FN static inline char *stristr(const char *h, const char *n) {
    size_t ln = strlen(n);
    if (ln == 0) return (char *)h;
    for (; *h; h++) {
        size_t i;
        for (i = 0; i < ln; i++) {
            char a = h[i], b = n[i];
            if (!a) return NULL;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
        }
        if (i == ln) return (char *)h;
    }
    return NULL;
}

UNUSED_FN static inline void http_date(char *out, size_t max) {
    static const char *wd[] = {"Sun","Mon","Tue","Wed","Thu","Fri","Sat"};
    static const char *mo[] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    time_t t = time(NULL);
    struct tm g;
    memset(&g, 0, sizeof(g));
#ifdef _WIN32
    gmtime_s(&g, &t);
#else
    gmtime_r(&t, &g);
#endif
    snprintf(out, max, "%s, %02d %s %d %02d:%02d:%02d GMT",
             wd[(unsigned)g.tm_wday % 7], g.tm_mday, mo[(unsigned)g.tm_mon % 12],
             1900 + g.tm_year, g.tm_hour, g.tm_min, g.tm_sec);
}

UNUSED_FN static inline void b64(const unsigned char *in, int len, char *out) {
    static const char *T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < len; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < len) v |= in[i + 2];
        out[o++] = T[(v >> 18) & 63];
        out[o++] = T[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? T[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < len) ? T[v & 63] : '=';
    }
    out[o] = '\0';
}

/* ================= sha1 ================= */
UNUSED_FN static inline uint32_t rol32(uint32_t v, int n) { return (uint32_t)((v << n) | (v >> (32 - n))); }
UNUSED_FN static inline uint32_t ror32(uint32_t v, int n) { return (uint32_t)((v >> n) | (v << (32 - n))); }

UNUSED_FN static inline void sha1(const unsigned char *msg, size_t len, unsigned char out[20]) {
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    size_t total = len + 1;
    while (total % 64 != 56) total++;
    total += 8;
    unsigned char *buf = (unsigned char *)calloc(total, 1);
    if (!buf) return;
    if (len > 0) memcpy(buf, msg, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (unsigned char)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)buf[off+i*4]<<24) | ((uint32_t)buf[off+i*4+1]<<16) |
                   ((uint32_t)buf[off+i*4+2]<<8) | buf[off+i*4+3];
        for (int i = 16; i < 80; i++) w[i] = rol32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1);
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b&c)|(~b&d);      k = 0x5A827999u; }
            else if (i < 40) { f = b^c^d;             k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b&c)|(b&d)|(c&d); k = 0x8F1BBCDCu; }
            else             { f = b^c^d;             k = 0xCA62C1D6u; }
            uint32_t t = rol32(a,5) + f + e + k + w[i];
            e = d; d = c; c = rol32(b,30); b = a; a = t;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
    }
    for (int i = 0; i < 5; i++) {
        out[i*4]   = (unsigned char)(h[i] >> 24);
        out[i*4+1] = (unsigned char)(h[i] >> 16);
        out[i*4+2] = (unsigned char)(h[i] >> 8);
        out[i*4+3] = (unsigned char)(h[i]);
    }
    free(buf);
}

/* ================= sha256 ================= */
UNUSED_FN static inline void sha256(const unsigned char *msg, size_t len, unsigned char out[32]) {
    static const uint32_t K[64] = {
      0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
      0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
      0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
      0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
      0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
      0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
      0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
      0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
                     0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    size_t total = len + 1;
    while (total % 64 != 56) total++;
    total += 8;
    unsigned char *buf = (unsigned char *)calloc(total, 1);
    if (!buf) return;
    if (len > 0) memcpy(buf, msg, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (unsigned char)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)buf[off+i*4]<<24) | ((uint32_t)buf[off+i*4+1]<<16) |
                   ((uint32_t)buf[off+i*4+2]<<8) | buf[off+i*4+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ror32(w[i-15],7) ^ ror32(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = ror32(w[i-2],17) ^ ror32(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = ror32(e,6) ^ ror32(e,11) ^ ror32(e,25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = ror32(a,2) ^ ror32(a,13) ^ ror32(a,22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (unsigned char)(h[i] >> 24);
        out[i*4+1] = (unsigned char)(h[i] >> 16);
        out[i*4+2] = (unsigned char)(h[i] >> 8);
        out[i*4+3] = (unsigned char)(h[i]);
    }
    free(buf);
}

/* ================= AES-256 (encrypt only, used as a keystream) ================= */
typedef struct { uint32_t rk[60]; } aes_t;

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

UNUSED_FN static inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        uint8_t hi = (uint8_t)(a & 0x80);
        a = (uint8_t)(a << 1);
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return r;
}

UNUSED_FN static inline uint32_t sub_word(uint32_t w) {
    return ((uint32_t)aes_sbox[(w >> 24) & 0xFF] << 24) |
           ((uint32_t)aes_sbox[(w >> 16) & 0xFF] << 16) |
           ((uint32_t)aes_sbox[(w >>  8) & 0xFF] <<  8) |
           ((uint32_t)aes_sbox[ w          & 0xFF]);
}

UNUSED_FN static inline void aes256_expand(aes_t *k, const uint8_t *key) {
    uint32_t *w = k->rk;
    for (int i = 0; i < 8; i++)
        w[i] = ((uint32_t)key[4*i] << 24) | ((uint32_t)key[4*i+1] << 16) |
               ((uint32_t)key[4*i+2] << 8) | key[4*i+3];
    uint8_t rcon = 1;
    for (int i = 8; i < 60; i++) {
        uint32_t t = w[i-1];
        if (i % 8 == 0) {
            t = sub_word(rol32(t, 8)) ^ ((uint32_t)rcon << 24);
            rcon = gf_mul(rcon, 2);
        } else if (i % 8 == 4) {
            t = sub_word(t);
        }
        w[i] = w[i-8] ^ t;
    }
}

UNUSED_FN static inline void aes256_block(const aes_t *k, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    memcpy(s, in, 16);
    for (int c = 0; c < 4; c++) {
        uint32_t w = k->rk[c];
        for (int r = 0; r < 4; r++) s[r + 4*c] ^= (uint8_t)(w >> (24 - 8*r));
    }
    for (int round = 1; round <= 14; round++) {
        for (int i = 0; i < 16; i++) s[i] = aes_sbox[s[i]];
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++) t[r + 4*c] = s[r + 4*((c + r) & 3)];
        memcpy(s, t, 16);
        if (round != 14)
            for (int c = 0; c < 4; c++) {
                uint8_t *col = s + 4*c;
                uint8_t a0=col[0], a1=col[1], a2=col[2], a3=col[3];
                col[0] = (uint8_t)(gf_mul(a0,2) ^ gf_mul(a1,3) ^ a2 ^ a3);
                col[1] = (uint8_t)(a0 ^ gf_mul(a1,2) ^ gf_mul(a2,3) ^ a3);
                col[2] = (uint8_t)(a1 ^ gf_mul(a2,2) ^ gf_mul(a3,3) ^ a0);
                col[3] = (uint8_t)(a2 ^ gf_mul(a3,2) ^ gf_mul(a0,3) ^ a1);
            }
        for (int c = 0; c < 4; c++) {
            uint32_t w = k->rk[round*4 + c];
            for (int r = 0; r < 4; r++) s[r + 4*c] ^= (uint8_t)(w >> (24 - 8*r));
        }
    }
    memcpy(out, s, 16);
}

UNUSED_FN static inline int aes_selftest(void) { /* FIPS-197 appendix C.3 */
    uint8_t key[32], pt[16], ct[16];
    static const uint8_t W[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
        0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
    };
    aes_t k;
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    for (int i = 0; i < 16; i++) pt[i] = (uint8_t)(0x11 * i);
    aes256_expand(&k, key);
    aes256_block(&k, pt, ct);
    int ok = (memcmp(ct, W, 16) == 0) ? 0 : -1;
    memzero(key, sizeof key);
    memzero(pt, sizeof pt);
    memzero(ct, sizeof ct);
    return ok;
}

/* ================= ECDH P-256 ================= */
#ifdef _WIN32

/* which KDF this provider actually accepts: 0 = raw, 1 = 56a concat, 2 = hash */
UNUSED_FN static inline int ec_pick_kdf(BCRYPT_SECRET_HANDLE sec,
                                        unsigned char out[32], ULONG *outLen, int *which) {
    BCryptBuffer hashParam = {
        (ULONG)sizeof(BCRYPT_SHA256_ALGORITHM),
        KDF_HASH_ALGORITHM,
        (PVOID)BCRYPT_SHA256_ALGORITHM
    };
    BCryptBufferDesc pList = { BCRYPTBUFFER_VERSION, 1, &hashParam };
    ULONG sl;
    NTSTATUS s;
    *which = -1;
    *outLen = 0;

    sl = 32;
    s = BCryptDeriveKey(sec, BCRYPT_KDF_RAW_SECRET, NULL, out, sl, &sl, 0);
    if (BCRYPT_SUCCESS(s) && sl > 0 && sl <= 32) {
        *outLen = sl; *which = 0; return 0;
    }
    EC_DIAG("[ec] derive kdf=0 status=0x%08lx sl=%lu\n", (unsigned long)s, (unsigned long)sl);

    sl = 32;
    s = BCryptDeriveKey(sec, BCRYPT_KDF_SP80056A_CONCAT, &pList, out, sl, &sl, 0);
    if (BCRYPT_SUCCESS(s) && sl > 0 && sl <= 32) {
        *outLen = sl; *which = 1; return 0;
    }
    EC_DIAG("[ec] derive kdf=1 status=0x%08lx sl=%lu\n", (unsigned long)s, (unsigned long)sl);

    sl = 32;
    s = BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &pList, out, sl, &sl, 0);
    if (BCRYPT_SUCCESS(s) && sl > 0 && sl <= 32) {
        *outLen = sl; *which = 2; return 0;
    }
    EC_DIAG("[ec] derive kdf=2 status=0x%08lx sl=%lu\n", (unsigned long)s, (unsigned long)sl);

    return -1;
}

UNUSED_FN static inline int ec_gen(unsigned char *priv, int privMax, int *privLen,
                                   unsigned char X[32], unsigned char Y[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE kh  = NULL;
    NTSTATUS s;
    int rc = -1;

    *privLen = 0;
    s = BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(s)) { EC_DIAG("[ec] open: 0x%08lx\n", (unsigned long)s); return -1; }
    s = BCryptGenerateKeyPair(alg, &kh, 256, 0);
    if (!BCRYPT_SUCCESS(s)) { EC_DIAG("[ec] gen: 0x%08lx\n", (unsigned long)s); goto out; }
    s = BCryptFinalizeKeyPair(kh, 0);
    if (!BCRYPT_SUCCESS(s)) { EC_DIAG("[ec] final: 0x%08lx\n", (unsigned long)s); goto out; }

    /* private blob: query the exact size, then export */
    DWORD plen = 0;
    s = BCryptExportKey(kh, NULL, BCRYPT_ECCPRIVATE_BLOB, NULL, 0, &plen, 0);
    if (!BCRYPT_SUCCESS(s) || plen == 0 || (int)plen > privMax) {
        EC_DIAG("[ec] priv size: 0x%08lx plen=%lu max=%d\n",
                (unsigned long)s, (unsigned long)plen, privMax);
        goto out;
    }
    s = BCryptExportKey(kh, NULL, BCRYPT_ECCPRIVATE_BLOB, priv, plen, &plen, 0);
    if (!BCRYPT_SUCCESS(s)) { EC_DIAG("[ec] priv export: 0x%08lx\n", (unsigned long)s); goto out; }
    *privLen = (int)plen;
    if (*privLen < (int)sizeof(BCRYPT_ECCKEY_BLOB) + 4) {
        EC_DIAG("[ec] priv blob too short: %d\n", *privLen);
        goto out;
    }

    /* public blob: X|Y are the trailing 64 bytes at any header size */
    DWORD cb = 0;
    s = BCryptExportKey(kh, NULL, BCRYPT_ECCPUBLIC_BLOB, NULL, 0, &cb, 0);
    if (!BCRYPT_SUCCESS(s) || cb < 68) {
        EC_DIAG("[ec] pub size: 0x%08lx cb=%lu\n", (unsigned long)s, (unsigned long)cb);
        goto out;
    }
    unsigned char pub[192];
    if (sizeof(pub) < cb) { EC_DIAG("[ec] pub buffer too small: %lu\n", (unsigned long)cb); goto out; }
    DWORD pcb = (DWORD)sizeof(pub);
    s = BCryptExportKey(kh, NULL, BCRYPT_ECCPUBLIC_BLOB, pub, pcb, &pcb, 0);
    if (!BCRYPT_SUCCESS(s) || pcb < 68) {
        EC_DIAG("[ec] pub export: 0x%08lx pcb=%lu\n", (unsigned long)s, (unsigned long)pcb);
        goto out;
    }
    memcpy(X, pub + pcb - 64, 32);
    memcpy(Y, pub + pcb - 32, 32);
    EC_DIAG("[ec] privLen=%d pubLen=%lu hdr=%u\n", *privLen, (unsigned long)pcb,
            (unsigned)(pcb - 64));
    rc = 0;

out:
    if (kh)  BCryptDestroyKey(kh);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return rc;
}

UNUSED_FN static inline int ec_agree(const unsigned char *priv, int privLen,
                                     const unsigned char X[32], const unsigned char Y[32],
                                     unsigned char out[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE privKey = NULL, pubKey = NULL;
    BCRYPT_SECRET_HANDLE sec = NULL;
    unsigned char blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB *hdr;
    NTSTATUS s;
    int which = -1, rc = -1;

    s = BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(s)) { EC_DIAG("[ec] agree open: 0x%08lx\n", (unsigned long)s); return -1; }

    s = BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPRIVATE_BLOB, &privKey,
                            (PUCHAR)priv, (ULONG)privLen, 0);
    if (!BCRYPT_SUCCESS(s)) {
        EC_DIAG("[ec] import priv: 0x%08lx (len=%d)\n", (unsigned long)s, privLen);
        goto out;
    }

    memset(blob, 0, sizeof blob);
    hdr = (BCRYPT_ECCKEY_BLOB *)blob;
    hdr->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    hdr->cbKey   = 32;
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB),      X, 32);
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB) + 32, Y, 32);

    s = BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &pubKey,
                            blob, (ULONG)sizeof(blob), 0);
    if (!BCRYPT_SUCCESS(s)) {
        EC_DIAG("[ec] import pub: 0x%08lx bloblen=%u\n",
                (unsigned long)s, (unsigned)sizeof(blob));
        goto out;
    }

    s = BCryptSecretAgreement(privKey, pubKey, &sec, 0);
    if (!BCRYPT_SUCCESS(s)) { EC_DIAG("[ec] agreement: 0x%08lx\n", (unsigned long)s); goto out; }

    unsigned char raw[32];
    ULONG sl = 0;
    if (ec_pick_kdf(sec, raw, &sl, &which) != 0) goto out;

    memset(out, 0, 32);
    if (which == 0) {
        for (ULONG i = 0; i < sl; i++) out[31 - i] = raw[i];
    } else {
        memcpy(out, raw, sl);
    }
    memzero(raw, sizeof raw);
    rc = 0;

out:
    EC_DIAG("[ec] agree ok=%d kdf=%d\n", rc, which);
    if (sec)     BCryptDestroySecret(sec);
    if (pubKey)  BCryptDestroyKey(pubKey);
    if (privKey) BCryptDestroyKey(privKey);
    if (alg)     BCryptCloseAlgorithmProvider(alg, 0);
    return rc;
}

#else  /* OpenSSL */

UNUSED_FN static inline int ec_gen(unsigned char *priv, int privMax, int *privLen,
                                   unsigned char X[32], unsigned char Y[32]) {
    if (privMax < 32) return -1;
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!k) return -1;
    if (!EC_KEY_generate_key(k)) { EC_KEY_free(k); return -1; }
    const EC_POINT *pub = EC_KEY_get0_public_key(k);
    const EC_GROUP *g   = EC_KEY_get0_group(k);
    unsigned char pt[65];
    if (EC_POINT_point2oct(g, pub, POINT_CONVERSION_UNCOMPRESSED, pt, 65, NULL) != 65) {
        EC_KEY_free(k); return -1;
    }
    memcpy(X, pt + 1, 32);
    memcpy(Y, pt + 33, 32);
    const BIGNUM *pv = EC_KEY_get0_private_key(k);
    if (!pv || BN_bn2binpad(pv, priv, 32) != 32) {
        EC_KEY_free(k); return -1;
    }
    *privLen = 32;
    EC_KEY_free(k);
    return 0;
}

UNUSED_FN static inline int ec_agree(const unsigned char *priv, int privLen,
                                     const unsigned char X[32], const unsigned char Y[32],
                                     unsigned char out[32]) {
    if (privLen != 32) return -1;
    int rc = -1;
    BIGNUM *d = BN_bin2bn(priv, 32, NULL);
    BIGNUM *bx = BN_bin2bn(X, 32, NULL);
    BIGNUM *by = BN_bin2bn(Y, 32, NULL);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *peer = NULL;
    if (!d || !bx || !by || !k) goto out;
    const EC_GROUP *g = EC_KEY_get0_group(k);
    peer = EC_POINT_new(g);
    if (!peer) goto out;
    if (EC_KEY_set_private_key(k, d) != 1) goto out;
    if (EC_POINT_set_affine_coordinates(g, peer, bx, by, NULL) != 1) goto out;
    if (EC_POINT_is_at_infinity(g, peer) || EC_POINT_is_on_curve(g, peer, NULL) != 1) goto out;
    if (ECDH_compute_key(out, 32, peer, k, NULL) != 32) goto out;
    rc = 0;
out:
    if (peer) EC_POINT_free(peer);
    if (k)    EC_KEY_free(k);
    if (bx)   BN_free(bx);
    if (by)   BN_free(by);
    if (d)    BN_clear_free(d);
    return rc;
}
#endif

/* generate two pairs, agree both ways: catches bad blob offsets */
UNUSED_FN static inline int ec_selftest(void) {
    unsigned char pa[256], pb[256], Xa[32], Ya[32], Xb[32], Yb[32], za[32], zb[32];
    int la = 0, lb = 0, ok = -1;
    if (ec_gen(pa, sizeof pa, &la, Xa, Ya) != 0)      EC_DIAG("[ec_selftest] gen A failed\n");
    else if (ec_gen(pb, sizeof pb, &lb, Xb, Yb) != 0) EC_DIAG("[ec_selftest] gen B failed\n");
    else if (ec_agree(pa, la, Xb, Yb, za) != 0)       EC_DIAG("[ec_selftest] agree A failed\n");
    else if (ec_agree(pb, lb, Xa, Ya, zb) != 0)       EC_DIAG("[ec_selftest] agree B failed\n");
    else if (memcmp(za, zb, 32) != 0)                 EC_DIAG("[ec_selftest] shared mismatch\n");
    else ok = 0;
    memzero(pa, sizeof pa);
    memzero(pb, sizeof pb);
    memzero(za, sizeof za);
    memzero(zb, sizeof zb);
    return ok;
}

/* ================= sockets ================= */
UNUSED_FN static inline void sock_nodelay(sock_t fd) {
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof on);
}

UNUSED_FN static inline int send_all(sock_t fd, const char *buf, int len) {
    if (len < 0) return -1;
    int off = 0;
    while (off < len) {
#ifdef _WIN32
        int n = send(fd, buf + off, len - off, 0);
        if (n <= 0) return -1;
#else
        ssize_t n = send(fd, buf + off, (size_t)(len - off), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
#endif
        off += (int)n;
    }
    return 0;
}

UNUSED_FN static inline int recv_all(sock_t fd, char *buf, int len) {
    if (len < 0) return -1;
    int off = 0;
    while (off < len) {
#ifdef _WIN32
        int n = recv(fd, buf + off, len - off, 0);
        if (n <= 0) return -1;
#else
        ssize_t n = recv(fd, buf + off, (size_t)(len - off), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
#endif
        off += (int)n;
    }
    return 0;
}

UNUSED_FN static inline sock_t tcp_connect(const char *host, int port) {
    struct addrinfo hints, *res = NULL;
    sock_t fd = INVALID_SOCK;
    if (!host || !host[0] || port <= 0) return INVALID_SOCK;
    memset(&hints, 0, sizeof hints);
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char ps[16];
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return INVALID_SOCK;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == INVALID_SOCK) continue;
#ifdef _WIN32
        if (connect(fd, ai->ai_addr, (int)ai->ai_addrlen) == 0) { sock_nodelay(fd); break; }
#else
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) { sock_nodelay(fd); break; }
#endif
        CLOSE_SOCKET(fd);
        fd = INVALID_SOCK;
    }
    freeaddrinfo(res);
    return fd;
}

/* ================= websocket framing ================= */
#define WS_MAXFRAME 16384

UNUSED_FN static inline int ws_frame_raw(sock_t fd, uint64_t *st, uint8_t op, int final,
                                         const unsigned char *pl, int len) {
    unsigned char hdr[16], tmp[WS_MAXFRAME];
    int hlen = 0;
    if (len < 0 || len > WS_MAXFRAME) return -1;
    hdr[hlen++] = (unsigned char)((final ? 0x80 : 0) | (op & 0x0F));
    uint32_t mask = prng32(st) | 1u;                    /* random per frame */
    if (len < 126) {
        hdr[hlen++] = (unsigned char)(len | 0x80);
    } else {
        hdr[hlen++] = (unsigned char)(126 | 0x80);
        hdr[hlen++] = (unsigned char)((len >> 8) & 0xFF);
        hdr[hlen++] = (unsigned char)(len & 0xFF);
    }
    for (int i = 0; i < 4; i++) hdr[hlen++] = (unsigned char)((mask >> (i*8)) & 0xFF);
    if (send_all(fd, (const char *)hdr, hlen) < 0) return -1;
    for (int i = 0; i < len; i++)
        tmp[i] = (unsigned char)(pl[i] ^ (uint8_t)((mask >> ((i & 3) * 8)) & 0xFF));
    return len > 0 ? send_all(fd, (const char *)tmp, len) : 0;
}

/* wire layout of a data message: [pad:1][encrypted payload][pad] */
UNUSED_FN static inline int ws_send_opsec(sock_t fd, uint64_t *st, const profile_t *P,
                                          const unsigned char *pl, int len, uint8_t op) {
    if (len < 0 || len >= WS_MAXFRAME) return -1;
    if (op >= 0x8) return ws_frame_raw(fd, st, op, 1, pl, len);

    int pad = 0;
    if (P->pad) {
        int rem = (1 + len) & 63;
        pad = rem ? 64 - rem : 0;
        if (!(prng32(st) & 3)) pad += (int)(prng32(st) & 31);   /* break the grid */
        if (pad > 255) pad = 255;
        if (1 + len + pad > WS_MAXFRAME) pad = WS_MAXFRAME - 1 - len;
        if (pad < 0) pad = 0;
    }
    int total = 1 + len + pad;
    unsigned char *buf = (unsigned char *)malloc((size_t)total);
    if (!buf) return -1;
    buf[0] = (unsigned char)pad;
    if (len > 0) memcpy(buf + 1, pl, (size_t)len);
    for (int i = 0; i < pad; i++) buf[1 + len + i] = (unsigned char)prng32(st);

    int rc = 0;
    if (!P->fragment || total < 384 || (prng32(st) & 1)) {
        rc = ws_frame_raw(fd, st, op, 1, buf, total);
    } else {
        int cuts = 1 + (int)(prng32(st) % 3), prev = 0;
        for (int k = 0; k <= cuts && !rc; k++) {
            int end = total;
            if (k < cuts) {
                int span = total / (cuts + 1);
                if (span < 1) span = 1;
                end = prev + 1 + (int)(prng32(st) % (uint32_t)span);
                if (end > total) end = total;
            }
            int is_final = (k == cuts || end >= total);
            rc = ws_frame_raw(fd, st, k ? 0x0 : op, is_final, buf + prev, end - prev);
            prev = end;
            if (prev >= total) break;
        }
    }
    free(buf);
    return rc;
}

UNUSED_FN static inline int ws_frame_recv(sock_t fd, uint8_t *op, int *final, unsigned char *out, int max) {
    unsigned char hdr[2], ext[8], mask[4] = {0, 0, 0, 0};
    if (recv_all(fd, (char *)hdr, 2) < 0) return -1;
    *op    = (uint8_t)(hdr[0] & 0x0F);
    *final = (hdr[0] & 0x80) != 0;
    int masked = (hdr[1] & 0x80) != 0;
    int len = hdr[1] & 0x7F;
    if (len == 126) {
        if (recv_all(fd, (char *)ext, 2) < 0) return -1;
        len = ((int)ext[0] << 8) | ext[1];
    } else if (len == 127) {
        if (recv_all(fd, (char *)ext, 8) < 0) return -1;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | ext[i];
        if (v > (uint64_t)max) return -2;
        len = (int)v;
    }
    if (masked) {
        if (recv_all(fd, (char *)mask, 4) < 0) return -1;
    }
    if (len < 0 || len > max) return -2;
    if (len > 0 && recv_all(fd, (char *)out, len) < 0) return -1;
    if (masked) {
        for (int i = 0; i < len; i++) out[i] ^= mask[i & 3];
    }
    return len;
}

typedef struct { unsigned char *buf; int len, cap; } accum_t;

UNUSED_FN static inline int accum_init(accum_t *A, int cap) {
    A->cap = cap;
    A->len = 0;
    A->buf = (unsigned char *)malloc((size_t)cap);
    return A->buf ? 0 : -1;
}
UNUSED_FN static inline void accum_free(accum_t *A) {
    free(A->buf);
    A->buf = NULL;
    A->len = A->cap = 0;
}

/* reassemble a logical message; >0 payload len, 0 on control frame, <0 on error */
UNUSED_FN static inline int ws_recv_opsec(sock_t fd, uint64_t *st, accum_t *A, uint8_t *dataop) {
    A->len = 0;
    if (dataop) *dataop = 0;
    for (;;) {
        uint8_t op;
        int fin;
        int n = ws_frame_recv(fd, &op, &fin, A->buf + A->len, A->cap - A->len);
        if (n < 0) return n;
        if (op == 0x8) return -1;
        if (op == 0x9) {
            if (ws_frame_raw(fd, st, 0xA, 1, A->buf + A->len, n) < 0) return -1;
            if (A->len == 0) return 0;
            continue;
        }
        if (op == 0xA) {
            if (A->len == 0) return 0;
            continue;
        }
        if (dataop && (op == 0x1 || op == 0x2)) *dataop = op;
        A->len += n;
        if (fin) return A->len;
    }
}

UNUSED_FN static inline int ws_recv_data(sock_t fd, uint64_t *st, accum_t *A, uint8_t *dataop) {
    for (;;) {
        int r = ws_recv_opsec(fd, st, A, dataop);
        if (r != 0) return r;
    }
}

/* ================= crypt ================= */
#define MSG_HDR 3                        /* [tag][id lo][id hi] */

typedef struct {
    int      active;
    aes_t    tx_key;
    aes_t    rx_key;
    uint64_t tx, rx;                     /* block counters   */
} crypt_t;

UNUSED_FN static inline void crypt_init(crypt_t *c, const unsigned char *shared, int is_server) {
    unsigned char mix[64], k[64];
    memset(c, 0, sizeof *c);
    memcpy(mix, shared, 32);
    memcpy(mix + 32, "kenari-v1", 10);
    sha256(mix, 42, k);
    mix[32] ^= 0x01;
    sha256(mix, 42, k + 32);
    if (is_server) {
        aes256_expand(&c->tx_key, k + 32);
        aes256_expand(&c->rx_key, k);
    } else {
        aes256_expand(&c->tx_key, k);
        aes256_expand(&c->rx_key, k + 32);
    }
    c->active = 1;
    memzero(mix, sizeof mix);
    memzero(k, sizeof k);
}

UNUSED_FN static inline void crypt_keystream(const aes_t *k, uint64_t *ctr,
                                            const unsigned char *in, unsigned char *out, int len) {
    unsigned char blk[16], ks[16];
    int off = 0;
    while (off < len) {
        uint64_t v = (*ctr)++;
        for (int i = 0; i < 8; i++) blk[i] = (unsigned char)(v >> ((7 - i) * 8));
        for (int i = 8; i < 16; i++) blk[i] = 0;
        aes256_block(k, blk, ks);
        int n = len - off;
        if (n > 16) n = 16;
        for (int i = 0; i < n; i++) out[off + i] = (unsigned char)(in[off + i] ^ ks[i]);
        off += n;
    }
}

/* ================= message codec ================= */
#define KIND_FWD   1
#define KIND_SOCKS 2

#define M_OPEN   1     /* c->s [u16 port][u8 kind][u8 hlen][host][u16 tport] */
#define M_ACK    2     /* s->c [u8 ok][u16 port][u8 kind]                    */
#define M_NEW    3     /* s->c [u8 kind]  visitor on a server listener        */
#define M_CHAN   4     /* c->s [u8 kind]  client opened a channel            */
#define M_DATA   5     /* both   payload                                     */
#define M_DIAL   6     /* c->s [u8 hlen][host][u16 port]                     */
#define M_DIALOK 7     /* s->c [u8 ok][u16 port]                             */
#define M_EOF    8     /* sender finished its stream                         */
#define M_CLOSE  9
#define M_AUTH   10    /* c->s token, pre-key phase                          */
#define M_ERR    11

UNUSED_FN static inline int send_msg(sock_t fd, uint64_t *st, const profile_t *P, crypt_t *c,
                                     uint8_t tag, uint16_t id, const unsigned char *data, int len) {
    if (len < 0 || len > WS_MAXFRAME - 1 - MSG_HDR) return -1;
    unsigned char m[WS_MAXFRAME], e[WS_MAXFRAME];
    int total = MSG_HDR + len;
    m[0] = tag;
    m[1] = (unsigned char)(id & 0xFF);
    m[2] = (unsigned char)(id >> 8);
    if (len > 0 && data) memcpy(m + MSG_HDR, data, (size_t)len);
    if (c && c->active) {
        crypt_keystream(&c->tx_key, &c->tx, m, e, total);
        return ws_send_opsec(fd, st, P, e, total, 0x1);
    }
    return ws_send_opsec(fd, st, P, m, total, 0x1);
}

/* returns payload length (>=0), -1 close/short, -2 control frame handled */
UNUSED_FN static inline int recv_msg(sock_t fd, uint64_t *st, accum_t *A, crypt_t *c,
                                     uint8_t *tag, uint16_t *id, unsigned char *out, int max) {
    uint8_t op;
    int n = ws_recv_opsec(fd, st, A, &op);
    if (n == 0) return -2;
    if (n < 1) return -1;
    int plen = n - 1 - (int)A->buf[0];
    if (plen < MSG_HDR || plen > WS_MAXFRAME) return -1;
    unsigned char dec[WS_MAXFRAME];
    if (c && c->active) crypt_keystream(&c->rx_key, &c->rx, A->buf + 1, dec, plen);
    else                memcpy(dec, A->buf + 1, (size_t)plen);
    *tag = dec[0];
    *id  = (uint16_t)(dec[1] | ((uint16_t)dec[2] << 8));
    int d = plen - MSG_HDR;
    if (d > max) return -1;
    if (d > 0 && out) memcpy(out, dec + MSG_HDR, (size_t)d);
    return d;
}

UNUSED_FN static inline int recv_msg_wait(sock_t fd, uint64_t *st, accum_t *A, crypt_t *c,
                                          uint8_t *tag, uint16_t *id, unsigned char *out, int max) {
    for (;;) {
        int r = recv_msg(fd, st, A, c, tag, id, out, max);
        if (r != -2) return r;
    }
}

/* ================= SOCKS5 request parser ================= */
typedef struct {
    unsigned char buf[2048];
    int n, at, nmethods, method;
    int state, body_at, body_len;
    char host[260];
    int  port;
    unsigned char mrep[2];
    unsigned char rep[10];
} socks_t;

#define SOCKS_GREET 0
#define SOCKS_UAUTH 1
#define SOCKS_REQ   2
#define SOCKS_DONE  3
#define SOCKS_BAD   4

#define SF_METHOD 0x01
#define SF_DIAL   0x02
#define SF_BAD    0x04
#define SF_UAUTH  0x08

UNUSED_FN static inline void socks_init(socks_t *s) {
    memset(s, 0, sizeof *s);
    s->state = SOCKS_GREET;
    s->rep[0] = 5; s->rep[1] = 0; s->rep[2] = 0; s->rep[3] = 1;
}

UNUSED_FN static inline int socks_feed(socks_t *s, const unsigned char *d, int n) {
    if (s->state >= SOCKS_DONE) return 0;
    if (n <= 0) return 0;
    if (s->n + n > (int)sizeof s->buf) { s->state = SOCKS_BAD; return SF_BAD; }
    memcpy(s->buf + s->n, d, (size_t)n);
    s->n += n;

    int act = 0;
    for (int progress = 1; progress; ) {
        progress = 0;
        if (s->state == SOCKS_GREET) {
            if (s->n < 2) break;
            if (s->buf[0] != 5) { s->state = SOCKS_BAD; return SF_BAD; }
            s->nmethods = s->buf[1];
            if (s->n < 2 + s->nmethods) break;
            s->at = 2; s->method = -1;
            for (int i = 0; i < s->nmethods; i++) {
                uint8_t m = s->buf[s->at + i];
                if (m == 0x00) { s->method = 0; break; }
                if (m == 0x02 && s->method < 0) s->method = 2;
            }
            if (s->method < 0) { s->state = SOCKS_BAD; return SF_BAD; }
            s->mrep[0] = 5;
            s->mrep[1] = (unsigned char)s->method;
            act |= SF_METHOD;
            s->at += s->nmethods;
            s->state = (s->method == 0x02) ? SOCKS_UAUTH : SOCKS_REQ;
            progress = 1;
        }
        if (s->state == SOCKS_UAUTH) {
            int off = s->at;
            if (s->n < off + 2) break;
            if (s->buf[off] != 1) { s->state = SOCKS_BAD; return SF_BAD; }
            int ul = s->buf[off + 1];
            if (s->n < off + 3 + ul) break;
            int pl = s->buf[off + 2 + ul];
            if (s->n < off + 3 + ul + pl) break;
            s->at = off + 3 + ul + pl;
            act |= SF_UAUTH;
            s->state = SOCKS_REQ;
            progress = 1;
        }
        if (s->state == SOCKS_REQ) {
            int off = s->at;
            if (s->n < off + 4) break;
            if (s->buf[off] != 5 || s->buf[off + 1] != 0x01) { s->state = SOCKS_BAD; return SF_BAD; }
            int atyp = s->buf[off + 3], extra;
            if      (atyp == 0x01) extra = 6;
            else if (atyp == 0x03) {
                if (s->n < off + 5) break;
                extra = 1 + s->buf[off + 4] + 2;
            } else if (atyp == 0x04) extra = 18;
            else { s->state = SOCKS_BAD; return SF_BAD; }
            if (s->n < off + 4 + extra) break;

            const unsigned char *q = s->buf + off + 4;
            if (atyp == 0x01) {
                snprintf(s->host, sizeof s->host, "%u.%u.%u.%u", q[0], q[1], q[2], q[3]);
            } else if (atyp == 0x03) {
                int hl = q[0];
                if (hl > (int)sizeof(s->host) - 1) hl = (int)sizeof(s->host) - 1;
                memcpy(s->host, q + 1, (size_t)hl);
                s->host[hl] = '\0';
            } else {
                int o = 0;
                for (int i = 0; i < 8; i++) {
                    if (i && o < (int)sizeof(s->host) - 1) s->host[o++] = ':';
                    unsigned v = ((unsigned)q[i*2] << 8) | q[i*2+1];
                    int w = snprintf(s->host + o, sizeof(s->host) - (size_t)o, "%x", v);
                    if (w > 0) o += w;
                }
                s->host[o] = '\0';
            }
            s->port = ((int)q[extra - 2] << 8) | q[extra - 1];
            s->rep[0] = 5; s->rep[1] = 0; s->rep[2] = 0; s->rep[3] = 1;
            s->rep[8] = (unsigned char)(s->port >> 8);
            s->rep[9] = (unsigned char)(s->port & 0xFF);
            s->body_at  = off + 4 + extra;
            s->body_len = s->n - s->body_at;
            s->state = SOCKS_DONE;
            act |= SF_DIAL;
        }
    }
    return act;
}

UNUSED_FN static inline void socks_bind_report(socks_t *s, sock_t up) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    s->rep[0] = 5;
    s->rep[1] = (up != INVALID_SOCK) ? 0 : 5;
    s->rep[2] = 0;
    s->rep[3] = 1;
    s->rep[4] = s->rep[5] = s->rep[6] = s->rep[7] = 0;
    if (up != INVALID_SOCK &&
        getsockname(up, (struct sockaddr *)&ss, &sl) == 0 &&
        ss.ss_family == AF_INET) {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)&ss;
        memcpy(s->rep + 4, &sa->sin_addr, 4);
        memcpy(s->rep + 8, &sa->sin_port, 2);
    }
}

#endif /* OPSEC_H */
