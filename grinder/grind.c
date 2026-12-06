// SPDX-License-Identifier: MIT
// Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
/* hvault nonce grinder (own code, MIT). Reads a job file, searches nLockTime values, prints the first hit.
 * Job (text): h, then for each context k=0..h: 8 midstate words (hex), number of compressed bytes,
 * remaining prefix bytes (hex); then for each position l: L (hex, 64 chars) and 2n sorted values (hex).
 * A hit: for every position l, d_l = 2*(z_l - z_{l+1}) mod q has a value x with 0 < |d_l - x| <= L_l. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

typedef struct { uint64_t w[4]; } u256;   /* w[0] most significant */
static const u256 QN = {{0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFEULL, 0xBAAEDCE6AF48A03BULL, 0xBFD25E8CD0364141ULL}};
static const u256 QHALF = {{0x7FFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x5D576E7357A4501DULL, 0xDFE92F46681B20A0ULL}};

static int cmp(const u256 *a, const u256 *b) { for (int i = 0; i < 4; i++) { if (a->w[i] != b->w[i]) return a->w[i] < b->w[i] ? -1 : 1; } return 0; }
static uint64_t sub(u256 *r, const u256 *a, const u256 *b) { unsigned __int128 br = 0; for (int i = 3; i >= 0; i--) { unsigned __int128 t = (unsigned __int128)a->w[i] - b->w[i] - br; r->w[i] = (uint64_t)t; br = (t >> 64) ? 1 : 0; } return (uint64_t)br; }
static uint64_t add(u256 *r, const u256 *a, const u256 *b) { unsigned __int128 c = 0; for (int i = 3; i >= 0; i--) { c += (unsigned __int128)a->w[i] + b->w[i]; r->w[i] = (uint64_t)c; c >>= 64; } return (uint64_t)c; }
static void modq(u256 *a) { if (cmp(a, &QN) >= 0) sub(a, a, &QN); }
static void submod(u256 *r, const u256 *a, const u256 *b) { if (sub(r, a, b)) add(r, r, &QN); }
static void dblmod(u256 *r, const u256 *a) { uint64_t c = a->w[0] >> 63; for (int i = 0; i < 3; i++) r->w[i] = (a->w[i] << 1) | (a->w[i + 1] >> 63); r->w[3] = a->w[3] << 1; if (c || cmp(r, &QN) >= 0) sub(r, r, &QN); }
static int isz(const u256 *a) { return !(a->w[0] | a->w[1] | a->w[2] | a->w[3]); }

/* ---- SHA-256 (FIPS 180-4), own implementation ---- */
static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void compress(uint32_t st[8], const uint8_t *blk) {
    uint32_t W[64], a, b, c, d, e, f, g, h;
    for (int i = 0; i < 16; i++) W[i] = (uint32_t)blk[4*i] << 24 | (uint32_t)blk[4*i+1] << 16 | (uint32_t)blk[4*i+2] << 8 | blk[4*i+3];
    for (int i = 16; i < 64; i++) { uint32_t s0 = ROR(W[i-15],7) ^ ROR(W[i-15],18) ^ (W[i-15] >> 3), s1 = ROR(W[i-2],17) ^ ROR(W[i-2],19) ^ (W[i-2] >> 10); W[i] = W[i-16] + s0 + W[i-7] + s1; }
    a=st[0];b=st[1];c=st[2];d=st[3];e=st[4];f=st[5];g=st[6];h=st[7];
    for (int i = 0; i < 64; i++) { uint32_t S1 = ROR(e,6)^ROR(e,11)^ROR(e,25), ch = (e&f)^(~e&g), t1 = h+S1+ch+K[i]+W[i], S0 = ROR(a,2)^ROR(a,13)^ROR(a,22), mj = (a&b)^(a&c)^(b&c), t2 = S0+mj;
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
    st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;st[4]+=e;st[5]+=f;st[6]+=g;st[7]+=h;
}
static const uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

#define MAXH 16
#define MAXV 256
typedef struct { uint32_t mid[8]; uint64_t done; int nrem; uint8_t rem[64]; } ctx_t;
static int H; static ctx_t C[MAXH + 1]; static u256 LIM[MAXH]; static int NV[MAXH]; static u256 V[MAXH][MAXV];
static uint64_t START, COUNT; static int NT;
static atomic_int found; static atomic_ullong hit_lt; static atomic_ullong tried;

static void zdigest(int k, uint32_t lt, u256 *z) {
    uint8_t buf[128]; int n = C[k].nrem; memcpy(buf, C[k].rem, n);
    buf[n++] = lt; buf[n++] = lt >> 8; buf[n++] = lt >> 16; buf[n++] = lt >> 24;
    buf[n++] = 1; buf[n++] = 0; buf[n++] = 0; buf[n++] = 0;
    uint64_t bits = (C[k].done + n) * 8; int tot = (n + 9 <= 64) ? 64 : 128;
    buf[n] = 0x80; memset(buf + n + 1, 0, tot - n - 1);
    for (int i = 0; i < 8; i++) buf[tot - 1 - i] = bits >> (8 * i);
    uint32_t st[8]; memcpy(st, C[k].mid, 32); compress(st, buf); if (tot == 128) compress(st, buf + 64);
    uint8_t b2[64]; for (int i = 0; i < 8; i++) { b2[4*i] = st[i] >> 24; b2[4*i+1] = st[i] >> 16; b2[4*i+2] = st[i] >> 8; b2[4*i+3] = st[i]; }
    b2[32] = 0x80; memset(b2 + 33, 0, 31); b2[62] = 0x01; b2[63] = 0x00;   /* 256 bits */
    uint32_t s2[8]; memcpy(s2, IV, 32); compress(s2, b2);
    for (int i = 0; i < 4; i++) z->w[i] = (uint64_t)s2[2*i] << 32 | s2[2*i+1];
    modq(z);
}
static int pos_ok(int l, const u256 *z0, const u256 *z1) {
    u256 d, t; submod(&t, z0, z1); dblmod(&d, &t);
    int lo = 0, hi = NV[l];                        /* first index with V >= d */
    while (lo < hi) { int m = (lo + hi) / 2; if (cmp(&V[l][m], &d) < 0) lo = m + 1; else hi = m; }
    int cand[4] = {lo - 1, lo, 0, NV[l] - 1};
    for (int c = 0; c < 4; c++) { int i = cand[c]; if (i < 0 || i >= NV[l]) continue;
        u256 df; submod(&df, &d, &V[l][i]); if (cmp(&df, &QHALF) > 0) sub(&df, &QN, &df);
        if (!isz(&df) && cmp(&df, &LIM[l]) <= 0) return 1; }
    return 0;
}
static void *worker(void *arg) {
    uint64_t id = (uint64_t)(uintptr_t)arg, cnt = 0;
    u256 z[MAXH + 1];
    for (uint64_t x = START + id; x < START + COUNT && !atomic_load(&found); x += NT) {
        uint32_t lt = (uint32_t)x; cnt++;
        if ((cnt & 0xFFFFF) == 0) atomic_fetch_add(&tried, 0x100000);
        zdigest(0, lt, &z[0]); zdigest(1, lt, &z[1]);
        if (!pos_ok(0, &z[0], &z[1])) continue;
        int ok = 1;
        for (int l = 1; l < H && ok; l++) { zdigest(l + 1, lt, &z[l + 1]); ok = pos_ok(l, &z[l], &z[l + 1]); }
        if (ok) { atomic_store(&hit_lt, x); atomic_store(&found, 1); }
    }
    atomic_fetch_add(&tried, cnt & 0xFFFFF);
    return NULL;
}
static void rdhex(FILE *f, uint8_t *out, int n) { char s[3] = {0}; for (int i = 0; i < n; i++) { if (fscanf(f, " %2c", s) != 1) exit(2); out[i] = strtoul(s, 0, 16); } }
static void rdu256(FILE *f, u256 *v) { uint8_t b[32]; rdhex(f, b, 32); for (int i = 0; i < 4; i++) { v->w[i] = 0; for (int j = 0; j < 8; j++) v->w[i] = v->w[i] << 8 | b[8*i+j]; } }
int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: grind job start count threads\n"); return 1; }
    FILE *f = fopen(argv[1], "r"); START = strtoull(argv[2], 0, 0); COUNT = strtoull(argv[3], 0, 0); NT = atoi(argv[4]);
    if (!f || NT < 1 || NT > 256 || COUNT > (1ULL << 32) || START > (1ULL << 32) - COUNT) { fprintf(stderr, "bad arguments\n"); return 1; }
    if (fscanf(f, "%d", &H) != 1 || H < 1 || H > MAXH) return 2;
    for (int k = 0; k <= H; k++) { for (int i = 0; i < 8; i++) if (fscanf(f, "%x", &C[k].mid[i]) != 1) return 2;
        unsigned long long dn; if (fscanf(f, "%llu %d", &dn, &C[k].nrem) != 2 || C[k].nrem < 0 || C[k].nrem > 63) return 2; C[k].done = dn; rdhex(f, C[k].rem, C[k].nrem); }
    for (int l = 0; l < H; l++) { rdu256(f, &LIM[l]); if (fscanf(f, "%d", &NV[l]) != 1 || NV[l] < 1 || NV[l] > MAXV) return 2; for (int i = 0; i < NV[l]; i++) rdu256(f, &V[l][i]); }
    pthread_t th[256]; for (long i = 0; i < NT; i++) if (pthread_create(&th[i], 0, worker, (void *)(uintptr_t)i)) { fprintf(stderr, "pthread_create failed\n"); return 3; }
    for (int i = 0; i < NT; i++) pthread_join(th[i], 0);
    if (atomic_load(&found)) printf("HIT %llu %llu\n", (unsigned long long)atomic_load(&hit_lt), (unsigned long long)atomic_load(&tried));
    else printf("NONE %llu\n", (unsigned long long)atomic_load(&tried));
    return 0;
}
