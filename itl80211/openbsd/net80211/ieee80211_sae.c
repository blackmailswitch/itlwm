#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/ethernet.h>

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>
#include <net80211/ieee80211_sae.h>
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <crypto/hmac.h>

#define SAE_LOG(fmt, ...) kprintf("itlwm: SAE " fmt "\n", ##__VA_ARGS__)
#define SAE_FAIL(code) do { SAE_LOG("fail at line %d (%d)", __LINE__, (int)(code)); return (code); } while (0)

typedef struct { uint32_t v[8]; } u256_t;
typedef struct { u256_t x, y; int inf; } p256_pt_t;

static const u256_t P256_P = {{
    0xffffffff, 0xffffffff, 0xffffffff, 0x00000000,
    0x00000000, 0x00000000, 0x00000001, 0xffffffff
}};

static const u256_t P256_R = {{
    0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad,
    0xffffffff, 0xffffffff, 0x00000000, 0xffffffff
}};

static const u256_t P256_B = {{
    0x27d2604b, 0x3bce3c3e, 0xcc53b0f6, 0x651d06b0,
    0x769886bc, 0xb3ebbd55, 0xaa3a93e7, 0x5ac635d8
}};

static void u256_from_be(u256_t *out, const uint8_t in[32])
{
    for (int i = 0; i < 8; i++) {
        int o = (7 - i) * 4;
        out->v[i] = ((uint32_t)in[o] << 24) | ((uint32_t)in[o+1] << 16) |
                    ((uint32_t)in[o+2] << 8) | (uint32_t)in[o+3];
    }
}

static void u256_to_be(uint8_t out[32], const u256_t *in)
{
    for (int i = 0; i < 8; i++) {
        int o = (7 - i) * 4;
        out[o]   = (in->v[i] >> 24) & 0xff;
        out[o+1] = (in->v[i] >> 16) & 0xff;
        out[o+2] = (in->v[i] >> 8)  & 0xff;
        out[o+3] =  in->v[i]        & 0xff;
    }
}

static int u256_is_zero(const u256_t *a)
{
    uint32_t x = 0;
    for (int i = 0; i < 8; i++) x |= a->v[i];
    return x == 0;
}

static int u256_cmp(const u256_t *a, const u256_t *b)
{
    for (int i = 7; i >= 0; i--) {
        if (a->v[i] < b->v[i]) return -1;
        if (a->v[i] > b->v[i]) return  1;
    }
    return 0;
}

static uint32_t u256_add_raw(u256_t *r, const u256_t *a, const u256_t *b)
{
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        carry += (uint64_t)a->v[i] + b->v[i];
        r->v[i] = (uint32_t)carry;
        carry >>= 32;
    }
    return (uint32_t)carry;
}

static uint32_t u256_sub_raw(u256_t *r, const u256_t *a, const u256_t *b)
{
    int64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        borrow += (int64_t)a->v[i] - b->v[i];
        r->v[i] = (uint32_t)borrow;
        borrow >>= 32;
    }
    return (uint32_t)(borrow & 1);
}

static void mod_add(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *m)
{
    uint32_t c = u256_add_raw(r, a, b);
    if (c || u256_cmp(r, m) >= 0)
        u256_sub_raw(r, r, m);
}

static void mod_sub(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *m)
{
    if (u256_sub_raw(r, a, b))
        u256_add_raw(r, r, m);
}

/*
 * Modular multiplication for the P-256 field prime only (every caller passes
 * P256_P).  Montgomery CIOS with 32-bit limbs; two passes (x*y*R^-1, then
 * *R^2*R^-1) give a plain modular product without keeping values in
 * Montgomery form.
 */
static void mont_mul_p(u256_t *r, const u256_t *a, const u256_t *b)
{
    /* -P^-1 mod 2^32: P = 2^256 - 2^224 + 2^192 + 2^96 - 1, P[0] = 0xffffffff */
    const uint32_t n0 = 1;
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) {
            c += (uint64_t)t[j] + (uint64_t)a->v[j] * b->v[i];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[8];
        t[8] = (uint32_t)c;
        t[9] = (uint32_t)(c >> 32);
        uint32_t m = t[0] * n0;
        c = ((uint64_t)t[0] + (uint64_t)m * P256_P.v[0]) >> 32;
        for (int j = 1; j < 8; j++) {
            c += (uint64_t)t[j] + (uint64_t)m * P256_P.v[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[8];
        t[7] = (uint32_t)c;
        t[8] = t[9] + (uint32_t)(c >> 32);
    }
    u256_t res;
    for (int i = 0; i < 8; i++)
        res.v[i] = t[i];
    if (t[8] || u256_cmp(&res, &P256_P) >= 0)
        u256_sub_raw(&res, &res, &P256_P);
    *r = res;
}

/* 2^512 mod P */
static const u256_t P256_RR = {{
    0x00000003, 0x00000000, 0xffffffff, 0xfffffffb,
    0xfffffffe, 0xffffffff, 0xfffffffd, 0x00000004
}};

static void mod_mul(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *m)
{
    u256_t t;
    (void)m;        /* always P256_P */
    mont_mul_p(&t, a, b);
    mont_mul_p(r, &t, &P256_RR);
}

static void mod_sqr(u256_t *r, const u256_t *a, const u256_t *m)
{
    mod_mul(r, a, a, m);
}

static void mod_pow(u256_t *r, const u256_t *a, const u256_t *exp, const u256_t *m)
{
    u256_t res = {{1,0,0,0,0,0,0,0}};
    u256_t base = *a;
    for (int i = 0; i < 256; i++) {
        if ((exp->v[i >> 5] >> (i & 31)) & 1)
            mod_mul(&res, &res, &base, m);
        mod_sqr(&base, &base, m);
    }
    *r = res;
}

static void mod_inv(u256_t *r, const u256_t *a, const u256_t *m)
{
    u256_t two = {{2,0,0,0,0,0,0,0}};
    u256_t exp;
    u256_sub_raw(&exp, m, &two);
    mod_pow(r, a, &exp, m);
}

static int p256_sqrt(u256_t *r, const u256_t *a)
{
    static const u256_t EXP_SQRT = {{
        0x00000000, 0x00000000, 0x40000000, 0x00000000,
        0x00000000, 0x40000000, 0xc0000000, 0x3fffffff
    }};
    u256_t chk;
    mod_pow(r, a, &EXP_SQRT, &P256_P);
    mod_sqr(&chk, r, &P256_P);
    return u256_cmp(&chk, a) == 0;
}

static int p256_point_valid(const p256_pt_t *Q)
{
    if (Q->inf) return 0;
    if (u256_cmp(&Q->x, &P256_P) >= 0 || u256_cmp(&Q->y, &P256_P) >= 0)
        return 0;
    u256_t lhs, rhs, t;
    mod_sqr(&lhs, &Q->y, &P256_P);
    mod_sqr(&rhs, &Q->x, &P256_P);
    mod_mul(&rhs, &rhs, &Q->x, &P256_P);
    mod_add(&t, &Q->x, &Q->x, &P256_P);
    mod_add(&t, &t, &Q->x, &P256_P);
    mod_sub(&rhs, &rhs, &t, &P256_P);
    mod_add(&rhs, &rhs, &P256_B, &P256_P);
    return u256_cmp(&lhs, &rhs) == 0;
}

static void p256_point_neg(p256_pt_t *R, const p256_pt_t *P)
{
    *R = *P;
    if (!P->inf && !u256_is_zero(&P->y))
        u256_sub_raw(&R->y, &P256_P, &P->y);
}

/* Jacobian coordinates (X, Y, Z); affine x = X/Z^2, y = Y/Z^3; Z == 0 is infinity. */
typedef struct { u256_t X, Y, Z; } p256_jac_t;

static void jac_double(p256_jac_t *R, const p256_jac_t *P)
{
    u256_t a, b, c, d, e, f, t;
    if (u256_is_zero(&P->Z) || u256_is_zero(&P->Y)) {
        memset(R, 0, sizeof(*R));
        return;
    }
    mod_sqr(&a, &P->Z, &P256_P);                 /* Z^2 */
    mod_sub(&b, &P->X, &a, &P256_P);             /* X - Z^2 */
    mod_add(&c, &P->X, &a, &P256_P);             /* X + Z^2 */
    mod_mul(&b, &b, &c, &P256_P);                /* X^2 - Z^4 */
    mod_add(&c, &b, &b, &P256_P);
    mod_add(&c, &c, &b, &P256_P);                /* M = 3(X^2 - Z^4) */
    mod_sqr(&d, &P->Y, &P256_P);                 /* Y^2 */
    mod_mul(&e, &P->X, &d, &P256_P);
    mod_add(&e, &e, &e, &P256_P);
    mod_add(&e, &e, &e, &P256_P);                /* S = 4XY^2 */
    mod_sqr(&f, &c, &P256_P);
    mod_add(&t, &e, &e, &P256_P);
    mod_sub(&f, &f, &t, &P256_P);                /* X' = M^2 - 2S */
    mod_mul(&a, &P->Y, &P->Z, &P256_P);
    mod_add(&a, &a, &a, &P256_P);                /* Z' = 2YZ (uses old Y,Z) */
    mod_sub(&e, &e, &f, &P256_P);
    mod_mul(&e, &c, &e, &P256_P);
    mod_sqr(&d, &d, &P256_P);
    mod_add(&d, &d, &d, &P256_P);
    mod_add(&d, &d, &d, &P256_P);
    mod_add(&d, &d, &d, &P256_P);                /* 8Y^4 */
    mod_sub(&e, &e, &d, &P256_P);                /* Y' = M(S - X') - 8Y^4 */
    R->X = f; R->Y = e; R->Z = a;
}

/* R = P + Q, Q affine (Z = 1, not infinity) */
static void jac_add_affine(p256_jac_t *R, const p256_jac_t *P, const p256_pt_t *Q)
{
    u256_t z2, u2, s2, h, r, h2, h3, v, t;
    if (u256_is_zero(&P->Z)) {
        R->X = Q->x; R->Y = Q->y;
        memset(&R->Z, 0, sizeof(R->Z)); R->Z.v[0] = 1;
        return;
    }
    mod_sqr(&z2, &P->Z, &P256_P);
    mod_mul(&u2, &Q->x, &z2, &P256_P);
    mod_mul(&s2, &Q->y, &z2, &P256_P);
    mod_mul(&s2, &s2, &P->Z, &P256_P);
    mod_sub(&h, &u2, &P->X, &P256_P);
    mod_sub(&r, &s2, &P->Y, &P256_P);
    if (u256_is_zero(&h)) {
        if (u256_is_zero(&r))
            jac_double(R, P);
        else
            memset(R, 0, sizeof(*R));
        return;
    }
    mod_sqr(&h2, &h, &P256_P);
    mod_mul(&h3, &h2, &h, &P256_P);
    mod_mul(&v, &P->X, &h2, &P256_P);
    mod_sqr(&t, &r, &P256_P);
    mod_sub(&t, &t, &h3, &P256_P);
    mod_sub(&t, &t, &v, &P256_P);
    mod_sub(&t, &t, &v, &P256_P);                /* X' */
    mod_sub(&v, &v, &t, &P256_P);
    mod_mul(&v, &r, &v, &P256_P);
    mod_mul(&h3, &h3, &P->Y, &P256_P);
    mod_sub(&v, &v, &h3, &P256_P);               /* Y' */
    mod_mul(&h, &h, &P->Z, &P256_P);             /* Z' */
    R->X = t; R->Y = v; R->Z = h;
}

static void jac_to_affine(p256_pt_t *R, const p256_jac_t *P)
{
    u256_t zi, zi2, zi3;
    if (u256_is_zero(&P->Z)) {
        memset(R, 0, sizeof(*R));
        R->inf = 1;
        return;
    }
    mod_inv(&zi, &P->Z, &P256_P);
    mod_sqr(&zi2, &zi, &P256_P);
    mod_mul(&zi3, &zi2, &zi, &P256_P);
    mod_mul(&R->x, &P->X, &zi2, &P256_P);
    mod_mul(&R->y, &P->Y, &zi3, &P256_P);
    R->inf = 0;
}

/* Affine P + Q (one-off, used only for the PeerElement sum) */
static void p256_point_add(p256_pt_t *R, const p256_pt_t *P, const p256_pt_t *Q)
{
    p256_jac_t j, o;
    p256_pt_t Pc = *P, Qc = *Q;
    if (Pc.inf) { *R = Qc; return; }
    if (Qc.inf) { *R = Pc; return; }
    j.X = Pc.x; j.Y = Pc.y;
    memset(&j.Z, 0, sizeof(j.Z)); j.Z.v[0] = 1;
    jac_add_affine(&o, &j, &Qc);
    jac_to_affine(R, &o);
}

/*
 * Left-to-right double-and-add.  Not constant time (secret-dependent branch);
 * acceptable for a client-side driver, but see the review notes.
 */
static void p256_scalar_mul(p256_pt_t *R, const u256_t *k, const p256_pt_t *P)
{
    p256_jac_t acc;
    p256_pt_t Pc = *P;
    memset(&acc, 0, sizeof(acc));
    for (int i = 255; i >= 0; i--) {
        jac_double(&acc, &acc);
        if ((k->v[i >> 5] >> (i & 31)) & 1)
            jac_add_affine(&acc, &acc, &Pc);
    }
    jac_to_affine(R, &acc);
}

static void sae_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint8_t out[32])
{
    HMAC_SHA256_CTX ctx;
    HMAC_SHA256_Init(&ctx, key, (u_int)key_len);
    HMAC_SHA256_Update(&ctx, data, (u_int)data_len);
    HMAC_SHA256_Final(out, &ctx);
}

static void sae_kdf_sha256(const uint8_t *key, size_t key_len,
                           const char *label,
                           const uint8_t *context, size_t ctx_len,
                           uint8_t *out, size_t out_bits)
{
    uint16_t iter = 1;
    uint16_t len_le = htole16((uint16_t)out_bits);
    size_t out_bytes = (out_bits + 7) / 8;
    size_t pos = 0;
    size_t label_len = strlen(label);

    while (pos < out_bytes) {
        HMAC_SHA256_CTX ctx;
        uint8_t digest[32];
        uint16_t iter_le = htole16(iter);

        HMAC_SHA256_Init(&ctx, key, (u_int)key_len);
        HMAC_SHA256_Update(&ctx, (const uint8_t *)&iter_le, 2);
        HMAC_SHA256_Update(&ctx, (const uint8_t *)label, (u_int)label_len);
        HMAC_SHA256_Update(&ctx, context, (u_int)ctx_len);
        HMAC_SHA256_Update(&ctx, (const uint8_t *)&len_le, 2);
        HMAC_SHA256_Final(digest, &ctx);

        size_t take = MIN(sizeof(digest), out_bytes - pos);
        memcpy(out + pos, digest, take);
        pos += take;
        iter++;
    }
    if (out_bits % 8)
        out[out_bytes - 1] &= (uint8_t)(0xff << (8 - (out_bits % 8)));
}

static int sae_derive_pwe(p256_pt_t *PWE,
                          const uint8_t sta_mac[6], const uint8_t ap_mac[6],
                          const uint8_t *pass, size_t pass_len)
{
    uint8_t addrs[12];
    if (memcmp(sta_mac, ap_mac, 6) > 0) {
        memcpy(addrs, sta_mac, 6);
        memcpy(addrs + 6, ap_mac, 6);
    } else {
        memcpy(addrs, ap_mac, 6);
        memcpy(addrs + 6, sta_mac, 6);
    }

    uint8_t p_be[32];
    u256_to_be(p_be, &P256_P);

    uint8_t pwd_seed[32], pwd_value[32];
    u256_t x, y, rhs, t;
    uint8_t found = 0;

    for (uint8_t counter = 1; counter <= 40; counter++) {
        HMAC_SHA256_CTX ctx;
        HMAC_SHA256_Init(&ctx, addrs, sizeof(addrs));
        HMAC_SHA256_Update(&ctx, pass, (u_int)pass_len);
        HMAC_SHA256_Update(&ctx, &counter, 1);
        HMAC_SHA256_Final(pwd_seed, &ctx);

        sae_kdf_sha256(pwd_seed, 32, "SAE Hunting and Pecking",
                       p_be, 32, pwd_value, 256);

        u256_from_be(&x, pwd_value);
        if (u256_cmp(&x, &P256_P) >= 0)
            continue;

        mod_sqr(&rhs, &x, &P256_P);
        mod_mul(&rhs, &rhs, &x, &P256_P);
        mod_add(&t, &x, &x, &P256_P);
        mod_add(&t, &t, &x, &P256_P);
        mod_sub(&rhs, &rhs, &t, &P256_P);
        mod_add(&rhs, &rhs, &P256_B, &P256_P);

        if (p256_sqrt(&y, &rhs) && !found) {
            if ((y.v[0] & 1) != (pwd_seed[31] & 1))
                u256_sub_raw(&y, &P256_P, &y);
            PWE->x = x;
            PWE->y = y;
            PWE->inf = 0;
            found = 1;
            break;
        }
    }
    explicit_bzero(pwd_seed, sizeof(pwd_seed));
    explicit_bzero(pwd_value, sizeof(pwd_value));
    return found ? 0 : -1;
}

static void sae_random_scalar(u256_t *s, uint8_t out_be[32])
{
    u256_t one = {{1,0,0,0,0,0,0,0}};
    do {
        arc4random_buf(out_be, 32);
        u256_from_be(s, out_be);
    } while (u256_cmp(s, &one) <= 0 || u256_cmp(s, &P256_R) >= 0);
}

static int sae_send_commit(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    struct ieee80211_sae_ctx *sae = &ic->ic_sae;
    size_t body_len = 2 + 2 + 2 + 2 + sae->token_len + 32 + 64;
    mbuf_t m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, (u_int)body_len);
    if (m == NULL) SAE_FAIL(ENOMEM);

    uint8_t *p = mtod(m, uint8_t *);
    LE_WRITE_2(p, IEEE80211_AUTH_ALG_SAE); p += 2;
    LE_WRITE_2(p, 1); p += 2;
    LE_WRITE_2(p, 0); p += 2;
    LE_WRITE_2(p, IEEE80211_SAE_GRP_19); p += 2;
    if (sae->token_len > 0) {
        memcpy(p, sae->token, sae->token_len);
        p += sae->token_len;
    }
    memcpy(p, sae->own_scalar, 32);  p += 32;
    memcpy(p, sae->own_element, 64); p += 64;

    mbuf_pkthdr_setlen(m, body_len);
    mbuf_setlen(m, body_len);

    ieee80211_ref_node(ni);
    int ret = ieee80211_mgmt_output(&ic->ic_if, ni, m, IEEE80211_FC0_SUBTYPE_AUTH);
    if (ret == 0)
        ic->ic_mgt_timer = IEEE80211_TRANS_WAIT;
    else
        ieee80211_release_node(ic, ni);
    SAE_LOG("tx auth ret=%d", ret);
    return ret;
}

static int sae_send_confirm(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    struct ieee80211_sae_ctx *sae = &ic->ic_sae;
    sae->send_confirm++;

    HMAC_SHA256_CTX hctx;
    uint8_t confirm[32];
    uint16_t sc_le = htole16(sae->send_confirm);

    HMAC_SHA256_Init(&hctx, sae->kck, 32);
    HMAC_SHA256_Update(&hctx, (uint8_t *)&sc_le, 2);
    HMAC_SHA256_Update(&hctx, sae->own_scalar, 32);
    HMAC_SHA256_Update(&hctx, sae->own_element, 64);
    HMAC_SHA256_Update(&hctx, sae->peer_scalar, 32);
    HMAC_SHA256_Update(&hctx, sae->peer_element, 64);
    HMAC_SHA256_Final(confirm, &hctx);

    size_t body_len = 2 + 2 + 2 + 2 + 32;
    mbuf_t m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, (u_int)body_len);
    if (m == NULL) SAE_FAIL(ENOMEM);

    uint8_t *p = mtod(m, uint8_t *);
    LE_WRITE_2(p, IEEE80211_AUTH_ALG_SAE); p += 2;
    LE_WRITE_2(p, 2); p += 2;
    LE_WRITE_2(p, 0); p += 2;
    LE_WRITE_2(p, sae->send_confirm); p += 2;
    memcpy(p, confirm, 32); p += 32;

    mbuf_pkthdr_setlen(m, body_len);
    mbuf_setlen(m, body_len);

    ieee80211_ref_node(ni);
    int ret = ieee80211_mgmt_output(&ic->ic_if, ni, m, IEEE80211_FC0_SUBTYPE_AUTH);
    if (ret == 0)
        ic->ic_mgt_timer = IEEE80211_TRANS_WAIT;
    else
        ieee80211_release_node(ic, ni);
    SAE_LOG("tx auth ret=%d", ret);
    return ret;
}

void ieee80211_sae_reset(struct ieee80211_sae_ctx *ctx)
{
    explicit_bzero(ctx, sizeof(*ctx));
}

int ieee80211_sae_start(struct ieee80211com *ic, struct ieee80211_node *ni)
{
    SAE_LOG("start passlen=%d bssid=%02x:%02x:%02x:%02x:%02x:%02x", (int)ic->ic_sae_passlen,
        ni->ni_bssid[0], ni->ni_bssid[1], ni->ni_bssid[2], ni->ni_bssid[3], ni->ni_bssid[4], ni->ni_bssid[5]);
    struct ieee80211_sae_ctx *sae = &ic->ic_sae;
    ieee80211_sae_reset(sae);
    sae->group = IEEE80211_SAE_GRP_19;

    if (ic->ic_sae_passlen == 0 || ic->ic_sae_passlen > 63)
        SAE_FAIL(EINVAL);

    p256_pt_t PWE, Elem;
    if (sae_derive_pwe(&PWE, ic->ic_myaddr, ni->ni_bssid,
                       ic->ic_sae_pass, ic->ic_sae_passlen) != 0)
        SAE_FAIL(EINVAL);

    u256_t rand_s, mask_s, commit_s;
    sae_random_scalar(&rand_s, sae->own_rand);
    sae_random_scalar(&mask_s, sae->own_scalar);

    mod_add(&commit_s, &rand_s, &mask_s, &P256_R);
    u256_to_be(sae->own_scalar, &commit_s);

    p256_scalar_mul(&Elem, &mask_s, &PWE);
    p256_point_neg(&Elem, &Elem);
    u256_to_be(sae->own_element,      &Elem.x);
    u256_to_be(sae->own_element + 32, &Elem.y);

    sae->state = IEEE80211_SAE_COMMITTED;
    return sae_send_commit(ic, ni);
}

int ieee80211_sae_recv_auth(struct ieee80211com *ic, struct ieee80211_node *ni,
                            uint16_t seq, uint16_t status,
                            const uint8_t *payload, size_t len)
{
    struct ieee80211_sae_ctx *sae = &ic->ic_sae;

    SAE_LOG("rx auth seq=%d status=%d len=%d state=%d", (int)seq, (int)status, (int)len, (int)sae->state);
    if (seq == 1) {
        if (status == IEEE80211_STATUS_ANTI_CLOGGING_TOKEN_REQ) {
            if (len < 2) SAE_FAIL(EINVAL);
            uint16_t grp = LE_READ_2(payload);
            if (grp != IEEE80211_SAE_GRP_19) SAE_FAIL(EINVAL);
            size_t tlen = len - 2;
            if (tlen > IEEE80211_SAE_MAX_TOKEN_LEN) SAE_FAIL(EINVAL);
            memcpy(sae->token, payload + 2, tlen);
            sae->token_len = tlen;
            return sae_send_commit(ic, ni);
        }
        if (status != 0 || sae->state != IEEE80211_SAE_COMMITTED || len < 98)
            SAE_FAIL(EAUTH);

        uint16_t grp = LE_READ_2(payload);
        if (grp != IEEE80211_SAE_GRP_19) SAE_FAIL(EINVAL);

        memcpy(sae->peer_scalar,  payload + 2,  32);
        memcpy(sae->peer_element, payload + 34, 64);

        if (memcmp(sae->own_scalar, sae->peer_scalar, 32) == 0 &&
            memcmp(sae->own_element, sae->peer_element, 64) == 0)
            SAE_FAIL(EAUTH);

        u256_t peer_s, own_rand, one = {{1,0,0,0,0,0,0,0}};
        u256_from_be(&peer_s, sae->peer_scalar);
        if (u256_cmp(&peer_s, &one) <= 0 || u256_cmp(&peer_s, &P256_R) >= 0)
            SAE_FAIL(EAUTH);

        p256_pt_t PeerElem, PWE, K, T1, T2;
        u256_from_be(&PeerElem.x, sae->peer_element);
        u256_from_be(&PeerElem.y, sae->peer_element + 32);
        PeerElem.inf = 0;
        if (!p256_point_valid(&PeerElem))
            SAE_FAIL(EAUTH);

        if (sae_derive_pwe(&PWE, ic->ic_myaddr, ni->ni_bssid,
                           ic->ic_sae_pass, ic->ic_sae_passlen) != 0)
            SAE_FAIL(EAUTH);

        p256_scalar_mul(&T1, &peer_s, &PWE);
        p256_point_add(&T2, &T1, &PeerElem);
        u256_from_be(&own_rand, sae->own_rand);
        p256_scalar_mul(&K, &own_rand, &T2);
        if (K.inf)
            SAE_FAIL(EAUTH);

        uint8_t ss[32], keyseed[32], salt[32] = {0};
        u256_to_be(ss, &K.x);
        sae_hmac_sha256(salt, 32, ss, 32, keyseed);

        u256_t own_s, ctx_s;
        u256_from_be(&own_s, sae->own_scalar);
        mod_add(&ctx_s, &own_s, &peer_s, &P256_R);
        uint8_t ctx_be[32];
        u256_to_be(ctx_be, &ctx_s);

        uint8_t kck_pmk[64];
        sae_kdf_sha256(keyseed, 32, "SAE KCK and PMK", ctx_be, 32, kck_pmk, 512);
        memcpy(sae->kck, kck_pmk, 32);
        memcpy(sae->pmk, kck_pmk + 32, 32);

        /* IEEE 802.11-2020 12.4.5.4: PMKID = first 128 bits of (scalar + peer-scalar) mod r */
        memcpy(sae->pmkid, ctx_be, 16);

        explicit_bzero(ss, sizeof(ss));
        explicit_bzero(keyseed, sizeof(keyseed));
        explicit_bzero(kck_pmk, sizeof(kck_pmk));

        sae->state = IEEE80211_SAE_CONFIRMED;
        return sae_send_confirm(ic, ni);
    }

    if (seq == 2) {
        if (status != 0 || sae->state != IEEE80211_SAE_CONFIRMED || len < 34)
            SAE_FAIL(EAUTH);

        uint16_t peer_sc = LE_READ_2(payload);
        const uint8_t *peer_confirm = payload + 2;

        HMAC_SHA256_CTX hctx;
        uint8_t expected[32];
        uint16_t psc_le = htole16(peer_sc);

        HMAC_SHA256_Init(&hctx, sae->kck, 32);
        HMAC_SHA256_Update(&hctx, (uint8_t *)&psc_le, 2);
        HMAC_SHA256_Update(&hctx, sae->peer_scalar, 32);
        HMAC_SHA256_Update(&hctx, sae->peer_element, 64);
        HMAC_SHA256_Update(&hctx, sae->own_scalar, 32);
        HMAC_SHA256_Update(&hctx, sae->own_element, 64);
        HMAC_SHA256_Final(expected, &hctx);

        if (timingsafe_bcmp(expected, peer_confirm, 32) != 0)
            SAE_FAIL(EAUTH);

        sae->state = IEEE80211_SAE_ACCEPTED;

        memcpy(ic->ic_psk, sae->pmk, 32);
        ic->ic_flags |= IEEE80211_F_PSK;
        {
            struct ieee80211_pmk *pmk = ieee80211_pmksa_add(ic, IEEE80211_AKM_SAE,
                ni->ni_bssid, sae->pmk, 0);
            /* the generic derivation does not apply to SAE: use the SAE PMKID */
            if (pmk != NULL)
                memcpy(pmk->pmk_pmkid, sae->pmkid, IEEE80211_PMKID_LEN);
            memcpy(ni->ni_pmkid, sae->pmkid, IEEE80211_PMKID_LEN);
            ni->ni_flags |= IEEE80211_NODE_PMKID;
        }

        ieee80211_new_state(ic, IEEE80211_S_ASSOC, IEEE80211_FC0_SUBTYPE_AUTH);
        SAE_LOG("confirm verified, PMK installed, moving to ASSOC");
        return 0;
    }

    SAE_FAIL(EINVAL);
}
