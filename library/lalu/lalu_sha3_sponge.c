/*
 * lalu_sha3_sponge.c - see lalu_sha3_sponge.h.
 */
#include "lalu_sha3_sponge.h"
#include "lalu_sha3.h"

#include <stdint.h>
#include <string.h>

static const void *s_owner;
static lalu_sha3_preempt_fn s_preempt;
static int s_warmed_up;

/*
 * ECFW HwSha3_512_Init() runs one throw-away SHA3-512 before the first real
 * hash ("hwbugfix_init"). Keep that behaviour for the first engine use here.
 */
static void lalu_sha3_warm_up(void)
{
    static uint32_t zero_block[16];

    lalu_sha3_init();
    sha3_write_word(SHA3_SPEC_TYPE, LALU_SHA3_SPEC_R576);
    lalu_sha3_update((uint32_t)zero_block, sizeof(zero_block));
    lalu_sha3_final();
}

int lalu_sha3_hw_acquire(const void *owner, uint32_t spec,
                         lalu_sha3_preempt_fn preempt, int force)
{
    if (owner == NULL) {
        return -1;
    }
    if (s_owner != NULL && s_owner != owner) {
        if (!force || s_preempt == NULL) {
            return -1;
        }
        s_preempt((void *)s_owner);     /* must end in lalu_sha3_hw_release() */
        if (s_owner != NULL) {
            return -1;
        }
    }

    lalu_sha3_take_ctrl();
    if (!s_warmed_up) {
        lalu_sha3_warm_up();
        s_warmed_up = 1;
    }
    lalu_sha3_init();
    sha3_write_word(SHA3_SPEC_TYPE, spec);

    s_owner = owner;
    s_preempt = preempt;
    return 0;
}

int lalu_sha3_hw_is_owner(const void *owner)
{
    return owner != NULL && s_owner == owner;
}

void lalu_sha3_hw_release(const void *owner)
{
    if (owner == NULL || s_owner != owner) {
        return;
    }
    lalu_sha3_init();                   /* do not leave the state behind */
    lalu_sha3_release_ctrl();
    s_owner = NULL;
    s_preempt = NULL;
}

/*
 * Staging copy for absorb. This is the hot loop of a streamed verify (every
 * message byte passes through it once, e.g. straight from the SPIC flash
 * window for BIOS validation), so do not go through the TF-M crt memcpy,
 * which is built -O0 in Debug TF-M and copies one word at a time with stack
 * spills. Word copy (4x unrolled) when both ends are 4-byte aligned, which is
 * the normal case (q is a uint32_t array, rate and chunk sizes are multiples
 * of 4); byte copy otherwise. no-tree-loop-distribute-patterns keeps GCC from
 * turning the loops back into a memcpy() call.
 */
typedef uint32_t __attribute__((__may_alias__)) lalu_u32_alias;

__attribute__((optimize("no-tree-loop-distribute-patterns")))
static void lalu_absorb_copy(uint8_t *dst, const uint8_t *src, size_t n)
{
    if (((((uintptr_t)dst) | ((uintptr_t)src)) & 3u) == 0u) {
        lalu_u32_alias *d = (lalu_u32_alias *)dst;
        const lalu_u32_alias *s = (const lalu_u32_alias *)src;
        size_t w = n >> 2;

        while (w >= 4u) {
            uint32_t a = s[0], b = s[1], c = s[2], e = s[3];

            d[0] = a;
            d[1] = b;
            d[2] = c;
            d[3] = e;
            d += 4;
            s += 4;
            w -= 4u;
        }
        while (w-- > 0u) {
            *d++ = *s++;
        }
        dst = (uint8_t *)d;
        src = (const uint8_t *)s;
        n &= 3u;
    }
    while (n-- > 0u) {
        *dst++ = *src++;
    }
}

void lalu_sha3_hw_absorb(uint8_t *q, uint32_t *qlen, uint32_t rate,
                         const uint8_t *in, size_t len)
{
    uint32_t n = *qlen;

    while (len > 0) {
        size_t take = rate - n;

        if (take > len) {
            take = len;
        }
        lalu_absorb_copy(q + n, in, take);
        n += (uint32_t)take;
        in += take;
        len -= take;

        if (n == rate) {
            lalu_sha3_update((uint32_t)q, rate);
            n = 0;
        }
    }
    *qlen = n;
}

void lalu_sha3_hw_final(uint8_t *q, uint32_t qlen)
{
    if (qlen != 0) {
        lalu_sha3_update((uint32_t)q, qlen);
    }
    lalu_sha3_final();
    lalu_sha3_hash_out((uint32_t)q);
}

void lalu_sha3_hw_squeeze_block(uint8_t *q)
{
    lalu_sha3_squeeze();
    lalu_sha3_hash_out((uint32_t)q);
}

void lalu_sha3_hw_read_state(void *dst)
{
    lalu_sha3_hash_out((uint32_t)dst);
}

/* ------------------------------ SHAKE ------------------------------------ */

int lalu_shake256_starts(lalu_shake_context *ctx)
{
    if (ctx == NULL) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->rate = 1088u / 8u;
    return lalu_sha3_hw_acquire(ctx, LALU_SHA3_SPEC_R1088 | LALU_SHA3_SPEC_SHAKE,
                                NULL, 1);
}

int lalu_shake_update(lalu_shake_context *ctx, const uint8_t *in, size_t len)
{
    if (ctx == NULL || (in == NULL && len != 0) || ctx->squeezing ||
        !lalu_sha3_hw_is_owner(ctx)) {
        return -1;
    }
    lalu_sha3_hw_absorb((uint8_t *)ctx->q, &ctx->qlen, ctx->rate, in, len);
    return 0;
}

int lalu_shake_output(lalu_shake_context *ctx, uint8_t *out, size_t len)
{
    uint8_t *q;

    if (ctx == NULL || (out == NULL && len != 0) || !lalu_sha3_hw_is_owner(ctx)) {
        return -1;
    }
    q = (uint8_t *)ctx->q;

    if (!ctx->squeezing) {
        lalu_sha3_hw_final(q, ctx->qlen);
        ctx->qlen = 0;
        ctx->squeezing = 1;
    }

    while (len > 0) {
        size_t take;

        if (ctx->qlen == ctx->rate) {
            lalu_sha3_hw_squeeze_block(q);
            ctx->qlen = 0;
        }
        take = ctx->rate - ctx->qlen;
        if (take > len) {
            take = len;
        }
        memcpy(out, q + ctx->qlen, take);
        ctx->qlen += (uint32_t)take;
        out += take;
        len -= take;
    }
    return 0;
}

void lalu_shake_free(lalu_shake_context *ctx)
{
    if (ctx == NULL) {
        return;
    }
    lalu_sha3_hw_release(ctx);
    memset(ctx, 0, sizeof(*ctx));
}
