/*
 * lalu_sha3_sponge.h - byte-oriented Keccak sponge on top of the LALU SHA3
 * engine (lalu_sha3.c), for the TF-M secure image.
 *
 * Engine usage mirrors the ECFW main-branch HW keccak.c (CS27_Bison_v04W,
 * lib/rtkcrypto/mbedtls_3_6_2/library/keccak.c, Jim Lai 35bea81):
 *   - full rate-sized blocks are fed with lalu_sha3_update(block, rate);
 *   - the trailing partial block (if any) is fed with lalu_sha3_update() and
 *     then lalu_sha3_final() pads + permutes;
 *   - lalu_sha3_hash_out() reads the 200-byte state, lalu_sha3_squeeze()
 *     permutes again for further SHAKE output.
 * Data is always staged through a caller-owned, word-aligned 200-byte buffer
 * so the engine only ever reads secure-RAM addresses.
 *
 * The engine holds one hash state, so it has a single owner at a time.
 * A forced acquire (used by ML-DSA) asks the current owner to move itself to
 * software via its preempt callback.
 */
#ifndef LALU_SHA3_SPONGE_H
#define LALU_SHA3_SPONGE_H

#include <stdint.h>
#include <stddef.h>

#define LALU_SHA3_STATE_BYTES   200u

/* SHA3_SPEC_TYPE: rate select (bits 8..10) | SHAKE padding (bit 0). */
#define LALU_SHA3_SPEC_R1344    0x000u  /* rate 168: SHAKE128 */
#define LALU_SHA3_SPEC_R1152    0x100u  /* rate 144: SHA3-224 */
#define LALU_SHA3_SPEC_R1088    0x200u  /* rate 136: SHA3-256, SHAKE256 */
#define LALU_SHA3_SPEC_R832     0x300u  /* rate 104: SHA3-384 */
#define LALU_SHA3_SPEC_R576     0x400u  /* rate  72: SHA3-512 */
#define LALU_SHA3_SPEC_SHAKE    0x001u

typedef void (*lalu_sha3_preempt_fn)(void *owner);

/* Take the engine for @owner and program @spec. Returns 0 on success, -1 if
 * another owner holds it (and !force, or its preempt did not release it). */
int  lalu_sha3_hw_acquire(const void *owner, uint32_t spec,
                          lalu_sha3_preempt_fn preempt, int force);
int  lalu_sha3_hw_is_owner(const void *owner);
void lalu_sha3_hw_release(const void *owner);

/* Absorb @len bytes, staging through @q (200 B, 4-byte aligned). @qlen holds
 * the number of pending bytes in @q (< rate) across calls. */
void lalu_sha3_hw_absorb(uint8_t *q, uint32_t *qlen, uint32_t rate,
                         const uint8_t *in, size_t len);
/* Feed the @qlen pending bytes, pad + permute, and read the state into @q. */
void lalu_sha3_hw_final(uint8_t *q, uint32_t qlen);
/* Permute once more and read the state into @q (SHAKE squeeze). */
void lalu_sha3_hw_squeeze_block(uint8_t *q);
/* Read the current 200-byte engine state into @dst (4-byte aligned). */
void lalu_sha3_hw_read_state(void *dst);

/* SHAKE on the engine (no software fallback). */
typedef struct {
    uint32_t q[LALU_SHA3_STATE_BYTES / 4];
    uint32_t rate;
    uint32_t qlen;      /* absorb: pending bytes; squeeze: bytes consumed */
    uint32_t squeezing;
} lalu_shake_context;

int  lalu_shake256_starts(lalu_shake_context *ctx);
int  lalu_shake_update(lalu_shake_context *ctx, const uint8_t *in, size_t len);
int  lalu_shake_output(lalu_shake_context *ctx, uint8_t *out, size_t len);
void lalu_shake_free(lalu_shake_context *ctx);

#endif /* LALU_SHA3_SPONGE_H */
