#ifndef __LALU_DILITHIUM_H__
#define __LALU_DILITHIUM_H__

#include <stdint.h>
#include <stddef.h>

#include "lalu_sha3_sponge.h"

typedef enum {
	LALU_DILITHIUM_MODE2 = 2,
	LALU_DILITHIUM_MODE3 = 3,
	LALU_DILITHIUM_MODE5 = 5,
}LALU_DILITHIUM_MODE;

// Replacement Control

void lalu_dilithium_enable_driver_replacement(void);
void lalu_dilithium_disable_driver_replacement(void);

// Drivers

// From pqcrystal/dilithium
#define CRHBYTES 64
#define RNDBYTES 32

int lalu_dilithium_sigver_internal(int mode, uint8_t *sig, size_t *siglen, 
				const uint8_t external_mu[CRHBYTES], const uint8_t *pk);

/*
 * Pure ML-DSA verify with FIPS 204 context; mode = 2/3/5 (ML-DSA-44/65/87).
 * All return 0 on success / valid signature, -1 otherwise.
 *
 * Streaming: start() loads pk, set_sig() loads sig into the PQC engine, so the
 * caller's buffers need not stay valid afterwards (and pk/sig never have to be
 * passed together); update() may then be called any number of times with
 * consecutive message chunks; finish() returns the verdict.
 * Only one verify can be open at a time. Any error resets the context;
 * abort() is safe to call at any point.
 */
typedef struct {
	lalu_shake_context shake;
	int mode;
	uint32_t state;
} lalu_mldsa_verify_ctx;

int lalu_mldsa_verify_start(lalu_mldsa_verify_ctx *vctx, int mode,
			    const uint8_t *pk, const uint8_t *ctx, uint8_t ctx_len);
int lalu_mldsa_verify_set_sig(lalu_mldsa_verify_ctx *vctx,
			      const uint8_t *sig, size_t siglen);
int lalu_mldsa_verify_update(lalu_mldsa_verify_ctx *vctx,
			     const uint8_t *msg, size_t msg_len);
int lalu_mldsa_verify_finish(lalu_mldsa_verify_ctx *vctx);
void lalu_mldsa_verify_abort(lalu_mldsa_verify_ctx *vctx);

/* One-shot = start + update + finish. */
int lalu_mldsa_verify(int mode, uint8_t *sig, size_t siglen,
		      const uint8_t *msg, size_t msg_len,
		      const uint8_t *ctx, uint8_t ctx_len, const uint8_t *pk);
size_t lalu_mldsa_pk_size(int mode);
size_t lalu_mldsa_sig_size(int mode);

/* main-branch API: mode 5, empty context, msg = hash. */
int ml_dsa_verify(uint8_t *hash, uint32_t hlen, uint8_t *sig, size_t slen, uint8_t *pk, size_t pksz);

#endif /* __LALU_DILITHIUM_H__ */
