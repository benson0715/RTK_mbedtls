/*
 * Copied from ECFW main branch (CS27_Bison_v04W lib/rtkcrypto/lalu/) for the
 * TF-M secure image. Change vs main: the mu/tr SHAKE256 runs on the LALU SHA3
 * engine through lalu_sha3_sponge.c instead of the bundled mbedtls
 * keccak.c/shake.c (stock mbedtls 3.6 has no SHAKE API), and the verify is
 * generalised to any mode + FIPS 204 context string (lalu_mldsa_verify).
 */
#include "lalu_dilithium.h"
#include "lalu_pqc.h"
#include "lalu_sha3_sponge.h"

#include <string.h>

#define PQC_BASE (0x400C0000UL)

static const int mode_to_public_key_size[] = {
	0, 0, 1312, 1952, 0, 2592,
};

static const int mode_to_secret_key_size[] = {
	0, 0, 2560, 4032, 0, 4896,
};

static const int mode_to_signature_size[] = {
	0, 0, 2420, 3309, 0, 4627,
};

static const int mode_to_field[] = {
	0, 0, PQC_MLDSA_43, PQC_MLDSA_65, 0, PQC_MLDSA_87,
};

#define DILITHIUM_SIGVER_INPUT_SIG		(0x3DF20)
#define DILITHIUM_SIGVER_INPUT_MU		(0x3DEE0)
#define DILITHIUM_SIGVER_INPUT_PK		(0x3F138)
#define DILITHIUM_SIGVER_OUTPUT_RESULT	(0x36000)
#define DILITHIUM_SIGVER_RESULT_VALID	1
#define DILITHIUM_SIGVER_RESULT_INVALID	0

/* Load pk / sig into PQC ERAM (split out of sigver_internal for streaming). */
static void lalu_dilithium_sigver_load_pk(int mode, const uint8_t *pk)
{
	lalu_pqc_write_argument(DILITHIUM_SIGVER_INPUT_PK, pk,  (size_t)mode_to_public_key_size[mode]) ;
}

static void lalu_dilithium_sigver_load_sig(int mode, const uint8_t *sig)
{
	lalu_pqc_write_argument(DILITHIUM_SIGVER_INPUT_SIG, sig,  (size_t)mode_to_signature_size[mode]);
}

/* Write mu and run SIGVER on what sigver_load() put in ERAM. */
static int lalu_dilithium_sigver_run(int mode, const uint8_t external_mu[CRHBYTES])
{
	uint32_t result;
    uint32_t aborted_result = 0xdeadbeef;

	lalu_pqc_write_argument(DILITHIUM_SIGVER_INPUT_MU, external_mu, 64) ;

	// There is an unlikely situation that:
	// - The previous sigVer passed, leaving the result VALID.
	// - But the engine call this time aborts (UNLIKELY!), not setting the result.
	// - The result is still VALID, while it should be INVALID.
	// To detect this rare situation, we set the result to something else before the call.
	/* pre-poison the result slot (was written to offset RESULT_INVALID = 0 by mistake) */
	lalu_pqc_write_argument(DILITHIUM_SIGVER_OUTPUT_RESULT, (uint8_t*)&aborted_result, sizeof(uint32_t));
	
	lalu_pqc_configure(PQC_MLDSA_SIGVER, mode_to_field[mode]);
	if (lalu_pqc_start() != 0){
		return -1;
	}

	lalu_pqc_read_argument(DILITHIUM_SIGVER_OUTPUT_RESULT, (uint8_t*)&result, sizeof(uint32_t));
	if (lalu_pqc_has_eram_data_clear()) {
		lalu_pqc_clear_eram();
	}

	switch (result) {
		case DILITHIUM_SIGVER_RESULT_VALID:
			return 0;
		case DILITHIUM_SIGVER_RESULT_INVALID:
        default:
			return -1;
	}
}

int lalu_dilithium_sigver_internal(int mode, uint8_t *sig, size_t *siglen,
		const uint8_t external_mu[CRHBYTES], const uint8_t *pk)
{
    (void)siglen;

	lalu_dilithium_sigver_load_pk(mode, pk);
	lalu_dilithium_sigver_load_sig(mode, sig);
	return lalu_dilithium_sigver_run(mode, external_mu);
}

size_t lalu_mldsa_pk_size(int mode)
{
	return (mode == 2 || mode == 3 || mode == 5) ? (size_t)mode_to_public_key_size[mode] : 0;
}

size_t lalu_mldsa_sig_size(int mode)
{
	return (mode == 2 || mode == 3 || mode == 5) ? (size_t)mode_to_signature_size[mode] : 0;
}

/*
 * Pure ML-DSA verify (FIPS 204 Alg. 3 + 8), streaming:
 *   start  : tr = SHAKE256(pk, 64); begin mu = SHAKE256(tr || 0x00 || ctx_len || ctx ...
 *            and load pk into PQC ERAM
 *   set_sig: load sig into PQC ERAM (separate step so a caller never has to
 *            hand over pk + sig, ~7 KB, in one buffer)
 *   update : ... || msg chunk ...          (only after set_sig)
 *   finish : mu = ...); PQC engine checks sig against mu/pk
 * main's ml_dsa_verify() is the one-shot special case mode 5, ctx_len 0,
 * msg = digest.
 *
 * Between start and finish the context owns the LALU SHA3 engine (its SHAKE
 * state) and the PQC ERAM contents. A second start fails while one is open
 * (its SHAKE acquire cannot preempt another SHAKE owner), so the ERAM cannot
 * be overwritten underneath an open verify. finish/abort always release.
 */
#define LALU_MLDSA_STATE_IDLE	0u
#define LALU_MLDSA_STATE_ACTIVE	0x4D4C4453u	/* "MLDS" */
#define LALU_MLDSA_STATE_READY	0x4D4C4452u	/* "MLDR": sig loaded */

static int lalu_mldsa_is_open(const lalu_mldsa_verify_ctx *vctx)
{
	return vctx->state == LALU_MLDSA_STATE_ACTIVE ||
	       vctx->state == LALU_MLDSA_STATE_READY;
}

static void lalu_mldsa_verify_reset(lalu_mldsa_verify_ctx *vctx)
{
	lalu_shake_free(&vctx->shake);
	memset(vctx, 0, sizeof(*vctx));
}

int lalu_mldsa_verify_start(lalu_mldsa_verify_ctx *vctx, int mode,
			    const uint8_t *pk, const uint8_t *ctx, uint8_t ctx_len)
{
	int rc;
	uint8_t tr[CRHBYTES];
	uint8_t pre[2] = {0x00, ctx_len};
	lalu_shake_context shake;
	size_t pksz = lalu_mldsa_pk_size(mode);

	if (vctx == NULL) {
		return -1;
	}
	if (lalu_mldsa_is_open(vctx)) {
		return -1;		/* finish/abort the open one first */
	}
	memset(vctx, 0, sizeof(*vctx));
	if (pksz == 0 || pk == NULL || (ctx == NULL && ctx_len != 0)) {
		return -1;
	}

	/* tr = SHAKE256(pk) */
	rc = lalu_shake256_starts(&shake);
	rc |= lalu_shake_update(&shake, pk, pksz);
	rc |= lalu_shake_output(&shake, tr, sizeof(tr));
	lalu_shake_free(&shake);
	if (rc != 0) {
		memset(tr, 0, sizeof(tr));
		return -1;
	}

	/* mu = SHAKE256(tr || 0 || ctx_len || ctx ... */
	rc = lalu_shake256_starts(&vctx->shake);
	rc |= lalu_shake_update(&vctx->shake, tr, sizeof(tr));
	rc |= lalu_shake_update(&vctx->shake, pre, sizeof(pre));
	rc |= lalu_shake_update(&vctx->shake, ctx, ctx_len);
	memset(tr, 0, sizeof(tr));
	if (rc != 0) {
		lalu_mldsa_verify_reset(vctx);
		return -1;
	}

	lalu_pqc_set_address((uint32_t)PQC_BASE);
	lalu_pqc_clear_eram();
	lalu_dilithium_sigver_load_pk(mode, pk);

	vctx->mode = mode;
	vctx->state = LALU_MLDSA_STATE_ACTIVE;
	return 0;
}

int lalu_mldsa_verify_set_sig(lalu_mldsa_verify_ctx *vctx,
			      const uint8_t *sig, size_t siglen)
{
	if (vctx == NULL || vctx->state != LALU_MLDSA_STATE_ACTIVE) {
		return -1;
	}
	if (sig == NULL || siglen != lalu_mldsa_sig_size(vctx->mode)) {
		lalu_mldsa_verify_reset(vctx);
		return -1;
	}
	lalu_dilithium_sigver_load_sig(vctx->mode, sig);
	vctx->state = LALU_MLDSA_STATE_READY;
	return 0;
}

int lalu_mldsa_verify_update(lalu_mldsa_verify_ctx *vctx,
			     const uint8_t *msg, size_t msg_len)
{
	if (vctx == NULL || vctx->state != LALU_MLDSA_STATE_READY ||
	    (msg == NULL && msg_len != 0)) {
		return -1;
	}
	if (lalu_shake_update(&vctx->shake, msg, msg_len) != 0) {
		lalu_mldsa_verify_reset(vctx);
		return -1;
	}
	return 0;
}

int lalu_mldsa_verify_finish(lalu_mldsa_verify_ctx *vctx)
{
	int rc;
	int mode;
	uint8_t mu[CRHBYTES];

	if (vctx == NULL || !lalu_mldsa_is_open(vctx)) {
		return -1;
	}
	if (vctx->state != LALU_MLDSA_STATE_READY) {
		lalu_mldsa_verify_reset(vctx);	/* no signature loaded */
		return -1;
	}
	mode = vctx->mode;

	/* ... || msg) */
	rc = lalu_shake_output(&vctx->shake, mu, sizeof(mu));
	lalu_mldsa_verify_reset(vctx);		/* releases the SHA3 engine */
	if (rc != 0) {
		memset(mu, 0, sizeof(mu));
		return -1;
	}

	rc = lalu_dilithium_sigver_run(mode, mu);
	memset(mu, 0, sizeof(mu));
	return rc;
}

void lalu_mldsa_verify_abort(lalu_mldsa_verify_ctx *vctx)
{
	if (vctx == NULL) {
		return;
	}
	lalu_mldsa_verify_reset(vctx);
}

int lalu_mldsa_verify(int mode, uint8_t *sig, size_t siglen,
		      const uint8_t *msg, size_t msg_len,
		      const uint8_t *ctx, uint8_t ctx_len, const uint8_t *pk)
{
	lalu_mldsa_verify_ctx vctx;
	int rc;

	memset(&vctx, 0, sizeof(vctx));
	rc = lalu_mldsa_verify_start(&vctx, mode, pk, ctx, ctx_len);
	if (rc != 0) {
		return rc;
	}
	rc = lalu_mldsa_verify_set_sig(&vctx, sig, siglen);
	if (rc != 0) {
		return rc;		/* set_sig already reset vctx */
	}
	rc = lalu_mldsa_verify_update(&vctx, msg, msg_len);
	if (rc != 0) {
		return rc;		/* update already reset vctx */
	}
	return lalu_mldsa_verify_finish(&vctx);
}

int ml_dsa_verify(uint8_t *hash, uint32_t hlen, uint8_t *sig, size_t slen, uint8_t *pk, size_t pksz)
{
	(void)pksz;
	return lalu_mldsa_verify(LALU_DILITHIUM_MODE5, sig, slen, hash, hlen, NULL, 0, pk);
}