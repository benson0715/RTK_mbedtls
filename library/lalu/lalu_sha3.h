#ifndef __LALU_SHA3_H__
#define __LALU_SHA3_H__

/*********************
 *      INCLUDES
 *********************/

#include <stdint.h>

/**********************
 *      TYPEDEFS
 **********************/

typedef struct {
	uint32_t sha3_spec;
	uint32_t state[50];
} lalu_sha3_context;

/*********************
 *      DEFINES
 *********************/

#define SHA3_ADDR           0x40042000UL

#define SHA3_ADDR_DIN_START	(SHA3_ADDR + 0x00)
#define SHA3_ADDR_DIN_LEN	(SHA3_ADDR + 0x04)
#define SHA3_SPEC_TYPE		(SHA3_ADDR + 0x08)
#define SHA3_DISABLE_INTR	(SHA3_ADDR + 0x10)
#define SHA3_DISABLE_LP		(SHA3_ADDR + 0x14)
#define SHA3_ENABLE_CMD		(SHA3_ADDR + 0x18)
#define	SHA3_CLEAR_SHA3		(SHA3_ADDR + 0x1C)
#define	SHA3_CLEAR_INTR		(SHA3_ADDR + 0x20)
#define SHA3_RELEASE_CTRL   (SHA3_ADDR + 0x24)
#define	SHA3_SQUEEZE		(SHA3_ADDR + 0x28)
#define	SHA3_INTERRUPT		(SHA3_ADDR + 0x2C)
#define SHA3_STATUS         (SHA3_ADDR + 0x30)
#define SHA3_INFO			(SHA3_ADDR + 0x38)
#define SHA3_ERR_CONDITION	(SHA3_ADDR + 0x3C)
#define	SHA3_ERR_ADDR		(SHA3_ADDR + 0x40)
#define	SHA3_HASH_BASE		(SHA3_ADDR + 0x100)

/**********************
 *  GLOBAL PROTOTYPES
 **********************/

void sha3_write_word(uint32_t dest, uint32_t data);
uint32_t sha3_read_word(uint32_t src);

void lalu_sha3_take_ctrl(void);
void lalu_sha3_release_ctrl(void);

void lalu_sha3_init(void);
void lalu_sha3_clear_intr(void);
void lalu_sha3_update(const uint32_t input, const uint32_t size);
void lalu_sha3_final(void);
void lalu_sha3_squeeze(void);
void lalu_sha3_hash_in(const uint32_t src);
void lalu_sha3_hash_out(const uint32_t dst);
void lalu_sha3_clone(lalu_sha3_context *ctx);
void lalu_sha3_restore(lalu_sha3_context *ctx);

#endif  /* __LALU_SHA3_H__ */
