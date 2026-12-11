/*********************
 *      INCLUDES
 *********************/

#include "lalu_sha3.h"

/*********************
 *      DEFINES
 *********************/


/**********************
 *      TYPEDEFS
 **********************/


/**********************
 *  EXTERN PROTOTYPES
 **********************/


/**********************
 *  STATIC PROTOTYPES
 **********************/


/**********************
 *  STATIC VARIABLES
 **********************/
 
 
/**********************
 *      MACROS
 **********************/


/**********************
 *   GLOBAL FUNCTIONS
 **********************/

void sha3_write_word(uint32_t dest, uint32_t data)
{
    volatile uint32_t *addr;
    addr = (volatile uint32_t*)(dest);
    *addr = data;
}

uint32_t sha3_read_word(uint32_t src)
{
    volatile uint32_t *addr;
    addr = (volatile uint32_t*)(src);
    return *addr;
}

void lalu_sha3_take_ctrl(void)
{
    sha3_read_word(SHA3_STATUS);
}

void lalu_sha3_release_ctrl(void)
{
    sha3_write_word(SHA3_RELEASE_CTRL, 0x01);
}


void lalu_sha3_init(void)
{
	sha3_write_word(SHA3_CLEAR_SHA3, 0x01);
}

void lalu_sha3_clear_intr(void)
{
	sha3_write_word(SHA3_CLEAR_INTR, 0x01);
}

void lalu_sha3_update(const uint32_t input, const uint32_t size)
{
	sha3_write_word(SHA3_ADDR_DIN_START, input);     // set start address of input
	sha3_write_word(SHA3_ADDR_DIN_LEN, size - 1);    // set input data length

	lalu_sha3_clear_intr();
	sha3_write_word(SHA3_ENABLE_CMD, 0x01);          // enable sha3 engine to read input data
	while(1) {
		if(sha3_read_word(SHA3_INTERRUPT))           // wait sha3 engine done
			break;
	}
}

void lalu_sha3_final(void)
{
	lalu_sha3_clear_intr();
	sha3_write_word(SHA3_ENABLE_CMD, 0x02);          // enable sha3 engine to generate hash
	while(1) {
		if(sha3_read_word(SHA3_INTERRUPT))           // wait sha3 engine done
			break;
	}
}

void lalu_sha3_squeeze(void)
{
	lalu_sha3_clear_intr();
	sha3_write_word(SHA3_SQUEEZE, 0x01);
	while(1) {
		if(sha3_read_word(SHA3_INTERRUPT))           // wait sha3 engine done
			break;
	}

}

void lalu_sha3_hash_in(const uint32_t src)
{
	uint32_t i;
	
    for (i = 0; i < 50; i++) {
		sha3_write_word(SHA3_HASH_BASE + (4 * i), sha3_read_word(src + (4 * i)));
	}
}

void lalu_sha3_hash_out(const uint32_t dst)
{
	uint32_t i;
    
	for (i = 0;i < 50;i++) {
		sha3_write_word(dst + (4 * i), sha3_read_word(SHA3_HASH_BASE + (4 * i)));
	}
}

void lalu_sha3_clone(lalu_sha3_context *ctx)
{
	lalu_sha3_init();
	sha3_write_word(SHA3_SPEC_TYPE, ctx->sha3_spec);
	lalu_sha3_hash_in((uint32_t)&ctx->state);
}

/**********************
 *   STATIC FUNCTIONS
 **********************/
