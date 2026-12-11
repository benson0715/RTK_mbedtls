#include "lalu_pqc.h"

#include <stdlib.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>

static uint32_t *lalu_pqc_base = NULL;
static struct lalu_pqc_register_map *lalu_pqc_map = NULL;

void lalu_pqc_set_address(uint32_t address)
{
	lalu_pqc_base = (uint32_t *)address;
	lalu_pqc_map = (struct lalu_pqc_register_map *)(address + 0x1E000ul);
}

bool lalu_pqc_has_address_set(void)
{
	return lalu_pqc_base != NULL;
}

uint32_t* lalu_pqc_get_address(void)
{
	return lalu_pqc_base;
}

struct lalu_pqc_register_map* lalu_pqc_get_register_map(void)
{
	return lalu_pqc_map;
}

#define BYTES_TO_WORD(offset)	((offset) >> 2)	

void lalu_pqc_write_argument(uint32_t offset, const uint8_t *data, size_t bytes)
{
    volatile uint32_t *address = lalu_pqc_base + BYTES_TO_WORD(offset);
    memcpy((uint32_t *)address, data, bytes);
#if 0
	volatile uint32_t *address = lalu_pqc_base + BYTES_TO_WORD(offset);
	uint32_t *data_as_words = (uint32_t *)data;
	size_t words = bytes >> 2;
	for (int i = 0; i < words; i++) {
		// printf("%08x ", data_as_words[i]);
		// if (i % 4 == 0) {
		// 	printf("\r\n");
		// }
		address[i] = data_as_words[i];
	}

	// Partial word
	if (bytes % 4) {
		uint32_t word = 0;
		const uint8_t *last_data = data + word * 4;
		switch (bytes % 4) {
			case 1:
				word = last_data[0];
				break;
			case 2:
				word = (last_data[0]) | (last_data[1] << 8);
				break;
			case 3:
				word = (last_data[0]) | (last_data[1] << 8) | (last_data[2] << 16);
				break;
			default:
				break;
		}
		address[words] = word;
	}
#endif
}

void lalu_pqc_read_argument(uint32_t offset, uint8_t *data, size_t bytes)
{
    volatile uint32_t *address = lalu_pqc_base + BYTES_TO_WORD(offset);
    memcpy(data, (uint32_t *)address, bytes);
}

void lalu_pqc_configure(int function, int parameter_set)
{
	lalu_pqc_map->control = function | parameter_set;
	if (lalu_pqc_has_intermediate_data_clear()) {
		lalu_pqc_map->control |= PQC_CONTROL_CLEAR_INTERMEDIATE_DATA;
	}
}

int lalu_pqc_start(void)
{
	lalu_pqc_map->execute = PQC_START;
	while ((lalu_pqc_map->status & PQC_FINISH) == 0) {
		// *(volatile uint32_t *)(0x40230088) = 0x28003ul;
		// *(volatile uint32_t *)(0x40230088) = 0x8003ul;
	}
	int status = ((lalu_pqc_map->status & PQC_STATUS) >> 8) & 0xFF;
	if (status != 0) {
		// printf("%s: error during PQC operation: status: %08x\n", __func__, (uint8_t)status);
	}

	lalu_pqc_map->status = PQC_CLEAR;
	return status;
}

int lalu_pqc_clear_eram(void)
{
	lalu_pqc_configure(PQC_CLEAR_ALL_ERAM_DATA, 0);
	if (lalu_pqc_start() != 0) {
		return -1;
	}

	return 0;
}
