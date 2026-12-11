#ifndef __LALU_PQC_H__
#define __LALU_PQC_H__

#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>

struct lalu_pqc_register_map {
	volatile uint32_t control;
	volatile uint32_t status;
	volatile uint32_t interrupt;
	volatile uint32_t execute;
	volatile uint32_t reserved_0;
	volatile uint32_t reserved_1;
	volatile uint32_t version;
	volatile uint32_t configuration;
	volatile uint32_t date;
	volatile uint32_t project_number;
};

// Control: Parameter Set
#define PQC_MLKEM_512								(0 << 3)
#define PQC_MLKEM_768								(1 << 3)
#define PQC_MLKEM_1024								(2 << 3)
#define PQC_MLDSA_43								(0 << 3)
#define PQC_MLDSA_65								(1 << 3)
#define PQC_MLDSA_87								(2 << 3)

// Control: Function
#define PQC_MLKEM_KEYGEN							(0 << 0)
#define PQC_MLKEM_ENCAPS							(1 << 0)
#define PQC_MLKEM_DECAPS							(2 << 0)
#define PQC_MLDSA_KEYGEN							(3 << 0)
#define PQC_MLDSA_SIGGEN							(4 << 0)
#define PQC_MLDSA_SIGVER							(5 << 0)
#define PQC_CLEAR_ALL_ERAM_DATA						(6 << 0)

// Control: Clear intermediate data after function
#define PQC_CONTROL_CLEAR_INTERMEDIATE_DATA			(1 << 6)

// Status
#define PQC_FINISH									(1 << 0)
#define PQC_CLEAR									(0)
#define PQC_STATUS									(0x0000FF00)
// Execute
#define PQC_START									(1)

// Mutex
#define PQC_MUTEX_STATUS							(0x1ED00)
#define PQC_MUTEX_OVERWRITE							(0x1ED04)
// Configuration
#define PQC_CONFIG_HAVE_TRUSTZONE					((0x1) << 0)

void lalu_pqc_set_address(uint32_t address);
bool lalu_pqc_has_address_set(void);
uint32_t* lalu_pqc_get_address(void);
struct lalu_pqc_register_map* lalu_pqc_get_register_map(void);

void lalu_pqc_write_argument(uint32_t offset, const uint8_t *data, size_t bytes);
void lalu_pqc_read_argument(uint32_t offset, uint8_t *data, size_t bytes);

void lalu_pqc_display_release(void);
void lalu_pqc_display_configuration(void);
bool lalu_pqc_has_trust_zone(void);

void lalu_pqc_configure(int function, int parameter_set);
int lalu_pqc_start(void);

int lalu_pqc_clear_eram(void);

// Call lalu_pqc_clear_eram automatically, if enabled
void lalu_pqc_enable_eram_data_clear(void);
void lalu_pqc_disable_eram_data_clear(void);
bool lalu_pqc_has_eram_data_clear(void);

// Engine will clear intermediate data, if enabled
void lalu_pqc_enable_intermediate_data_clear(void);
void lalu_pqc_disable_intermediate_data_clear(void);
bool lalu_pqc_has_intermediate_data_clear(void);

// Mutex
int lalu_pqc_mutex_acquire(void);
void lalu_pqc_mutex_release(void);
void lalu_pqc_mutex_enable_overwriting(void);
void lalu_pqc_mutex_disable_overwriting(void);
bool lalu_pqc_mutex_has_overwriting(void);

#endif /* __LALU_PQC_H__ */
