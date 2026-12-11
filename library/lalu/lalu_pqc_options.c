#include "lalu_pqc.h"

static bool _lalu_pqc_has_eram_data_clear = false;
static bool _lalu_pqc_has_intermediate_data_clear = false;

void lalu_pqc_enable_eram_data_clear(void)
{
	_lalu_pqc_has_eram_data_clear = true;
}

void lalu_pqc_disable_eram_data_clear(void)
{
	_lalu_pqc_has_eram_data_clear = false;
}

bool lalu_pqc_has_eram_data_clear(void)
{
	return _lalu_pqc_has_eram_data_clear;
}

void lalu_pqc_enable_intermediate_data_clear(void)
{
	_lalu_pqc_has_intermediate_data_clear = true;
}

void lalu_pqc_disable_intermediate_data_clear(void)
{
	_lalu_pqc_has_intermediate_data_clear = false;
}

bool lalu_pqc_has_intermediate_data_clear(void)
{
	return _lalu_pqc_has_intermediate_data_clear;
}
