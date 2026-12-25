/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_TIC4X_INTERNAL_H
#define CDISASM_TIC4X_INTERNAL_H

#include "cdisasm/cdisasm_tic4x.h"

/* C30 (objdump -m tms320c30) operand of one table kind: 1 decoded, 0 invalid. */
int cdisasm_tic4x_c30_operand(uint32_t kind, uint32_t w, cdisasm_tic4x_operand *op);
/* Its text; returns the length. */
size_t cdisasm_tic4x_c30_operand_text(const cdisasm_tic4x_operand *op, char *text, size_t capacity);
/* The value objdump -m tms320c30 prints for a 16-bit short float. */
double cdisasm_tic4x_c30_float(uint32_t bits);

#endif
