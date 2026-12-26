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
/* Text of -?numerator / 2^shift with `decimals` (1..9) digits after a '.', rounded half to even on the exact
 * value: what printf("%.*f") prints in the "C" locale, whatever the locale of the process is (printf would
 * print a ',' under de_DE or ru_RU). shift is 1..31, numerator * 10^decimals must fit 64 bits. Returns the
 * length like snprintf. */
int cdisasm_tic4x_fixed_text(int negative, uint64_t numerator, unsigned shift, unsigned decimals, char *text, size_t capacity);
/* Texts of the short float immediates: "%f" of cdisasm_tic4x_short_float(raw), "%.2f" of cdisasm_tic4x_c30_float(raw). */
int cdisasm_tic4x_short_float_text(uint32_t raw, char *text, size_t capacity);
int cdisasm_tic4x_c30_float_text(uint32_t raw, char *text, size_t capacity);

#endif
