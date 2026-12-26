/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C30 operands as GNU objdump -m tms320c30 (binutils' "tic30"
 * disassembler) reads and prints them. See tools/data/tic4x/tic30_forms.txt. */
#include "cdisasm_tic4x_internal.h"

#include <stdio.h>

static int c30_register(uint32_t r, cdisasm_tic4x_operand *op)
{
    r &= 31u;
    if (r >= CDISASM_TIC4X_REG_COUNT_C3X) {
        op->type = CDISASM_TIC4X_OP_EMPTY;
        return 1;
    }
    op->type = CDISASM_TIC4X_OP_REG;
    op->reg = (uint8_t)r;
    return 1;
}

/* has_disp: the 8-bit displacement of the 16-bit field; otherwise none is printed (value -1) */
static int c30_indirect(uint32_t modn, uint32_t ar, int has_disp, uint32_t disp, cdisasm_tic4x_operand *op)
{
    if (modn >= CDISASM_TIC4X_MOD_COUNT) {
        op->type = CDISASM_TIC4X_OP_EMPTY;
        return 1;
    }
    op->type = CDISASM_TIC4X_OP_INDIRECT;
    op->mode = (uint8_t)modn;
    op->reg = (uint8_t)ar;
    op->value = modn < 8u ? (has_disp ? (int64_t)disp : -1) : 0;
    return 1;
}

double cdisasm_tic4x_c30_float(uint32_t bits)
{
    uint32_t e = bits >> 12 & 15u, f = bits & 0x7FFu;
    double m;
    if (e == 8u) return 0.0;
    m = bits & 0x800u ? -2.0 + (double)f / 2048.0 : 1.0 + (double)f / 2048.0;
    return m * (double)(1u << e);
}

int cdisasm_tic4x_fixed_text(int negative, uint64_t numerator, unsigned shift, unsigned decimals, char *text, size_t capacity)
{
    uint64_t scale = 1, scaled, quotient, rest, half = UINT64_C(1) << (shift - 1u);
    unsigned i;
    for (i = 0; i < decimals; ++i) scale *= 10u;
    scaled = numerator * scale;
    quotient = scaled >> shift;
    rest = scaled & ((UINT64_C(1) << shift) - 1u);
    if (rest > half || (rest == half && (quotient & 1u))) ++quotient;
    if (!quotient) negative = 0;
    return snprintf(text, capacity, "%s%lu.%0*lu", negative ? "-" : "", (unsigned long)(quotient / scale), (int)decimals, (unsigned long)(quotient % scale));
}

/* magnitude of the 12-bit mantissa in 1/2048: 1 + f/2048, or 2 - f/2048 for -2 + f/2048 */
static uint32_t c30_mantissa(uint32_t raw)
{
    return raw & 0x800u ? 4096u - (raw & 0x7FFu) : 2048u + (raw & 0x7FFu);
}

int cdisasm_tic4x_short_float_text(uint32_t raw, char *text, size_t capacity)
{
    uint32_t e = raw >> 12 & 15u; /* two's complement -8..7; -8 is 0.0 */
    if (e == 8u) return cdisasm_tic4x_fixed_text(0, 0, 18, 6, text, capacity);
    /* mantissa / 2048 * 2^e = (mantissa << (e + 7)) / 2^18 */
    return cdisasm_tic4x_fixed_text((raw & 0x800u) != 0, (uint64_t)c30_mantissa(raw) << ((e ^ 8u) - 1u), 18, 6, text, capacity);
}

int cdisasm_tic4x_c30_float_text(uint32_t raw, char *text, size_t capacity)
{
    uint32_t e = raw >> 12 & 15u; /* unsigned 0..15; 8 is 0.0 */
    if (e == 8u) return cdisasm_tic4x_fixed_text(0, 0, 11, 2, text, capacity);
    return cdisasm_tic4x_fixed_text((raw & 0x800u) != 0, (uint64_t)c30_mantissa(raw) << e, 11, 2, text, capacity);
}

int cdisasm_tic4x_c30_operand(uint32_t kind, uint32_t w, cdisasm_tic4x_operand *op)
{
    uint32_t low = w & 0xFFFFu;
    switch (kind) {
        case CDISASM_TIC4X_OPK_KRD: return c30_register(w >> 16, op);
        case CDISASM_TIC4X_OPK_KRS:
        case CDISASM_TIC4X_OPK_KR8L: return c30_register(w, op);
        case CDISASM_TIC4X_OPK_KR8H: return c30_register(w >> 8, op);
        case CDISASM_TIC4X_OPK_KDIR:
            op->type = CDISASM_TIC4X_OP_DIRECT;
            op->value = (int64_t)low;
            return 1;
        case CDISASM_TIC4X_OPK_KIND: return c30_indirect(low >> 11, low >> 8 & 7u, 1, low & 0xFFu, op);
        case CDISASM_TIC4X_OPK_KI8H: return c30_indirect(low >> 11, low >> 8 & 7u, 0, 0, op);
        case CDISASM_TIC4X_OPK_KI8L: return c30_indirect(low >> 3 & 31u, low & 7u, 0, 0, op);
        case CDISASM_TIC4X_OPK_KSI:
        case CDISASM_TIC4X_OPK_KP16:
        case CDISASM_TIC4X_OPK_KP16D:
            op->type = CDISASM_TIC4X_OP_IMM;
            op->value = (int64_t)low - (low & 0x8000u ? 0x10000 : 0);
            return 1;
        case CDISASM_TIC4X_OPK_KUI:
            op->type = CDISASM_TIC4X_OP_IMM;
            op->value = (int64_t)low;
            return 1;
        case CDISASM_TIC4X_OPK_KTN:
            op->type = CDISASM_TIC4X_OP_IMM;
            op->value = (int64_t)(w & 31u);
            return 1;
        case CDISASM_TIC4X_OPK_KDP:
            op->type = CDISASM_TIC4X_OP_IMM;
            op->value = (int64_t)(w & 0xFFu);
            return 1;
        case CDISASM_TIC4X_OPK_KFI:
            op->type = CDISASM_TIC4X_OP_FLOAT;
            op->value = (int64_t)low;
            return 1;
        case CDISASM_TIC4X_OPK_KNONE:
            op->type = CDISASM_TIC4X_OP_EMPTY;
            return 1;
        case CDISASM_TIC4X_OPK_KA24:
            op->type = CDISASM_TIC4X_OP_ADDRESS;
            op->value = (int64_t)(w & 0xFFFFFFu);
            return 1;
        case CDISASM_TIC4X_OPK_AR22: return c30_register(CDISASM_TIC4X_REG_AR0 + (w >> 22 & 7u), op);
        case CDISASM_TIC4X_OPK_Q22: return c30_register(w >> 22 & 7u, op);
        case CDISASM_TIC4X_OPK_Q19: return c30_register(w >> 19 & 7u, op);
        case CDISASM_TIC4X_OPK_Q16: return c30_register(w >> 16 & 7u, op);
        case CDISASM_TIC4X_OPK_D23: return c30_register(w >> 23 & 1u, op);
        case CDISASM_TIC4X_OPK_D22: return c30_register(2u + (w >> 22 & 1u), op);
        default: return 0;
    }
}

size_t cdisasm_tic4x_c30_operand_text(const cdisasm_tic4x_operand *op, char *text, size_t capacity)
{
    static const char *const pattern[8] = {"*+ar%u%s", "*-ar%u%s", "*++ar%u%s", "*--ar%u%s", "*ar%u++%s", "*ar%u--%s", "*ar%u++%s%%", "*ar%u--%s%%"};
    char disp[16] = "";
    const char *name;
    int n = 0;
    if (!capacity) return 0;
    text[0] = 0;
    switch (op->type) {
        case CDISASM_TIC4X_OP_REG:
            name = cdisasm_tic4x_register_name(CDISASM_TIC4X_CPU_C30, op->reg);
            n = snprintf(text, capacity, "%s", name ? name : "");
            break;
        case CDISASM_TIC4X_OP_DIRECT: n = snprintf(text, capacity, "@0x%X", (unsigned)op->value & 0xFFFFu); break;
        case CDISASM_TIC4X_OP_INDIRECT:
            if (op->mode == CDISASM_TIC4X_MOD_PLAIN) n = snprintf(text, capacity, "*ar%u", op->reg & 7u);
            else if (op->mode == CDISASM_TIC4X_MOD_BITREV) n = snprintf(text, capacity, "*ar%u++(ir0)b", op->reg & 7u);
            else if (op->mode < CDISASM_TIC4X_MOD_PLAIN) {
                if (op->mode >= CDISASM_TIC4X_MOD_IR1) snprintf(disp, sizeof(disp), "(ir1)");
                else if (op->mode >= CDISASM_TIC4X_MOD_IR0) snprintf(disp, sizeof(disp), "(ir0)");
                else if (op->value >= 0) snprintf(disp, sizeof(disp), "(%u)", (unsigned)op->value & 0xFFu);
                n = snprintf(text, capacity, pattern[op->mode & 7u], op->reg & 7u, disp);
            }
            break;
        case CDISASM_TIC4X_OP_IMM:
            if (op->kind == CDISASM_TIC4X_OPK_KTN) n = snprintf(text, capacity, "0x%X", (unsigned)op->value & 31u);
            else if (op->kind == CDISASM_TIC4X_OPK_KDP) n = snprintf(text, capacity, "0x%06X", ((unsigned)op->value & 0xFFu) << 16);
            else n = snprintf(text, capacity, "%d", (int)op->value);
            break;
        case CDISASM_TIC4X_OP_FLOAT: n = cdisasm_tic4x_c30_float_text((uint32_t)op->value, text, capacity); break;
        case CDISASM_TIC4X_OP_ADDRESS: n = snprintf(text, capacity, "0x%X", (unsigned)op->value & 0xFFFFFFu); break;
        default: break; /* CDISASM_TIC4X_OP_EMPTY: nothing */
    }
    if (n < 0) return 0;
    return (size_t)n < capacity ? (size_t)n : capacity - 1;
}
