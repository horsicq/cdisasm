/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * NS32000 text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_ns32k.h"

#include <stdio.h>
#include <string.h>

static const char *const ns32k_procregs[16] = {"us", "dcr", "bpc", "dsr", "car", "undefined", "undefined", "undefined",
                                               "fp", "sp", "sb", "usp", "cfg", "psr", "intbase", "mod"};
static const char *const ns32k_mmuregs[16] = {"undefined", "undefined", "undefined", "undefined", "undefined", "undefined", "undefined", "undefined",
                                              "undefined", "mcr", "msr", "tear", "ptb0", "ptb1", "ivar0", "ivar1"};

const char *CDISASM_CALL cdisasm_ns32k_procreg_name(uint32_t reg)
{
    return reg < 16 ? ns32k_procregs[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_ns32k_mmureg_name(uint32_t reg)
{
    return reg < 16 ? ns32k_mmuregs[reg] : NULL;
}

size_t CDISASM_CALL cdisasm_ns32k_format_invalid(uint8_t first_byte, char *text, size_t capacity)
{
    int n = snprintf(text, text ? capacity : 0, "0%o", (unsigned)first_byte);
    return n < 0 ? 0 : (size_t)n;
}

typedef struct ns32k_out {
    char *t;
    size_t c, n;
} ns32k_out;

static void ns32k_put(ns32k_out *o, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

#include <stdarg.h>

static void ns32k_put(ns32k_out *o, const char *fmt, ...)
{
    va_list ap;
    int k;
    va_start(ap, fmt);
    k = vsnprintf(o->t + o->n, o->n < o->c ? o->c - o->n : 0, fmt, ap);
    va_end(ap);
    if (k > 0) o->n += (size_t)k;
    if (o->n >= o->c) o->n = o->c ? o->c - 1 : 0;
}

/* objdump writes an absolute address as the decimal displacement read back as hexadecimal */
static uint32_t ns32k_abs_quirk(int32_t disp)
{
    char digits[16];
    uint32_t h = 0;
    const char *p;
    int neg = disp < 0;
    snprintf(digits, sizeof(digits), "%lld", neg ? -(long long)disp : (long long)disp);
    for (p = digits; *p; ++p) h = h * 16u + (uint32_t)(*p - '0');
    return neg ? 0u - h : h;
}

static const char ns32k_scale[4] = {'b', 'w', 'd', 'q'};

static void ns32k_gen(ns32k_out *o, const cdisasm_ns32k_operand *op)
{
    static const char *const bases[3] = {"fp", "sp", "sb"};
    int fl = op->type == CDISASM_NS32K_TYPE_F || op->type == CDISASM_NS32K_TYPE_L;
    uint32_t m = op->mode;
    if (op->flags & CDISASM_NS32K_OPF_NESTED) {
        ns32k_put(o, "%c0[r0:%c]", fl ? 'f' : 'r', ns32k_scale[m & 3u]);
    } else if (m < 0x08u) {
        ns32k_put(o, "%c%u", fl ? 'f' : 'r', (unsigned)op->reg);
    } else if (m < 0x10u) {
        ns32k_put(o, "%d(r%u)", (int)op->disp1, (unsigned)op->reg);
    } else if (m < 0x13u) {
        ns32k_put(o, "%d(%d(%s))", (int)op->disp2, (int)op->disp1, bases[m - 0x10u]);
    } else if (m == CDISASM_NS32K_MODE_RESERVED) {
        ns32k_put(o, "reserved");
    } else if (m == CDISASM_NS32K_MODE_IMM) {
        if (op->flags & CDISASM_NS32K_OPF_UNDEFINED) {
            ns32k_put(o, "$<undefined>");
        } else if (op->type == CDISASM_NS32K_TYPE_F) {
            uint32_t bits = (uint32_t)op->value;
            float f;
            if (op->flags & CDISASM_NS32K_OPF_BAD_FLOAT) {
                ns32k_put(o, "<<invalid float 0x%08x>>", (unsigned)bits);
            } else {
                memcpy(&f, &bits, sizeof(f));
                ns32k_put(o, "$%g", (double)f);
            }
        } else if (op->type == CDISASM_NS32K_TYPE_L) {
            double d;
            if (op->flags & CDISASM_NS32K_OPF_BAD_FLOAT) {
                ns32k_put(o, "<<invalid double 0x%016llx>>", (unsigned long long)op->value);
            } else {
                memcpy(&d, &op->value, sizeof(d));
                ns32k_put(o, "$%g", d);
            }
        } else {
            int64_t v = (int64_t)op->value;
            if (op->size == 1) v = (int8_t)op->value;
            else if (op->size == 2) v = (int16_t)op->value;
            else if (op->size == 4) v = (int32_t)op->value;
            ns32k_put(o, "$%lld", (long long)v);
        }
    } else if (m == CDISASM_NS32K_MODE_ABS) {
        ns32k_put(o, "@0x%x", (unsigned)ns32k_abs_quirk(op->disp1));
    } else if (m == CDISASM_NS32K_MODE_EXT) {
        ns32k_put(o, "EXT(%d) + %d", (int)op->disp1, (int)op->disp2);
    } else if (m == CDISASM_NS32K_MODE_TOS) {
        ns32k_put(o, "tos");
    } else if (m < CDISASM_NS32K_MODE_PC) {
        ns32k_put(o, "%d(%s)", (int)op->disp1, bases[m - 0x18u]);
    } else {
        ns32k_put(o, "0x%llx", (unsigned long long)op->target);
    }
    if (op->index_mode) ns32k_put(o, "[r%u:%c]", (unsigned)op->index_reg, ns32k_scale[op->index_mode & 3u]);
}

static void ns32k_list(ns32k_out *o, const char *const *names, uint32_t count, uint32_t value, const uint32_t *bits, uint32_t valid)
{
    uint32_t i, first = 1;
    ns32k_put(o, "[");
    for (i = 0; i < count; ++i)
        if (value & bits[i]) {
            ns32k_put(o, "%s%s", first ? "" : ",", names[i]);
            first = 0;
        }
    if (value & ~valid) ns32k_put(o, "%sundefined", first ? "" : ",");
    ns32k_put(o, "]");
}

static void ns32k_operand(ns32k_out *o, const cdisasm_ns32k_operand *op)
{
    switch (op->kind) {
        case CDISASM_NS32K_OP_GEN: ns32k_gen(o, op); break;
        case CDISASM_NS32K_OP_QUICK:
        case CDISASM_NS32K_OP_DISP: ns32k_put(o, "%d", (int)op->disp1); break;
        case CDISASM_NS32K_OP_PROCREG: ns32k_put(o, "%s", ns32k_procregs[op->value & 15u]); break;
        case CDISASM_NS32K_OP_MMUREG: ns32k_put(o, "%s", ns32k_mmuregs[op->value & 15u]); break;
        case CDISASM_NS32K_OP_REG: ns32k_put(o, "r%u", (unsigned)op->reg); break;
        case CDISASM_NS32K_OP_STROPT: {
            uint32_t v = (uint32_t)op->value, first = 1;
            ns32k_put(o, "[");
            if (v & 1u) ns32k_put(o, "b"), first = 0;
            if ((v & 6u) == 2u) ns32k_put(o, "%sw", first ? "" : ","), first = 0, v &= ~6u;
            else if ((v & 6u) == 6u) ns32k_put(o, "%su", first ? "" : ","), first = 0, v &= ~6u;
            if (v & ~1u) ns32k_put(o, "%sundefined", first ? "" : ",");
            ns32k_put(o, "]");
            break;
        }
        case CDISASM_NS32K_OP_CFGOPT: {
            static const char *const names[4] = {"c", "m", "f", "i"};
            static const uint32_t bits[4] = {8, 4, 2, 1};
            ns32k_list(o, names, 4, (uint32_t)op->value, bits, 15);
            break;
        }
        case CDISASM_NS32K_OP_CINVOPT: {
            static const char *const names[3] = {"a", "i", "d"};
            static const uint32_t bits[3] = {4, 2, 1};
            ns32k_list(o, names, 3, (uint32_t)op->value, bits, 7);
            break;
        }
        case CDISASM_NS32K_OP_PCREL: ns32k_put(o, "0x%llx", (unsigned long long)op->target); break;
        case CDISASM_NS32K_OP_REGLIST:
        case CDISASM_NS32K_OP_REGLIST_REV: {
            uint32_t r, first = 1;
            ns32k_put(o, "[");
            for (r = 0; r < 8; ++r) {
                uint32_t bit = op->kind == CDISASM_NS32K_OP_REGLIST ? r : 7u - r;
                if (op->value & (1u << bit)) {
                    ns32k_put(o, "%sr%u", first ? "" : ",", (unsigned)r);
                    first = 0;
                }
            }
            ns32k_put(o, "]");
            break;
        }
        case CDISASM_NS32K_OP_MOVMLEN: ns32k_put(o, "%lld", (long long)(int64_t)op->value); break;
        case CDISASM_NS32K_OP_INSS: ns32k_put(o, "%u, %u", (unsigned)(op->value >> 5), (unsigned)(op->value & 31u) + 1u); break;
        default: break;
    }
}

size_t CDISASM_CALL cdisasm_ns32k_format_operand(const cdisasm_ns32k_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                size_t capacity)
{
    char tmp[160];
    ns32k_out o;
    (void)options;
    if (!instruction || index >= instruction->operand_count) return 0;
    o.t = tmp;
    o.c = sizeof(tmp);
    o.n = 0;
    tmp[0] = 0;
    ns32k_operand(&o, &instruction->operand[index]);
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return o.n;
}

size_t CDISASM_CALL cdisasm_ns32k_format(const cdisasm_ns32k_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[400];
    ns32k_out o;
    uint32_t i;
    const char *name;
    if (!instruction || !instruction->length || instruction->form_id >= cdisasm_ns32k_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    (void)options;
    o.t = buffer;
    o.c = sizeof(buffer);
    o.n = 0;
    buffer[0] = 0;
    name = cdisasm_ns32k_name(instruction->name_id);
    ns32k_put(&o, "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count; ++i) {
        ns32k_put(&o, "%s", i ? ", " : " ");
        ns32k_operand(&o, &instruction->operand[i]);
    }
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return o.n;
}
