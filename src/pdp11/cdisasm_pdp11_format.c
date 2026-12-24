/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * PDP-11 text: objdump's syntax and GNU as syntax. */
#include "cdisasm/cdisasm_pdp11.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static const char *const pdp11_reg_names[8] = {"r0", "r1", "r2", "r3", "r4", "r5", "sp", "pc"};

const char *CDISASM_CALL cdisasm_pdp11_register_name(uint32_t reg)
{
    return reg < 8 ? pdp11_reg_names[reg] : NULL;
}

typedef struct pdp11_out {
    char *text;
    size_t capacity;
    size_t pos;
} pdp11_out;

#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
static void pdp11_put(pdp11_out *o, const char *format, ...)
{
    va_list ap;
    int n;
    va_start(ap, format);
    n = vsnprintf(o->pos < o->capacity ? o->text + o->pos : NULL, o->pos < o->capacity ? o->capacity - o->pos : 0, format, ap);
    va_end(ap);
    if (n > 0) o->pos += (size_t)n;
}

/* A number in octal: objdump without a prefix, gas with a leading 0 (0 alone). */
static void pdp11_octal(pdp11_out *o, int64_t v, bool is_signed, bool gas)
{
    uint64_t u = (uint64_t)v;
    if (is_signed && v < 0) {
        pdp11_put(o, "-");
        u = (uint64_t)0 - u;
    }
    pdp11_put(o, gas && u ? "0%llo" : "%llo", (unsigned long long)u);
}

/* gas: ".+N" / ".-N", N (hexadecimal) from the instruction's address. */
static void pdp11_dot(pdp11_out *o, const cdisasm_pdp11_instruction *in, uint64_t target)
{
    int64_t d = (int64_t)(int32_t)(uint32_t)(target - in->address);
    if (d < 0) pdp11_put(o, ".-0x%llx", (unsigned long long)-d);
    else pdp11_put(o, ".+0x%llx", (unsigned long long)d);
}

static void pdp11_operand(const cdisasm_pdp11_instruction *in, const cdisasm_pdp11_operand *op, uint32_t options, pdp11_out *o)
{
    bool gas = (options & CDISASM_PDP11_FORMAT_GAS) != 0;
    bool jump = op->kind == CDISASM_PDP11_KIND_JUMP;
    const char *r = pdp11_reg_names[op->reg & 7u];
    switch (op->mode) {
        case CDISASM_PDP11_MODE_REGISTER: pdp11_put(o, "%s", r); break;
        case CDISASM_PDP11_MODE_FREG: pdp11_put(o, "fr%u", (unsigned)op->reg); break;
        case CDISASM_PDP11_MODE_DEFERRED: pdp11_put(o, "(%s)", r); break;
        case CDISASM_PDP11_MODE_AUTOINC: pdp11_put(o, "(%s)+", r); break;
        case CDISASM_PDP11_MODE_AUTOINCDEF: pdp11_put(o, "*(%s)+", r); break;
        case CDISASM_PDP11_MODE_AUTODEC: pdp11_put(o, "-(%s)", r); break;
        case CDISASM_PDP11_MODE_AUTODECDEF: pdp11_put(o, "*-(%s)", r); break;
        case CDISASM_PDP11_MODE_INDEX:
        case CDISASM_PDP11_MODE_INDEXDEF:
            if (op->mode == CDISASM_PDP11_MODE_INDEXDEF) pdp11_put(o, "*");
            pdp11_octal(o, op->value, true, gas);
            pdp11_put(o, "(%s)", r);
            break;
        case CDISASM_PDP11_MODE_IMMEDIATE:
            pdp11_put(o, "$");
            pdp11_octal(o, op->value, true, gas);
            break;
        case CDISASM_PDP11_MODE_ABSOLUTE:
            pdp11_put(o, "*$");
            pdp11_octal(o, op->value, false, gas);
            break;
        case CDISASM_PDP11_MODE_RELATIVE:
        case CDISASM_PDP11_MODE_RELDEF:
            if (op->mode == CDISASM_PDP11_MODE_RELDEF) pdp11_put(o, "*");
            if (gas) pdp11_dot(o, in, op->target);
            else pdp11_put(o, jump ? "0x%x" : "$0x%x", (unsigned)op->target);
            break;
        case CDISASM_PDP11_MODE_BRANCH:
            if (gas) pdp11_dot(o, in, op->target);
            else pdp11_put(o, "0x%x", (unsigned)op->target);
            break;
        case CDISASM_PDP11_MODE_NUMBER: pdp11_octal(o, op->value, false, gas); break;
        default: pdp11_put(o, "?"); break;
    }
}

static size_t pdp11_finish(pdp11_out *o, char *text, size_t capacity)
{
    if (o->pos >= o->capacity) o->pos = o->capacity - 1u;
    o->text[o->pos] = 0;
    if (text && capacity) {
        size_t n = o->pos < capacity ? o->pos : capacity - 1u;
        memcpy(text, o->text, n);
        text[n] = 0;
    }
    return o->pos;
}

size_t CDISASM_CALL cdisasm_pdp11_format_operand(const cdisasm_pdp11_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                size_t capacity)
{
    char buffer[64];
    pdp11_out o = {buffer, sizeof(buffer), 0};
    if (!instruction || !instruction->length || index >= instruction->operand_count) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    pdp11_operand(instruction, &instruction->operand[index], options, &o);
    return pdp11_finish(&o, text, capacity);
}

size_t CDISASM_CALL cdisasm_pdp11_format(const cdisasm_pdp11_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    pdp11_out o = {buffer, sizeof(buffer), 0};
    uint32_t i;
    const char *name;
    if (!instruction || !instruction->length) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_pdp11_name(instruction->name_id);
    pdp11_put(&o, "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count; ++i) {
        pdp11_put(&o, i ? ", " : " ");
        pdp11_operand(instruction, &instruction->operand[i], options, &o);
    }
    return pdp11_finish(&o, text, capacity);
}
