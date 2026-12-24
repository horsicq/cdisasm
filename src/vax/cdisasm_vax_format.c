/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * VAX text: objdump's syntax, the explicit-size variant and gas syntax. */
#include "cdisasm/cdisasm_vax.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static const char *const vax_reg_names[16] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "ap", "fp", "sp", "pc"};

const char *CDISASM_CALL cdisasm_vax_register_name(uint32_t reg)
{
    return reg < 16 ? vax_reg_names[reg] : NULL;
}

typedef struct vax_out {
    char *text;
    size_t capacity;
    size_t pos;
} vax_out;

#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
static void vax_put(vax_out *o, const char *format, ...)
{
    va_list ap;
    int n;
    va_start(ap, format);
    n = vsnprintf(o->pos < o->capacity ? o->text + o->pos : NULL, o->pos < o->capacity ? o->capacity - o->pos : 0, format, ap);
    va_end(ap);
    if (n > 0) o->pos += (size_t)n;
}

static void vax_reg(vax_out *o, uint32_t reg, uint32_t options)
{
    vax_put(o, "%s%s", (options & CDISASM_VAX_FORMAT_GAS) ? "%" : "", vax_reg_names[reg & 15u]);
}

static char vax_size_letter(uint32_t n)
{
    return n == 1 ? 'B' : n == 2 ? 'W' : 'L';
}

static void vax_float_tag(vax_out *o, uint32_t type, uint32_t options)
{
    static const char tags[10] = {0, 0, 0, 0, 0, 0, 'f', 'd', 'g', 'h'};
    if (!(options & CDISASM_VAX_FORMAT_GAS) && type < 10 && tags[type]) vax_put(o, " [%c-float]", tags[type]);
}

static void vax_operand(const cdisasm_vax_operand *op, uint32_t options, vax_out *o)
{
    bool gas = (options & CDISASM_VAX_FORMAT_GAS) != 0;
    bool explicit_size = gas || (options & CDISASM_VAX_FORMAT_EXPLICIT);
    char caret = gas ? '`' : '^';
    switch (op->mode) {
        case CDISASM_VAX_MODE_LITERAL:
            if (explicit_size) vax_put(o, "S%c", caret);
            vax_put(o, "$0x%x", (unsigned)op->value);
            vax_float_tag(o, op->type, options);
            break;
        case CDISASM_VAX_MODE_REGISTER: vax_reg(o, op->reg, options); break;
        case CDISASM_VAX_MODE_DEFERRED: vax_put(o, "("), vax_reg(o, op->reg, options), vax_put(o, ")"); break;
        case CDISASM_VAX_MODE_AUTODEC: vax_put(o, "-("), vax_reg(o, op->reg, options), vax_put(o, ")"); break;
        case CDISASM_VAX_MODE_AUTOINC: vax_put(o, "("), vax_reg(o, op->reg, options), vax_put(o, ")+"); break;
        case CDISASM_VAX_MODE_AUTOINCDEF: vax_put(o, gas ? "*(" : "@("), vax_reg(o, op->reg, options), vax_put(o, ")+"); break;
        case CDISASM_VAX_MODE_IMMEDIATE: {
            uint32_t i;
            if (explicit_size) vax_put(o, "I%c", caret);
            vax_put(o, "$0x");
            for (i = op->size; i-- > 0;) vax_put(o, "%02x", op->imm[i]);
            vax_float_tag(o, op->type, options);
            break;
        }
        case CDISASM_VAX_MODE_ABSOLUTE:
            vax_put(o, gas ? "*$0x%x" : "*0x%x", (unsigned)((uint64_t)op->value & 0xFFFFFFFFu));
            break;
        case CDISASM_VAX_MODE_DISP:
        case CDISASM_VAX_MODE_DISPDEF:
            if (op->mode == CDISASM_VAX_MODE_DISPDEF) vax_put(o, "*");
            if (explicit_size) vax_put(o, "%c%c", vax_size_letter(op->disp_size), caret);
            vax_put(o, "0x%x(", (unsigned)((uint64_t)op->value & 0xFFFFFFFFu));
            vax_reg(o, op->reg, options);
            vax_put(o, ")");
            break;
        case CDISASM_VAX_MODE_RELATIVE:
        case CDISASM_VAX_MODE_RELDEF:
            if (op->mode == CDISASM_VAX_MODE_RELDEF) vax_put(o, "*");
            if (gas) {
                vax_put(o, "%c`0x%x(%%pc)", vax_size_letter(op->disp_size), (unsigned)((uint64_t)op->value & 0xFFFFFFFFu));
            } else {
                if (explicit_size) vax_put(o, "%c^", vax_size_letter(op->disp_size));
                vax_put(o, "0x%x", (unsigned)op->target);
            }
            break;
        case CDISASM_VAX_MODE_BRANCH:
            if (gas) {
                int64_t d = op->value + (int64_t)op->offset + (int64_t)op->disp_size; /* from the instruction */
                if (d < 0) vax_put(o, ".-0x%llx", (unsigned long long)-d);
                else vax_put(o, ".+0x%llx", (unsigned long long)d);
            } else {
                vax_put(o, "0x%x", (unsigned)op->target);
            }
            break;
        case CDISASM_VAX_MODE_INVALID_BASE: vax_put(o, "[invalid base]"); break;
        default: vax_put(o, "?"); break;
    }
    if (op->index != CDISASM_VAX_INDEX_NONE) {
        vax_put(o, "[");
        vax_reg(o, op->index, options);
        vax_put(o, "]");
    }
}

static size_t vax_finish(vax_out *o, char *text, size_t capacity)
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

size_t CDISASM_CALL cdisasm_vax_format_operand(const cdisasm_vax_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char buffer[128];
    vax_out o = {buffer, sizeof(buffer), 0};
    if (!instruction || !instruction->length || index >= instruction->operand_count) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    vax_operand(&instruction->operand[index], options, &o);
    return vax_finish(&o, text, capacity);
}

size_t CDISASM_CALL cdisasm_vax_format(const cdisasm_vax_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[512];
    vax_out o = {buffer, sizeof(buffer), 0};
    uint32_t i;
    const char *name;
    if (!instruction || !instruction->length) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_vax_name(instruction->name_id);
    vax_put(&o, "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count; ++i) {
        vax_put(&o, i ? "," : " ");
        vax_operand(&instruction->operand[i], options, &o);
    }
    return vax_finish(&o, text, capacity);
}
