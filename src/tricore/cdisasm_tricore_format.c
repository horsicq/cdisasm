/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TriCore text, as Capstone prints it. */
#include "cdisasm/cdisasm_tricore.h"

#include <stdio.h>
#include <string.h>

const char *CDISASM_CALL cdisasm_tricore_register_name(uint32_t kind, uint32_t reg, uint32_t options)
{
    static const char *const d[16] = {"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15"};
    static const char *const a[16] = {"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15"};
    static const char *const e[8] = {"e0", "e2", "e4", "e6", "e8", "e10", "e12", "e14"};
    static const char *const p[8] = {"p0", "p2", "p4", "p6", "p8", "p10", "p12", "p14"};
    if (reg >= 16) return NULL;
    switch (kind) {
        case CDISASM_TRICORE_OP_D: return d[reg];
        case CDISASM_TRICORE_OP_A: return reg == 10 && !(options & CDISASM_TRICORE_FORMAT_A10) ? "sp" : a[reg];
        case CDISASM_TRICORE_OP_E: return reg & 1u ? NULL : e[reg / 2];
        case CDISASM_TRICORE_OP_P: return reg & 1u ? NULL : p[reg / 2];
        default: return NULL;
    }
}

static int tc_number(char *text, size_t capacity, int64_t v)
{
    if (v < 0) {
        uint64_t m = (uint64_t)0 - (uint64_t)v;
        return snprintf(text, capacity, m > 9 ? "-0x%llx" : "-%llu", (unsigned long long)m);
    }
    return snprintf(text, capacity, v > 9 ? "0x%llx" : "%llu", (unsigned long long)v);
}

static size_t tc_operand(const cdisasm_tricore_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    const cdisasm_tricore_operand *op = &in->operand[index];
    const cdisasm_tricore_form *form = &cdisasm_tricore_forms()[in->form_id];
    const cdisasm_tricore_form_operand *spec = &cdisasm_tricore_form_operands()[form->operand_id[index]];
    const char *hash = (spec->flags & CDISASM_TRICORE_OPERAND_NO_HASH) ? "" : "#";
    int n, k;
    if (op->type >= CDISASM_TRICORE_OP_D && op->type <= CDISASM_TRICORE_OP_P) {
        const char *name = cdisasm_tricore_register_name(op->type, op->reg, options);
        n = snprintf(text, capacity, "%s", name ? name : "?");
        return n < 0 ? 0 : (size_t)n;
    }
    n = snprintf(text, capacity, "%s", hash);
    if (n < 0) return 0;
    if (op->type == CDISASM_TRICORE_OP_REL) k = tc_number(text + n, capacity > (size_t)n ? capacity - (size_t)n : 0, (int64_t)(op->target & 0xFFFFFFFFu));
    else if (op->type == CDISASM_TRICORE_OP_UIMM) k = tc_number(text + n, capacity > (size_t)n ? capacity - (size_t)n : 0, (int64_t)((uint64_t)op->value & 0xFFFFFFFFu));
    else k = tc_number(text + n, capacity > (size_t)n ? capacity - (size_t)n : 0, op->value);
    return k < 0 ? (size_t)n : (size_t)n + (size_t)k;
}

size_t CDISASM_CALL cdisasm_tricore_format_operand(const cdisasm_tricore_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                  size_t capacity)
{
    char tmp[48];
    size_t n;
    if (!instruction || instruction->form_id >= cdisasm_tricore_form_count() || index >= instruction->operand_count) return 0;
    n = tc_operand(instruction, index, options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_tricore_format(const cdisasm_tricore_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t next = 0;
    const char *name, *t;
    if (!instruction || instruction->form_id >= cdisasm_tricore_form_count() || !instruction->size) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_tricore_name(instruction->name_id);
    t = cdisasm_tricore_template(cdisasm_tricore_forms()[instruction->form_id].template_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s%s", name ? name : "?", t && *t ? " " : "");
    for (; t && *t && at < sizeof(buffer) - 1; ++t) {
        if (*t == '%' && next < instruction->operand_count) {
            at += tc_operand(instruction, next++, options, buffer + at, sizeof(buffer) - at);
            if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
        } else {
            buffer[at++] = *t;
        }
    }
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
