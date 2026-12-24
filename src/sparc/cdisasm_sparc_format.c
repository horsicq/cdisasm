/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPARC text, as llvm-objdump prints it. */
#include "cdisasm/cdisasm_sparc.h"

#include <stdio.h>
#include <string.h>

/* register pairs print the raw names */
static const char *const sparc_gpr_raw[32] = {"%g0", "%g1", "%g2", "%g3", "%g4", "%g5", "%g6", "%g7", "%o0", "%o1", "%o2",
                                              "%o3", "%o4", "%o5", "%o6", "%o7", "%l0", "%l1", "%l2", "%l3", "%l4", "%l5",
                                              "%l6", "%l7", "%i0", "%i1", "%i2", "%i3", "%i4", "%i5", "%i6", "%i7"};

typedef struct sparc_out {
    char *p;
    size_t cap, len;
} sparc_out;

static void sp_put(sparc_out *o, const char *s)
{
    for (; *s; ++s) {
        if (o->len + 1 < o->cap) o->p[o->len] = *s;
        ++o->len;
    }
}

static void sp_num(sparc_out *o, int64_t v, int hex)
{
    char b[32];
    if (!hex) snprintf(b, sizeof(b), "%lld", (long long)v);
    else if (v < 0) snprintf(b, sizeof(b), "-0x%llx", (unsigned long long)(0 - (uint64_t)v));
    else snprintf(b, sizeof(b), "0x%llx", (unsigned long long)v);
    sp_put(o, b);
}

static void sp_reg(sparc_out *o, const char *prefix, unsigned n)
{
    char b[16];
    snprintf(b, sizeof(b), "%s%u", prefix, n);
    sp_put(o, b);
}

/* rs1 is printed unless %g0; the second part unless zero (when rs1 was printed). */
static void sp_address(sparc_out *o, const cdisasm_sparc_operand *op, int hex)
{
    int first = op->reg != 0;
    if (first) sp_put(o, cdisasm_sparc_gpr_name(op->reg));
    if (op->has_imm) {
        if (!first || op->value) {
            if (first) sp_put(o, "+");
            sp_num(o, op->value, hex);
        }
    } else if (!first || op->index) {
        if (first) sp_put(o, "+");
        sp_put(o, cdisasm_sparc_gpr_name(op->index));
    }
}

static void sp_operand(sparc_out *o, const cdisasm_sparc_instruction *in, const cdisasm_sparc_operand *op, uint32_t options)
{
    int hex = !(options & CDISASM_SPARC_FORMAT_DECIMAL);
    switch (op->placeholder) {
        case CDISASM_SPARC_PH_RD: case CDISASM_SPARC_PH_RS1: case CDISASM_SPARC_PH_RS2: sp_put(o, cdisasm_sparc_gpr_name(op->reg & 31u)); break;
        case CDISASM_SPARC_PH_RDP: sp_put(o, sparc_gpr_raw[op->reg & 31u]); break;
        case CDISASM_SPARC_PH_CRD: case CDISASM_SPARC_PH_CPRD: sp_reg(o, "%c", op->reg); break;
        case CDISASM_SPARC_PH_MRR: case CDISASM_SPARC_PH_MRI: case CDISASM_SPARC_PH_MR:
            sp_put(o, "[");
            sp_address(o, op, hex);
            sp_put(o, "]");
            break;
        case CDISASM_SPARC_PH_JRR: case CDISASM_SPARC_PH_JRI: sp_address(o, op, hex); break;
        case CDISASM_SPARC_PH_ASI: {
            const char *n = (in->features & CDISASM_SPARC_FEATURE_V9) ? cdisasm_sparc_asi_name((uint32_t)op->value) : NULL;
            if (n) sp_put(o, n);
            else sp_num(o, op->value, 0);
            break;
        }
        case CDISASM_SPARC_PH_TRR: case CDISASM_SPARC_PH_TRI:
            if (op->reg) {
                sp_put(o, cdisasm_sparc_gpr_name(op->reg));
                sp_put(o, " + ");
            }
            if (op->has_imm) sp_num(o, op->value, 0);
            else sp_put(o, cdisasm_sparc_gpr_name(op->index));
            break;
        case CDISASM_SPARC_PH_D30: case CDISASM_SPARC_PH_D22: case CDISASM_SPARC_PH_D19: case CDISASM_SPARC_PH_D16: case CDISASM_SPARC_PH_D10: {
            char b[32];
            snprintf(b, sizeof(b), "0x%llx", (unsigned long long)op->target);
            sp_put(o, b);
            break;
        }
        case CDISASM_SPARC_PH_FCC20: case CDISASM_SPARC_PH_FCC25: sp_reg(o, "%fcc", op->reg); break;
        case CDISASM_SPARC_PH_PF: {
            const char *n = cdisasm_sparc_prefetch_name((uint32_t)op->value);
            if (n) sp_put(o, n);
            else sp_num(o, op->value, 0);
            break;
        }
        case CDISASM_SPARC_PH_MEMBAR: {
            uint32_t v = (uint32_t)op->value, i;
            int any = 0;
            if (v >> 7) {
                sp_num(o, v, 0);
                break;
            }
            for (i = 0; i < 7; ++i)
                if (v >> i & 1u) {
                    if (any) sp_put(o, " | ");
                    sp_put(o, cdisasm_sparc_membar_name(i));
                    any = 1;
                }
            break;
        }
        case CDISASM_SPARC_PH_ASR_RS1: case CDISASM_SPARC_PH_ASR_RD: sp_reg(o, "%asr", op->reg); break;
        default:
            if (op->type == CDISASM_SPARC_OP_FPR) sp_reg(o, "%f", op->reg);
            else if (op->type == CDISASM_SPARC_OP_IMM) sp_num(o, op->value, hex);
            break;
    }
}

size_t CDISASM_CALL cdisasm_sparc_format_operand(const cdisasm_sparc_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                size_t capacity)
{
    sparc_out o;
    o.p = text;
    o.cap = text ? capacity : 0;
    o.len = 0;
    if (!instruction || index >= instruction->operand_count) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    sp_operand(&o, instruction, &instruction->operand[index], options);
    if (o.cap) o.p[o.len < o.cap ? o.len : o.cap - 1] = 0;
    return o.len;
}

size_t CDISASM_CALL cdisasm_sparc_format(const cdisasm_sparc_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    sparc_out o;
    const unsigned char *t;
    const char *name;
    uint32_t k = 0;
    o.p = text;
    o.cap = text ? capacity : 0;
    o.len = 0;
    if (!instruction || instruction->form_id >= cdisasm_sparc_form_count() || !(name = cdisasm_sparc_name(instruction->name_id))) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    sp_put(&o, name);
    t = (const unsigned char *)cdisasm_sparc_template(instruction->template_id);
    if (t && *t) {
        sp_put(&o, " ");
        for (; *t; ++t) {
            if (*t >= 0x80u) {
                if (k < instruction->operand_count) sp_operand(&o, instruction, &instruction->operand[k], options);
                ++k;
            } else {
                char c[2] = {(char)*t, 0};
                sp_put(&o, c);
            }
        }
    }
    /* "membar" with an empty mask */
    while (o.len && o.len <= o.cap && o.cap && o.p[o.len - 1] == ' ') --o.len;
    if (o.cap) o.p[o.len < o.cap ? o.len : o.cap - 1] = 0;
    return o.len;
}
