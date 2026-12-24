/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AMDGPU operands: template walk (validity, literal, operand list) and the
 * operand text as LLVM prints it. */
#include "cdisasm_amdgpu_internal.h"

#include <stdio.h>
#include <string.h>


#define AMDGPU_ANNOT_PRE "/*Invalid register, operand has '"
#define AMDGPU_ANNOT_POST "' register class*/"

static size_t amdgpu_cat(char *out, size_t cap, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (at < cap) {
        size_t k = cap - at - 1 < n ? cap - at - 1 : n;
        memcpy(out + at, s, k);
        out[at + k] = 0;
    }
    return at + n;
}

/* Register tuple: SGPR/TTMP ranges of 3 or more registers; aligned down like LLVM. */
static size_t amdgpu_tuple(uint32_t cpu, uint32_t code, uint32_t width, char *out, size_t cap)
{
    uint32_t align = width >= 4 ? 4u : width == 2 ? 2u : 1u;
    uint32_t ttmp0 = amdgpu_ttmp_first[cpu], nttmp = amdgpu_ttmp_count[cpu];
    if (code == amdgpu_null_code[cpu] && amdgpu_null_code[cpu]) return (size_t)snprintf(out, cap, "null");
    if (code <= 105) {
        uint32_t a = code & ~(align - 1u);
        if (a + width - 1u > 105u) return 0;
        return (size_t)snprintf(out, cap, "s[%u:%u]", (unsigned)a, (unsigned)(a + width - 1u));
    }
    if (nttmp && code >= ttmp0 && code < ttmp0 + nttmp) {
        uint32_t a = (code - ttmp0) & ~(align - 1u);
        if (width > 16u) width = 16u; /* LLVM: a 1024-bit operand on ttmp0 prints ttmp[0:15] */
        if (a + width - 1u >= 16u) return 0; /* LLVM's tuples reach ttmp15 (gfx6-8 have 12 ttmps) */
        return (size_t)snprintf(out, cap, "ttmp[%u:%u]", (unsigned)a, (unsigned)(a + width - 1u));
    }
    return 0;
}

static size_t amdgpu_scalar_text(uint32_t cpu, uint32_t code, uint32_t width, char *out, size_t cap)
{
    const char *n;
    if (width <= 2) {
        n = amdgpu_reg_name(cpu, code, width);
        if (!n) return 0;
        return (size_t)snprintf(out, cap, "%s", n);
    }
    return amdgpu_tuple(cpu, code, width, out, cap);
}

static size_t amdgpu_vector_text(char prefix, uint32_t reg, uint32_t width, char *out, size_t cap)
{
    if (width <= 1) return (size_t)snprintf(out, cap, "%c%u", prefix, (unsigned)reg);
    return (size_t)snprintf(out, cap, "%c[%u:%u]", prefix, (unsigned)reg, (unsigned)(reg + width - 1u));
}

static uint32_t amdgpu_opnd_value(const cdisasm_amdgpu_instruction *in, uint32_t field)
{
    return amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, field);
}

/* The class's vector registers are AGPRs in this instruction. */
static int amdgpu_class_agpr(const cdisasm_amdgpu_instruction *in, const amdgpu_class *c)
{
    if (!c->accf) return 0;
    if (c->accf == 0xFFFFu) return 1;
    return (amdgpu_field_get(in->dword, CDISASM_AMDGPU_MAX_DWORDS, c->accf - 1u) >> c->accb) & 1u;
}

/* Base text of a class value (no annotation). */
static size_t amdgpu_class_text(const cdisasm_amdgpu_instruction *in, const amdgpu_class *c, uint32_t v, char *out, size_t cap)
{
    uint32_t cpu = in->cpu;
    uint32_t kind = c->kind;
    char vp = amdgpu_class_agpr(in, c) ? 'a' : 'v';
    if (kind == AMDGPU_CK_SDWA) kind = AMDGPU_CK_SRC, v ^= 256u;
    switch (kind) {
        case AMDGPU_CK_SRC:
            if (v >= 256) return amdgpu_vector_text(vp, v - 256, c->width, out, cap);
            if ((v >= 128 && v <= 208) || (v >= 240 && v <= 248)) return amdgpu_print_inline(v, c->optype, 0, out, cap);
            if (v == 255) return amdgpu_print_literal(in->literal, c->optype, out, cap);
            return amdgpu_scalar_text(cpu, v, c->width, out, cap);
        case AMDGPU_CK_SREG:
            return amdgpu_scalar_text(cpu, v << c->shift, c->width, out, cap);
        case AMDGPU_CK_VREG:
            return amdgpu_vector_text(vp, v, c->width, out, cap);
        case AMDGPU_CK_AREG:
            return amdgpu_vector_text('a', v, c->width, out, cap);
        case AMDGPU_CK_IMM:
            if (c->optype == AMDGPU_IMM_HEX) return (size_t)snprintf(out, cap, "0x%x", (unsigned)v);
            if (c->optype == AMDGPU_IMM_HEXDEC) return (size_t)snprintf(out, cap, v <= 64 ? "%u" : "0x%x", (unsigned)v);
            return (size_t)snprintf(out, cap, "%u", (unsigned)v);
        case AMDGPU_CK_LITK:
            if (c->optype == AMDGPU_OT_NONE) return (size_t)snprintf(out, cap, "0x%x", (unsigned)in->literal);
            return amdgpu_print_literal(in->literal, c->optype, out, cap);
        case AMDGPU_CK_SADDR:
            if (v == amdgpu_saddr_off[cpu]) return (size_t)snprintf(out, cap, "off");
            return amdgpu_scalar_text(cpu, v, c->width, out, cap);
        default:
            break;
    }
    if (cap) out[0] = 0;
    return 0;
}

static size_t amdgpu_annotated(const cdisasm_amdgpu_instruction *in, uint32_t class_id, uint32_t v, char *out, size_t cap)
{
    const amdgpu_class *c = amdgpu_class_at(class_id);
    size_t n;
    if (cap) out[0] = 0;
    if (!c) return 0;
    n = amdgpu_class_text(in, c, v, out, cap);
    if (amdgpu_bitmap_has(c->annot, v)) {
        n = amdgpu_cat(out, cap, n, AMDGPU_ANNOT_PRE);
        {
            /* LLVM names the AGPR register class when the operand's acc bit selects AGPRs */
            const char *cn = amdgpu_class_name(c->name);
            if (!strncmp(cn, "VReg_", 5) && amdgpu_class_agpr(in, c)) {
                n = amdgpu_cat(out, cap, n, "AReg_");
                cn += 5;
            }
            n = amdgpu_cat(out, cap, n, cn);
        }
        n = amdgpu_cat(out, cap, n, AMDGPU_ANNOT_POST);
    }
    if (amdgpu_bitmap_has(c->immnote, v)) n = amdgpu_cat(out, cap, n, "/*Invalid immediate*/");
    return n;
}

size_t amdgpu_operand_text(const cdisasm_amdgpu_instruction *in, uint32_t field, uint32_t class_id, uint32_t srcmod, char *out, size_t cap)
{
    char body[160] = {0};
    uint32_t v = field ? amdgpu_opnd_value(in, field - 1u) : 0;
    int neg = 0, abs_ = 0, sext = 0;
    size_t n = 0;
    if (srcmod && srcmod <= AMDGPU_SRCMOD_COUNT) {
        const amdgpu_srcmod *m = &amdgpu_srcmods[srcmod - 1];
        if (m->neg_field) neg = (amdgpu_opnd_value(in, m->neg_field - 1u) >> m->neg_bit) & 1;
        if (m->abs_field) abs_ = (amdgpu_opnd_value(in, m->abs_field - 1u) >> m->abs_bit) & 1;
        if (m->sext_field) sext = (amdgpu_opnd_value(in, m->sext_field - 1u) >> m->sext_bit) & 1;
    }
    amdgpu_annotated(in, class_id, v, body, sizeof(body));
    if (cap) out[0] = 0;
    /* LLVM: neg of a constant prints as neg(...), of a register as a leading minus */
    if (neg && !abs_ && !sext && (body[0] == '-' || (body[0] >= '0' && body[0] <= '9'))) {
        n = amdgpu_cat(out, cap, n, "neg(");
        n = amdgpu_cat(out, cap, n, body);
        return amdgpu_cat(out, cap, n, ")");
    }
    if (neg) n = amdgpu_cat(out, cap, n, "-");
    if (sext) n = amdgpu_cat(out, cap, n, "sext(");
    if (abs_) n = amdgpu_cat(out, cap, n, "|");
    n = amdgpu_cat(out, cap, n, body);
    if (abs_) n = amdgpu_cat(out, cap, n, "|");
    if (sext) n = amdgpu_cat(out, cap, n, ")");
    return n;
}

/* ---- template walk ---- */

static int amdgpu_class_uses_literal(const amdgpu_class *c, uint32_t v)
{
    return c && c->kind == AMDGPU_CK_SRC && v == 255;
}

uint32_t amdgpu_operands(cdisasm_amdgpu_instruction *in, uint32_t ndw, const uint8_t *code, size_t code_size)
{
    const cdisasm_amdgpu_form *form = &cdisasm_amdgpu_forms()[in->form_id];
    const uint16_t *t = amdgpu_templates[form->template_id];
    int literal = 0;
    uint32_t nops = 0;
    uint32_t len = 4u * ndw;
    while (*t != AMDGPU_T_END) {
        switch (*t) {
            case AMDGPU_T_TEXT: t += 2; break;
            case AMDGPU_T_OPND: {
                const amdgpu_class *c0 = amdgpu_class_at(t[2]);
                amdgpu_class cc;
                const amdgpu_class *c = &cc;
                uint32_t v = amdgpu_field_get(in->dword, ndw, t[1] - 1u);
                if (!c0 || amdgpu_bitmap_has(c0->invalid, v)) return 0;
                cc = *c0;
                if (cc.kind == AMDGPU_CK_SDWA) cc.kind = AMDGPU_CK_SRC, v ^= 256u;
                if (c->kind == AMDGPU_CK_SRC && c->width <= 2 && v < 256 && v != 255 && !((v >= 128 && v <= 208) || (v >= 240 && v <= 248)) &&
                    !amdgpu_reg_name(in->cpu, v, c->width))
                    return 0;
                if (amdgpu_class_uses_literal(c, v)) literal = 1;
                if (nops < CDISASM_AMDGPU_MAX_OPERANDS) {
                    cdisasm_amdgpu_operand *op = &in->operand[nops++];
                    op->field = (uint8_t)t[1];
                    op->count = c->width ? c->width : 1;
                    op->value = v;
                    if (c->kind == AMDGPU_CK_SRC && v >= 256) op->type = amdgpu_class_agpr(in, c) ? CDISASM_AMDGPU_OP_AGPR : CDISASM_AMDGPU_OP_VGPR, op->reg = (uint16_t)(v - 256);
                    else if (c->kind == AMDGPU_CK_SRC && v == 255) op->type = CDISASM_AMDGPU_OP_LITERAL;
                    else if (c->kind == AMDGPU_CK_SRC && ((v >= 128 && v <= 208) || (v >= 240 && v <= 248))) op->type = CDISASM_AMDGPU_OP_INLINE, op->reg = (uint16_t)v;
                    else if (c->kind == AMDGPU_CK_SRC || c->kind == AMDGPU_CK_SREG || c->kind == AMDGPU_CK_SADDR) {
                        uint32_t r = c->kind == AMDGPU_CK_SREG ? v << c->shift : v;
                        op->reg = (uint16_t)r;
                        op->type = r <= 105 && amdgpu_reg_name(in->cpu, r, 1) && amdgpu_reg_name(in->cpu, r, 1)[0] == 's' ? CDISASM_AMDGPU_OP_SGPR
                                   : (amdgpu_ttmp_count[in->cpu] && r >= amdgpu_ttmp_first[in->cpu] && r < amdgpu_ttmp_first[in->cpu] + amdgpu_ttmp_count[in->cpu])
                                       ? CDISASM_AMDGPU_OP_TTMP
                                       : CDISASM_AMDGPU_OP_SPECIAL;
                        if (op->type == CDISASM_AMDGPU_OP_TTMP) op->reg = (uint16_t)(r - amdgpu_ttmp_first[in->cpu]);
                    } else if (c->kind == AMDGPU_CK_VREG) op->type = amdgpu_class_agpr(in, c) ? CDISASM_AMDGPU_OP_AGPR : CDISASM_AMDGPU_OP_VGPR, op->reg = (uint16_t)v;
                    else if (c->kind == AMDGPU_CK_AREG) op->type = CDISASM_AMDGPU_OP_AGPR, op->reg = (uint16_t)v;
                    else op->type = CDISASM_AMDGPU_OP_IMM;
                    if (t[3] && t[3] <= AMDGPU_SRCMOD_COUNT) {
                        const amdgpu_srcmod *m = &amdgpu_srcmods[t[3] - 1];
                        if (m->neg_field && ((amdgpu_field_get(in->dword, ndw, m->neg_field - 1u) >> m->neg_bit) & 1)) op->modifiers |= CDISASM_AMDGPU_MOD_NEG;
                        if (m->abs_field && ((amdgpu_field_get(in->dword, ndw, m->abs_field - 1u) >> m->abs_bit) & 1)) op->modifiers |= CDISASM_AMDGPU_MOD_ABS;
                        if (m->sext_field && ((amdgpu_field_get(in->dword, ndw, m->sext_field - 1u) >> m->sext_bit) & 1)) op->modifiers |= CDISASM_AMDGPU_MOD_SEXT;
                    }
                }
                t += 4;
                break;
            }
            case AMDGPU_T_MOD: {
                const amdgpu_map *m = &amdgpu_maps[t[2]];
                uint32_t v = amdgpu_field_get(in->dword, ndw, t[1] - 1u);
                if (m->kind == AMDGPU_MAP_TABLE && (v >= m->count || !amdgpu_map_strings[m->first + v])) return 0;
                t += 3;
                break;
            }
            case AMDGPU_T_ZERO:
                if (amdgpu_field_get(in->dword, ndw, t[1] - 1u)) return 0;
                t += 2;
                break;
            case AMDGPU_T_ZBIT:
                if ((amdgpu_field_get(in->dword, ndw, t[1] - 1u) >> t[2]) & 1u) {
                    /* a bit of the encoding pattern itself (a second pattern: gfx10's gfx9-style v_fma_mix) */
                    uint32_t bit = amdgpu_field_table[t[1] - 1u].pos[0] + t[2];
                    if (bit >= 32u || !((amdgpu_dword0_mask(in->cpu, in->dword[0]) >> bit) & 1u)) return 0;
                }
                t += 3;
                break;
            case AMDGPU_T_SPECIAL:
                if (!amdgpu_special_valid(in, t[1], t[2], ndw)) return 0;
                if (nops < CDISASM_AMDGPU_MAX_OPERANDS && t[2]) {
                    cdisasm_amdgpu_operand *op = &in->operand[nops++];
                    op->type = CDISASM_AMDGPU_OP_IMM;
                    op->field = (uint8_t)t[2];
                    op->count = 1;
                    op->value = amdgpu_field_get(in->dword, ndw, t[2] - 1u);
                }
                t += 3;
                break;
            case AMDGPU_T_LITK:
                literal = 1;
                if (nops < CDISASM_AMDGPU_MAX_OPERANDS) {
                    cdisasm_amdgpu_operand *op = &in->operand[nops++];
                    op->type = CDISASM_AMDGPU_OP_LITERAL;
                    op->count = 1;
                }
                t += 2;
                break;
            default: return 0;
        }
    }
    if (literal) {
        uint32_t i;
        if (code_size < len + 4u || ndw >= CDISASM_AMDGPU_MAX_DWORDS) return 0;
        in->literal = (uint32_t)code[len] | (uint32_t)code[len + 1] << 8 | (uint32_t)code[len + 2] << 16 | (uint32_t)code[len + 3] << 24;
        in->dword[ndw] = in->literal;
        in->flags |= CDISASM_AMDGPU_FLAG_LITERAL;
        for (i = 0; i < nops; ++i)
            if (in->operand[i].type == CDISASM_AMDGPU_OP_LITERAL) in->operand[i].value = in->literal;
        len += 4;
    }
    in->operand_count = (uint8_t)nops;
    amdgpu_set_flags(in);
    return len;
}
