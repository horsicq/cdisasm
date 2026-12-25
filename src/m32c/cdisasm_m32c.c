/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas M16C / M32C decoder: a table of forms (tools/data/m32c/) tried in
 * order for the first opcode byte; a form matches when its fixed opcode
 * bits match and every operand decodes. */
#include "cdisasm/cdisasm_m32c.h"

#include <string.h>

#include "generated/m32c_forms.inc"

#define R_(x) CDISASM_M32C_REG_##x
#define NOREG CDISASM_M32C_REG_NONE

static const char *const m32c_cpu_names[CDISASM_M32C_CPU_COUNT] = {"m16c", "m32c"};
static const char *const m32c_registers[CDISASM_M32C_REG_COUNT] = {"r0l", "r0h", "r1l", "r1h", "r0", "r1", "r2", "r3",
                                                                   "a0", "a1", "r2r0", "r3r1", "a1a0", "sb", "fb", "sp"};

/* M16C general modes 0-5 by size */
static const uint8_t m16c_regs[CDISASM_M32C_SIZE_COUNT][6] = {
    {R_(R0L), R_(R0H), R_(R1L), R_(R1H), R_(A0), R_(A1)},
    {R_(R0), R_(R1), R_(R2), R_(R3), R_(A0), R_(A1)},
    {NOREG, NOREG, NOREG, NOREG, NOREG, NOREG},
    {R_(R2R0), R_(R3R1), NOREG, NOREG, R_(A1A0), NOREG},
    {R_(R0), R_(R1), R_(R2), R_(R3), R_(A0), R_(A1)},
    {R_(R2R0), R_(R3R1), NOREG, NOREG, R_(A1A0), NOREG},
};
/* M32C general modes 16-19 by size */
static const uint8_t m32c_regs[CDISASM_M32C_SIZE_COUNT][4] = {
    {R_(R0H), R_(R1H), R_(R0L), R_(R1L)},
    {R_(R2), R_(R3), R_(R0), R_(R1)},
    {NOREG, NOREG, R_(R2R0), R_(R3R1)},
    {NOREG, NOREG, NOREG, NOREG},
    {NOREG, NOREG, NOREG, NOREG},
    {NOREG, NOREG, NOREG, NOREG},
};

#define FREG_TABLES 9u
static const struct {
    uint8_t count;
    uint8_t reg[6];
} m32c_freg[FREG_TABLES] = {
    {2, {R_(R0L), R_(R0H)}},                               /* rlh */
    {2, {R_(A0), R_(A1)}},                                 /* a */
    {4, {R_(R0L), R_(R0H), R_(R1L), R_(R1H)}},             /* b4 */
    {4, {R_(R0), R_(R1), R_(R2), R_(R3)}},                 /* w4 */
    {6, {R_(R0), R_(R1), R_(R2), R_(R3), R_(A0), R_(A1)}}, /* mova */
    {2, {R_(R2R0), R_(R3R1)}},                             /* l2 */
    {6, {R_(R0L), R_(R1L), R_(A0), R_(A1), R_(R0H), R_(R1H)}}, /* xb */
    {6, {R_(R0), R_(R1), R_(A0), R_(A1), R_(R2), R_(R3)}}, /* xw */
    {4, {R_(R2R0), R_(R3R1), R_(A0), R_(A1)}},             /* mova32 */
};

#define CREG_TABLES 4u
static const char *const m32c_cregs[CREG_TABLES][8] = {
    {NULL, "intbl", "intbh", "flg", "isp", "sp", "sb", "fb"},      /* m16 */
    {"dct0", "dct1", "flg", "svf", "drc0", "drc1", "dmd0", "dmd1"}, /* m32a */
    {"intb", "sp", "sb", "fb", "svp", "vct", NULL, "isp"},         /* m32b */
    {NULL, NULL, "dma0", "dma1", "dra0", "dra1", "dsa0", "dsa1"},  /* m32c */
};

#define REGLIST_TABLES 4u
/* register of bit 0..7 */
static const char *const m32c_reglists[REGLIST_TABLES][8] = {
    {"fb", "sb", "a1", "a0", "r3", "r2", "r1", "r0"}, /* M16C pushm */
    {"r0", "r1", "r2", "r3", "a0", "a1", "sb", "fb"}, /* M16C popm */
    {"fb", "sb", "a1", "a0", "r3", "r2", "r1", "r0"}, /* M32C pushm */
    {"r0", "r1", "r2", "r3", "a0", "a1", "sb", "fb"}, /* M32C popm */
};

const char *CDISASM_CALL cdisasm_m32c_register_name(uint32_t reg)
{
    return reg < CDISASM_M32C_REG_COUNT ? m32c_registers[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_m32c_fixed_text(uint32_t text_id)
{
    return text_id < CDISASM_M32C_FIXED_COUNT ? m32c_fixed[text_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_m32c_fixed_count(void)
{
    return CDISASM_M32C_FIXED_COUNT;
}

const char *CDISASM_CALL cdisasm_m32c_creg_name(uint32_t table, uint32_t value)
{
    return table < CREG_TABLES && value < 8u ? m32c_cregs[table][value] : NULL;
}

uint32_t CDISASM_CALL cdisasm_m32c_freg(uint32_t table, uint32_t value)
{
    return table < FREG_TABLES && value < m32c_freg[table].count ? m32c_freg[table].reg[value] : NOREG;
}

const char *CDISASM_CALL cdisasm_m32c_reglist_name(uint32_t table, uint32_t bit)
{
    return table < REGLIST_TABLES && bit < 8u ? m32c_reglists[table][bit] : NULL;
}

static int m32c_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_m32c_cpu_name(cdisasm_m32c_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_M32C || (cpu_id & 0xFFFFu) >= CDISASM_M32C_CPU_COUNT) return NULL;
    return m32c_cpu_names[cpu_id & 0xFFFFu];
}

cdisasm_m32c_cpu_id CDISASM_CALL cdisasm_m32c_cpu_from_name(const char *name)
{
    static const struct {
        const char *name;
        uint32_t id;
    } aliases[] = {{"m16c/60", 0}, {"m16c60", 0}, {"r8c", 0}, {"m32c/80", 1}, {"m32c80", 1}, {"m32cm", 1}, {"m16c/80", 1}};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_M32C_CPU_COUNT; ++i)
        if (m32c_lower_equal(name, m32c_cpu_names[i])) return CDISASM_CPU_GROUP_M32C | i;
    for (i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i)
        if (m32c_lower_equal(name, aliases[i].name)) return CDISASM_CPU_GROUP_M32C | aliases[i].id;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_m32c_cpu_decode_flag_mask(cdisasm_m32c_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_m32c_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_m32c_form_count(void)
{
    return CDISASM_M32C_FORM_COUNT;
}

const cdisasm_m32c_form *CDISASM_CALL cdisasm_m32c_forms(void)
{
    return m32c_forms;
}

const char *CDISASM_CALL cdisasm_m32c_name(uint32_t name_id)
{
    return name_id < CDISASM_M32C_NAME_COUNT ? m32c_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_m32c_name_count(void)
{
    return CDISASM_M32C_NAME_COUNT;
}

static void m32c_set(cdisasm_m32c_operand *op, uint32_t mode, uint32_t reg, uint32_t size)
{
    op->mode = (uint8_t)mode;
    op->reg = (uint8_t)reg;
    op->size = (uint8_t)size;
}

int CDISASM_CALL cdisasm_m32c_general_mode(uint32_t cpu, uint32_t size, uint32_t mode, cdisasm_m32c_operand *op)
{
    if (!op || size >= CDISASM_M32C_SIZE_COUNT) return 0;
    if (cpu == 0) {
        if (mode > 15u) return 0;
        if (mode < 6u) {
            if (m16c_regs[size][mode] == NOREG) return 0;
            m32c_set(op, CDISASM_M32C_AM_REG, m16c_regs[size][mode], 0);
        } else if (mode < 8u) m32c_set(op, CDISASM_M32C_AM_AN, R_(A0) + (mode & 1u), 0);
        else if (mode < 10u) m32c_set(op, CDISASM_M32C_AM_DSP_AN, R_(A0) + (mode & 1u), 1);
        else if (mode == 10u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 1);
        else if (mode == 11u) m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 1);
        else if (mode < 14u) m32c_set(op, CDISASM_M32C_AM_DSP_AN, R_(A0) + (mode & 1u), size >= CDISASM_M32C_SIZE_JW ? 3 : 2);
        else if (mode == 14u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 2);
        else m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 2);
        return 1;
    }
    if (cpu != 1 || mode > 19u) return 0;
    if (mode < 2u) m32c_set(op, CDISASM_M32C_AM_AN, R_(A0) + mode, 0);
    else if (mode < 4u) m32c_set(op, CDISASM_M32C_AM_REG, R_(A0) + (mode & 1u), 0);
    else if (mode < 6u) m32c_set(op, CDISASM_M32C_AM_DSP_AN, R_(A0) + (mode & 1u), 1);
    else if (mode == 6u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 1);
    else if (mode == 7u) m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 1);
    else if (mode < 10u) m32c_set(op, CDISASM_M32C_AM_DSP_AN, R_(A0) + (mode & 1u), 2);
    else if (mode == 10u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 2);
    else if (mode == 11u) m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 2);
    else if (mode < 14u) m32c_set(op, CDISASM_M32C_AM_DSP_AN, R_(A0) + (mode & 1u), 3);
    else if (mode == 14u) m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 3);
    else if (mode == 15u) m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 2);
    else {
        if (m32c_regs[size][mode - 16u] == NOREG) return 0;
        m32c_set(op, CDISASM_M32C_AM_REG, m32c_regs[size][mode - 16u], 0);
    }
    return 1;
}

int CDISASM_CALL cdisasm_m32c_short_mode(uint32_t table, uint32_t value, cdisasm_m32c_operand *op)
{
    if (!op) return 0;
    switch (table) {
        case 0: /* m16s2 */
            if (value == 1u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 1);
            else if (value == 2u) m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 1);
            else if (value == 3u) m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 2);
            else return 0;
            return 1;
        case 1: /* m16s3 */
            if (value == 3u) m32c_set(op, CDISASM_M32C_AM_REG, R_(R0H), 0);
            else if (value == 4u) m32c_set(op, CDISASM_M32C_AM_REG, R_(R0L), 0);
            else if (value == 5u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 1);
            else if (value == 6u) m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 1);
            else if (value == 7u) m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 2);
            else return 0;
            return 1;
        case 2: /* m32sb */
        case 3: /* m32sw */
        case 4: /* m32sm: memory only */
            if (value == 0u && table != 4u) m32c_set(op, CDISASM_M32C_AM_REG, table == 2u ? R_(R0L) : R_(R0), 0);
            else if (value == 1u) m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 2);
            else if (value == 2u) m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 1);
            else if (value == 3u) m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 1);
            else return 0;
            return 1;
        default: return 0;
    }
}

int CDISASM_CALL cdisasm_m32c_bit_mode(uint32_t sub, uint32_t value, cdisasm_m32c_operand *op)
{
    if (!op) return 0;
    if (sub == 0u) { /* M16C: the general modes with word registers; bit numbers in the byte / word that follows */
        if (!cdisasm_m32c_general_mode(0, CDISASM_M32C_SIZE_W, value, op)) return 0;
        /* bitstyle: 0 "bit,base" with bit = low 3 bits; 1 the whole value before the register; 2 the whole value as displacement; 3 none */
        if (op->mode == CDISASM_M32C_AM_REG) {
            op->bitstyle = 1;
            op->size = 1;
        } else if (op->mode == CDISASM_M32C_AM_AN) op->bitstyle = 3;
        else if (op->mode == CDISASM_M32C_AM_DSP_AN) op->bitstyle = 2;
        else op->bitstyle = 0;
        return 1;
    }
    if (sub == 1u) { /* M32C: the general modes; the bit number is in the opcode */
        if (!cdisasm_m32c_general_mode(1, CDISASM_M32C_SIZE_B, value, op)) return 0;
        op->bitstyle = 4;
        return 1;
    }
    return 0;
}

static int64_t m32c_sext(uint32_t value, unsigned bits)
{
    uint32_t sign;
    if (bits >= 32) return (int64_t)(int32_t)value;
    sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int64_t)(int32_t)((value ^ sign) - sign);
}

static int m32c_read(const uint8_t *code, size_t code_size, uint32_t *at, uint32_t count, uint32_t *raw)
{
    uint32_t i, v = 0;
    if (*at + count > code_size || *at + count > 15u) return 0;
    for (i = 0; i < count; ++i) v |= (uint32_t)code[*at + i] << (8u * i);
    *at += count;
    *raw = v;
    return 1;
}

static int m32c_try(const cdisasm_m32c_form *form, uint32_t cpu, const uint8_t *code, size_t code_size, uint64_t address, cdisasm_m32c_instruction *in)
{
    uint32_t word = 0, i, k, at = form->head, count = 0;
    if (code_size < form->min_length) return 0;
    for (i = 0; i < form->head; ++i) word |= (uint32_t)code[i] << (24u - 8u * i);
    if ((word & form->mask) != form->value) return 0;
    memset(in->operand, 0, sizeof(in->operand));
    in->branch_target = 0;
    for (k = 0; k < form->operand_count; ++k) {
        const cdisasm_m32c_form_operand *fo = NULL;
        cdisasm_m32c_operand *op;
        uint32_t field = 0, raw = 0, index = 0;
        for (i = 0; i < form->operand_count; ++i)
            if (form->operand[i].order == k) {
                fo = &form->operand[i];
                index = i;
            }
        if (!fo) return 0;
        op = &in->operand[index];
        if (fo->width) {
            field = (word >> fo->shift) & ((1u << fo->width) - 1u);
            if (fo->width2) field = field << fo->width2 | ((word >> fo->shift2) & ((1u << fo->width2) - 1u));
        }
        op->kind = fo->kind;
        op->sub = fo->sub;
        op->reg = NOREG;
        op->bit = CDISASM_M32C_NO_BIT;
        op->field = (uint16_t)field;
        op->form_index = (uint8_t)index;
        op->offset = (uint8_t)at;
        switch (fo->kind) {
            case CDISASM_M32C_OPK_FIXED:
                op->mode = CDISASM_M32C_AM_FIXED;
                op->value = (int64_t)fo->arg;
                break;
            case CDISASM_M32C_OPK_GEN:
                if (field > 31u || !(fo->arg >> field & 1u) || !cdisasm_m32c_general_mode(cpu, fo->sub, field, op)) return 0;
                if (!m32c_read(code, code_size, &at, op->size, &raw)) return 0;
                op->value = op->mode == CDISASM_M32C_AM_DSP_FB ? m32c_sext(raw, 8u * op->size) : (int64_t)raw;
                break;
            case CDISASM_M32C_OPK_SHORT:
                if (field > 31u || !(fo->arg >> field & 1u) || !cdisasm_m32c_short_mode(fo->sub, field, op)) return 0;
                if (!m32c_read(code, code_size, &at, op->size, &raw)) return 0;
                op->value = op->mode == CDISASM_M32C_AM_DSP_FB ? m32c_sext(raw, 8u * op->size) : (int64_t)raw;
                break;
            case CDISASM_M32C_OPK_BIT:
                if (field > 31u || !(fo->arg >> field & 1u) || !cdisasm_m32c_bit_mode(fo->sub, field, op)) return 0;
                if (!m32c_read(code, code_size, &at, op->size, &raw)) return 0;
                if (op->bitstyle == 0) { /* bit,base */
                    op->bit = (uint8_t)(raw & 7u);
                    op->value = op->mode == CDISASM_M32C_AM_DSP_FB ? m32c_sext(raw, 8u * op->size) >> 3 : (int64_t)(raw >> 3);
                } else op->value = op->mode == CDISASM_M32C_AM_DSP_FB ? m32c_sext(raw, 8u * op->size) : (int64_t)raw;
                break;
            case CDISASM_M32C_OPK_IMM:
                if (!m32c_read(code, code_size, &at, fo->arg, &raw)) return 0;
                op->mode = CDISASM_M32C_AM_IMM;
                op->size = (uint8_t)fo->arg;
                op->value = fo->sub == CDISASM_M32C_IMM_SIGNED ? m32c_sext(raw, 8u * fo->arg) : (int64_t)raw;
                break;
            case CDISASM_M32C_OPK_FIMM:
                op->mode = CDISASM_M32C_AM_IMM;
                raw = field;
                if (fo->sub == CDISASM_M32C_FIMM_SIGNED) op->value = m32c_sext(field, (unsigned)(fo->width + fo->width2));
                else if (fo->sub == CDISASM_M32C_FIMM_NEGATED) op->value = -m32c_sext(field, (unsigned)(fo->width + fo->width2));
                else if (fo->sub == CDISASM_M32C_FIMM_SHIFT) op->value = field & 8u ? -(int64_t)((field & 7u) + 1u) : (int64_t)(field + 1u);
                else if (fo->sub == CDISASM_M32C_FIMM_PLUS1) op->value = (int64_t)field + 1;
                else if (fo->sub == CDISASM_M32C_FIMM_BTSTS) op->value = (int64_t)((field + 1u) & 7u);
                else op->value = (int64_t)field;
                break;
            case CDISASM_M32C_OPK_LABEL:
                if (!m32c_read(code, code_size, &at, fo->arg, &raw)) return 0;
                op->mode = CDISASM_M32C_AM_LABEL;
                op->size = (uint8_t)fo->arg;
                op->value = (int64_t)(uint32_t)((uint32_t)address + (fo->sub ? fo->sub - 1u : op->offset) + (uint32_t)m32c_sext(raw, 8u * fo->arg));
                in->branch_target = (uint64_t)op->value;
                break;
            case CDISASM_M32C_OPK_FLABEL:
                op->mode = CDISASM_M32C_AM_LABEL;
                op->value = (int64_t)(uint32_t)((uint32_t)address + fo->arg + field);
                in->branch_target = (uint64_t)op->value;
                break;
            case CDISASM_M32C_OPK_ALABEL:
                if (!m32c_read(code, code_size, &at, fo->arg, &raw)) return 0;
                op->mode = CDISASM_M32C_AM_LABEL;
                op->size = (uint8_t)fo->arg;
                op->value = (int64_t)raw;
                in->branch_target = raw;
                break;
            case CDISASM_M32C_OPK_DSPX:
                switch (fo->sub) {
                    case CDISASM_M32C_DSPX_SP8: m32c_set(op, CDISASM_M32C_AM_DSP_SP, R_(SP), 1); break;
                    case CDISASM_M32C_DSPX_ABS20: m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 3); break;
                    case CDISASM_M32C_DSPX_D20A0: m32c_set(op, CDISASM_M32C_AM_DSP_AN, R_(A0), 3); break;
                    case CDISASM_M32C_DSPX_SB8: m32c_set(op, CDISASM_M32C_AM_DSP_SB, R_(SB), 1); break;
                    case CDISASM_M32C_DSPX_ABS16: m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 2); break;
                    case CDISASM_M32C_DSPX_ABS24: m32c_set(op, CDISASM_M32C_AM_ABS, NOREG, 3); break;
                    case CDISASM_M32C_DSPX_FB8: m32c_set(op, CDISASM_M32C_AM_DSP_FB, R_(FB), 1); break;
                    default: return 0;
                }
                if (!m32c_read(code, code_size, &at, op->size, &raw)) return 0;
                op->value = op->mode == CDISASM_M32C_AM_DSP_SP || op->mode == CDISASM_M32C_AM_DSP_FB ? m32c_sext(raw, 8u * op->size) : (int64_t)raw;
                break;
            case CDISASM_M32C_OPK_FREG:
                op->mode = CDISASM_M32C_AM_REG;
                op->reg = (uint8_t)cdisasm_m32c_freg(fo->sub, field);
                if (op->reg == NOREG || !(fo->arg >> field & 1u)) return 0;
                break;
            case CDISASM_M32C_OPK_CREG:
                if (!cdisasm_m32c_creg_name(fo->sub, field)) return 0;
                op->mode = CDISASM_M32C_AM_CREG;
                op->value = (int64_t)field;
                break;
            case CDISASM_M32C_OPK_FLAG:
                op->mode = CDISASM_M32C_AM_FLAG;
                op->value = (int64_t)(field & 7u);
                break;
            case CDISASM_M32C_OPK_REGLIST:
                if (!m32c_read(code, code_size, &at, 1, &raw)) return 0;
                op->mode = CDISASM_M32C_AM_REGLIST;
                op->size = 1;
                op->value = (int64_t)raw;
                break;
            case CDISASM_M32C_OPK_KEY:
                if (!m32c_read(code, code_size, &at, 1, &raw) || raw != fo->arg) return 0;
                op->size = 1;
                break;
            default: return 0;
        }
        op->raw = raw;
    }
    for (i = 0; i < form->operand_count; ++i)
        if (form->operand[i].kind != CDISASM_M32C_OPK_KEY) count = i + 1u;
    in->operand_count = (uint8_t)count;
    in->length = (uint8_t)at;
    return 1;
}

static uint32_t m32c_decode_plain(uint32_t cpu, const uint8_t *code, size_t code_size, uint64_t address, cdisasm_m32c_instruction *in)
{
    uint32_t i, first, last;
    if (!code_size) return 0;
    first = m32c_start[cpu * 256u + code[0]];
    last = m32c_start[cpu * 256u + code[0] + 1u];
    for (i = first; i < last; ++i) {
        const cdisasm_m32c_form *form = &m32c_forms[m32c_first[i]];
        if (m32c_try(form, cpu, code, code_size, address, in)) {
            in->form_id = m32c_first[i];
            in->name_id = form->name_id;
            in->flags = form->flags;
            return in->length;
        }
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_m32c_decode(cdisasm_m32c_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_m32c_instruction *in)
{
    uint32_t cpu, length;
    (void)flags;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_m32c_cpu_name(cpu_id) || !code || !code_size || mode) return 0;
    cpu = cpu_id & 0xFFFFu;
    length = m32c_decode_plain(cpu, code, code_size, address, in);
    if (!length) {
        memset(in, 0, sizeof(*in));
        return 0;
    }
    in->address = address;
    in->cpu = (uint8_t)cpu;
    memcpy(in->bytes, code, length < sizeof(in->bytes) ? length : sizeof(in->bytes));
    return length;
}
