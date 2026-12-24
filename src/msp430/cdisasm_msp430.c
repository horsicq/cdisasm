/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * MSP430 decoder: a table of forms (tools/data/msp430/), looked up per high
 * byte of the first word; the operand kind of a form decides which
 * addressing modes are valid and how many extension words they take. */
#include "cdisasm/cdisasm_msp430.h"

#include <string.h>

#include "generated/msp430_forms.inc"

static const char *const msp430_cpu_names[CDISASM_MSP430_CPU_COUNT] = {"msp430", "msp430x"};

static int msp430_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_msp430_cpu_name(cdisasm_msp430_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_MSP430 || ordinal >= CDISASM_MSP430_CPU_COUNT) return NULL;
    return msp430_cpu_names[ordinal];
}

cdisasm_msp430_cpu_id CDISASM_CALL cdisasm_msp430_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_MSP430_CPU_COUNT; ++i)
        if (msp430_lower_equal(name, msp430_cpu_names[i])) return CDISASM_CPU_GROUP_MSP430 | i;
    if (msp430_lower_equal(name, "generic")) return CDISASM_MSP430_CPU_MSP430;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_msp430_cpu_decode_flag_mask(cdisasm_msp430_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_msp430_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_msp430_form_count(void)
{
    return CDISASM_MSP430_FORM_COUNT;
}

const cdisasm_msp430_form *CDISASM_CALL cdisasm_msp430_forms(void)
{
    return msp430_forms;
}

uint32_t CDISASM_CALL cdisasm_msp430_alias_count(void)
{
    return CDISASM_MSP430_ALIAS_COUNT;
}

const cdisasm_msp430_alias *CDISASM_CALL cdisasm_msp430_aliases(void)
{
    return msp430_aliases;
}

const char *CDISASM_CALL cdisasm_msp430_name(uint32_t name_id)
{
    return name_id < CDISASM_MSP430_NAME_COUNT ? msp430_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_msp430_name_count(void)
{
    return CDISASM_MSP430_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_msp430_find_form(uint32_t first_word)
{
    uint32_t hb = (first_word >> 8) & 0xFFu, i;
    for (i = msp430_lookup_first[hb]; i < msp430_lookup_first[hb + 1]; ++i) {
        const cdisasm_msp430_form *f = &msp430_forms[msp430_lookup_form[i]];
        if ((first_word & f->mask) == f->match) return msp430_lookup_form[i];
    }
    return 0xFFFFFFFFu;
}

/* The addressing modes LLVM 21 decodes per operand kind (found by probing
 * every first word); 0 = invalid. */
static uint32_t msp430_mode(uint32_t kind, uint32_t as, uint32_t reg)
{
    switch (kind) {
        case CDISASM_MSP430_KIND_SRC:
            if (as == 0) return reg == 3 ? CDISASM_MSP430_MODE_CONSTANT : CDISASM_MSP430_MODE_REGISTER;
            if (reg == 3) return CDISASM_MSP430_MODE_CONSTANT;
            if (as == 1) return reg == 0 ? CDISASM_MSP430_MODE_SYMBOLIC : reg == 2 ? CDISASM_MSP430_MODE_ABSOLUTE : CDISASM_MSP430_MODE_INDEXED;
            if (reg == 2) return CDISASM_MSP430_MODE_CONSTANT;
            if (as == 2) return reg == 0 ? 0 : CDISASM_MSP430_MODE_INDIRECT;
            return reg == 0 ? CDISASM_MSP430_MODE_IMMEDIATE : CDISASM_MSP430_MODE_POSTINC;
        case CDISASM_MSP430_KIND_DST:
            if (as == 0) return CDISASM_MSP430_MODE_REGISTER;
            return reg == 0 ? CDISASM_MSP430_MODE_SYMBOLIC : reg == 2 ? CDISASM_MSP430_MODE_ABSOLUTE : CDISASM_MSP430_MODE_INDEXED;
        case CDISASM_MSP430_KIND_RMW:
        case CDISASM_MSP430_KIND_CALL:
            if (as == 0) return CDISASM_MSP430_MODE_REGISTER;
            if (as == 1)
                return reg == 0 ? CDISASM_MSP430_MODE_SYMBOLIC
                       : reg == 2 ? CDISASM_MSP430_MODE_ABSOLUTE
                       : reg == 3 ? 0
                                  : CDISASM_MSP430_MODE_INDEXED;
            if (reg == 0) return as == 3 && kind == CDISASM_MSP430_KIND_CALL ? CDISASM_MSP430_MODE_IMMEDIATE : 0;
            return as == 2 ? CDISASM_MSP430_MODE_INDIRECT : CDISASM_MSP430_MODE_POSTINC;
        case CDISASM_MSP430_KIND_PUSH:
            if (as == 0) return CDISASM_MSP430_MODE_REGISTER;
            if (reg == 3 || (reg == 2 && as >= 2)) return CDISASM_MSP430_MODE_CONSTANT;
            if (as == 1) return 0;
            if (reg == 0) return as == 3 ? CDISASM_MSP430_MODE_IMMEDIATE : 0;
            /* push @rN / @rN+: llvm-objdump-21 crashes on these words */
            return as == 2 ? CDISASM_MSP430_MODE_INDIRECT : CDISASM_MSP430_MODE_POSTINC;
        default: return 0;
    }
}

int CDISASM_CALL cdisasm_msp430_mode_valid(uint32_t kind, uint32_t as, uint32_t reg)
{
    return as < 4 && reg < 16 && msp430_mode(kind, as, reg) != 0;
}

static int64_t msp430_constant(uint32_t as, uint32_t reg)
{
    static const int8_t cg2[4] = {0, 1, 2, -1};
    static const int8_t cg1[4] = {0, 0, 4, 8};
    return reg == 3 ? cg2[as] : cg1[as];
}

static uint16_t msp430_alias(uint32_t form_id, uint32_t word)
{
    uint32_t i;
    for (i = 0; i < CDISASM_MSP430_ALIAS_COUNT; ++i) {
        const cdisasm_msp430_alias *a = &msp430_aliases[i];
        if (a->form_id == form_id && (word & a->mask) == a->match) return a->name_id == 0xFFFFu ? 0 : (uint16_t)(i + 1);
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_msp430_decode(cdisasm_msp430_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                           uint64_t address, const cdisasm_decode_flags *flags, cdisasm_msp430_instruction *instruction)
{
    uint32_t word, id, i, length = 2;
    const cdisasm_msp430_form *form;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_msp430_cpu_name(cpu_id) || !code || code_size < 2) return 0;
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8;
    id = cdisasm_msp430_find_form(word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &msp430_forms[id];
    instruction->address = address;
    instruction->word[0] = (uint16_t)word;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = (uint16_t)(form->name_id + (form->has_byte && (word & 0x40u) ? 1u : 0u));
    instruction->flags = form->flags;
    if (form->has_byte && (word & 0x40u)) instruction->flags |= CDISASM_MSP430_FLAG_BYTE;
    instruction->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        uint32_t kind = form->kind[i], as, reg, m;
        cdisasm_msp430_operand *op = &instruction->operand[i];
        if (kind == CDISASM_MSP430_KIND_JUMP) {
            int32_t off = (int32_t)(word & 0x3FFu);
            if (off & 0x200) off -= 0x400;
            op->mode = CDISASM_MSP430_MODE_JUMP;
            op->value = 2 + 2 * (int64_t)off;
            op->target = address + (uint64_t)op->value;
            instruction->branch_target = op->target;
            continue;
        }
        if (kind == CDISASM_MSP430_KIND_SRC) {
            reg = (word >> 8) & 15u;
            as = (word >> 4) & 3u;
        } else if (kind == CDISASM_MSP430_KIND_DST) {
            reg = word & 15u;
            as = (word >> 7) & 1u;
        } else {
            reg = word & 15u;
            as = (word >> 4) & 3u;
        }
        /* LLVM 21 does not decode MOV @Rn+ with an indexed, symbolic or absolute destination */
        m = msp430_mode(kind, as, reg);
        if (kind == CDISASM_MSP430_KIND_DST && as == 1 && id == MSP430_FORM_MOV && instruction->operand[0].mode == CDISASM_MSP430_MODE_POSTINC) m = 0;
        if (!m || (kind == CDISASM_MSP430_KIND_PUSH && (word & 0x40u) && as != 0)) {
            memset(instruction, 0, sizeof(*instruction));
            return 0;
        }
        op->mode = (uint8_t)m;
        op->reg = (uint8_t)reg;
        op->as = (uint8_t)as;
        if (m == CDISASM_MSP430_MODE_CONSTANT) op->value = msp430_constant(as, reg);
        if (m == CDISASM_MSP430_MODE_INDEXED || m == CDISASM_MSP430_MODE_SYMBOLIC || m == CDISASM_MSP430_MODE_ABSOLUTE ||
            m == CDISASM_MSP430_MODE_IMMEDIATE) {
            uint32_t ext;
            if (code_size < length + 2u) {
                memset(instruction, 0, sizeof(*instruction));
                return 0;
            }
            ext = (uint32_t)code[length] | (uint32_t)code[length + 1] << 8;
            instruction->word[length / 2] = (uint16_t)ext;
            op->value = m == CDISASM_MSP430_MODE_IMMEDIATE ? (int64_t)ext : (int64_t)(int16_t)ext;
            if (m == CDISASM_MSP430_MODE_SYMBOLIC) op->target = (address + length + (uint64_t)op->value) & 0xFFFFu;
            length += 2;
        }
    }
    instruction->length = (uint8_t)length;
    /* a write to r0 is a branch */
    if (form->operand_count == 2 && instruction->operand[1].mode == CDISASM_MSP430_MODE_REGISTER && instruction->operand[1].reg == 0 &&
        id != MSP430_FORM_CMP && id != MSP430_FORM_BIT) {
        instruction->flags |= CDISASM_MSP430_FLAG_BRANCH;
        if (id == MSP430_FORM_MOV && instruction->operand[0].mode == CDISASM_MSP430_MODE_POSTINC && instruction->operand[0].reg == 1)
            instruction->flags |= CDISASM_MSP430_FLAG_RETURN;
        else
            instruction->flags |= CDISASM_MSP430_FLAG_INDIRECT;
    }
    if (form->flags & CDISASM_MSP430_FLAG_CALL) instruction->flags |= CDISASM_MSP430_FLAG_INDIRECT;
    instruction->alias_id = msp430_alias(id, word);
    return length;
}
