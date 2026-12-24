/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas RL78 decoder: a table of forms (tools/data/rl78/) indexed by
 * ES: prefix, opcode map and opcode byte. */
#include "cdisasm/cdisasm_rl78.h"

#include <string.h>

#include "generated/rl78_forms.inc"

static const char *const rl78_cpu_names[CDISASM_RL78_CPU_COUNT] = {"rl78", "g10", "g13", "g14"};
static const char *const rl78_registers[CDISASM_RL78_REG_COUNT] = {"x", "a", "c", "b", "e", "d", "l", "h",
                                                                   "ax", "bc", "de", "hl", "sp", "psw", "cy", "es"};

#define RL78_MAX_PREFIXES 250u /* objdump takes any number; the length is a uint8_t */

const char *CDISASM_CALL cdisasm_rl78_register_name(uint32_t reg)
{
    return reg < CDISASM_RL78_REG_COUNT ? rl78_registers[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_rl78_sfr_name(uint32_t sfr_byte)
{
    return sfr_byte >= 0xF8u && sfr_byte <= 0xFFu ? rl78_sfr_names[sfr_byte - 0xF8u] : NULL;
}

const char *CDISASM_CALL cdisasm_rl78_sfrp_name(uint32_t sfr_byte)
{
    return sfr_byte >= 0xF8u && sfr_byte <= 0xFFu ? rl78_sfrp_names[sfr_byte - 0xF8u] : NULL;
}

static int rl78_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_rl78_cpu_name(cdisasm_rl78_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_RL78 || (cpu_id & 0xFFFFu) >= CDISASM_RL78_CPU_COUNT) return NULL;
    return rl78_cpu_names[cpu_id & 0xFFFFu];
}

cdisasm_rl78_cpu_id CDISASM_CALL cdisasm_rl78_cpu_from_name(const char *name)
{
    static const struct {
        const char *name;
        uint32_t id;
    } aliases[] = {{"rl78-g10", 1}, {"rl78-g13", 2}, {"rl78-g14", 3}, {"s1", 1}, {"s2", 2}, {"s3", 3}, {"rl78-s1", 1}, {"rl78-s2", 2}, {"rl78-s3", 3}};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_RL78_CPU_COUNT; ++i)
        if (rl78_lower_equal(name, rl78_cpu_names[i])) return CDISASM_CPU_GROUP_RL78 | i;
    for (i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i)
        if (rl78_lower_equal(name, aliases[i].name)) return CDISASM_CPU_GROUP_RL78 | aliases[i].id;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_rl78_cpu_bit(cdisasm_rl78_cpu_id cpu_id)
{
    return cdisasm_rl78_cpu_name(cpu_id) ? 1u << (cpu_id & 0xFFFFu) : 0u;
}

cdisasm_status CDISASM_CALL cdisasm_rl78_cpu_decode_flag_mask(cdisasm_rl78_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode & ~(uint32_t)CDISASM_RL78_MODE_STRICT) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_rl78_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_rl78_form_count(void)
{
    return CDISASM_RL78_FORM_COUNT;
}

const cdisasm_rl78_form *CDISASM_CALL cdisasm_rl78_forms(void)
{
    return rl78_forms;
}

const char *CDISASM_CALL cdisasm_rl78_name(uint32_t name_id)
{
    return name_id < CDISASM_RL78_NAME_COUNT ? rl78_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_rl78_name_count(void)
{
    return CDISASM_RL78_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_rl78_find_form(cdisasm_rl78_cpu_id cpu_id, uint32_t es, const uint8_t *code, size_t code_size)
{
    uint32_t map = 0, opcode, head = 1, id, i, bit = cdisasm_rl78_cpu_bit(cpu_id);
    if (!bit || !code || !code_size) return 0xFFFFFFFFu;
    es = es ? 1u : 0u;
    opcode = code[0];
    if (opcode == 0x61u || opcode == 0x71u || opcode == 0x31u) {
        if (code_size < 2) return 0xFFFFFFFFu;
        map = opcode == 0x61u ? 1u : opcode == 0x71u ? 2u : 3u;
        opcode = code[1];
        head = 2;
    } else if (opcode == 0xCEu && code_size >= 3 && code[1] == 0xFBu) {
        id = rl78_index[es * 5u + 4u][code[2]];
        if (id != 0xFFFFu && (rl78_forms[id].cpus & bit)) return id;
    }
    for (i = 0; i < RL78_COND_COUNT; ++i) {
        const cdisasm_rl78_form *f = &rl78_forms[rl78_cond_forms[i]];
        if (f->es == es && f->map == map && f->opcode == opcode && code_size > head && code[head] == f->cond && (f->cpus & bit))
            return rl78_cond_forms[i];
    }
    id = rl78_index[es * 5u + map][opcode];
    if (id == 0xFFFFu || !(rl78_forms[id].cpus & bit)) return 0xFFFFFFFFu;
    return id;
}

static int64_t rl78_sext(uint32_t value, unsigned bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int64_t)(int32_t)((value ^ sign) - sign);
}

uint32_t CDISASM_CALL cdisasm_rl78_decode(cdisasm_rl78_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_rl78_instruction *in)
{
    uint32_t prefixes = 0, id, i, length;
    const cdisasm_rl78_form *form;
    const uint8_t *p;
    (void)flags;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_rl78_cpu_name(cpu_id) || !code) return 0;
    while (prefixes < code_size && code[prefixes] == 0x11u) {
        if (++prefixes > RL78_MAX_PREFIXES) return 0;
    }
    p = code + prefixes;
    id = cdisasm_rl78_find_form(cpu_id, prefixes != 0, p, code_size - prefixes);
    if (id == 0xFFFFFFFFu) return 0;
    form = &rl78_forms[id];
    if ((mode & CDISASM_RL78_MODE_STRICT) && !(form->strict & cdisasm_rl78_cpu_bit(cpu_id))) return 0;
    if (code_size - prefixes < form->length) return 0;
    length = prefixes + form->length;
    in->address = address;
    in->length = (uint8_t)length;
    in->prefixes = (uint8_t)prefixes;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->flags = form->flags;
    in->operand_count = form->operand_count;
    memcpy(in->bytes, code, length < sizeof(in->bytes) ? length : sizeof(in->bytes));
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_rl78_form_operand *fo = &form->operand[i];
        cdisasm_rl78_operand *op = &in->operand[i];
        const uint8_t *b = p + form->head + fo->offset;
        uint32_t w = 0;
        op->kind = fo->kind;
        op->bit = fo->bit;
        op->es = fo->es;
        switch (fo->kind) {
            case CDISASM_RL78_OPK_IMM16:
            case CDISASM_RL78_OPK_ABS16:
            case CDISASM_RL78_OPK_ABS16N:
            case CDISASM_RL78_OPK_ABS16C:
            case CDISASM_RL78_OPK_ABS16W:
            case CDISASM_RL78_OPK_REL16:
            case CDISASM_RL78_OPK_WB:
            case CDISASM_RL78_OPK_WC:
            case CDISASM_RL78_OPK_WBC: w = (uint32_t)b[0] | (uint32_t)b[1] << 8; break;
            case CDISASM_RL78_OPK_ABS20: w = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16; break;
            case CDISASM_RL78_OPK_REG:
            case CDISASM_RL78_OPK_SHIFT:
            case CDISASM_RL78_OPK_CALLT:
            case CDISASM_RL78_OPK_BANK:
            case CDISASM_RL78_OPK_MEM: w = fo->value; break;
            default: w = b[0]; break;
        }
        op->raw = w;
        switch (fo->kind) {
            case CDISASM_RL78_OPK_SADDR: op->value = w < 0x20u ? 0xFFF00 + (int64_t)w : 0xFFE00 + (int64_t)w; break;
            case CDISASM_RL78_OPK_SFR:
            case CDISASM_RL78_OPK_SFRX:
            case CDISASM_RL78_OPK_SFRP: op->value = 0xFFF00 + (int64_t)w; break;
            case CDISASM_RL78_OPK_ABS16:
            case CDISASM_RL78_OPK_ABS16W:
                op->es = form->es;
                op->value = form->es ? (int64_t)w : 0xF0000 + (int64_t)w;
                break;
            case CDISASM_RL78_OPK_ABS16N: op->value = 0xF0000 + (int64_t)w; break;
            case CDISASM_RL78_OPK_REL8:
            case CDISASM_RL78_OPK_REL16:
                op->value = (int64_t)(uint32_t)((uint32_t)address + length + (uint32_t)rl78_sext(w, fo->kind == CDISASM_RL78_OPK_REL8 ? 8 : 16));
                in->branch_target = (uint64_t)op->value;
                break;
            case CDISASM_RL78_OPK_HLD:
            case CDISASM_RL78_OPK_DED:
            case CDISASM_RL78_OPK_SPD:
            case CDISASM_RL78_OPK_WB:
            case CDISASM_RL78_OPK_WC:
            case CDISASM_RL78_OPK_WBC:
                op->es = form->es;
                op->value = (int64_t)w;
                break;
            case CDISASM_RL78_OPK_REG:
            case CDISASM_RL78_OPK_MEM:
            case CDISASM_RL78_OPK_BANK:
                op->reg = (uint8_t)w;
                op->value = (int64_t)w;
                break;
            default: op->value = (int64_t)w; break;
        }
        if (fo->kind == CDISASM_RL78_OPK_ABS20 || fo->kind == CDISASM_RL78_OPK_ABS16C) {
            if (in->flags & (CDISASM_RL78_FLAG_BRANCH | CDISASM_RL78_FLAG_CALL)) in->branch_target = (uint64_t)op->value;
        }
        if (fo->kind == CDISASM_RL78_OPK_CALLT) in->branch_target = 0; /* through the callt table */
    }
    return length;
}
