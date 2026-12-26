/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * OpenRISC 1000 decoder: a table of forms (tools/data/or1k/), looked up per
 * distinct mask, the mask with the most fixed bits first. */
#include "cdisasm/cdisasm_or1k.h"

#include <string.h>

#include "generated/or1k_forms.inc"

static const char *const or1k_cpu_names[CDISASM_OR1K_CPU_COUNT] = {"or1k", "or1knd"};

static int or1k_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_or1k_cpu_name(cdisasm_or1k_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_OR1K || (cpu_id & 0xFFFFu) >= CDISASM_OR1K_CPU_COUNT) return NULL;
    return or1k_cpu_names[cpu_id & 0xFFFFu];
}

cdisasm_or1k_cpu_id CDISASM_CALL cdisasm_or1k_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_OR1K_CPU_COUNT; ++i)
        if (or1k_lower_equal(name, or1k_cpu_names[i])) return CDISASM_CPU_GROUP_OR1K | i;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_or1k_cpu_decode_flag_mask(cdisasm_or1k_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_or1k_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_or1k_form_count(void)
{
    return CDISASM_OR1K_FORM_COUNT;
}

const cdisasm_or1k_form *CDISASM_CALL cdisasm_or1k_forms(void)
{
    return or1k_forms;
}

const char *CDISASM_CALL cdisasm_or1k_name(uint32_t name_id)
{
    return name_id < CDISASM_OR1K_NAME_COUNT ? or1k_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_or1k_name_count(void)
{
    return CDISASM_OR1K_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_or1k_operand_kind_bits(uint32_t kind)
{
    switch (kind) {
        case CDISASM_OR1K_OPK_RD: return UINT32_C(0x03E00000);
        case CDISASM_OR1K_OPK_RA: return UINT32_C(0x001F0000);
        case CDISASM_OR1K_OPK_RB: return UINT32_C(0x0000F800);
        case CDISASM_OR1K_OPK_RDP: return UINT32_C(0x03E00400);
        case CDISASM_OR1K_OPK_RAP: return UINT32_C(0x001F0200);
        case CDISASM_OR1K_OPK_RBP: return UINT32_C(0x0000F900);
        case CDISASM_OR1K_OPK_DISP26: return UINT32_C(0x03FFFFFF);
        case CDISASM_OR1K_OPK_ADRP:
        case CDISASM_OR1K_OPK_MEM: return UINT32_C(0x001FFFFF);
        case CDISASM_OR1K_OPK_UIMM16:
        case CDISASM_OR1K_OPK_SIMM16: return UINT32_C(0x0000FFFF);
        case CDISASM_OR1K_OPK_UIMM16S: return UINT32_C(0x03E007FF);
        case CDISASM_OR1K_OPK_UIMM6: return UINT32_C(0x0000003F);
        case CDISASM_OR1K_OPK_MEMS: return UINT32_C(0x03FF07FF);
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_or1k_find_form(uint32_t word)
{
    uint32_t m;
    for (m = 0; m < OR1K_MASK_COUNT; ++m) {
        uint32_t key = word & or1k_masks[m];
        uint32_t lo = or1k_first[m], hi = or1k_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (or1k_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < or1k_first[m + 1] && or1k_match[lo] == key) return or1k_form_of[lo];
    }
    return 0xFFFFFFFFu;
}

static int64_t or1k_sext(uint32_t value, unsigned bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int64_t)(int32_t)((value ^ sign) - sign);
}

static void or1k_operand(uint32_t kind, uint32_t w, uint64_t address, cdisasm_or1k_operand *op)
{
    uint32_t rd = (w >> 21) & 31u, ra = (w >> 16) & 31u, rb = (w >> 11) & 31u;
    uint32_t split = (rd << 11) | (w & 0x7FFu);
    memset(op, 0, sizeof(*op));
    switch (kind) {
        case CDISASM_OR1K_OPK_RD: op->type = CDISASM_OR1K_OP_REG, op->reg = (uint8_t)rd; break;
        case CDISASM_OR1K_OPK_RA: op->type = CDISASM_OR1K_OP_REG, op->reg = (uint8_t)ra; break;
        case CDISASM_OR1K_OPK_RB: op->type = CDISASM_OR1K_OP_REG, op->reg = (uint8_t)rb; break;
        case CDISASM_OR1K_OPK_RDP: op->type = CDISASM_OR1K_OP_REGPAIR, op->reg = (uint8_t)rd, op->reg2 = (uint8_t)(rd + 1u + ((w >> 10) & 1u)); break;
        case CDISASM_OR1K_OPK_RAP: op->type = CDISASM_OR1K_OP_REGPAIR, op->reg = (uint8_t)ra, op->reg2 = (uint8_t)(ra + 1u + ((w >> 9) & 1u)); break;
        case CDISASM_OR1K_OPK_RBP: op->type = CDISASM_OR1K_OP_REGPAIR, op->reg = (uint8_t)rb, op->reg2 = (uint8_t)(rb + 1u + ((w >> 8) & 1u)); break;
        case CDISASM_OR1K_OPK_DISP26:
            op->type = CDISASM_OR1K_OP_TARGET, op->value = (int64_t)(uint32_t)((uint32_t)address + (uint32_t)(or1k_sext(w, 26) * 4));
            break;
        case CDISASM_OR1K_OPK_ADRP:
            op->type = CDISASM_OR1K_OP_ADDRESS;
            op->value = (int64_t)(uint32_t)(((uint32_t)address & ~UINT32_C(0x1FFF)) + ((uint32_t)or1k_sext(w, 21) << 13));
            break;
        case CDISASM_OR1K_OPK_UIMM16: op->type = CDISASM_OR1K_OP_IMM, op->value = (int64_t)(w & 0xFFFFu); break;
        case CDISASM_OR1K_OPK_SIMM16: op->type = CDISASM_OR1K_OP_SIMM, op->value = or1k_sext(w, 16); break;
        case CDISASM_OR1K_OPK_UIMM16S: op->type = CDISASM_OR1K_OP_IMM, op->value = (int64_t)split; break;
        case CDISASM_OR1K_OPK_UIMM6: op->type = CDISASM_OR1K_OP_IMM, op->value = (int64_t)(w & 0x3Fu); break;
        case CDISASM_OR1K_OPK_MEM: op->type = CDISASM_OR1K_OP_MEM, op->reg = (uint8_t)ra, op->value = or1k_sext(w, 16); break;
        case CDISASM_OR1K_OPK_MEMS: op->type = CDISASM_OR1K_OP_MEM, op->reg = (uint8_t)ra, op->value = or1k_sext(split, 16); break;
        default: break;
    }
}

uint32_t CDISASM_CALL cdisasm_or1k_decode_word(cdisasm_or1k_cpu_id cpu_id, uint32_t word, uint64_t address, cdisasm_or1k_instruction *in)
{
    uint32_t id, i;
    const cdisasm_or1k_form *form;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_or1k_cpu_name(cpu_id)) return 0;
    id = cdisasm_or1k_find_form(word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &or1k_forms[id];
    in->address = address;
    in->word = word;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->size = 4;
    in->operand_count = form->operand_count;
    in->flags = form->form_flags;
    for (i = 0; i < form->operand_count; ++i) {
        or1k_operand(form->operand_kind[i], word, address, &in->operand[i]);
        if (in->operand[i].type == CDISASM_OR1K_OP_TARGET) in->branch_target = (uint64_t)in->operand[i].value;
    }
    if (form->form_flags & CDISASM_OR1K_FORM_BRANCH) {
        /* l.rfe (no operand) has no delay slot */
        if (cpu_id == CDISASM_OR1K_CPU_OR1K && form->operand_count) in->flags |= CDISASM_OR1K_FLAG_DELAY_SLOT;
        /* returns: l.jr r9 (the link register) and l.rfe (return from exception, no operand) */
        if ((form->form_flags & CDISASM_OR1K_FORM_INDIRECT) && !(form->form_flags & CDISASM_OR1K_FORM_CALL) &&
            (form->operand_count == 0 || (form->operand_count == 1 && in->operand[0].reg == 9u)))
            in->flags |= CDISASM_OR1K_FLAG_RETURN;
    }
    return 4;
}

uint32_t CDISASM_CALL cdisasm_or1k_decode(cdisasm_or1k_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_or1k_instruction *instruction)
{
    uint32_t word;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (mode || !cdisasm_or1k_cpu_name(cpu_id) || !code || code_size < 4) return 0;
    word = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | (uint32_t)code[3];
    return cdisasm_or1k_decode_word(cpu_id, word, address, instruction);
}
