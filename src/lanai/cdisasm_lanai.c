/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Lanai decoder: a table of forms (tools/data/lanai/), looked up per
 * distinct mask, the mask with the most fixed bits first. */
#include "cdisasm/cdisasm_lanai.h"

#include <string.h>

#include "generated/lanai_forms.inc"

static const char *const lanai_alu_names[9] = {"add", "addc", "sub", "subb", "and", "or", "xor", "sh", "sha"};
static const char *const lanai_condition_names[16] = {"t", "f", "ugt", "ule", "ult", "uge", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le"};

static int lanai_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_lanai_cpu_name(cdisasm_lanai_cpu_id cpu_id)
{
    return cpu_id == CDISASM_LANAI_CPU_GENERIC ? "lanai" : NULL;
}

cdisasm_lanai_cpu_id CDISASM_CALL cdisasm_lanai_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (lanai_lower_equal(name, "lanai") || lanai_lower_equal(name, "generic")) return CDISASM_LANAI_CPU_GENERIC;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_lanai_cpu_decode_flag_mask(cdisasm_lanai_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_lanai_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_lanai_form_count(void)
{
    return CDISASM_LANAI_FORM_COUNT;
}

const cdisasm_lanai_form *CDISASM_CALL cdisasm_lanai_forms(void)
{
    return lanai_forms;
}

const char *CDISASM_CALL cdisasm_lanai_name(uint32_t name_id)
{
    return name_id < CDISASM_LANAI_NAME_COUNT ? lanai_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_lanai_name_count(void)
{
    return CDISASM_LANAI_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_lanai_alu_name(uint32_t alu)
{
    return alu < 9u ? lanai_alu_names[alu] : NULL;
}

const char *CDISASM_CALL cdisasm_lanai_condition_name(uint32_t condition)
{
    return condition < 16u ? lanai_condition_names[condition] : NULL;
}

uint32_t CDISASM_CALL cdisasm_lanai_find_form(uint32_t word)
{
    uint32_t m;
    for (m = 0; m < LANAI_MASK_COUNT; ++m) {
        uint32_t key = word & lanai_masks[m];
        uint32_t lo = lanai_mask_first[m], hi = lanai_mask_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (lanai_lookup_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < lanai_mask_first[m + 1] && lanai_lookup_match[lo] == key) return lanai_lookup_form[lo];
    }
    return 0xFFFFFFFFu;
}

static int64_t lanai_sext(uint32_t value, unsigned bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int64_t)(int32_t)((value ^ sign) - sign);
}

static void lanai_operand(uint32_t kind, uint32_t word, const cdisasm_lanai_form *form, cdisasm_lanai_operand *op)
{
    uint32_t imm = word & 0xFFFFu;
    memset(op, 0, sizeof(*op));
    op->alu = 0xFF;
    switch (kind) {
        case CDISASM_LANAI_OPK_RD: op->type = CDISASM_LANAI_OP_REG, op->reg = (uint8_t)((word >> 23) & 31u); break;
        case CDISASM_LANAI_OPK_RS1: op->type = CDISASM_LANAI_OP_REG, op->reg = (uint8_t)((word >> 18) & 31u); break;
        case CDISASM_LANAI_OPK_RS2: op->type = CDISASM_LANAI_OP_REG, op->reg = (uint8_t)((word >> 11) & 31u); break;
        case CDISASM_LANAI_OPK_IMM: op->type = CDISASM_LANAI_OP_IMM, op->value = imm; break;
        case CDISASM_LANAI_OPK_IMMHI: op->type = CDISASM_LANAI_OP_IMM, op->value = (int64_t)((uint32_t)imm << 16); break;
        case CDISASM_LANAI_OPK_ANDLO: op->type = CDISASM_LANAI_OP_IMM, op->value = (int64_t)(UINT32_C(0xFFFF0000) | imm); break;
        case CDISASM_LANAI_OPK_ANDHI: op->type = CDISASM_LANAI_OP_IMM, op->value = (int64_t)((uint32_t)imm << 16 | 0xFFFFu); break;
        case CDISASM_LANAI_OPK_SHIFT: op->type = CDISASM_LANAI_OP_SIMM, op->value = lanai_sext(imm, 16); break;
        case CDISASM_LANAI_OPK_MEMRM:
            op->type = CDISASM_LANAI_OP_MEM, op->reg = (uint8_t)((word >> 18) & 31u), op->mem_mode = (uint8_t)((word >> 16) & 3u);
            op->size = 4, op->value = lanai_sext(imm, 16);
            break;
        case CDISASM_LANAI_OPK_MEMSPLS2:
        case CDISASM_LANAI_OPK_MEMSPLS1:
            op->type = CDISASM_LANAI_OP_MEM, op->reg = (uint8_t)((word >> 18) & 31u), op->mem_mode = (uint8_t)((word >> 10) & 3u);
            op->size = kind == CDISASM_LANAI_OPK_MEMSPLS2 ? 2 : 1, op->value = lanai_sext(word, 10);
            break;
        case CDISASM_LANAI_OPK_MEMRRM: {
            uint32_t alu = (word >> 8) & 7u, e = word & 7u;
            if (alu == 7u) alu = (word >> 6) & 1u ? CDISASM_LANAI_ALU_SHA : CDISASM_LANAI_ALU_SH;
            op->type = CDISASM_LANAI_OP_MEM, op->reg = (uint8_t)((word >> 18) & 31u), op->mem_mode = (uint8_t)((word >> 16) & 3u);
            op->index = (uint8_t)((word >> 11) & 31u), op->alu = (uint8_t)alu;
            op->size = (e >> 1) == 0 ? 2 : (e >> 1) == 1 ? 4 : 1;
            break;
        }
        case CDISASM_LANAI_OPK_ADDR: op->type = CDISASM_LANAI_OP_ADDR, op->value = (int64_t)(((word >> 18) & 31u) << 16 | imm); break;
        case CDISASM_LANAI_OPK_CONST21: op->type = CDISASM_LANAI_OP_IMM, op->value = (int64_t)(((word >> 18) & 31u) << 16 | imm); break;
        case CDISASM_LANAI_OPK_TARGET: op->type = CDISASM_LANAI_OP_TARGET, op->value = (int64_t)(word & 0x01FFFFFCu); break;
        case CDISASM_LANAI_OPK_JR: op->type = CDISASM_LANAI_OP_JR, op->reg = (uint8_t)((word >> 18) & 31u), op->index = (uint8_t)((word >> 11) & 31u); break;
        case CDISASM_LANAI_OPK_ROFF: op->type = CDISASM_LANAI_OP_ROFF, op->value = (int64_t)(imm & 0xFFFCu); break;
        default: break;
    }
    (void)form;
}

uint32_t CDISASM_CALL cdisasm_lanai_decode_word(uint32_t word, uint64_t address, cdisasm_lanai_instruction *in)
{
    uint32_t id, i;
    const cdisasm_lanai_form *form;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    id = cdisasm_lanai_find_form(word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &lanai_forms[id];
    in->address = address;
    in->word = word;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) lanai_operand(form->operand_kind[i], word, form, &in->operand[i]);
    if (form->form_flags & CDISASM_LANAI_FORM_BRANCH) {
        in->flags |= CDISASM_LANAI_FLAG_BRANCH;
        if (form->form_flags & CDISASM_LANAI_FORM_CONDITIONAL) in->flags |= CDISASM_LANAI_FLAG_CONDITIONAL;
        if (in->operand[0].type == CDISASM_LANAI_OP_ROFF) in->flags |= CDISASM_LANAI_FLAG_RELATIVE;
        else if (in->operand[0].type == CDISASM_LANAI_OP_JR || in->operand[0].type == CDISASM_LANAI_OP_REG) in->flags |= CDISASM_LANAI_FLAG_INDIRECT | CDISASM_LANAI_FLAG_WRITES_PC;
        else in->branch_target = (uint64_t)in->operand[0].value;
    }
    if (form->form_flags & CDISASM_LANAI_FORM_LOAD) in->flags |= CDISASM_LANAI_FLAG_LOAD;
    if (form->form_flags & CDISASM_LANAI_FORM_STORE) in->flags |= CDISASM_LANAI_FLAG_STORE;
    /* the destination is the last operand of every ALU, mov and load form */
    if (!(form->form_flags & (CDISASM_LANAI_FORM_STORE | CDISASM_LANAI_FORM_BRANCH)) && form->operand_count &&
        form->operand_kind[form->operand_count - 1] == CDISASM_LANAI_OPK_RD && in->operand[form->operand_count - 1].reg == 2u)
        in->flags |= CDISASM_LANAI_FLAG_WRITES_PC;
    return 4;
}

uint32_t CDISASM_CALL cdisasm_lanai_decode(cdisasm_lanai_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_lanai_instruction *instruction)
{
    uint32_t word;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_lanai_cpu_name(cpu_id) || !code || code_size < 4) return 0;
    word = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | (uint32_t)code[3];
    return cdisasm_lanai_decode_word(word, address, instruction);
}
