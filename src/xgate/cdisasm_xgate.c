/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * NXP XGATE decoder: the form of a 16-bit word is found by its fixed bits
 * (tools/data/xgate/); the form's operand tokens name the fields. */
#include "cdisasm/cdisasm_xgate.h"

#include <string.h>

#include "generated/xgate_forms.inc"

static int xgate_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_xgate_cpu_name(cdisasm_xgate_cpu_id cpu_id)
{
    return cpu_id == CDISASM_XGATE_CPU_XGATE ? "xgate" : NULL;
}

cdisasm_xgate_cpu_id CDISASM_CALL cdisasm_xgate_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (xgate_lower_equal(name, "xgate") || xgate_lower_equal(name, "m9s12xg") || xgate_lower_equal(name, "s12xgate") ||
        xgate_lower_equal(name, "generic"))
        return CDISASM_XGATE_CPU_XGATE;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_xgate_cpu_decode_flag_mask(cdisasm_xgate_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_xgate_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_xgate_form_count(void)
{
    return CDISASM_XGATE_FORM_COUNT;
}

const cdisasm_xgate_form *CDISASM_CALL cdisasm_xgate_forms(void)
{
    return xgate_forms;
}

const char *CDISASM_CALL cdisasm_xgate_name(uint32_t name_id)
{
    return name_id < CDISASM_XGATE_NAME_COUNT ? xgate_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_xgate_name_count(void)
{
    return CDISASM_XGATE_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_xgate_name_id(const char *name)
{
    uint32_t i;
    if (!name) return 0xFFFFFFFFu;
    for (i = 0; i < CDISASM_XGATE_NAME_COUNT; ++i)
        if (!strcmp(name, xgate_names[i])) return i;
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_xgate_find_form(uint32_t word)
{
    uint32_t first, count, i;
    if (word > 0xFFFFu) return 0xFFFFFFFFu;
    first = xgate_form_index[word >> 11][0];
    count = xgate_form_index[word >> 11][1];
    for (i = 0; i < count; ++i) {
        uint32_t id = xgate_form_order[first + i];
        if ((word & xgate_forms[id].mask) == xgate_forms[id].match) return id;
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_xgate_decode(cdisasm_xgate_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                          uint64_t address, const cdisasm_decode_flags *flags, cdisasm_xgate_instruction *instruction)
{
    const cdisasm_xgate_form *form;
    uint32_t id, word, i, rd, rs, rt;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_xgate_cpu_name(cpu_id) || !code || code_size < 2) return 0;
    word = (uint32_t)code[0] << 8 | code[1];
    id = cdisasm_xgate_find_form(word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &xgate_forms[id];
    rd = (word >> 8) & 7u;
    rs = (word >> 5) & 7u;
    rt = (word >> 2) & 7u;
    instruction->address = address;
    instruction->cpu_id = cpu_id;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->flags = form->flags;
    instruction->word = (uint16_t)word;
    instruction->bytes[0] = code[0];
    instruction->bytes[1] = code[1];
    instruction->length = 2;
    instruction->operand_count = form->token_count;
    for (i = 0; i < form->token_count; ++i) {
        cdisasm_xgate_operand *op = &instruction->operand[i];
        switch (form->token[i]) {
            case CDISASM_XGATE_TOKEN_RD: op->kind = CDISASM_XGATE_KIND_REG, op->reg = (uint8_t)rd; break;
            case CDISASM_XGATE_TOKEN_RS: op->kind = CDISASM_XGATE_KIND_REG, op->reg = (uint8_t)rs; break;
            case CDISASM_XGATE_TOKEN_RT: op->kind = CDISASM_XGATE_KIND_REG, op->reg = (uint8_t)rt; break;
            case CDISASM_XGATE_TOKEN_CCR: op->kind = CDISASM_XGATE_KIND_CCR; break;
            case CDISASM_XGATE_TOKEN_PC: op->kind = CDISASM_XGATE_KIND_PC; break;
            case CDISASM_XGATE_TOKEN_IMM3: op->kind = CDISASM_XGATE_KIND_IMM, op->value = (uint16_t)rd; break;
            case CDISASM_XGATE_TOKEN_IMM4: op->kind = CDISASM_XGATE_KIND_IMM, op->value = (uint16_t)((word >> 4) & 15u); break;
            case CDISASM_XGATE_TOKEN_IMM8: op->kind = CDISASM_XGATE_KIND_IMM, op->value = (uint16_t)(word & 0xFFu); break;
            case CDISASM_XGATE_TOKEN_MEM_OFF:
                op->kind = CDISASM_XGATE_KIND_MEM_OFF, op->reg = (uint8_t)rs, op->value = (uint16_t)(word & 31u);
                break;
            case CDISASM_XGATE_TOKEN_MEM_IDX:
            case CDISASM_XGATE_TOKEN_MEM_INC:
            case CDISASM_XGATE_TOKEN_MEM_DEC:
                op->kind = (uint8_t)(CDISASM_XGATE_KIND_MEM_IDX + (form->token[i] - CDISASM_XGATE_TOKEN_MEM_IDX));
                op->reg = (uint8_t)rs;
                op->index = (uint8_t)rt;
                break;
            case CDISASM_XGATE_TOKEN_REL9:
            case CDISASM_XGATE_TOKEN_REL10: {
                uint32_t bits = form->token[i] == CDISASM_XGATE_TOKEN_REL9 ? 9u : 10u, sign = 1u << (bits - 1u);
                int32_t d = (int32_t)(((word & ((1u << bits) - 1u)) ^ sign) - sign);
                op->kind = CDISASM_XGATE_KIND_REL;
                op->offset = (int16_t)(2 + 2 * d);
                op->value = (uint16_t)((address + (uint64_t)(int64_t)op->offset) & 0xFFFFu);
                instruction->branch_target = op->value;
                break;
            }
            default: break;
        }
    }
    return 2;
}
