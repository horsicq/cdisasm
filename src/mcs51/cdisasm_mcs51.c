/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Intel MCS-51 decoder: one form per opcode byte (tools/data/mcs51/); the
 * operand kinds of the form say which bytes follow and how they are read. */
#include "cdisasm/cdisasm_mcs51.h"

#include <string.h>

#include "generated/mcs51_forms.inc"

static const char *const mcs51_cpu_names[CDISASM_MCS51_CPU_COUNT] = {"8051", "8052"};

static int mcs51_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_mcs51_cpu_name(cdisasm_mcs51_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_MCS51 || ordinal >= CDISASM_MCS51_CPU_COUNT) return NULL;
    return mcs51_cpu_names[ordinal];
}

cdisasm_mcs51_cpu_id CDISASM_CALL cdisasm_mcs51_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_MCS51_CPU_COUNT; ++i)
        if (mcs51_lower_equal(name, mcs51_cpu_names[i])) return CDISASM_CPU_GROUP_MCS51 | i;
    if (mcs51_lower_equal(name, "mcs51") || mcs51_lower_equal(name, "i8051") || mcs51_lower_equal(name, "generic")) return CDISASM_MCS51_CPU_8051;
    if (mcs51_lower_equal(name, "i8052")) return CDISASM_MCS51_CPU_8052;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_mcs51_cpu_decode_flag_mask(cdisasm_mcs51_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_mcs51_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_mcs51_form_count(void)
{
    return CDISASM_MCS51_FORM_COUNT;
}

const cdisasm_mcs51_form *CDISASM_CALL cdisasm_mcs51_forms(void)
{
    return mcs51_forms;
}

const char *CDISASM_CALL cdisasm_mcs51_name(uint32_t name_id)
{
    return name_id < CDISASM_MCS51_NAME_COUNT ? mcs51_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_mcs51_name_count(void)
{
    return CDISASM_MCS51_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_mcs51_find_form(uint32_t opcode)
{
    if (opcode > 0xFFu || mcs51_opcode_form[opcode] == 0xFFu) return 0xFFFFFFFFu;
    return mcs51_opcode_form[opcode];
}

static const char *const *mcs51_table(cdisasm_mcs51_cpu_id cpu_id, int bits)
{
    if (!cdisasm_mcs51_cpu_name(cpu_id)) return NULL;
    if ((cpu_id & 0xFFFFu) == 1u) return bits ? mcs51_bit_8052 : mcs51_sfr_8052;
    return bits ? mcs51_bit_8051 : mcs51_sfr_8051;
}

const char *CDISASM_CALL cdisasm_mcs51_sfr_name(cdisasm_mcs51_cpu_id cpu_id, uint32_t direct)
{
    const char *const *t = mcs51_table(cpu_id, 0);
    return t && direct >= 0x80u && direct <= 0xFFu ? t[direct - 0x80u] : NULL;
}

const char *CDISASM_CALL cdisasm_mcs51_bit_name(cdisasm_mcs51_cpu_id cpu_id, uint32_t bit)
{
    const char *const *t = mcs51_table(cpu_id, 1);
    return t && bit >= 0x80u && bit <= 0xFFu ? t[bit - 0x80u] : NULL;
}

static int32_t mcs51_lookup(const char *const *t, const char *name)
{
    uint32_t i;
    if (!t || !name) return -1;
    for (i = 0; i < 128u; ++i)
        if (t[i] && mcs51_lower_equal(name, t[i])) return (int32_t)(0x80u + i);
    return -1;
}

int32_t CDISASM_CALL cdisasm_mcs51_sfr_from_name(cdisasm_mcs51_cpu_id cpu_id, const char *name)
{
    return mcs51_lookup(mcs51_table(cpu_id, 0), name);
}

int32_t CDISASM_CALL cdisasm_mcs51_bit_from_name(cdisasm_mcs51_cpu_id cpu_id, const char *name)
{
    return mcs51_lookup(mcs51_table(cpu_id, 1), name);
}

uint32_t CDISASM_CALL cdisasm_mcs51_decode(cdisasm_mcs51_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                          uint64_t address, const cdisasm_decode_flags *flags, cdisasm_mcs51_instruction *instruction)
{
    const cdisasm_mcs51_form *form;
    uint32_t id, i, opcode, pos = 1;
    uint32_t next;
    uint8_t order[CDISASM_MCS51_MAX_OPERANDS] = {0, 1, 2};
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_mcs51_cpu_name(cpu_id) || !code || code_size < 1) return 0;
    opcode = code[0];
    id = cdisasm_mcs51_find_form(opcode);
    if (id == 0xFFFFFFFFu) return 0;
    form = &mcs51_forms[id];
    if (code_size < form->length) return 0;
    instruction->address = address;
    instruction->cpu_id = cpu_id;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->flags = form->flags & 0x7Fu;
    instruction->length = form->length;
    instruction->operand_count = form->operand_count;
    memcpy(instruction->bytes, code, form->length);
    next = (uint32_t)((address + form->length) & 0xFFFFu);
    /* MOV direct, direct: the source byte comes first */
    if (form->flags & CDISASM_MCS51_FORM_SWAP) order[0] = 1, order[1] = 0;
    /* operand bytes, in encoding order */
    for (i = 0; i < form->operand_count; ++i) {
        uint32_t k = order[i];
        cdisasm_mcs51_operand *op = &instruction->operand[k];
        op->kind = form->kind[k];
        switch (op->kind) {
            case CDISASM_MCS51_KIND_RN: op->reg = (uint8_t)(opcode & 7u); break;
            case CDISASM_MCS51_KIND_ATRI: op->reg = (uint8_t)(opcode & 1u); break;
            case CDISASM_MCS51_KIND_DIRECT:
            case CDISASM_MCS51_KIND_BIT:
            case CDISASM_MCS51_KIND_NBIT:
            case CDISASM_MCS51_KIND_IMM8: op->value = code[pos++]; break;
            case CDISASM_MCS51_KIND_IMM16:
            case CDISASM_MCS51_KIND_ADDR16:
                op->value = (uint16_t)((uint32_t)code[pos] << 8 | code[pos + 1]);
                pos += 2;
                break;
            case CDISASM_MCS51_KIND_REL: {
                int32_t d = (int8_t)code[pos++];
                op->value = (uint16_t)((next + (uint32_t)d) & 0xFFFFu);
                op->offset = (int32_t)form->length + d;
                break;
            }
            case CDISASM_MCS51_KIND_ADDR11:
                op->value = (uint16_t)((next & 0xF800u) | (opcode >> 5) << 8 | code[pos++]);
                break;
            default: break;
        }
        if (op->kind == CDISASM_MCS51_KIND_REL || op->kind == CDISASM_MCS51_KIND_ADDR11 || op->kind == CDISASM_MCS51_KIND_ADDR16)
            instruction->branch_target = op->value;
    }
    return form->length;
}
