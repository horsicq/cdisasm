/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas M32R decoder: a table of forms (tools/data/m32r/), looked up per
 * distinct mask, the mask with the most fixed bits first; 16-bit and 32-bit
 * forms have separate lookups. */
#include "cdisasm/cdisasm_m32r.h"

#include <string.h>

#include "generated/m32r_forms.inc"

static const char *const m32r_cpu_names[CDISASM_M32R_CPU_COUNT] = {"m32r", "m32rx", "m32r2"};

static const char *const m32r_registers[16] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "fp", "lr", "sp"};
static const char *const m32r_control_registers[16] = {"psw", "cbr", "spi", "spu", "cr4", "evb", "bpc", "cr7",
                                                       "bbpsw", "cr9", "cr10", "cr11", "cr12", "cr13", "bbpc", "cr15"};
static const char *const m32r_accumulators[4] = {"a0", "a1", "???", "???"};

const char *CDISASM_CALL cdisasm_m32r_register_name(uint32_t reg)
{
    return reg < 16u ? m32r_registers[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_m32r_control_register_name(uint32_t reg)
{
    return reg < 16u ? m32r_control_registers[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_m32r_accumulator_name(uint32_t acc)
{
    return acc < 4u ? m32r_accumulators[acc] : NULL;
}

static int m32r_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_m32r_cpu_name(cdisasm_m32r_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_M32R || (cpu_id & 0xFFFFu) >= CDISASM_M32R_CPU_COUNT) return NULL;
    return m32r_cpu_names[cpu_id & 0xFFFFu];
}

cdisasm_m32r_cpu_id CDISASM_CALL cdisasm_m32r_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_M32R_CPU_COUNT; ++i)
        if (m32r_lower_equal(name, m32r_cpu_names[i])) return CDISASM_CPU_GROUP_M32R | i;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_m32r_cpu_bit(cdisasm_m32r_cpu_id cpu_id)
{
    return cdisasm_m32r_cpu_name(cpu_id) ? 1u << (cpu_id & 0xFFFFu) : 0u;
}

cdisasm_status CDISASM_CALL cdisasm_m32r_cpu_decode_flag_mask(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode & ~(uint32_t)(CDISASM_M32R_MODE_LITTLE | CDISASM_M32R_MODE_STRICT)) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_m32r_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_m32r_form_count(void)
{
    return CDISASM_M32R_FORM_COUNT;
}

const cdisasm_m32r_form *CDISASM_CALL cdisasm_m32r_forms(void)
{
    return m32r_forms;
}

const char *CDISASM_CALL cdisasm_m32r_name(uint32_t name_id)
{
    return name_id < CDISASM_M32R_NAME_COUNT ? m32r_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_m32r_name_count(void)
{
    return CDISASM_M32R_NAME_COUNT;
}

static uint32_t m32r_lookup(uint32_t word, const uint32_t *masks, uint32_t mask_count, const uint16_t *first, const uint32_t *match, const uint16_t *form)
{
    uint32_t m;
    for (m = 0; m < mask_count; ++m) {
        uint32_t key = word & masks[m];
        uint32_t lo = first[m], hi = first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < first[m + 1] && match[lo] == key) return form[lo];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_m32r_find_form(uint32_t bits)
{
    if (bits & UINT32_C(0x80000000))
        return m32r_lookup(bits, m32r_l32_masks, M32R_L32_MASK_COUNT, m32r_l32_first, m32r_l32_match, m32r_l32_form);
    if (bits >= 0x8000u) return 0xFFFFFFFFu;
    return m32r_lookup(bits << 16, m32r_l16_masks, M32R_L16_MASK_COUNT, m32r_l16_first, m32r_l16_match, m32r_l16_form);
}

static int64_t m32r_sext(uint32_t value, unsigned bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int64_t)(int32_t)((value ^ sign) - sign);
}

/* w: the instruction as a 32-bit word (a 16-bit one in the high halfword). */
static void m32r_operand(uint32_t kind, uint32_t w, uint64_t address, cdisasm_m32r_operand *op)
{
    uint32_t r1 = (w >> 24) & 15u, r2 = (w >> 16) & 15u;
    memset(op, 0, sizeof(*op));
    switch (kind) {
        case CDISASM_M32R_OPK_R1: op->type = CDISASM_M32R_OP_REG, op->reg = (uint8_t)r1; break;
        case CDISASM_M32R_OPK_R2: op->type = CDISASM_M32R_OP_REG, op->reg = (uint8_t)r2; break;
        case CDISASM_M32R_OPK_C1: op->type = CDISASM_M32R_OP_CREG, op->reg = (uint8_t)r1; break;
        case CDISASM_M32R_OPK_C2: op->type = CDISASM_M32R_OP_CREG, op->reg = (uint8_t)r2; break;
        case CDISASM_M32R_OPK_AT2: op->type = CDISASM_M32R_OP_MEM, op->reg = (uint8_t)r2, op->mem_mode = CDISASM_M32R_MEM_PLAIN; break;
        case CDISASM_M32R_OPK_ATP2: op->type = CDISASM_M32R_OP_MEM, op->reg = (uint8_t)r2, op->mem_mode = CDISASM_M32R_MEM_POSTINC; break;
        case CDISASM_M32R_OPK_ATI2: op->type = CDISASM_M32R_OP_MEM, op->reg = (uint8_t)r2, op->mem_mode = CDISASM_M32R_MEM_PREINC; break;
        case CDISASM_M32R_OPK_ATD2: op->type = CDISASM_M32R_OP_MEM, op->reg = (uint8_t)r2, op->mem_mode = CDISASM_M32R_MEM_PREDEC; break;
        case CDISASM_M32R_OPK_DISP16:
            op->type = CDISASM_M32R_OP_MEM, op->reg = (uint8_t)r2, op->mem_mode = CDISASM_M32R_MEM_DISP, op->value = m32r_sext(w, 16);
            break;
        case CDISASM_M32R_OPK_ACCD: op->type = CDISASM_M32R_OP_ACC, op->reg = (uint8_t)((w >> 26) & 3u); break;
        case CDISASM_M32R_OPK_ACCS: op->type = CDISASM_M32R_OP_ACC, op->reg = (uint8_t)((w >> 18) & 3u); break;
        case CDISASM_M32R_OPK_ACC7: op->type = CDISASM_M32R_OP_ACC, op->reg = (uint8_t)((w >> 23) & 1u); break;
        case CDISASM_M32R_OPK_IMM1: op->type = CDISASM_M32R_OP_IMM, op->value = (int64_t)((w >> 16) & 1u) + 1; break;
        case CDISASM_M32R_OPK_BIT3: op->type = CDISASM_M32R_OP_IMM, op->value = (int64_t)((w >> 24) & 7u); break;
        case CDISASM_M32R_OPK_IMM4: op->type = CDISASM_M32R_OP_IMM, op->value = (int64_t)r2; break;
        case CDISASM_M32R_OPK_UIMM5: op->type = CDISASM_M32R_OP_IMM, op->value = (int64_t)((w >> 16) & 31u); break;
        case CDISASM_M32R_OPK_UIMM8: op->type = CDISASM_M32R_OP_IMM, op->value = (int64_t)((w >> 16) & 255u); break;
        case CDISASM_M32R_OPK_SIMM8: op->type = CDISASM_M32R_OP_SIMM, op->value = m32r_sext(w >> 16, 8); break;
        case CDISASM_M32R_OPK_SIMM16: op->type = CDISASM_M32R_OP_SIMM, op->value = m32r_sext(w, 16); break;
        case CDISASM_M32R_OPK_UIMM16: op->type = CDISASM_M32R_OP_IMM, op->value = (int64_t)(w & 0xFFFFu); break;
        case CDISASM_M32R_OPK_UIMM24: op->type = CDISASM_M32R_OP_CONST, op->value = (int64_t)(w & 0xFFFFFFu); break;
        case CDISASM_M32R_OPK_DISP8:
            op->type = CDISASM_M32R_OP_TARGET;
            op->value = (int64_t)(uint32_t)((uint32_t)(address & ~UINT64_C(3)) + (uint32_t)(m32r_sext(w >> 16, 8) * 4));
            break;
        case CDISASM_M32R_OPK_DISP16B:
            op->type = CDISASM_M32R_OP_TARGET, op->value = (int64_t)(uint32_t)((uint32_t)address + (uint32_t)(m32r_sext(w, 16) * 4));
            break;
        case CDISASM_M32R_OPK_DISP24:
            op->type = CDISASM_M32R_OP_TARGET, op->value = (int64_t)(uint32_t)((uint32_t)address + (uint32_t)(m32r_sext(w, 24) * 4));
            break;
        default: break;
    }
}

uint32_t CDISASM_CALL cdisasm_m32r_decode_slot(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, uint32_t bits, uint64_t address, cdisasm_m32r_slot *slot)
{
    uint32_t id, i, w;
    const cdisasm_m32r_form *form;
    if (!slot) return 0;
    memset(slot, 0, sizeof(*slot));
    if (!cdisasm_m32r_cpu_name(cpu_id)) return 0;
    id = cdisasm_m32r_find_form(bits);
    if (id == 0xFFFFFFFFu) return 0;
    form = &m32r_forms[id];
    if ((mode & CDISASM_M32R_MODE_STRICT) && !(form->cpus & cdisasm_m32r_cpu_bit(cpu_id))) return 0;
    w = form->size == 2 ? bits << 16 : bits;
    slot->address = address;
    slot->bits = bits;
    slot->form_id = (uint16_t)id;
    slot->name_id = form->name_id;
    slot->size = form->size;
    slot->operand_count = form->operand_count;
    slot->flags = form->form_flags;
    for (i = 0; i < form->operand_count; ++i) {
        m32r_operand(form->operand_kind[i], w, address, &slot->operand[i]);
        if (slot->operand[i].type == CDISASM_M32R_OP_TARGET) slot->branch_target = (uint64_t)slot->operand[i].value;
    }
    if (form->operand_count == 1 && form->operand_kind[0] == CDISASM_M32R_OPK_R2 && (form->form_flags & CDISASM_M32R_FORM_INDIRECT) &&
        !(form->form_flags & (CDISASM_M32R_FORM_CALL | CDISASM_M32R_FORM_CONDITIONAL)) && slot->operand[0].reg == 14u)
        slot->flags |= CDISASM_M32R_FLAG_RETURN;
    return form->size;
}

uint32_t CDISASM_CALL cdisasm_m32r_decode_word(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, uint32_t word, uint64_t address, cdisasm_m32r_instruction *in)
{
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_m32r_cpu_name(cpu_id)) return 0;
    in->address = address;
    in->word = word;
    if (word & UINT32_C(0x80000000)) {
        if (!cdisasm_m32r_decode_slot(cpu_id, mode, word, address, &in->slot[0])) return 0;
        in->slot_count = 1;
        return 4;
    }
    in->flags = CDISASM_M32R_INSN_PAIR | ((word & 0x8000u) ? CDISASM_M32R_INSN_PARALLEL : 0u);
    in->slot_count = 2;
    if (!cdisasm_m32r_decode_slot(cpu_id, mode, word >> 16, address, &in->slot[0]) ||
        !cdisasm_m32r_decode_slot(cpu_id, mode, word & 0x7FFFu, address + 2, &in->slot[1]))
        return 0;
    return 4;
}

uint32_t CDISASM_CALL cdisasm_m32r_decode(cdisasm_m32r_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_m32r_instruction *instruction)
{
    uint32_t word;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_m32r_cpu_name(cpu_id) || !code || code_size < 4) return 0;
    if (mode & CDISASM_M32R_MODE_LITTLE)
        word = (uint32_t)code[3] << 24 | (uint32_t)code[2] << 16 | (uint32_t)code[1] << 8 | (uint32_t)code[0];
    else
        word = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | (uint32_t)code[3];
    return cdisasm_m32r_decode_word(cpu_id, mode, word, address, instruction);
}
