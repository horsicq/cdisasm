/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C3x/C4x decoder: tables of forms (tools/data/tic4x/), bucketed by
 * the top 9 bits of the word. Within a bucket the first form whose opcode
 * bits match and whose operand fields all hold valid values wins. */
#include "cdisasm_tic4x_internal.h"

#include <string.h>

#include "generated/tic4x_forms.inc"
#include "generated/tic30_forms.inc"

static const char *const tic4x_registers[CDISASM_TIC4X_REG_COUNT_C4X] = {
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7", "dp",
    "ir0", "ir1", "bk", "sp", "st", "ie", "if", "iof", "rs", "re", "rc", "r8", "r9", "r10", "r11", "ivtp", "tvtp"};
static const char *const tic4x_c4x_registers[3] = {"die", "iie", "iif"};

static uint32_t tic4x_cpu_index(cdisasm_tic4x_cpu_id cpu_id)
{
    if (cpu_id == CDISASM_TIC4X_CPU_C3X) return 0;
    if (cpu_id == CDISASM_TIC4X_CPU_C4X) return 1;
    if (cpu_id == CDISASM_TIC4X_CPU_C30) return 2;
    return 3;
}

const char *CDISASM_CALL cdisasm_tic4x_register_name(cdisasm_tic4x_cpu_id cpu_id, uint32_t reg)
{
    uint32_t cpu = tic4x_cpu_index(cpu_id);
    if (cpu == 1) {
        if (reg >= CDISASM_TIC4X_REG_COUNT_C4X) return NULL;
        if (reg >= CDISASM_TIC4X_REG_IE && reg <= CDISASM_TIC4X_REG_IOF) return tic4x_c4x_registers[reg - CDISASM_TIC4X_REG_IE];
        return tic4x_registers[reg];
    }
    if (cpu > 2 || reg >= CDISASM_TIC4X_REG_COUNT_C3X) return NULL;
    return tic4x_registers[reg];
}

double CDISASM_CALL cdisasm_tic4x_short_float(uint32_t raw)
{
    int exponent = (int)((raw >> 12) & 15u);
    uint32_t fraction = raw & 0x7FFu;
    double value = (raw & 0x800u) ? -2.0 + (double)fraction / 2048.0 : 1.0 + (double)fraction / 2048.0;
    if (exponent >= 8) exponent -= 16;
    if (exponent == -8) return 0.0;
    for (; exponent > 0; --exponent) value *= 2.0;
    for (; exponent < 0; ++exponent) value *= 0.5;
    return value;
}

int CDISASM_CALL cdisasm_tic4x_data_page_update(uint32_t word, uint16_t *data_page)
{
    if ((word & 0xFFFF0000u) != 0x50700000u && (word & 0xFFFF0000u) != 0x1F700000u) return 0;
    if (data_page) *data_page = (uint16_t)(word & 0xFFFFu);
    return 1;
}

static int tic4x_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_tic4x_cpu_name(cdisasm_tic4x_cpu_id cpu_id)
{
    static const char *const names[CDISASM_TIC4X_CPU_COUNT] = {"tms320c3x", "tms320c4x", "tms320c30"};
    uint32_t cpu = tic4x_cpu_index(cpu_id);
    return cpu < CDISASM_TIC4X_CPU_COUNT ? names[cpu] : NULL;
}

cdisasm_tic4x_cpu_id CDISASM_CALL cdisasm_tic4x_cpu_from_name(const char *name)
{
    static const struct {
        const char *name;
        cdisasm_tic4x_cpu_id id;
    } table[] = {{"tms320c3x", CDISASM_TIC4X_CPU_C3X}, {"c3x", CDISASM_TIC4X_CPU_C3X}, {"tic3x", CDISASM_TIC4X_CPU_C3X},
                 {"tms320c4x", CDISASM_TIC4X_CPU_C4X}, {"c4x", CDISASM_TIC4X_CPU_C4X}, {"tic4x", CDISASM_TIC4X_CPU_C4X},
                 {"tms320c30", CDISASM_TIC4X_CPU_C30}, {"c30", CDISASM_TIC4X_CPU_C30}, {"tic30", CDISASM_TIC4X_CPU_C30}};
    size_t i;
    if (!name) return 0;
    for (i = 0; i < sizeof(table) / sizeof(table[0]); ++i)
        if (tic4x_lower_equal(name, table[i].name)) return table[i].id;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_tic4x_cpu_decode_flag_mask(cdisasm_tic4x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode & ~(uint32_t)CDISASM_TIC4X_MODE_BIG) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_tic4x_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_tic4x_form_count(void)
{
    return CDISASM_TIC4X_FORM_COUNT;
}

const cdisasm_tic4x_form *CDISASM_CALL cdisasm_tic4x_forms(void)
{
    return tic4x_forms;
}

const char *CDISASM_CALL cdisasm_tic4x_name(uint32_t name_id)
{
    return name_id < CDISASM_TIC4X_NAME_COUNT ? tic4x_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_tic4x_name_count(void)
{
    return CDISASM_TIC4X_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_tic4x_c30_form_count(void)
{
    return CDISASM_TIC30_FORM_COUNT;
}

const cdisasm_tic4x_form *CDISASM_CALL cdisasm_tic4x_c30_forms(void)
{
    return tic30_forms;
}

const char *CDISASM_CALL cdisasm_tic4x_c30_name(uint32_t name_id)
{
    return name_id < CDISASM_TIC30_NAME_COUNT ? tic30_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_tic4x_c30_name_count(void)
{
    return CDISASM_TIC30_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_tic4x_instruction_name(const cdisasm_tic4x_instruction *instruction, int second)
{
    uint32_t id;
    if (!instruction) return NULL;
    id = second ? instruction->name2_id : instruction->name_id;
    return instruction->cpu == 2 ? cdisasm_tic4x_c30_name(id) : cdisasm_tic4x_name(id);
}

static int32_t tic4x_sext(uint32_t value, unsigned bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int32_t)((value ^ sign) - sign);
}

/* An indirect field: mod 0..7 take a displacement, 8..25 none (a two-operand
 * form then needs disp == 0). */
static int tic4x_indirect(uint32_t mod, uint32_t ar, uint32_t disp, int has_disp_field, cdisasm_tic4x_operand *op)
{
    if (mod >= CDISASM_TIC4X_MOD_COUNT) return 0;
    if (mod >= 8u && has_disp_field && disp) return 0;
    op->type = CDISASM_TIC4X_OP_INDIRECT;
    op->mode = (uint8_t)mod;
    op->reg = (uint8_t)ar;
    op->value = mod < 8u ? (int32_t)disp : 0;
    return 1;
}

static int tic4x_register(uint32_t reg, uint32_t limit, cdisasm_tic4x_operand *op)
{
    if (reg >= limit) return 0;
    op->type = CDISASM_TIC4X_OP_REG;
    op->reg = (uint8_t)reg;
    return 1;
}

/* Decodes one operand kind; 0 when the field holds no valid value, 2 for the "||" marker. */
static int tic4x_operand(uint32_t kind, uint32_t w, uint32_t cpu, uint64_t address, cdisasm_tic4x_operand *op)
{
    uint32_t limit = cpu == 1 ? CDISASM_TIC4X_REG_COUNT_C4X : CDISASM_TIC4X_REG_COUNT_C3X;
    uint32_t lo = w & 0xFFFFu, hi8 = (w >> 8) & 0xFFu, lo8 = w & 0xFFu, dst = (w >> 16) & 31u, b = lo8;
    switch (kind) {
        case CDISASM_TIC4X_OPK_RD: return tic4x_register(dst, limit, op);
        case CDISASM_TIC4X_OPK_RDA: return dst >= CDISASM_TIC4X_REG_AR0 && dst <= CDISASM_TIC4X_REG_SP ? tic4x_register(dst, limit, op) : 0;
        case CDISASM_TIC4X_OPK_RS: return tic4x_register(lo, limit, op);
        case CDISASM_TIC4X_OPK_DIR: op->type = CDISASM_TIC4X_OP_DIRECT, op->value = (int32_t)lo; return 1;
        case CDISASM_TIC4X_OPK_IND: return tic4x_indirect(lo >> 11, (lo >> 8) & 7u, lo8, 1, op);
        case CDISASM_TIC4X_OPK_SI: op->type = CDISASM_TIC4X_OP_IMM, op->value = tic4x_sext(lo, 16); return 1;
        case CDISASM_TIC4X_OPK_UI: op->type = CDISASM_TIC4X_OP_IMM, op->value = (int32_t)lo; return 1;
        case CDISASM_TIC4X_OPK_FI: op->type = CDISASM_TIC4X_OP_FLOAT, op->value = (int32_t)lo; return 1;
        case CDISASM_TIC4X_OPK_R8H: return tic4x_register(hi8, limit, op);
        case CDISASM_TIC4X_OPK_R8L: return tic4x_register(lo8, limit, op);
        case CDISASM_TIC4X_OPK_I8H: b = hi8; /* fallthrough */
        case CDISASM_TIC4X_OPK_I8L: return tic4x_indirect(b >> 3, b & 7u, 1, 0, op);
        case CDISASM_TIC4X_OPK_J8H: b = hi8; /* fallthrough */
        case CDISASM_TIC4X_OPK_J8L: return tic4x_indirect(CDISASM_TIC4X_MOD_PRE_ADD, b & 7u, b >> 3, 0, op);
        case CDISASM_TIC4X_OPK_S8: op->type = CDISASM_TIC4X_OP_IMM, op->value = tic4x_sext(lo8, 8); return 1;
        case CDISASM_TIC4X_OPK_U5: op->type = CDISASM_TIC4X_OP_IMM, op->value = (int32_t)dst; return 1;
        case CDISASM_TIC4X_OPK_AR22: return tic4x_register(CDISASM_TIC4X_REG_AR0 + ((w >> 22) & 7u), limit, op);
        case CDISASM_TIC4X_OPK_A24: op->type = CDISASM_TIC4X_OP_ADDRESS, op->value = (int32_t)(w & 0xFFFFFFu); return 1;
        case CDISASM_TIC4X_OPK_P24:
        case CDISASM_TIC4X_OPK_P24D:
            op->type = CDISASM_TIC4X_OP_ADDRESS;
            op->value = (int32_t)((uint32_t)address + (kind == CDISASM_TIC4X_OPK_P24D ? 3u : 1u) + (uint32_t)tic4x_sext(w, 24));
            return 1;
        case CDISASM_TIC4X_OPK_P16:
        case CDISASM_TIC4X_OPK_P16D:
            op->type = CDISASM_TIC4X_OP_ADDRESS;
            op->value = (int32_t)((uint32_t)address + (kind == CDISASM_TIC4X_OPK_P16D ? 3u : 1u) + (uint32_t)tic4x_sext(w, 16));
            return 1;
        case CDISASM_TIC4X_OPK_TN5: op->type = CDISASM_TIC4X_OP_IMM, op->value = (int32_t)(w & 0x1Fu); return 1;
        case CDISASM_TIC4X_OPK_TN9: op->type = CDISASM_TIC4X_OP_IMM, op->value = (int32_t)(w & 0x1FFu); return 1;
        case CDISASM_TIC4X_OPK_Q22: return tic4x_register((w >> 22) & 7u, limit, op);
        case CDISASM_TIC4X_OPK_Q19: return tic4x_register((w >> 19) & 7u, limit, op);
        case CDISASM_TIC4X_OPK_Q16: return tic4x_register((w >> 16) & 7u, limit, op);
        case CDISASM_TIC4X_OPK_D23: return tic4x_register((w >> 23) & 1u, limit, op);
        case CDISASM_TIC4X_OPK_D22: return tic4x_register(2u + ((w >> 22) & 1u), limit, op);
        case CDISASM_TIC4X_OPK_E8H: b = hi8; /* fallthrough */
        case CDISASM_TIC4X_OPK_E8L:
            /* mod 28..31: the low five bits are a register number */
            if (b >= 0xE0u) return tic4x_register(b & 31u, limit, op);
            return tic4x_indirect(b >> 3, b & 7u, 1, 0, op);
        case CDISASM_TIC4X_OPK_EXP: return (w & 31u) < 2u ? tic4x_register(CDISASM_TIC4X_REG_IVTP + (w & 31u), limit, op) : 0;
        case CDISASM_TIC4X_OPK_EXPD: return dst < 2u ? tic4x_register(CDISASM_TIC4X_REG_IVTP + dst, limit, op) : 0;
        case CDISASM_TIC4X_OPK_PAR: return 2;
        default: return 0;
    }
}

static const cdisasm_tic4x_form *tic4x_table(uint32_t cpu, const uint16_t **first, const uint16_t **ids)
{
    if (cpu == 2) {
        *first = tic30_bucket_first, *ids = tic30_bucket_form;
        return tic30_forms;
    }
    *first = tic4x_bucket_first, *ids = tic4x_bucket_form;
    return tic4x_forms;
}

uint32_t CDISASM_CALL cdisasm_tic4x_find_form(cdisasm_tic4x_cpu_id cpu_id, uint32_t word)
{
    uint32_t cpu = tic4x_cpu_index(cpu_id), i;
    const uint16_t *first, *ids;
    const cdisasm_tic4x_form *forms;
    if (cpu >= CDISASM_TIC4X_CPU_COUNT) return 0xFFFFFFFFu;
    forms = tic4x_table(cpu, &first, &ids);
    for (i = first[word >> 23]; i < first[(word >> 23) + 1u]; ++i) {
        const cdisasm_tic4x_form *form = &forms[ids[i]];
        if ((word & form->mask) == form->match && (form->cpus >> cpu & 1u)) return ids[i];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_tic4x_decode_word(cdisasm_tic4x_cpu_id cpu_id, uint32_t w, uint64_t address, cdisasm_tic4x_instruction *in)
{
    uint32_t cpu = tic4x_cpu_index(cpu_id), b;
    const uint16_t *first, *ids;
    const cdisasm_tic4x_form *forms;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    in->name_id = in->name2_id = CDISASM_TIC4X_NO_NAME;
    if (cpu >= CDISASM_TIC4X_CPU_COUNT) return 0;
    forms = tic4x_table(cpu, &first, &ids);
    for (b = first[w >> 23]; b < first[(w >> 23) + 1u]; ++b) {
        const cdisasm_tic4x_form *form = &forms[ids[b]];
        cdisasm_tic4x_operand ops[CDISASM_TIC4X_MAX_OPERANDS];
        uint32_t i, n = 0, split = 0xFFu;
        int ok = 1;
        if ((w & form->mask) != form->match || !(form->cpus >> cpu & 1u)) continue;
        memset(ops, 0, sizeof(ops));
        for (i = 0; i < form->kind_count && ok; ++i) {
            int r;
            if (n >= CDISASM_TIC4X_MAX_OPERANDS && form->kind[i] != CDISASM_TIC4X_OPK_PAR) {
                ok = 0;
                break;
            }
            if (form->kind[i] == CDISASM_TIC4X_OPK_PAR) r = 2;
            else r = cpu == 2 ? cdisasm_tic4x_c30_operand(form->kind[i], w, &ops[n]) : tic4x_operand(form->kind[i], w, cpu, address, &ops[n]);
            if (r == 2) split = n;
            else if (r == 1) ops[n++].kind = form->kind[i];
            else ok = 0;
        }
        if (!ok) continue;
        in->address = address;
        in->word = w;
        in->size = 4;
        in->cpu = (uint8_t)cpu;
        in->form_id = ids[b];
        in->name_id = form->name_id;
        in->name2_id = form->name2_id;
        in->flags = form->form_flags;
        in->operand_count = (uint8_t)n;
        in->parallel_split = (uint8_t)(split == 0xFFu ? n : split);
        memcpy(in->operand, ops, sizeof(ops));
        for (i = 0; i < n; ++i)
            if (ops[i].type == CDISASM_TIC4X_OP_ADDRESS) {
                in->branch_target = (uint64_t)(uint32_t)ops[i].value;
                in->has_target = 1;
            } else if (ops[i].kind == CDISASM_TIC4X_OPK_KP16 || ops[i].kind == CDISASM_TIC4X_OPK_KP16D) {
                /* C30: the text is the displacement; the target follows the TI rule */
                in->branch_target = (uint64_t)(uint32_t)(address + (uint64_t)ops[i].value + (ops[i].kind == CDISASM_TIC4X_OPK_KP16D ? 3u : 1u));
                in->has_target = 1;
            }
        return 1;
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_tic4x_decode(cdisasm_tic4x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_tic4x_instruction *instruction)
{
    uint32_t w;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    instruction->name_id = instruction->name2_id = CDISASM_TIC4X_NO_NAME;
    if (!cdisasm_tic4x_cpu_name(cpu_id) || !code || code_size < 4 || (mode & ~(uint32_t)CDISASM_TIC4X_MODE_BIG)) return 0;
    /* the mode bit selects the byte order that is not the CPU id's default */
    if (((mode & CDISASM_TIC4X_MODE_BIG) != 0) != (cpu_id == CDISASM_TIC4X_CPU_C30)) w = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | code[3];
    else w = (uint32_t)code[3] << 24 | (uint32_t)code[2] << 16 | (uint32_t)code[1] << 8 | code[0];
    return 4u * cdisasm_tic4x_decode_word(cpu_id, w, address, instruction);
}
