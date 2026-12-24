/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * DEC Alpha decoder: a table of forms (tools/data/alpha/), looked up per
 * major opcode and per distinct mask, the mask with the most fixed bits
 * first. */
#include "cdisasm/cdisasm_alpha.h"

#include <string.h>

#include "generated/alpha_forms.inc"

static const char *const alpha_cpu_names[CDISASM_ALPHA_CPU_COUNT] = {"alpha", "ev4", "ev5", "ev6"};
static const char *const alpha_feature_names[CDISASM_ALPHA_FEATURE_COUNT] = {"base", "bwx", "max", "fix", "cix", "pal"};

static int alpha_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_alpha_cpu_name(cdisasm_alpha_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_ALPHA || ordinal >= CDISASM_ALPHA_CPU_COUNT) return NULL;
    return alpha_cpu_names[ordinal];
}

cdisasm_alpha_cpu_id CDISASM_CALL cdisasm_alpha_cpu_from_name(const char *name)
{
    static const struct {
        const char *name;
        uint32_t ordinal;
    } extra[] = {{"alpha:ev4", 1}, {"alpha:ev5", 2}, {"alpha:ev6", 3}, {"ev45", 1}, {"ev56", 2}, {"pca56", 2},
                 {"pca57", 2},     {"ev67", 3},      {"ev68", 3},      {"axp", 0},  {"21064", 1}, {"21164", 2}, {"21264", 3}};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_ALPHA_CPU_COUNT; ++i)
        if (alpha_lower_equal(name, alpha_cpu_names[i])) return CDISASM_CPU_GROUP_ALPHA | i;
    for (i = 0; i < sizeof(extra) / sizeof(extra[0]); ++i)
        if (alpha_lower_equal(name, extra[i].name)) return CDISASM_CPU_GROUP_ALPHA | extra[i].ordinal;
    return 0;
}

const char *CDISASM_CALL cdisasm_alpha_feature_name(uint32_t feature)
{
    return feature < CDISASM_ALPHA_FEATURE_COUNT ? alpha_feature_names[feature] : NULL;
}

cdisasm_status CDISASM_CALL cdisasm_alpha_cpu_decode_flag_mask(cdisasm_alpha_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_alpha_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_alpha_form_count(void)
{
    return CDISASM_ALPHA_FORM_COUNT;
}

const cdisasm_alpha_form *CDISASM_CALL cdisasm_alpha_forms(void)
{
    return alpha_forms;
}

const cdisasm_alpha_form_operand *CDISASM_CALL cdisasm_alpha_form_operands(void)
{
    return alpha_operands;
}

const char *CDISASM_CALL cdisasm_alpha_name(uint32_t name_id)
{
    return name_id < CDISASM_ALPHA_NAME_COUNT ? alpha_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_alpha_name_count(void)
{
    return CDISASM_ALPHA_NAME_COUNT;
}

int64_t CDISASM_CALL cdisasm_alpha_field_value(const cdisasm_alpha_form_operand *operand, uint32_t word)
{
    uint64_t value;
    if (!operand || !operand->width || operand->width > 32) return 0;
    value = (word >> operand->pos) & (uint32_t)((UINT64_C(1) << operand->width) - 1u);
    if ((operand->kind == CDISASM_ALPHA_OP_DISP || operand->kind == CDISASM_ALPHA_OP_REL) && ((value >> (operand->width - 1)) & 1u))
        value |= ~UINT64_C(0) << operand->width;
    return (int64_t)value;
}

static uint32_t alpha_field(uint32_t word, uint32_t field)
{
    return field == CDISASM_ALPHA_FIELD_RA ? (word >> 21) & 31u : field == CDISASM_ALPHA_FIELD_RB ? (word >> 16) & 31u : word & 31u;
}

static int alpha_applies(const cdisasm_alpha_form *form, uint32_t cpu_bit, uint32_t word)
{
    uint32_t k;
    if ((word & form->mask) != form->match || !(form->cpus & cpu_bit)) return 0;
    for (k = 0; k < form->constraint_count; ++k)
        if (alpha_field(word, form->constraint[k] >> 4) != alpha_field(word, form->constraint[k] & 15u)) return 0;
    return 1;
}

static uint32_t alpha_find(uint32_t ordinal, uint32_t word)
{
    uint32_t opcode = word >> 26, m, cpu_bit = UINT32_C(1) << ordinal;
    for (m = alpha_opcode_first[opcode]; m < alpha_opcode_first[opcode + 1]; ++m) {
        uint32_t key = word & alpha_masks[m];
        uint32_t lo = alpha_mask_first[m], hi = alpha_mask_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (alpha_lookup_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        for (; lo < alpha_mask_first[m + 1] && alpha_lookup_match[lo] == key; ++lo)
            if (alpha_applies(&alpha_forms[alpha_lookup_form[lo]], cpu_bit, word)) return alpha_lookup_form[lo];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_alpha_find_form(cdisasm_alpha_cpu_id cpu_id, uint32_t word)
{
    if (!cdisasm_alpha_cpu_name(cpu_id)) return 0xFFFFFFFFu;
    return alpha_find(cpu_id & 0xFFFFu, word);
}

static int alpha_prefix(const char *name, const char *prefix)
{
    return strncmp(name, prefix, strlen(prefix)) == 0;
}

static uint32_t alpha_flags(const cdisasm_alpha_instruction *in)
{
    uint32_t opcode = in->word >> 26;
    const char *n = alpha_names[in->name_id];
    if (opcode == 0x30u) return CDISASM_ALPHA_FLAG_BRANCH;
    if (opcode == 0x34u) return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_CALL;
    if (opcode > 0x30u) return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_CONDITIONAL;
    if (opcode == 0x00u) return CDISASM_ALPHA_FLAG_PALCALL;
    if (opcode == 0x1Au) {
        static const uint32_t kinds[4] = {0, CDISASM_ALPHA_FLAG_CALL, CDISASM_ALPHA_FLAG_RETURN, CDISASM_ALPHA_FLAG_CALL | CDISASM_ALPHA_FLAG_RETURN};
        return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_INDIRECT | kinds[(in->word >> 14) & 3u];
    }
    if (alpha_prefix(n, "hw_rei") || alpha_prefix(n, "hw_ret")) return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_INDIRECT | CDISASM_ALPHA_FLAG_RETURN;
    if (alpha_prefix(n, "hw_jmp")) return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_INDIRECT;
    if (alpha_prefix(n, "hw_jsr")) return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_INDIRECT | CDISASM_ALPHA_FLAG_CALL;
    if (alpha_prefix(n, "hw_jcr")) return CDISASM_ALPHA_FLAG_BRANCH | CDISASM_ALPHA_FLAG_INDIRECT | CDISASM_ALPHA_FLAG_CALL | CDISASM_ALPHA_FLAG_RETURN;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_alpha_decode_word(cdisasm_alpha_cpu_id cpu_id, uint32_t word, uint64_t address, cdisasm_alpha_instruction *instruction)
{
    uint32_t id, i;
    const cdisasm_alpha_form *form;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_alpha_cpu_name(cpu_id)) return 0;
    id = alpha_find(cpu_id & 0xFFFFu, word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &alpha_forms[id];
    instruction->address = address;
    instruction->word = word;
    instruction->form_id = (uint16_t)id;
    instruction->base_form_id = form->base_form == 0xFFFFu ? (uint16_t)id : form->base_form;
    instruction->name_id = form->name_id;
    instruction->feature = form->feature;
    instruction->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_alpha_form_operand *spec = &alpha_operands[form->operand_id[i]];
        cdisasm_alpha_operand *op = &instruction->operand[i];
        int64_t v = cdisasm_alpha_field_value(spec, word);
        op->type = spec->kind;
        if (spec->kind == CDISASM_ALPHA_OP_GPR || spec->kind == CDISASM_ALPHA_OP_FPR || spec->kind == CDISASM_ALPHA_OP_BASE) {
            op->reg = (uint8_t)v;
        } else {
            op->value = v;
            if (spec->kind == CDISASM_ALPHA_OP_REL) {
                op->target = address + 4u + ((uint64_t)v << 2);
                if ((word >> 26) >= 0x30u) instruction->branch_target = op->target;
            }
        }
    }
    instruction->flags = alpha_flags(instruction);
    return 4;
}

uint32_t CDISASM_CALL cdisasm_alpha_decode(cdisasm_alpha_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_alpha_instruction *instruction)
{
    uint32_t word;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    if (!code || code_size < 4) {
        memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8 | (uint32_t)code[2] << 16 | (uint32_t)code[3] << 24;
    return cdisasm_alpha_decode_word(cpu_id, word, address, instruction);
}
