/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * PDP-11 decoder: the first word selects a form (tools/data/pdp11/); the
 * operands are read from its fields as DEC's processor handbooks define
 * them, with one extension word for every general operand in mode 6 or 7,
 * or in mode 2 or 3 on the PC (source first). */
#include "cdisasm/cdisasm_pdp11.h"

#include <stdbool.h>
#include <string.h>

#include "generated/pdp11_forms.inc"

#define PDP11_EIS (CDISASM_PDP11_EXT_LEIS | CDISASM_PDP11_EXT_EIS)
#define PDP11_MX CDISASM_PDP11_EXT_MXPS

typedef struct pdp11_cpu {
    const char *name;
    uint32_t extensions;
} pdp11_cpu;

/* GNU as 2.47 --help: the extensions of each CPU model. */
static const pdp11_cpu pdp11_cpus[CDISASM_PDP11_CPU_COUNT] = {
    {"pdp11", CDISASM_PDP11_EXT_ALL},
    {"ka11", CDISASM_PDP11_EXT_BASE},
    {"kb11", PDP11_EIS | CDISASM_PDP11_EXT_SPL},
    {"kd11a", CDISASM_PDP11_EXT_LEIS},
    {"kd11b", CDISASM_PDP11_EXT_BASE},
    {"kd11d", CDISASM_PDP11_EXT_BASE},
    {"kd11e", PDP11_EIS | PDP11_MX},
    {"kd11f", CDISASM_PDP11_EXT_LEIS | PDP11_MX},
    {"kd11h", CDISASM_PDP11_EXT_LEIS | PDP11_MX},
    {"kd11q", CDISASM_PDP11_EXT_LEIS | PDP11_MX},
    {"kd11k", PDP11_EIS | PDP11_MX | CDISASM_PDP11_EXT_UCODE | CDISASM_PDP11_EXT_MFPT},
    {"kd11z", PDP11_EIS | PDP11_MX | CDISASM_PDP11_EXT_MFPT | CDISASM_PDP11_EXT_SPL | CDISASM_PDP11_EXT_CSM},
    {"f11", PDP11_EIS | PDP11_MX | CDISASM_PDP11_EXT_MFPT},
    {"j11", PDP11_EIS | PDP11_MX | CDISASM_PDP11_EXT_MFPT | CDISASM_PDP11_EXT_SPL | CDISASM_PDP11_EXT_CSM | CDISASM_PDP11_EXT_MULTIPROC},
    {"t11", CDISASM_PDP11_EXT_LEIS | PDP11_MX},
    {"11/34a", PDP11_EIS | PDP11_MX | CDISASM_PDP11_EXT_FPP},
};

/* gas' machine model names (-m11/xx) and the CPU model each one is. */
static const struct {
    const char *name;
    uint32_t cpu;
} pdp11_models[] = {
    {"11/03", 7},  {"11/04", 5},  {"11/05", 4},  {"11/10", 4}, {"11/15", 1}, {"11/20", 1}, {"11/21", 14}, {"11/23", 12},
    {"11/24", 12}, {"11/34", 6},  {"11/35", 3},  {"11/40", 3}, {"11/44", 11}, {"11/45", 2}, {"11/50", 2},  {"11/53", 13},
    {"11/55", 2},  {"11/60", 10}, {"11/70", 2},  {"11/73", 13}, {"11/83", 13}, {"11/84", 13}, {"11/93", 13}, {"11/94", 13},
    {"generic", 0}, {"pdp-11", 0}, {"kd11-a", 3}, {"kd11-b", 4}, {"kd11-d", 5}, {"kd11-e", 6}, {"kd11-f", 7}, {"kd11-h", 8},
    {"kd11-q", 9}, {"kd11-k", 10}, {"kd11-z", 11},
};

static int pdp11_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

static int pdp11_cpu_index(cdisasm_pdp11_cpu_id cpu_id)
{
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_PDP11) return -1;
    if ((cpu_id & 0xFFFFu) >= CDISASM_PDP11_CPU_COUNT) return -1;
    return (int)(cpu_id & 0xFFFFu);
}

const char *CDISASM_CALL cdisasm_pdp11_cpu_name(cdisasm_pdp11_cpu_id cpu_id)
{
    int i = pdp11_cpu_index(cpu_id);
    return i < 0 ? NULL : pdp11_cpus[i].name;
}

cdisasm_pdp11_cpu_id CDISASM_CALL cdisasm_pdp11_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_PDP11_CPU_COUNT; ++i)
        if (pdp11_lower_equal(name, pdp11_cpus[i].name)) return CDISASM_CPU_GROUP_PDP11 | i;
    for (i = 0; i < sizeof(pdp11_models) / sizeof(pdp11_models[0]); ++i)
        if (pdp11_lower_equal(name, pdp11_models[i].name)) return CDISASM_CPU_GROUP_PDP11 | pdp11_models[i].cpu;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_pdp11_cpu_extensions(cdisasm_pdp11_cpu_id cpu_id)
{
    int i = pdp11_cpu_index(cpu_id);
    return i < 0 ? 0u : pdp11_cpus[i].extensions;
}

cdisasm_status CDISASM_CALL cdisasm_pdp11_cpu_decode_flag_mask(cdisasm_pdp11_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return pdp11_cpu_index(cpu_id) >= 0 ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_pdp11_form_count(void)
{
    return CDISASM_PDP11_FORM_COUNT;
}

const cdisasm_pdp11_form *CDISASM_CALL cdisasm_pdp11_forms(void)
{
    return pdp11_forms;
}

const char *CDISASM_CALL cdisasm_pdp11_name(uint32_t name_id)
{
    return name_id < CDISASM_PDP11_NAME_COUNT ? pdp11_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_pdp11_name_count(void)
{
    return CDISASM_PDP11_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_pdp11_find_form(uint32_t first_word)
{
    uint32_t hb, k;
    if (first_word > 0xFFFFu) return 0xFFFFFFFFu;
    hb = first_word >> 8;
    for (k = pdp11_lookup_first[hb]; k < pdp11_lookup_first[hb + 1]; ++k) {
        const cdisasm_pdp11_form *f = &pdp11_forms[pdp11_lookup_form[k]];
        if ((first_word & f->mask) == f->match) return pdp11_lookup_form[k];
    }
    return 0xFFFFFFFFu;
}

static uint32_t pdp11_field(uint32_t word, uint32_t kind)
{
    switch (kind) {
        case CDISASM_PDP11_KIND_SRC: return (word >> 6) & 63u;
        case CDISASM_PDP11_KIND_DST:
        case CDISASM_PDP11_KIND_JUMP:
        case CDISASM_PDP11_KIND_FLOAT: return word & 63u;
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_pdp11_decode(cdisasm_pdp11_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_pdp11_instruction *instruction)
{
    uint32_t word, id, i, extensions, words = 1;
    const cdisasm_pdp11_form *form;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (pdp11_cpu_index(cpu_id) < 0 || !code || code_size < 2) return 0;
    extensions = cdisasm_pdp11_cpu_extensions(cpu_id);
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8;
    id = cdisasm_pdp11_find_form(word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &pdp11_forms[id];
    if (form->extension && !(form->extension & extensions)) return 0;
    instruction->address = address;
    instruction->word[0] = (uint16_t)word;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->extension = form->extension;
    instruction->flags = form->flags;
    instruction->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        cdisasm_pdp11_operand *op = &instruction->operand[i];
        uint32_t kind = form->kind[i];
        op->kind = (uint8_t)kind;
        switch (kind) {
            case CDISASM_PDP11_KIND_FAC:
                op->mode = CDISASM_PDP11_MODE_FREG;
                op->reg = (uint8_t)((word >> 6) & 3u);
                break;
            case CDISASM_PDP11_KIND_REG:
                op->mode = CDISASM_PDP11_MODE_REGISTER;
                op->reg = (uint8_t)((word >> 6) & 7u);
                break;
            case CDISASM_PDP11_KIND_REGLOW:
                op->mode = CDISASM_PDP11_MODE_REGISTER;
                op->reg = (uint8_t)(word & 7u);
                break;
            case CDISASM_PDP11_KIND_BRANCH: {
                int32_t d = (int32_t)(int8_t)(word & 0xFFu) * 2;
                op->mode = CDISASM_PDP11_MODE_BRANCH;
                op->value = d + 2;
                op->target = (address + 2u + (uint64_t)(int64_t)d) & 0xFFFFFFFFu;
                instruction->branch_target = op->target;
                break;
            }
            case CDISASM_PDP11_KIND_SOB: {
                int32_t d = -(int32_t)(word & 63u) * 2;
                op->mode = CDISASM_PDP11_MODE_BRANCH;
                op->value = d + 2;
                op->target = (address + 2u + (uint64_t)(int64_t)d) & 0xFFFFFFFFu;
                instruction->branch_target = op->target;
                break;
            }
            case CDISASM_PDP11_KIND_NUMBER:
                op->mode = CDISASM_PDP11_MODE_NUMBER;
                op->value = (int64_t)(word & form->number_mask);
                break;
            default: {
                uint32_t field = pdp11_field(word, kind), m = field >> 3, r = field & 7u;
                op->field = (uint8_t)field;
                op->reg = (uint8_t)r;
                if (kind == CDISASM_PDP11_KIND_FLOAT && m == 0) {
                    op->mode = CDISASM_PDP11_MODE_FREG;
                    break;
                }
                if (m >= 6 || ((m == 2 || m == 3) && r == 7)) {
                    uint32_t x;
                    if (code_size < 2u * (words + 1)) goto truncated;
                    x = (uint32_t)code[2 * words] | (uint32_t)code[2 * words + 1] << 8;
                    instruction->word[words] = (uint16_t)x;
                    op->ext = (uint8_t)words;
                    ++words;
                    if (m == 2) {
                        op->mode = CDISASM_PDP11_MODE_IMMEDIATE;
                        op->value = (int16_t)x;
                    } else if (m == 3) {
                        op->mode = CDISASM_PDP11_MODE_ABSOLUTE;
                        op->value = (int64_t)x;
                    } else {
                        op->value = (int16_t)x;
                        if (r == 7) {
                            op->mode = m == 6 ? CDISASM_PDP11_MODE_RELATIVE : CDISASM_PDP11_MODE_RELDEF;
                            op->target = (address + 2u * words + (uint64_t)op->value) & 0xFFFFFFFFu;
                        } else {
                            op->mode = m == 6 ? CDISASM_PDP11_MODE_INDEX : CDISASM_PDP11_MODE_INDEXDEF;
                        }
                    }
                    break;
                }
                static const uint8_t modes[6] = {CDISASM_PDP11_MODE_REGISTER, CDISASM_PDP11_MODE_DEFERRED,   CDISASM_PDP11_MODE_AUTOINC,
                                                 CDISASM_PDP11_MODE_AUTOINCDEF, CDISASM_PDP11_MODE_AUTODEC, CDISASM_PDP11_MODE_AUTODECDEF};
                op->mode = modes[m];
                break;
            }
        }
    }
    instruction->length = (uint8_t)(2 * words);
    return 2 * words;
truncated:
    memset(instruction, 0, sizeof(*instruction));
    return 0;
}
