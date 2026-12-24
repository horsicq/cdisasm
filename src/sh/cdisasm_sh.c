/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SuperH decoder: a table of forms (tools/data/sh/), looked up per space
 * and distinct mask, the mask with the most fixed bits first; the first
 * form of the CPU's machine that matches wins. */
#include "cdisasm/cdisasm_sh.h"

#include <string.h>

#include "generated/sh_forms.inc"

static const char *const sh_cpu_names[CDISASM_SH_CPU_COUNT] = {"sh",
                                                              "sh2",
                                                              "sh2e",
                                                              "sh-dsp",
                                                              "sh3",
                                                              "sh3-nommu",
                                                              "sh3-dsp",
                                                              "sh3e",
                                                              "sh4",
                                                              "sh4a",
                                                              "sh4al-dsp",
                                                              "sh4-nofpu",
                                                              "sh4-nommu-nofpu",
                                                              "sh4a-nofpu",
                                                              "sh2a",
                                                              "sh2a-nofpu",
                                                              "sh2a-nofpu-or-sh4-nommu-nofpu",
                                                              "sh2a-nofpu-or-sh3-nommu",
                                                              "sh2a-or-sh4",
                                                              "sh2a-or-sh3e"};

static int sh_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_sh_cpu_name(cdisasm_sh_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_SH || ordinal >= CDISASM_SH_CPU_COUNT) return NULL;
    return sh_cpu_names[ordinal];
}

cdisasm_sh_cpu_id CDISASM_CALL cdisasm_sh_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_SH_CPU_COUNT; ++i)
        if (sh_lower_equal(name, sh_cpu_names[i])) return CDISASM_CPU_GROUP_SH | i;
    if (sh_lower_equal(name, "sh1")) return CDISASM_SH_CPU_SH1;
    if (sh_lower_equal(name, "shdsp")) return CDISASM_SH_CPU_SH_DSP;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_sh_cpu_decode_flag_mask(cdisasm_sh_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_sh_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_sh_form_count(void)
{
    return SH_FORM_COUNT;
}

const cdisasm_sh_form *CDISASM_CALL cdisasm_sh_forms(void)
{
    return sh_form_table;
}

const cdisasm_sh_operand_spec *CDISASM_CALL cdisasm_sh_operand_specs(void)
{
    return sh_specs;
}

const char *CDISASM_CALL cdisasm_sh_template(uint32_t template_id)
{
    return template_id < SH_TEMPLATE_COUNT ? sh_templates[template_id] : NULL;
}

const char *CDISASM_CALL cdisasm_sh_name(uint32_t name_id)
{
    return name_id < SH_NAME_COUNT ? sh_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_sh_name_count(void)
{
    return SH_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_sh_table_count(void)
{
    return SH_TABLE_COUNT;
}

uint32_t CDISASM_CALL cdisasm_sh_table_size(uint32_t table)
{
    return table < SH_TABLE_COUNT ? (uint32_t)(sh_table_first[table + 1] - sh_table_first[table]) : 0;
}

const char *CDISASM_CALL cdisasm_sh_table_entry(uint32_t table, uint32_t index)
{
    if (index >= cdisasm_sh_table_size(table)) return NULL;
    return sh_table_entries[sh_table_first[table] + index];
}

uint32_t CDISASM_CALL cdisasm_sh_field_value(const cdisasm_sh_operand_spec *spec, uint32_t word)
{
    uint32_t value = 0, i;
    if (!spec) return 0;
    for (i = 0; i < spec->segment_count && i < CDISASM_SH_MAX_SEGMENTS; ++i) {
        const cdisasm_sh_segment *s = &spec->segment[i];
        uint32_t part = s->width >= 32 ? word : (word >> s->pos) & ((UINT32_C(1) << s->width) - 1u);
        value = s->width >= 32 ? part : (value << s->width) | part;
    }
    return value;
}

uint32_t CDISASM_CALL cdisasm_sh_find_form(uint32_t space, uint32_t word, uint32_t cpu_ordinal)
{
    uint32_t m, bit;
    if (space > CDISASM_SH_SPACE_DSP || cpu_ordinal >= CDISASM_SH_CPU_COUNT) return CDISASM_SH_NO_FORM;
    bit = UINT32_C(1) << cpu_ordinal;
    for (m = sh_space_first[space]; m < sh_space_first[space + 1]; ++m) {
        uint32_t key = word & sh_masks[m];
        uint32_t lo = sh_mask_first[m], hi = sh_mask_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (sh_lookup_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        for (; lo < sh_mask_first[m + 1] && sh_lookup_match[lo] == key; ++lo)
            if (sh_form_table[sh_lookup_form[lo]].machines & bit) return sh_lookup_form[lo];
    }
    return CDISASM_SH_NO_FORM;
}

static int64_t sh_number(const cdisasm_sh_operand_spec *spec, uint32_t u)
{
    uint32_t width = 0, i;
    int64_t v = (int64_t)u;
    for (i = 0; i < spec->segment_count && i < CDISASM_SH_MAX_SEGMENTS; ++i) width += spec->segment[i].width;
    if ((spec->kind == CDISASM_SH_OPK_SIGNED || spec->kind == CDISASM_SH_OPK_BRANCH) && width && width < 32 && (u >> (width - 1)) & 1u)
        v -= (int64_t)1 << width;
    return v;
}

/* Fills the operands of one form; returns the PC-relative target (or 0) through *target. */
static void sh_operands(const cdisasm_sh_form *form, uint32_t word, uint32_t address, cdisasm_sh_instruction *in, int *pc_spec)
{
    uint32_t i;
    for (i = 0; i < form->operand_count && in->operand_count < CDISASM_SH_MAX_OPERANDS; ++i) {
        const cdisasm_sh_operand_spec *spec = &sh_specs[form->first_operand + i];
        cdisasm_sh_operand *op = &in->operand[in->operand_count++];
        uint32_t u = cdisasm_sh_field_value(spec, word);
        int64_t v = sh_number(spec, u);
        op->kind = spec->kind;
        switch (spec->kind) {
            case CDISASM_SH_OPK_TABLE:
                op->table = spec->table;
                op->index = (uint16_t)u;
                break;
            case CDISASM_SH_OPK_BRANCH:
            case CDISASM_SH_OPK_PCREL:
                op->value = (int64_t)(uint32_t)(address + 4u + (uint32_t)(spec->scale * v));
                break;
            case CDISASM_SH_OPK_PCREL4:
                op->value = (int64_t)(uint32_t)((address & ~3u) + 4u + (uint32_t)(spec->scale * v));
                break;
            default:
                op->value = spec->scale * v + spec->offset;
                break;
        }
        if (spec->kind >= CDISASM_SH_OPK_BRANCH) {
            in->target = (uint64_t)op->value;
            if (pc_spec) *pc_spec = (int)(form->first_operand + i);
        }
    }
}

static uint32_t sh_read16(const uint8_t *p, int big)
{
    return big ? (uint32_t)p[0] << 8 | p[1] : (uint32_t)p[1] << 8 | p[0];
}

uint32_t CDISASM_CALL cdisasm_sh_decode(cdisasm_sh_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                        const cdisasm_decode_flags *flags, cdisasm_sh_instruction *instruction)
{
    uint32_t ordinal = cpu_id & 0xFFFFu, h1, id, address32 = (uint32_t)address;
    int big = (mode & CDISASM_SH_MODE_BIG_ENDIAN) != 0, pc_spec = -1;
    const cdisasm_sh_form *form;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    instruction->form_id = instruction->move_form_id = CDISASM_SH_NO_FORM;
    if (!cdisasm_sh_cpu_name(cpu_id) || !code || code_size < 2) return 0;
    h1 = sh_read16(code, big);
    id = cdisasm_sh_find_form(CDISASM_SH_SPACE_16, h1, ordinal);
    if (id == CDISASM_SH_NO_FORM) return 0;
    form = &sh_form_table[id];
    instruction->address = address;
    if (form->flags & (CDISASM_SH_FORM_PREFIX32 | CDISASM_SH_FORM_PARALLEL)) {
        uint32_t h2, word;
        if (code_size < 4) {
            memset(instruction, 0, sizeof(*instruction));
            instruction->form_id = instruction->move_form_id = CDISASM_SH_NO_FORM;
            return 0;
        }
        h2 = sh_read16(code + 2, big);
        word = h1 << 16 | h2;
        instruction->word = word;
        instruction->size = 4;
        if (form->flags & CDISASM_SH_FORM_PREFIX32) {
            id = cdisasm_sh_find_form(CDISASM_SH_SPACE_32, word, ordinal);
            if (id == CDISASM_SH_NO_FORM) { /* objdump reads the first half as a 16-bit .word */
                memset(instruction, 0, sizeof(*instruction));
                instruction->form_id = instruction->move_form_id = CDISASM_SH_NO_FORM;
                return 0;
            }
            form = &sh_form_table[id];
            instruction->form_id = (uint16_t)id;
            instruction->flags = form->flags;
            sh_operands(form, word, address32, instruction, NULL);
            return 4;
        }
        instruction->parallel = 1;
        instruction->flags = CDISASM_SH_FORM_PARALLEL;
        id = cdisasm_sh_find_form(CDISASM_SH_SPACE_DSP, h2, ordinal);
        if (id != CDISASM_SH_NO_FORM) {
            instruction->form_id = (uint16_t)id;
            instruction->flags |= sh_form_table[id].flags & CDISASM_SH_FORM_QUIRK;
            sh_operands(&sh_form_table[id], h2, address32, instruction, NULL);
        } else {
            instruction->flags |= CDISASM_SH_FLAG_QUIRK;
        }
        id = cdisasm_sh_find_form(CDISASM_SH_SPACE_16, 0xF000u | (h1 & 0x3FFu), ordinal);
        if (id != CDISASM_SH_NO_FORM && (sh_form_table[id].flags & CDISASM_SH_FORM_DSP_MOVE)) {
            instruction->move_form_id = (uint16_t)id;
            instruction->flags |= sh_form_table[id].flags & CDISASM_SH_FORM_QUIRK;
            if (h1 & 0x3FFu) sh_operands(&sh_form_table[id], 0xF000u | (h1 & 0x3FFu), address32, instruction, NULL);
        } else {
            instruction->flags |= CDISASM_SH_FLAG_QUIRK;
        }
        return 4;
    }
    instruction->word = h1;
    instruction->size = 2;
    instruction->form_id = (uint16_t)id;
    instruction->flags = form->flags;
    sh_operands(form, h1, address32, instruction, &pc_spec);
    if (pc_spec >= 0 && sh_specs[pc_spec].literal_size) {
        uint32_t offset = (uint32_t)instruction->target - address32, size = sh_specs[pc_spec].literal_size;
        if ((uint64_t)offset + size <= code_size) {
            const uint8_t *p = code + offset;
            instruction->literal = size == 2 ? sh_read16(p, big) : (big ? sh_read16(p, 1) << 16 | sh_read16(p + 2, 1) : sh_read16(p + 2, 0) << 16 | sh_read16(p, 0));
            instruction->literal_size = (uint8_t)size;
            instruction->flags |= CDISASM_SH_FLAG_LITERAL;
        }
    }
    return 2;
}
