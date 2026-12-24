/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * LoongArch decoder: a table of forms (tools/data/loongarch/), looked up
 * per distinct mask, the mask with the most fixed bits first. */
#include "cdisasm/cdisasm_loongarch.h"

#include <string.h>

#include "generated/loongarch_forms.inc"

static const char *const loongarch_cpu_names[CDISASM_LOONGARCH_CPU_COUNT] = {"loongarch64", "loongarch32", "la464", "la664", "la64-base"};
static const char *const loongarch_feature_names[CDISASM_LOONGARCH_FEATURE_COUNT] = {"base", "f", "d", "lsx", "lasx", "lbt",
                                                                                     "lvz", "frecipe", "lam-bh", "lamcas", "scq", "llacq"};

#define LA_BIT(f) (UINT32_C(1) << CDISASM_LOONGARCH_FEATURE_##f)
#define LA_LA464 (LA_BIT(BASE) | LA_BIT(F) | LA_BIT(D) | LA_BIT(LSX) | LA_BIT(LASX) | LA_BIT(LBT) | LA_BIT(LVZ))
#define LA_LA664 (LA_LA464 | LA_BIT(FRECIPE) | LA_BIT(LAM_BH) | LA_BIT(LAMCAS) | LA_BIT(SCQ) | LA_BIT(LLACQ))

static int loongarch_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_loongarch_cpu_name(cdisasm_loongarch_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_LOONGARCH || ordinal >= CDISASM_LOONGARCH_CPU_COUNT) return NULL;
    return loongarch_cpu_names[ordinal];
}

cdisasm_loongarch_cpu_id CDISASM_CALL cdisasm_loongarch_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_LOONGARCH_CPU_COUNT; ++i)
        if (loongarch_lower_equal(name, loongarch_cpu_names[i])) return CDISASM_CPU_GROUP_LOONGARCH | i;
    if (loongarch_lower_equal(name, "la64") || loongarch_lower_equal(name, "loongarch")) return CDISASM_LOONGARCH_CPU_LA64;
    if (loongarch_lower_equal(name, "la32")) return CDISASM_LOONGARCH_CPU_LA32;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_loongarch_cpu_features(cdisasm_loongarch_cpu_id cpu_id)
{
    if (!cdisasm_loongarch_cpu_name(cpu_id)) return 0;
    switch (cpu_id) {
        case CDISASM_LOONGARCH_CPU_LA464: return LA_LA464;
        case CDISASM_LOONGARCH_CPU_LA664: return LA_LA664;
        case CDISASM_LOONGARCH_CPU_LA64_BASE: return LA_BIT(BASE);
        default: return CDISASM_LOONGARCH_FEATURES_ALL;
    }
}

int CDISASM_CALL cdisasm_loongarch_cpu_is_la32(cdisasm_loongarch_cpu_id cpu_id)
{
    return cpu_id == CDISASM_LOONGARCH_CPU_LA32;
}

const char *CDISASM_CALL cdisasm_loongarch_feature_name(uint32_t feature)
{
    return feature < CDISASM_LOONGARCH_FEATURE_COUNT ? loongarch_feature_names[feature] : NULL;
}

int CDISASM_CALL cdisasm_loongarch_feature_from_name(const char *name)
{
    int i;
    if (!name) return -1;
    for (i = 0; i < (int)CDISASM_LOONGARCH_FEATURE_COUNT; ++i)
        if (loongarch_lower_equal(name, loongarch_feature_names[i])) return i;
    if (loongarch_lower_equal(name, "lam_bh")) return (int)CDISASM_LOONGARCH_FEATURE_LAM_BH;
    return -1;
}

cdisasm_status CDISASM_CALL cdisasm_loongarch_cpu_decode_flag_mask(cdisasm_loongarch_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_loongarch_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_loongarch_form_count(void)
{
    return CDISASM_LOONGARCH_FORM_COUNT;
}

const cdisasm_loongarch_form *CDISASM_CALL cdisasm_loongarch_forms(void)
{
    return loongarch_forms;
}

const cdisasm_loongarch_form_operand *CDISASM_CALL cdisasm_loongarch_form_operands(void)
{
    return loongarch_operands;
}

uint32_t CDISASM_CALL cdisasm_loongarch_alias_count(void)
{
    return CDISASM_LOONGARCH_ALIAS_COUNT;
}

const cdisasm_loongarch_alias *CDISASM_CALL cdisasm_loongarch_aliases(void)
{
    return loongarch_aliases;
}

const char *CDISASM_CALL cdisasm_loongarch_name(uint32_t name_id)
{
    return name_id < CDISASM_LOONGARCH_NAME_COUNT ? loongarch_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_loongarch_name_count(void)
{
    return CDISASM_LOONGARCH_NAME_COUNT;
}

int64_t CDISASM_CALL cdisasm_loongarch_field_value(const cdisasm_loongarch_field *field, uint32_t word)
{
    uint64_t value = 0;
    uint32_t i;
    if (!field) return 0;
    for (i = 0; i < field->segment_count; ++i) {
        const cdisasm_loongarch_segment *s = &field->segment[i];
        uint64_t part = (word >> s->pos) & ((UINT64_C(1) << s->width) - 1u);
        value |= part << s->shift;
    }
    if (field->is_signed && field->segment_count) {
        uint32_t top = field->segment[0].shift + field->segment[0].width;
        if (top < 64 && (value >> (top - 1)) & 1u) value |= ~UINT64_C(0) << top;
    }
    return (int64_t)value + field->bias;
}

uint32_t CDISASM_CALL cdisasm_loongarch_find_form(uint32_t word)
{
    uint32_t m;
    for (m = 0; m < LOONGARCH_MASK_COUNT; ++m) {
        uint32_t key = word & loongarch_masks[m];
        uint32_t lo = loongarch_mask_first[m], hi = loongarch_mask_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (loongarch_lookup_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < loongarch_mask_first[m + 1] && loongarch_lookup_match[lo] == key) return loongarch_lookup_form[lo];
    }
    return 0xFFFFFFFFu;
}

static void loongarch_flags(const cdisasm_loongarch_form *form, cdisasm_loongarch_instruction *in)
{
    const char *n = loongarch_names[form->name_id];
    uint32_t flags = 0;
    if (!strcmp(n, "b")) flags = CDISASM_LOONGARCH_FLAG_BRANCH;
    else if (!strcmp(n, "bl")) flags = CDISASM_LOONGARCH_FLAG_BRANCH | CDISASM_LOONGARCH_FLAG_CALL;
    else if (!strcmp(n, "jirl")) {
        flags = CDISASM_LOONGARCH_FLAG_BRANCH | CDISASM_LOONGARCH_FLAG_INDIRECT;
        if (in->operand[0].reg) flags |= CDISASM_LOONGARCH_FLAG_CALL;
        else if (in->operand[1].reg == 1 && in->operand[2].value == 0) flags |= CDISASM_LOONGARCH_FLAG_RETURN;
    } else if (form->operand_count && loongarch_operands[form->operand_id[form->operand_count - 1]].kind == CDISASM_LOONGARCH_OP_REL)
        flags = CDISASM_LOONGARCH_FLAG_BRANCH | CDISASM_LOONGARCH_FLAG_CONDITIONAL;
    in->flags = flags;
}

static uint16_t loongarch_alias(uint32_t form_id, const cdisasm_loongarch_instruction *in)
{
    uint32_t i, k;
    for (i = 0; i < CDISASM_LOONGARCH_ALIAS_COUNT; ++i) {
        const cdisasm_loongarch_alias *a = &loongarch_aliases[i];
        int ok = 1;
        if (a->form_id != form_id) continue;
        for (k = 0; k < a->condition_count && ok; ++k) {
            const cdisasm_loongarch_operand *op = &in->operand[a->condition_operand[k]];
            int64_t v = op->type >= CDISASM_LOONGARCH_OP_UIMM ? op->value : (int64_t)op->reg;
            ok = v == a->condition_value[k];
        }
        if (ok) return (uint16_t)(i + 1);
    }
    return 0;
}

static uint32_t loongarch_decode_word(uint32_t features, int la32, uint32_t word, uint64_t address, cdisasm_loongarch_instruction *in)
{
    uint32_t id = cdisasm_loongarch_find_form(word), i;
    const cdisasm_loongarch_form *form;
    if (id == 0xFFFFFFFFu) return 0;
    form = &loongarch_forms[id];
    if (!((features >> form->feature) & 1u)) return 0;
    if (la32 && (form->form_flags & CDISASM_LOONGARCH_FORM_LA64)) return 0;
    in->address = address;
    in->word = word;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->feature = form->feature;
    in->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_loongarch_form_operand *spec = &loongarch_operands[form->operand_id[i]];
        cdisasm_loongarch_operand *op = &in->operand[i];
        int64_t v = cdisasm_loongarch_field_value(&spec->field, word);
        op->type = spec->kind;
        if (spec->kind >= CDISASM_LOONGARCH_OP_UIMM) {
            op->value = v;
            if (spec->kind == CDISASM_LOONGARCH_OP_REL) {
                op->target = address + (uint64_t)v;
                if (la32) op->target &= 0xFFFFFFFFu;
                in->branch_target = op->target;
            }
        } else {
            op->reg = (uint8_t)v;
        }
    }
    loongarch_flags(form, in);
    in->alias_id = loongarch_alias(id, in);
    return 4;
}

uint32_t CDISASM_CALL cdisasm_loongarch_decode_features(uint32_t features, int la32, const uint8_t *code, size_t code_size, uint64_t address,
                                                       cdisasm_loongarch_instruction *instruction)
{
    uint32_t word;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!code || code_size < 4) return 0;
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8 | (uint32_t)code[2] << 16 | (uint32_t)code[3] << 24;
    if (!loongarch_decode_word(features, la32, word, address, instruction)) {
        memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return 4;
}

uint32_t CDISASM_CALL cdisasm_loongarch_decode(cdisasm_loongarch_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                              const cdisasm_decode_flags *flags, cdisasm_loongarch_instruction *instruction)
{
    uint32_t features = cdisasm_loongarch_cpu_features(cpu_id);
    (void)mode;
    (void)flags;
    if (!features) {
        if (instruction) memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return cdisasm_loongarch_decode_features(features, cdisasm_loongarch_cpu_is_la32(cpu_id), code, code_size, address, instruction);
}
