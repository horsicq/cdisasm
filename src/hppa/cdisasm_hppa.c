/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * HP PA-RISC decoder: a table of forms (tools/data/hppa/), grouped by major
 * opcode and tried in table order (aliases and special cases first). */
#include "cdisasm/cdisasm_hppa.h"

#include <string.h>

#include "generated/hppa_forms.inc"

static const char *const hppa_cpu_names[CDISASM_HPPA_CPU_COUNT] = {"hppa1.0", "hppa1.1", "hppa2.0", "hppa2.0w"};
static const char *const hppa_level_names[3] = {"1.0", "1.1", "2.0"};

static int hppa_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_hppa_cpu_name(cdisasm_hppa_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_HPPA || ordinal >= CDISASM_HPPA_CPU_COUNT) return NULL;
    return hppa_cpu_names[ordinal];
}

cdisasm_hppa_cpu_id CDISASM_CALL cdisasm_hppa_cpu_from_name(const char *name)
{
    static const struct {
        const char *name;
        cdisasm_hppa_cpu_id id;
    } extra[] = {{"pa1.0", CDISASM_HPPA_CPU_PA10}, {"pa1.1", CDISASM_HPPA_CPU_PA11}, {"pa2.0", CDISASM_HPPA_CPU_PA20},
                 {"pa2.0w", CDISASM_HPPA_CPU_PA20W}, {"hppa", CDISASM_HPPA_CPU_PA10}, {"hppa64", CDISASM_HPPA_CPU_PA20W},
                 {"hppa2.0n", CDISASM_HPPA_CPU_PA20}, {"pa-risc", CDISASM_HPPA_CPU_PA20}, {"parisc", CDISASM_HPPA_CPU_PA20}};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_HPPA_CPU_COUNT; ++i)
        if (hppa_lower_equal(name, hppa_cpu_names[i])) return CDISASM_CPU_GROUP_HPPA | i;
    for (i = 0; i < sizeof(extra) / sizeof(extra[0]); ++i)
        if (hppa_lower_equal(name, extra[i].name)) return extra[i].id;
    return 0;
}

int CDISASM_CALL cdisasm_hppa_cpu_level(cdisasm_hppa_cpu_id cpu_id)
{
    if (!cdisasm_hppa_cpu_name(cpu_id)) return -1;
    switch (cpu_id) {
        case CDISASM_HPPA_CPU_PA10: return (int)CDISASM_HPPA_LEVEL_10;
        case CDISASM_HPPA_CPU_PA11: return (int)CDISASM_HPPA_LEVEL_11;
        default: return (int)CDISASM_HPPA_LEVEL_20;
    }
}

int CDISASM_CALL cdisasm_hppa_cpu_is_wide(cdisasm_hppa_cpu_id cpu_id)
{
    return cpu_id == CDISASM_HPPA_CPU_PA20W;
}

const char *CDISASM_CALL cdisasm_hppa_level_name(uint32_t level)
{
    return level < 3u ? hppa_level_names[level] : NULL;
}

cdisasm_status CDISASM_CALL cdisasm_hppa_cpu_decode_flag_mask(cdisasm_hppa_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_hppa_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_hppa_form_count(void)
{
    return CDISASM_HPPA_FORM_COUNT;
}

const cdisasm_hppa_form *CDISASM_CALL cdisasm_hppa_forms(void)
{
    return hppa_forms;
}

const uint8_t *CDISASM_CALL cdisasm_hppa_templates(void)
{
    return hppa_template_bytes;
}

uint32_t CDISASM_CALL cdisasm_hppa_token_count(void)
{
    return CDISASM_HPPA_TOKEN_COUNT;
}

const cdisasm_hppa_token *CDISASM_CALL cdisasm_hppa_tokens(void)
{
    return hppa_tokens;
}

uint32_t CDISASM_CALL cdisasm_hppa_table_size(uint32_t table)
{
    return table < CDISASM_HPPA_TABLE_COUNT ? (uint32_t)(hppa_table_first[table + 1] - hppa_table_first[table]) : 0u;
}

const char *CDISASM_CALL cdisasm_hppa_table_entry(uint32_t table, uint32_t index)
{
    if (index >= cdisasm_hppa_table_size(table)) return NULL;
    return hppa_table_strings[hppa_table_first[table] + index];
}

const char *CDISASM_CALL cdisasm_hppa_name(uint32_t name_id)
{
    return name_id < CDISASM_HPPA_NAME_COUNT ? hppa_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_hppa_name_count(void)
{
    return CDISASM_HPPA_NAME_COUNT;
}

uint64_t CDISASM_CALL cdisasm_hppa_token_raw(const cdisasm_hppa_token *token, uint32_t word)
{
    uint64_t value = 0;
    uint32_t i;
    if (!token) return 0;
    for (i = 0; i < token->segment_count; ++i) {
        const cdisasm_hppa_segment *s = &token->segment[i];
        uint64_t part = (word >> s->pos) & ((UINT64_C(1) << s->width) - 1u);
        if (s->invert) part ^= (UINT64_C(1) << s->width) - 1u;
        value |= part << s->shift;
    }
    return value;
}

int64_t CDISASM_CALL cdisasm_hppa_token_value(const cdisasm_hppa_token *token, uint32_t word)
{
    uint64_t value;
    if (!token) return 0;
    value = cdisasm_hppa_token_raw(token, word);
    if (token->kind == CDISASM_HPPA_TOKEN_UHEX_SUB || token->kind == CDISASM_HPPA_TOKEN_UDEC_SUB) return (int64_t)token->bias - (int64_t)value;
    if (token->is_signed == 2 && token->segment_count >= 2 && ((value >> token->segment[0].shift) & 1u))
        value ^= ((UINT64_C(1) << token->segment[1].width) - 1u) << token->segment[1].shift; /* PA-RISC 2.0 16-bit displacement */
    if (token->is_signed && token->segment_count) {
        uint32_t top = (uint32_t)token->segment[0].shift + token->segment[0].width;
        if (top < 64 && ((value >> (top - 1)) & 1u)) value |= ~UINT64_C(0) << top;
    }
    return (int64_t)(value << token->scale) + token->bias;
}

uint32_t CDISASM_CALL cdisasm_hppa_token_mask(const cdisasm_hppa_token *token)
{
    uint32_t mask = 0, i;
    if (!token) return 0;
    for (i = 0; i < token->segment_count; ++i) mask |= (uint32_t)(((UINT64_C(1) << token->segment[i].width) - 1u) << token->segment[i].pos);
    return mask;
}

int CDISASM_CALL cdisasm_hppa_token_insert(const cdisasm_hppa_token *token, int64_t value, uint32_t *word)
{
    uint64_t v;
    uint32_t i, w;
    if (!token || !word) return 0;
    /* unsigned: value can be any 64-bit number (an assembler operand), and value - bias must not overflow */
    v = (uint64_t)value - (uint64_t)(int64_t)token->bias;
    if (token->kind == CDISASM_HPPA_TOKEN_UHEX_SUB || token->kind == CDISASM_HPPA_TOKEN_UDEC_SUB) v = (uint64_t)(int64_t)token->bias - (uint64_t)value;
    else if (token->scale) {
        if (v & ((UINT64_C(1) << token->scale) - 1u)) return 0;
        v = (uint64_t)((int64_t)v >> token->scale);
    }
    w = *word & ~cdisasm_hppa_token_mask(token);
    for (i = 0; i < token->segment_count; ++i) {
        const cdisasm_hppa_segment *s = &token->segment[i];
        uint64_t part = (v >> s->shift) & ((UINT64_C(1) << s->width) - 1u);
        if (i == 1 && token->is_signed == 2 && ((v >> token->segment[0].shift) & 1u)) part ^= (UINT64_C(1) << s->width) - 1u;
        if (s->invert) part ^= (UINT64_C(1) << s->width) - 1u;
        w |= (uint32_t)(part << s->pos);
    }
    if (cdisasm_hppa_token_value(token, w) != value) return 0;
    *word = w;
    return 1;
}

uint32_t CDISASM_CALL cdisasm_hppa_find_form(uint32_t word)
{
    uint32_t major = word >> 26, i;
    for (i = hppa_major_first[major]; i < hppa_major_first[major + 1]; ++i)
        if ((word & hppa_forms[i].mask) == hppa_forms[i].match) return i;
    return 0xFFFFFFFFu;
}

static void hppa_flags(const cdisasm_hppa_form *form, cdisasm_hppa_instruction *in)
{
    uint32_t flags = 0, i;
    uint8_t f = form->form_flags;
    if (f & (CDISASM_HPPA_FORM_JUMP | CDISASM_HPPA_FORM_CJUMP)) {
        flags |= CDISASM_HPPA_FLAG_BRANCH;
        if (f & CDISASM_HPPA_FORM_CJUMP) flags |= CDISASM_HPPA_FLAG_CONDITIONAL;
        if (f & CDISASM_HPPA_FORM_IND) flags |= CDISASM_HPPA_FLAG_INDIRECT;
        if (f & CDISASM_HPPA_FORM_LINK) {
            /* the link register is the last GPR of the text (b,l / be,l / blr / bve,l: r31 implied for be,l) */
            int link = -1;
            for (i = 0; i < in->field_count; ++i)
                if (in->field[i].kind == CDISASM_HPPA_TOKEN_GPR) link = in->field[i].reg;
            if (!strcmp(hppa_names[form->name_id], "be")) link = 31;
            if (link != 0) flags |= CDISASM_HPPA_FLAG_CALL;
        }
        if ((f & CDISASM_HPPA_FORM_IND) && !(f & CDISASM_HPPA_FORM_LINK)) {
            const char *n = hppa_names[form->name_id];
            /* bv r0(rp) / bve (rp): return. The index and base registers are
             * the first and the last GPR of the text (field 0 is the ",n" completer) */
            if (!strcmp(n, "bv")) {
                int index = -1, base = -1, gprs = 0;
                for (i = 0; i < in->field_count; ++i)
                    if (in->field[i].kind == CDISASM_HPPA_TOKEN_GPR) {
                        if (index < 0) index = in->field[i].reg;
                        base = in->field[i].reg;
                        ++gprs;
                    }
                if (gprs == 2 && index == 0 && base == 2) flags |= CDISASM_HPPA_FLAG_RETURN;
            }
            if (!strcmp(n, "bve") && in->field_count >= 1 && in->field[in->field_count - 1].reg == 2) flags |= CDISASM_HPPA_FLAG_RETURN;
        }
    }
    if (f & CDISASM_HPPA_FORM_PRIV) flags |= CDISASM_HPPA_FLAG_PRIVILEGED;
    if (f & CDISASM_HPPA_FORM_SKIP) flags |= CDISASM_HPPA_FLAG_SKIP;
    in->flags = flags;
}

uint32_t CDISASM_CALL cdisasm_hppa_decode_word(uint32_t word, uint32_t level, int wide, uint64_t address, cdisasm_hppa_instruction *in)
{
    uint32_t id;
    const cdisasm_hppa_form *form;
    const uint8_t *t;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    id = cdisasm_hppa_find_form(word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &hppa_forms[id];
    if (form->level > level) return 0;
    in->address = address;
    in->word = word;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->level = form->level;
    in->wide = (uint8_t)(wide ? 1 : 0);
    for (t = &hppa_template_bytes[form->text]; *t; ++t) {
        const cdisasm_hppa_token *tok;
        cdisasm_hppa_field_value *fv;
        int64_t v;
        if (*t != CDISASM_HPPA_TEMPLATE_TOKEN) continue;
        ++t;
        tok = &hppa_tokens[*t];
        if (in->field_count >= CDISASM_HPPA_MAX_FIELDS) break;
        fv = &in->field[in->field_count++];
        v = cdisasm_hppa_token_value(tok, word);
        fv->token = *t;
        fv->kind = tok->kind;
        fv->value = v;
        switch (tok->kind) {
            case CDISASM_HPPA_TOKEN_GPR:
            case CDISASM_HPPA_TOKEN_FPR:
            case CDISASM_HPPA_TOKEN_FPR_HALF:
            case CDISASM_HPPA_TOKEN_FPR_X:
            case CDISASM_HPPA_TOKEN_SR:
            case CDISASM_HPPA_TOKEN_SR_OPT:
            case CDISASM_HPPA_TOKEN_CR: fv->reg = (uint8_t)v; break;
            case CDISASM_HPPA_TOKEN_REL:
                fv->target = address + 8u + (uint64_t)v;
                if (!wide) fv->target &= 0xFFFFFFFFu;
                in->branch_target = fv->target;
                break;
            case CDISASM_HPPA_TOKEN_TABLE: {
                uint32_t first = hppa_table_first[tok->table];
                if ((uint64_t)v < (uint64_t)(hppa_table_first[tok->table + 1] - first) && hppa_table_levels[first + (uint32_t)v] > in->level)
                    in->level = hppa_table_levels[first + (uint32_t)v];
                break;
            }
            default: break;
        }
    }
    if (in->level > level) {
        memset(in, 0, sizeof(*in));
        return 0;
    }
    hppa_flags(form, in);
    return 4;
}

uint32_t CDISASM_CALL cdisasm_hppa_decode(cdisasm_hppa_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_hppa_instruction *instruction)
{
    int level = cdisasm_hppa_cpu_level(cpu_id);
    uint32_t word;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (level < 0 || !code || code_size < 4) return 0;
    word = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | (uint32_t)code[3];
    if (!cdisasm_hppa_decode_word(word, (mode & CDISASM_HPPA_MODE_STRICT_LEVEL) ? (uint32_t)level : CDISASM_HPPA_LEVEL_20,
                                  cdisasm_hppa_cpu_is_wide(cpu_id), address, instruction)) {
        memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return 4;
}
