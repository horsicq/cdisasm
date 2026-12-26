/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * ARC (ARCompact and ARCv2) decoder: per form space an ordered list of
 * mask/match forms (tools/data/arc/), bucketed by opcode bits; the first
 * form that matches in the CPU's table column wins. */
#include "cdisasm/cdisasm_arc.h"

#include <string.h>

#include "generated/arc_tables.inc"

/* the generated tables must fit the public structures */
typedef char arc_operands_fit[CDISASM_ARC_GEN_MAX_OPERANDS <= CDISASM_ARC_MAX_OPERANDS ? 1 : -1];
typedef char arc_suffixes_fit[CDISASM_ARC_GEN_MAX_FLAGS <= CDISASM_ARC_MAX_SUFFIXES ? 1 : -1];

static const char *const arc_core_names[CDISASM_ARC_CORE_COUNT] = {"arc600", "arc601", "arc700", "em", "hs"};
static const char *const arc_feature_names[CDISASM_ARC_FEATURE_COUNT] = {"dsp", "spfp", "dpfp", "quarkse_em", "fpuda", "fpus", "fpud", "nps400"};

typedef struct arc_space_info {
    const cdisasm_arc_form *forms;
    const uint32_t *first;
    const uint16_t *list;
    uint32_t count;
} arc_space_info;

static const arc_space_info arc_spaces[CDISASM_ARC_SPACE_COUNT] = {
    {arc_forms_cw, arc_bucket_first_cw, arc_bucket_forms_cw, CDISASM_ARC_GEN_FORM_COUNT_CW},
    {arc_forms_ch, arc_bucket_first_ch, arc_bucket_forms_ch, CDISASM_ARC_GEN_FORM_COUNT_CH},
    {arc_forms_v2w, arc_bucket_first_v2w, arc_bucket_forms_v2w, CDISASM_ARC_GEN_FORM_COUNT_V2W},
    {arc_forms_v2h, arc_bucket_first_v2h, arc_bucket_forms_v2h, CDISASM_ARC_GEN_FORM_COUNT_V2H},
};

static int arc_lower_equal_n(const char *a, size_t n, const char *b)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        char c = a[i] >= 'A' && a[i] <= 'Z' ? (char)(a[i] - 'A' + 'a') : a[i];
        if (!b[i] || c != b[i]) return 0;
    }
    return b[n] == 0;
}

static int arc_valid_cpu(cdisasm_arc_cpu_id cpu_id)
{
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_ARC) return 0;
    if ((cpu_id & 0xFFFFu) & ~(CDISASM_ARC_CORE_MASK | CDISASM_ARC_FEATURE_MASK)) return 0;
    return (cpu_id & CDISASM_ARC_CORE_MASK) < CDISASM_ARC_CORE_COUNT;
}

const char *CDISASM_CALL cdisasm_arc_cpu_name(cdisasm_arc_cpu_id cpu_id)
{
    return arc_valid_cpu(cpu_id) ? arc_core_names[cpu_id & CDISASM_ARC_CORE_MASK] : NULL;
}

const char *CDISASM_CALL cdisasm_arc_feature_name(uint32_t feature_index)
{
    return feature_index < CDISASM_ARC_FEATURE_COUNT ? arc_feature_names[feature_index] : NULL;
}

cdisasm_arc_cpu_id CDISASM_CALL cdisasm_arc_cpu_from_name(const char *name)
{
    /* objdump / gas cpu names: the core they select */
    static const struct {
        const char *name;
        uint32_t id;
    } names[] = {{"arc600", 0}, {"arc601", 1}, {"arc700", 2}, {"em", 3}, {"hs", 4}, {"a6", 0}, {"a7", 2}, {"arcem", 3}, {"archs", 4}, {"arcv2", 3},
                 {"arcv2em", 3}, {"arcv2hs", 4}, {"nps400", 2 | CDISASM_ARC_FEATURE_NPS400}, {"em_mini", 3}, {"em4", 3}, {"em4_dmips", 3}, {"em4_fpus", 3},
                 {"em4_fpuda", 3}, {"quarkse_em", 3}, {"hs34", 4}, {"hs38", 4}, {"hs38_linux", 4}, {"hs4x", 4}, {"hs4xd", 4}, {"hs4x_rel31", 4},
                 {"arc600_norm", 0}, {"arc600_mul64", 0}, {"arc600_mul32x16", 0}, {"arc601_norm", 1}, {"arc601_mul64", 1}, {"arc601_mul32x16", 1}};
    uint32_t id = 0xFFFFFFFFu, i;
    size_t n = 0;
    if (!name) return 0;
    while (name[n] && name[n] != '+') ++n;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (arc_lower_equal_n(name, n, names[i].name)) {
            id = names[i].id;
            break;
        }
    if (id == 0xFFFFFFFFu) return 0;
    name += n;
    while (*name == '+') {
        ++name;
        n = 0;
        while (name[n] && name[n] != '+') ++n;
        for (i = 0; i < CDISASM_ARC_FEATURE_COUNT; ++i)
            if (arc_lower_equal_n(name, n, arc_feature_names[i])) break;
        if (i == CDISASM_ARC_FEATURE_COUNT) return 0;
        id |= UINT32_C(0x10) << i;
        name += n;
    }
    return CDISASM_CPU_GROUP_ARC | id;
}

cdisasm_status CDISASM_CALL cdisasm_arc_cpu_decode_flag_mask(cdisasm_arc_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    /* the only mode bit is the byte order */
    return arc_valid_cpu(cpu_id) && mode <= CDISASM_ARC_MODE_BIG_ENDIAN ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_arc_column_count(void)
{
    return CDISASM_ARC_GEN_COLUMN_COUNT;
}

uint32_t CDISASM_CALL cdisasm_arc_column(cdisasm_arc_cpu_id core, uint32_t feature_index)
{
    uint32_t c, want = core & CDISASM_ARC_CORE_MASK, feature = feature_index < CDISASM_ARC_FEATURE_COUNT ? feature_index : 255u;
    if (want == 1u) want = 0u; /* ARC601 decodes as ARC600 */
    for (c = 0; c < CDISASM_ARC_GEN_COLUMN_COUNT; ++c)
        if (arc_column_core[c] == want && arc_column_feature[c] == feature) return c;
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_arc_cpu_space(cdisasm_arc_cpu_id cpu_id, int is_16bit)
{
    uint32_t v2 = (cpu_id & CDISASM_ARC_CORE_MASK) >= 3u;
    return (v2 ? 2u : 0u) + (is_16bit ? 1u : 0u);
}

uint32_t CDISASM_CALL cdisasm_arc_form_count(uint32_t space)
{
    return space < CDISASM_ARC_SPACE_COUNT ? arc_spaces[space].count : 0u;
}

const cdisasm_arc_form *CDISASM_CALL cdisasm_arc_forms(uint32_t space)
{
    return space < CDISASM_ARC_SPACE_COUNT ? arc_spaces[space].forms : NULL;
}

uint32_t CDISASM_CALL cdisasm_arc_template_count(void)
{
    return CDISASM_ARC_GEN_TEMPLATE_COUNT;
}

const cdisasm_arc_template *CDISASM_CALL cdisasm_arc_templates(void)
{
    return arc_templates;
}

const cdisasm_arc_flag_desc *CDISASM_CALL cdisasm_arc_flag_descs(void)
{
    return arc_flag_descs;
}

const uint16_t *CDISASM_CALL cdisasm_arc_flag_lists(void)
{
    return arc_flag_lists;
}

const cdisasm_arc_operand_desc *CDISASM_CALL cdisasm_arc_operand_descs(void)
{
    return arc_operand_descs;
}

const uint16_t *CDISASM_CALL cdisasm_arc_operand_lists(void)
{
    return arc_operand_lists;
}

const cdisasm_arc_expr *CDISASM_CALL cdisasm_arc_exprs(void)
{
    return arc_exprs;
}

const cdisasm_arc_term *CDISASM_CALL cdisasm_arc_terms(void)
{
    return arc_terms;
}

const uint16_t *CDISASM_CALL cdisasm_arc_tabs(void)
{
    return arc_tabs;
}

const char *CDISASM_CALL cdisasm_arc_string(uint32_t string_id)
{
    return string_id < CDISASM_ARC_GEN_STRING_COUNT ? arc_strings[string_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_arc_string_count(void)
{
    return CDISASM_ARC_GEN_STRING_COUNT;
}

int64_t CDISASM_CALL cdisasm_arc_expr_value(uint32_t expr_id, uint64_t bits)
{
    const cdisasm_arc_expr *e;
    int64_t v;
    uint32_t i;
    if (expr_id >= sizeof(arc_exprs) / sizeof(arc_exprs[0])) return 0;
    e = &arc_exprs[expr_id];
    v = e->constant;
    for (i = 0; i < e->count; ++i) {
        const cdisasm_arc_term *t = &arc_terms[e->first + i];
        if ((bits >> t->bit) & 1u) v += t->coef;
    }
    return v;
}

static int arc_expr_uses_limm(uint32_t expr_id)
{
    const cdisasm_arc_expr *e = &arc_exprs[expr_id];
    uint32_t i;
    for (i = 0; i < e->count; ++i)
        if (arc_terms[e->first + i].bit >= 32u) return 1;
    return 0;
}

const char *CDISASM_CALL cdisasm_arc_reg_name(uint32_t column, uint32_t reg)
{
    const char *n;
    if (column >= CDISASM_ARC_GEN_COLUMN_COUNT || reg >= 64u) return NULL;
    n = arc_strings[arc_reg_names[arc_column_regset[column]][reg]];
    return n[0] ? n : NULL;
}

uint32_t CDISASM_CALL cdisasm_arc_aux_count(void)
{
    return CDISASM_ARC_GEN_AUX_COUNT;
}

const cdisasm_arc_aux *CDISASM_CALL cdisasm_arc_aux_table(void)
{
    return arc_aux;
}

static uint16_t arc_aux_id(uint32_t column, uint32_t value)
{
    uint32_t lo = 0, hi = CDISASM_ARC_GEN_AUX_COUNT;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2u;
        if (arc_aux[mid].value < value) lo = mid + 1u;
        else hi = mid;
    }
    for (; lo < CDISASM_ARC_GEN_AUX_COUNT && arc_aux[lo].value == value; ++lo)
        if ((arc_aux[lo].columns >> column) & 1u) return arc_aux[lo].name;
    return 0;
}

const char *CDISASM_CALL cdisasm_arc_aux_name(uint32_t column, uint32_t value)
{
    uint16_t id = column < CDISASM_ARC_GEN_COLUMN_COUNT ? arc_aux_id(column, value) : 0;
    return id ? arc_strings[id] : NULL;
}

typedef struct arc_input {
    uint32_t space;
    uint32_t word;
    uint32_t limm;
    uint32_t have_limm;
    uint32_t word_bytes;
} arc_input;

static uint32_t arc_half(const uint8_t *p, uint32_t be)
{
    return be ? ((uint32_t)p[0] << 8) | p[1] : ((uint32_t)p[1] << 8) | p[0];
}

static int arc_read(uint32_t v2, uint32_t mode, const uint8_t *code, size_t code_size, arc_input *in)
{
    uint32_t be = mode & CDISASM_ARC_MODE_BIG_ENDIAN, h0;
    if (!code || code_size < 2u) return 0;
    h0 = arc_half(code, be);
    if ((h0 >> 11) >= (v2 ? 8u : 12u)) {
        in->space = v2 ? CDISASM_ARC_SPACE_V2H : CDISASM_ARC_SPACE_CH;
        in->word = h0;
        in->word_bytes = 2u;
    } else {
        if (code_size < 4u) return 0;
        in->space = v2 ? CDISASM_ARC_SPACE_V2W : CDISASM_ARC_SPACE_CW;
        in->word = (h0 << 16) | arc_half(code + 2, be);
        in->word_bytes = 4u;
    }
    /* the bytes after the word, as far as they are there: 0, 2 or 4 */
    in->have_limm = code_size >= in->word_bytes + 4u ? 4u : code_size >= in->word_bytes + 2u ? 2u : 0u;
    in->limm = 0;
    if (in->have_limm >= 2u) in->limm = arc_half(code + in->word_bytes, be) << 16;
    if (in->have_limm >= 4u) in->limm |= arc_half(code + in->word_bytes + 2u, be);
    return 1;
}

#define ARC_NO_FORM 0xFFFFFFFFu
#define ARC_TRUNCATED 0xFFFFFFFEu

/* First form of the column that matches; ARC_NO_FORM when none, ARC_TRUNCATED when a form depends
 * on bytes after the word that are not there. */
static uint32_t arc_lookup(const arc_input *in, uint32_t column)
{
    const arc_space_info *s = &arc_spaces[in->space];
    uint32_t key = in->word_bytes == 4u ? (((in->word >> 27) & 31u) << 6) | ((in->word >> 16) & 63u) : (in->word >> 8) & 255u;
    uint32_t k;
    for (k = s->first[key]; k < s->first[key + 1u]; ++k) {
        const cdisasm_arc_form *f = &s->forms[s->list[k]];
        if (!((f->columns >> column) & 1u) || (in->word & f->mask) != f->match) continue;
        if (f->limm_mask) {
            uint32_t have = in->have_limm >= 4u ? 0xFFFFFFFFu : in->have_limm >= 2u ? 0xFFFF0000u : 0u;
            if ((in->limm & f->limm_mask & have) != (f->limm_match & have)) continue;
            if (f->limm_mask & ~have) return ARC_TRUNCATED;
        }
        return s->list[k];
    }
    return ARC_NO_FORM;
}

/* Register number of a text that is a register name in the column, 0xFF when it is not one. */
static uint32_t arc_reg_of_text(uint32_t column, uint16_t id)
{
    const uint16_t *names = arc_reg_names[arc_column_regset[column]];
    uint32_t r;
    for (r = 0; r < 64u; ++r)
        if (names[r] && (names[r] == id || !strcmp(arc_strings[names[r]], arc_strings[id]))) return r;
    return 0xFFu;
}

/* A table text that is a number ("3", "-1", "0x10") is given as an immediate. */
static void arc_text_operand(cdisasm_arc_operand *op, uint16_t id)
{
    const char *s = arc_strings[id], *p = s;
    int64_t v = 0;
    int neg = 0, hex = 0;
    op->type = CDISASM_ARC_OP_TEXT;
    op->text = id;
    if (*p == '-') neg = 1, ++p;
    if (p[0] == '0' && p[1] == 'x') hex = 1, p += 2;
    if (!*p || (neg && hex)) return;
    for (; *p; ++p) {
        int d = *p >= '0' && *p <= '9' ? *p - '0' : (hex && *p >= 'a' && *p <= 'f') ? *p - 'a' + 10 : -1;
        if (d < 0 || v > INT64_C(0xFFFFFFFF)) return;
        v = v * (hex ? 16 : 10) + d;
    }
    op->type = CDISASM_ARC_OP_IMM;
    op->text = 0;
    op->value = neg ? -v : v;
    if (!hex) op->flags |= CDISASM_ARC_OPF_DECIMAL;
}

static uint32_t arc_fill(const arc_input *in, uint32_t column, uint32_t form_id, const uint8_t *code, size_t code_size, uint64_t address,
                         cdisasm_arc_instruction *ins)
{
    const cdisasm_arc_form *f = &arc_spaces[in->space].forms[form_id];
    const cdisasm_arc_template *t = &arc_templates[f->template_id];
    uint64_t bits = (uint64_t)in->word | ((uint64_t)in->limm << 32);
    uint32_t i, uses_limm = 0, length;
    uint32_t pcl = (uint32_t)address & ~UINT32_C(3);
    if (!f->template_id || t->operand_count > CDISASM_ARC_MAX_OPERANDS || t->flag_count > CDISASM_ARC_MAX_SUFFIXES) return 0;
    ins->address = address;
    ins->space = (uint8_t)in->space;
    ins->column = (uint8_t)column;
    ins->name_id = t->name;
    ins->template_id = f->template_id;
    ins->shape_id = t->shape;
    ins->form_id = form_id;
    ins->word = in->word;
    ins->flags = t->attrs;
    if ((f->guess >> column) & 1u) ins->flags |= CDISASM_ARC_FLAG_GUESSED;
    for (i = 0; i < t->flag_count; ++i) {
        const cdisasm_arc_flag_desc *d = &arc_flag_descs[arc_flag_lists[t->flag_first + i]];
        uint16_t s;
        if (d->kind == 0u) s = d->a;
        else if (d->kind == 1u) s = ((in->word >> d->pos) & 1u) ? d->a : d->b;
        else s = arc_tabs[d->a + ((in->word >> d->pos) & ((1u << d->width) - 1u))];
        if (!s) continue;
        ins->suffix[ins->suffix_count++] = s;
        if (arc_strings[s][0] == 'd' && arc_strings[s][1] == 0) ins->flags |= CDISASM_ARC_FLAG_DELAY;
    }
    for (i = 0; i < t->operand_count; ++i) {
        const cdisasm_arc_operand_desc *d = &arc_operand_descs[arc_operand_lists[t->operand_first + i]];
        cdisasm_arc_operand *op = &ins->operand[i];
        int64_t v;
        switch (d->kind) {
            case CDISASM_ARC_OPK_TEXT: arc_text_operand(op, d->a); break;
            case CDISASM_ARC_OPK_TABLE: arc_text_operand(op, arc_tabs[d->a + ((in->word >> d->pos) & ((1u << d->width) - 1u))]); break;
            case CDISASM_ARC_OPK_REG:
            case CDISASM_ARC_OPK_PAIR:
                v = cdisasm_arc_expr_value(d->expr, bits);
                op->value = v;
                if (d->limm != 255u && v == d->limm) {
                    op->type = CDISASM_ARC_OP_LIMM;
                    op->value = in->limm;
                    if (d->aux) op->text = arc_aux_id(column, in->limm);
                    uses_limm = 1;
                } else if (d->zero != 255u && v == d->zero) {
                    op->type = CDISASM_ARC_OP_ZERO;
                    op->value = 0;
                } else op->type = d->kind == CDISASM_ARC_OPK_PAIR ? CDISASM_ARC_OP_PAIR : CDISASM_ARC_OP_REG;
                break;
            case CDISASM_ARC_OPK_IMM:
                v = cdisasm_arc_expr_value(d->expr, bits);
                if (d->base == 1u) v += pcl;
                else if (d->base == 2u) v += (uint32_t)address;
                if (d->base) op->flags |= CDISASM_ARC_OPF_PCREL;
                if (arc_expr_uses_limm(d->expr)) uses_limm = 1;
                if (d->style) {
                    op->flags |= CDISASM_ARC_OPF_DECIMAL;
                    op->value = (int32_t)(uint32_t)(uint64_t)v;
                } else op->value = (int64_t)((uint64_t)v & 0xFFFFFFFFu);
                op->type = CDISASM_ARC_OP_IMM;
                if (d->aux) op->text = arc_aux_id(column, (uint32_t)(uint64_t)v);
                break;
            default: return 0;
        }
    }
    ins->operand_count = t->operand_count;
    if (!t->comment_base) {
        /* objdump's implicit comment: when the last register operand it printed is pcl and it
         * printed an immediate, the comment is pcl + the last immediate */
        uint32_t rpcl = 0, have = 0, value = 0;
        for (i = 0; i < t->operand_count; ++i) {
            const cdisasm_arc_operand *op = &ins->operand[i];
            uint32_t counts = (t->comment_expr >> i) & 1u;
            switch (op->type) {
                case CDISASM_ARC_OP_REG:
                    if (counts && arc_reg_names[arc_column_regset[column]][op->value & 63]) rpcl = op->value == 63;
                    break;
                case CDISASM_ARC_OP_TEXT: {
                    uint32_t r = arc_reg_of_text(column, op->text);
                    if (counts && r != 0xFFu) rpcl = r == 63u;
                    break;
                }
                case CDISASM_ARC_OP_ZERO: have = 1, value = 0; break;
                case CDISASM_ARC_OP_LIMM: have = 1, value = (uint32_t)(uint64_t)op->value; break;
                case CDISASM_ARC_OP_IMM: have = 1, value = (uint32_t)(uint64_t)op->value; break; /* a named auxiliary register too */
                default: break;
            }
        }
        if (rpcl && have) {
            ins->has_comment = 1;
            ins->comment = pcl + value;
        }
    } else {
        int64_t v = cdisasm_arc_expr_value(t->comment_expr, bits);
        if (t->comment_base == 2u) v += pcl;
        else if (t->comment_base == 3u) v += (uint32_t)address;
        if (arc_expr_uses_limm(t->comment_expr)) uses_limm = 1;
        ins->has_comment = 1;
        ins->comment = (uint32_t)(uint64_t)v;
    }
    length = t->length + (uses_limm ? 4u : 0u);
    if (length > CDISASM_ARC_MAX_LENGTH || length > code_size) return 0;
    if (length > in->word_bytes) {
        /* only the bytes of this instruction: a 48-bit form has two bytes after the word, not four */
        ins->limm = length - in->word_bytes >= 4u ? in->limm : in->limm & UINT32_C(0xFFFF0000);
        if (uses_limm) ins->flags |= CDISASM_ARC_FLAG_LIMM;
    }
    memcpy(ins->bytes, code, length);
    ins->length = (uint8_t)length;
    if (ins->flags & (CDISASM_ARC_FLAG_BRANCH | CDISASM_ARC_FLAG_CALL | CDISASM_ARC_FLAG_LOOP)) {
        const cdisasm_arc_operand *op = &ins->operand[0];
        if (ins->has_comment && t->comment_base >= 2u) {
            ins->branch_target = ins->comment;
            ins->flags |= CDISASM_ARC_FLAG_TARGET;
        } else if (ins->operand_count && !(ins->flags & CDISASM_ARC_FLAG_LOOP)) {
            /* A jump (j, jcc, j_s, not jl, bi or bih) through a link register is a return: blink (r31), the
             * interrupt link register ilink (r29: ilink1 of ARCompact, ilink of ARCv2) and, on ARCompact only,
             * r30 (ilink2; objdump prints r30, and on ARCv2 it is a general register). */
            int jump = arc_strings[t->name][0] == 'j' && !(ins->flags & CDISASM_ARC_FLAG_CALL);
            int compact = in->space == CDISASM_ARC_SPACE_CW || in->space == CDISASM_ARC_SPACE_CH;
            if (op->type == CDISASM_ARC_OP_REG || op->type == CDISASM_ARC_OP_ZERO) {
                ins->flags |= CDISASM_ARC_FLAG_INDIRECT;
                if (jump && op->type == CDISASM_ARC_OP_REG && (op->value == 31 || op->value == 29 || (compact && op->value == 30))) ins->flags |= CDISASM_ARC_FLAG_RETURN;
            } else if (op->type == CDISASM_ARC_OP_TEXT) {
                const char *s = arc_strings[op->text];
                ins->flags |= CDISASM_ARC_FLAG_INDIRECT;
                if (jump && (!strcmp(s, "blink") || !strcmp(s, "ilink") || (compact && !strcmp(s, "r30")))) ins->flags |= CDISASM_ARC_FLAG_RETURN;
            } else if (!strncmp(arc_strings[t->name], "jli", 3) || !strncmp(arc_strings[t->name], "ei", 2)) {
                ins->flags |= CDISASM_ARC_FLAG_INDIRECT; /* index into the JLI / EI table */
            } else if ((op->type == CDISASM_ARC_OP_IMM || op->type == CDISASM_ARC_OP_LIMM) && ins->operand_count == 1u) {
                ins->branch_target = (uint32_t)(uint64_t)op->value;
                ins->flags |= CDISASM_ARC_FLAG_TARGET;
            }
        }
    }
    return length;
}

uint32_t CDISASM_CALL cdisasm_arc_decode_column(uint32_t column, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                               cdisasm_arc_instruction *instruction)
{
    arc_input in;
    uint32_t id;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (column >= CDISASM_ARC_GEN_COLUMN_COUNT) return 0;
    if (!arc_read(arc_column_core[column] >= 3u, mode, code, code_size, &in)) return 0;
    id = arc_lookup(&in, column);
    if (id >= ARC_TRUNCATED) return 0;
    return arc_fill(&in, column, id, code, code_size, address, instruction);
}

uint32_t CDISASM_CALL cdisasm_arc_decode(cdisasm_arc_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                        const cdisasm_decode_flags *flags, cdisasm_arc_instruction *instruction)
{
    arc_input in;
    uint32_t base, base_id, pick_col, pick_id, i, length;
    const cdisasm_arc_form *forms;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!arc_valid_cpu(cpu_id) || mode > CDISASM_ARC_MODE_BIG_ENDIAN) return 0;
    if (!arc_read((cpu_id & CDISASM_ARC_CORE_MASK) >= 3u, mode, code, code_size, &in)) return 0;
    base = cdisasm_arc_column(cpu_id, 0xFFFFFFFFu);
    if (base == 0xFFFFFFFFu) return 0;
    base_id = arc_lookup(&in, base);
    if (base_id == ARC_TRUNCATED) return 0;
    pick_col = base;
    pick_id = base_id;
    forms = arc_spaces[in.space].forms;
    /* A selected extension that has the instruction wins over the guess; of two, the one that is
     * not the guess (objdump takes the first table entry of a selected class, and guesses the last). */
    if (cpu_id & CDISASM_ARC_FEATURE_MASK) {
        int have = 0;
        for (i = 0; i < CDISASM_ARC_FEATURE_COUNT; ++i) {
            uint32_t col, id;
            if (!((cpu_id >> (4u + i)) & 1u)) continue;
            col = cdisasm_arc_column(cpu_id, i);
            if (col == 0xFFFFFFFFu) continue;
            id = arc_lookup(&in, col);
            if (id >= ARC_TRUNCATED || !forms[id].template_id || ((forms[id].guess >> col) & 1u)) continue;
            if (!have || (base_id != ARC_NO_FORM && forms[pick_id].template_id == forms[base_id].template_id &&
                          forms[id].template_id != forms[base_id].template_id)) {
                pick_col = col;
                pick_id = id;
                have = 1;
            }
        }
    }
    if (pick_id == ARC_NO_FORM) return 0;
    length = arc_fill(&in, pick_col, pick_id, code, code_size, address, instruction);
    if (!length) memset(instruction, 0, sizeof(*instruction));
    return length;
}
