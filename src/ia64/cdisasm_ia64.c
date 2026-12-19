/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_ia64.h"
#include <string.h>
#include "generated/cdisasm_ia64_tables.inc"

static uint64_t low_mask(unsigned bits)
{
    return bits == 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
}
static int valid_cpu(cdisasm_cpu_id cpu)
{
    return CDISASM_CPU_GROUP_OF(cpu) == CDISASM_CPU_GROUP_IA64 && CDISASM_CPU_ORDINAL_OF(cpu) < 5;
}
static int equal_name(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        unsigned ca = (unsigned char)*a++, cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
        if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
        if (ca != cb) return 0;
    }
    return *a == *b;
}
uint32_t CDISASM_CALL cdisasm_ia64_profile_count(void)
{
    return 5;
}
const cdisasm_ia64_profile *CDISASM_CALL cdisasm_ia64_profiles(void)
{
    return profiles;
}
const char *CDISASM_CALL cdisasm_ia64_cpu_name(cdisasm_cpu_id cpu)
{
    return valid_cpu(cpu) ? profiles[CDISASM_CPU_ORDINAL_OF(cpu)].name : NULL;
}
cdisasm_cpu_id CDISASM_CALL cdisasm_ia64_cpu_from_name(const char *name)
{
    unsigned i;
    if (equal_name(name, "ia64-sdm23")) return CDISASM_IA64_CPU_SDM23;
    for (i = 0; i < 5; i++)
        if (equal_name(name, profiles[i].name)) return profiles[i].cpu_id;
    return CDISASM_CPU_UNKNOWN;
}
cdisasm_status CDISASM_CALL cdisasm_ia64_cpu_decode_flag_mask(cdisasm_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags)
{
    cdisasm_decode_flags_reset(flags);
    return flags && valid_cpu(cpu) && (mode == 0 || mode == 64) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}
const cdisasm_ia64_template *CDISASM_CALL cdisasm_ia64_templates(void)
{
    return ia64_templates;
}
uint32_t CDISASM_CALL cdisasm_ia64_form_count(void)
{
    return (uint32_t)(sizeof(ia64_forms) / sizeof(ia64_forms[0]));
}
const cdisasm_ia64_form *CDISASM_CALL cdisasm_ia64_forms(void)
{
    return ia64_forms;
}
uint32_t CDISASM_CALL cdisasm_ia64_alias_count(void)
{
    return (uint32_t)(sizeof(ia64_aliases) / sizeof(ia64_aliases[0]));
}
const cdisasm_ia64_alias *CDISASM_CALL cdisasm_ia64_aliases(void)
{
    return ia64_aliases;
}
uint32_t CDISASM_CALL cdisasm_ia64_symbol_count(void)
{
    return (uint32_t)(sizeof(ia64_symbols) / sizeof(ia64_symbols[0]));
}
const cdisasm_ia64_symbol *CDISASM_CALL cdisasm_ia64_symbols(void)
{
    return ia64_symbols;
}
int CDISASM_CALL cdisasm_ia64_check_placement(uint32_t form_id, uint8_t template_value, uint8_t slot,
                                           uint8_t previous_stop, uint8_t qp)
{
    const cdisasm_ia64_form *f;
    const cdisasm_ia64_template *t;
    unsigned end;
    if (!form_id || form_id > cdisasm_ia64_form_count() || template_value > 31 || slot > 2 || previous_stop > 1 || qp > 63) return 0;
    f = &ia64_forms[form_id - 1];
    t = &ia64_templates[template_value];
    if (!t->valid || t->unit[slot] == CDISASM_IA64_UNIT_X) return 0;
    end = t->unit[slot] == CDISASM_IA64_UNIT_L ? slot + 1u : slot;
    if (!(f->units & t->unit[end]) || (qp && (!f->predicated || (f->requirements & CDISASM_IA64_REQUIRE_QP0)))) return 0;
    if ((f->requirements & CDISASM_IA64_REQUIRE_SLOT2) && slot != 2) return 0;
    if ((f->requirements & CDISASM_IA64_REQUIRE_STOP_AFTER) && !(t->stop_mask & (1u << end))) return 0;
    if (f->requirements & CDISASM_IA64_REQUIRE_GROUP_FIRST) {
        if (slot > 1 || (slot == 0 ? !previous_stop : !(t->stop_mask & 1u))) return 0;
    }
    return 1;
}
uint32_t CDISASM_CALL cdisasm_ia64_native_profiles(uint32_t form_id, const uint64_t *values, size_t count)
{
    const cdisasm_ia64_form *f;
    uint64_t w, e;
    uint32_t mask;
    unsigned j;
    if (!cdisasm_ia64_form_encode(form_id, values, count, 0, &w, &e)) return 0;
    f = &ia64_forms[form_id - 1];
    mask = f->native_profile_mask;
    /* Intel 9300 323602-001 section2.5 p26: CR26/27 are NEW IIB registers.
     * I9500 327132-001 section2.5 p83 retains the virtualization facility. */
    for (j = 0; j < count; j++) {
        if (f->operand[j].kind == CDISASM_IA64_OP_CR && (values[j] == 26 || values[j] == 27)) mask &= 25u;
        /* I9300 323602-001 section2.2.3 p24: first implementation of RUC.
         * SDM1 Table3-8 p1:35 additionally conditions AR45 on CPUID[4].ru. */
        if (f->units == CDISASM_IA64_UNIT_M && f->operand[j].kind == CDISASM_IA64_OP_AR && values[j] == 45) mask &= 25u;
    }
    return mask;
}
uint64_t CDISASM_CALL cdisasm_ia64_form_required_cpuid4(uint32_t form_id)
{
    return form_id && form_id <= cdisasm_ia64_form_count() ? ia64_required_cpuid4[form_id - 1] : 0;
}
uint64_t CDISASM_CALL cdisasm_ia64_required_cpuid4(uint32_t form_id, const uint64_t *values, size_t count)
{
    const cdisasm_ia64_form *f;
    uint64_t w, e, required;
    unsigned j;
    if (!cdisasm_ia64_form_encode(form_id, values, count, 0, &w, &e)) return 0;
    f = &ia64_forms[form_id - 1];
    required = ia64_required_cpuid4[form_id - 1];
    /* SDM1 Rev2.3 pp1:32,1:35: AR.RUC is reserved when CPUID[4].ru=0. */
    for (j = 0; j < count; j++)
        if (f->units == CDISASM_IA64_UNIT_M && f->operand[j].kind == CDISASM_IA64_OP_AR && values[j] == 45) required |= UINT64_C(8);
    return required;
}
static int valid_operand(const cdisasm_ia64_form_operand *op)
{
    unsigned i;
    uint64_t occupied[2] = {0, 0}, values = 0;
    if (!op || op->field_count > 6 || !op->bits || op->bits > 64) return 0;
    for (i = 0; i < op->field_count; i++) {
        const cdisasm_ia64_field *f = &op->field[i];
        uint64_t m, v;
        if (f->word > 1 || !f->width || f->lsb >= 41 || f->width > 41 - f->lsb || f->value_lsb >= 64 || f->width > op->bits || f->value_lsb > op->bits - f->width)
            return 0;
        m = low_mask(f->width) << f->lsb;
        v = low_mask(f->width) << f->value_lsb;
        if ((occupied[f->word] & m) || (values & v)) return 0;
        occupied[f->word] |= m;
        values |= v;
    }
    return 1;
}
uint64_t CDISASM_CALL cdisasm_ia64_field_get(uint64_t word, uint64_t extension, const cdisasm_ia64_form_operand *op)
{
    unsigned i;
    uint64_t value = 0;
    if (!valid_operand(op)) return 0;
    for (i = 0; i < op->field_count; i++) {
        const cdisasm_ia64_field *f = &op->field[i];
        value |= (((f->word ? extension : word) >> f->lsb) & low_mask(f->width)) << f->value_lsb;
    }
    return value;
}
int CDISASM_CALL cdisasm_ia64_field_set(uint64_t *word, uint64_t *extension, const cdisasm_ia64_form_operand *op, uint64_t raw)
{
    unsigned i;
    uint64_t words[2], covered = 0;
    if (!word || !extension || word == extension || !valid_operand(op) || (raw & ~low_mask(op->bits))) return 0;
    words[0] = *word;
    words[1] = *extension;
    for (i = 0; i < op->field_count; i++) {
        const cdisasm_ia64_field *f = &op->field[i];
        uint64_t mask = low_mask(f->width);
        words[f->word] = (words[f->word] & ~(mask << f->lsb)) | (((raw >> f->value_lsb) & mask) << f->lsb);
        covered |= mask << f->value_lsb;
    }
    if (raw & ~covered) return 0;
    *word = words[0];
    *extension = words[1];
    return 1;
}
int CDISASM_CALL cdisasm_ia64_form_encode(uint32_t form_id, const uint64_t *values, size_t count, uint8_t qp,
                                        uint64_t *word, uint64_t *extension)
{
    const cdisasm_ia64_form *f;
    uint64_t w, e, previous = 0;
    unsigned j;
    if (!form_id || form_id > cdisasm_ia64_form_count() || !word || !extension || word == extension || qp > 63) return 0;
    f = &ia64_forms[form_id - 1];
    if (count != f->operand_count || (count && !values) || (!f->predicated && qp)) return 0;
    w = f->match | (f->predicated ? qp : 0u);
    e = f->extension_match;
    for (j = 0; j < count; j++) {
        const cdisasm_ia64_form_operand *op = &f->operand[j];
        uint64_t v = values[j], raw, decoded, encoded_value = v;
        if (op->kind == CDISASM_IA64_OP_ALLOC_OUT && j) {
            /* sof cannot wrap to a small representable field. */
            if (v > UINT64_MAX - previous) return 0;
            encoded_value += previous;
        }
        raw = (((encoded_value - (uint64_t)(int64_t)op->bias) >> op->shift) ^ op->value_xor) & low_mask(op->bits);
        decoded = raw ^ op->value_xor;
        if (op->is_signed && (decoded & (UINT64_C(1) << (op->bits - 1)))) decoded |= ~low_mask(op->bits);
        decoded = (decoded << op->shift) + (uint64_t)(int64_t)op->bias;
        if (decoded != encoded_value || !cdisasm_ia64_field_set(&w, &e, op, raw)) return 0;
        previous = v;
    }
    *word = w;
    *extension = e;
    return 1;
}
uint32_t CDISASM_CALL cdisasm_ia64_form_operand_rules(uint32_t form_id)
{
    return form_id && form_id <= cdisasm_ia64_form_count() ? ia64_operand_rules[form_id - 1] : 0;
}
/* Intel SDM1 Rev2.3 Table3-3 p1:28, SDM2 Table3-3 pp2:29-30,
 * SDM3 mov ar/cr pp3:172-176. These are encoding-static Illegal Operation
 * conditions, independent of privilege, NaT, RSC mode and PSR.ic. Ignored
 * ARs are deliberately legal on BOTH units (including M-unit AR112-127). */
static int invalid_register_namespace(const cdisasm_ia64_form *f, const uint64_t *v)
{
    unsigned j;
    if (!(ia64_operand_rules[f->id - 1] & CDISASM_IA64_OPERANDS_REGISTER_NAMESPACE)) return 0;
    for (j = 0; j < f->operand_count; j++) {
        uint64_t n = v[j];
        if (f->operand[j].kind == CDISASM_IA64_OP_AR) {
            int ignored = (n >= 48 && n <= 63) || (n >= 112 && n <= 127);
            int m = n <= 7 || (n >= 16 && n <= 19) || n == 21 ||
                    (n >= 24 && n <= 30) || n == 32 || n == 36 || n == 40 || n == 44 || n == 45;
            int i = n >= 64 && n <= 66;
            if (!ignored && !((m && f->units == CDISASM_IA64_UNIT_M) || (i && f->units == CDISASM_IA64_UNIT_I))) return 1;
            if (j < f->destinations && n == 17) return 1; /* BSP is read-only. */
        } else if (f->operand[j].kind == CDISASM_IA64_OP_CR) {
            int defined = n <= 2 || n == 4 || n == 8 || n == 16 || n == 17 ||
                          (n >= 19 && n <= 27) || (n >= 64 && n <= 74) || n == 80 || n == 81;
            if (!defined || (j < f->destinations && (n == 65 || (n >= 68 && n <= 71)))) return 1;
        }
    }
    return 0;
}
uint32_t CDISASM_CALL cdisasm_ia64_check_operands(uint32_t form_id, const uint64_t *v, size_t count, uint8_t qp)
{
    uint64_t w, e;
    uint32_t rules, issues = 0;
    if (!cdisasm_ia64_form_encode(form_id, v, count, qp, &w, &e)) return CDISASM_IA64_OPERAND_BAD_VALUE;
    rules = ia64_operand_rules[form_id - 1];
    /* SDM3 br p3:21 and alloc p3:16: these encodings require PR0.
     * This is a static predicate-index rule, independent of predicate state. */
    if (qp && (ia64_forms[form_id - 1].requirements & CDISASM_IA64_REQUIRE_QP0))
        issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    if (invalid_register_namespace(&ia64_forms[form_id - 1], v)) issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    if (rules & CDISASM_IA64_OPERANDS_REGISTER_DESTINATION) {
        const cdisasm_ia64_form *f = &ia64_forms[form_id - 1];
        unsigned j;
        /* SDM3 Table3-1: constant GR0 and FR0/FR1 cannot be written. */
        for (j = 0; j < f->destinations; j++) {
            if ((f->operand[j].kind == CDISASM_IA64_OP_GR && !v[j]) ||
                (f->operand[j].kind == CDISASM_IA64_OP_FR && v[j] < 2))
                issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
        }
    }
    /* Intel SDM3 alloc pp3:16-17; check_target_register_sof Table3-1. */
    if (rules & CDISASM_IA64_OPERANDS_ALLOC) {
        uint64_t sof = v[3] + v[4]; /* checked for overflow by form_encode */
        if (qp || sof > 96 || v[5] > sof || !v[0] || (v[0] >= 32 && v[0] - 32 >= sof))
            issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    }
    /* Updating FP loads, stores and prefetches write their base GR too. */
    if (rules & CDISASM_IA64_OPERANDS_BASE_UPDATE) {
        const cdisasm_ia64_form *f = &ia64_forms[form_id - 1];
        unsigned j;
        for (j = 0; j < count; j++)
            if (f->operand[j].kind == CDISASM_IA64_OP_MEMORY && !v[j]) issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    }
    /* Intel SDM3 ld p3:154: base update also writes r3. */
    if ((rules & CDISASM_IA64_OPERANDS_LOAD_UPDATE) && (!v[0] || !v[1] || v[0] == v[1]))
        issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    /* Intel SDM3 ldfp pp3:161-162: bank is physical, after rotation. */
    if (rules & CDISASM_IA64_OPERANDS_FP_PAIR) {
        if (v[0] < 2 || v[1] < 2 || (count == 4 && !v[2])) issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
        if ((v[0] < 32) != (v[1] < 32)) issues |= CDISASM_IA64_OPERAND_NEEDS_STATE;
        else if (!((v[0] ^ v[1]) & 1u)) issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    }
    if ((rules & CDISASM_IA64_OPERANDS_PREDICATE_PAIR) && v[0] == v[1]) issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    if (rules & CDISASM_IA64_OPERANDS_PSR_MASK) {
        const cdisasm_ia64_form *f = &ia64_forms[form_id - 1];
        /* SDM2 Rev2.3 Table3-2 pp2:24-26; SDM3 rum p3:241, sum p3:257,
         * rsm pp3:239-240, ssm p3:250. The immediate is a static PSR mask;
         * register-sourced mov psr values remain runtime state. */
        uint64_t allowed = (equal_name(f->name, "sum") || equal_name(f->name, "rum"))
                               ? UINT64_C(0x3e) : UINT64_C(0xfee03e);
        if (v[0] & ~allowed) issues |= CDISASM_IA64_OPERAND_BAD_RELATION;
    }
    return issues;
}
/* SDM3 Tables2-16/18 pp3:40/43 distinguish the source unsigned compare
 * constants from the canonical sign-extended imm8. Decremented unsigned
 * comparisons exclude zero; uint64_t cannot represent the distinct 2^64
 * endpoint. cmp4 also admits the explicitly documented upper uint32 range. */
int CDISASM_CALL cdisasm_ia64_alias_expand_values(uint32_t alias_id, const uint64_t *values, size_t count, uint8_t qp,
                                                uint64_t *expanded, size_t expanded_count)
{
    const cdisasm_ia64_alias *a;
    const cdisasm_ia64_form *f;
    uint64_t result[CDISASM_IA64_MAX_OPERANDS], w, e;
    unsigned j;
    int unsigned_compare, compare32;
    if (!alias_id || alias_id > cdisasm_ia64_alias_count()) return 0;
    a = &ia64_aliases[alias_id - 1];
    f = &ia64_forms[a->form_id - 1];
    if (count != a->input_count || (count && !values) || expanded_count != f->operand_count || (expanded_count && !expanded)) return 0;
    for (j = 0; j < count; j++) {
        unsigned kind = a->input_kind[j];
        if (values[j] > a->input_max[j]) return 0;
        if ((kind == CDISASM_IA64_OP_GR || kind == CDISASM_IA64_OP_FR || kind == CDISASM_IA64_OP_AR || kind == CDISASM_IA64_OP_CR) && values[j] > 127) return 0;
        if (kind == CDISASM_IA64_OP_PR && values[j] > 63) return 0;
        if (kind == CDISASM_IA64_OP_BR && values[j] > 7) return 0;
    }
    compare32 = !strcmp(f->format, "A8") && (!strcmp(f->name, "cmp4.ltu") || !strcmp(f->name, "cmp4.ltu.unc"));
    unsigned_compare = compare32 || (!strcmp(f->format, "A8") && (!strcmp(f->name, "cmp.ltu") || !strcmp(f->name, "cmp.ltu.unc")));
    if (unsigned_compare && a->operand[2].offset == -1 && a->operand[2].input >= 0 && !values[(unsigned)a->operand[2].input]) return 0;
    for (j = 0; j < f->operand_count; j++) {
        const cdisasm_ia64_alias_operand *m = &a->operand[j];
        uint64_t v = m->input < 0 ? 0 : values[(unsigned)m->input];
        result[j] = v * (uint64_t)(int64_t)m->scale + (uint64_t)(int64_t)m->offset;
    }
    if (compare32 && result[2] >= UINT64_C(0x80000000) && result[2] <= UINT64_C(0xffffffff))
        result[2] |= UINT64_C(0xffffffff00000000);
    if (!cdisasm_ia64_form_encode(a->form_id, result, f->operand_count, qp, &w, &e)) return 0;
    if (expanded_count) memcpy(expanded, result, expanded_count * sizeof(*expanded));
    return 1;
}
int CDISASM_CALL cdisasm_ia64_alias_expand(uint32_t alias_id, const uint64_t *values, size_t count, uint8_t qp,
                                         uint64_t *word, uint64_t *extension)
{
    const cdisasm_ia64_alias *a;
    const cdisasm_ia64_form *f;
    uint64_t expanded[CDISASM_IA64_MAX_OPERANDS];
    if (!alias_id || alias_id > cdisasm_ia64_alias_count()) return 0;
    a = &ia64_aliases[alias_id - 1];
    f = &ia64_forms[a->form_id - 1];
    if (!cdisasm_ia64_alias_expand_values(alias_id, values, count, qp, expanded, f->operand_count)) return 0;
    return cdisasm_ia64_form_encode(a->form_id, expanded, f->operand_count, qp, word, extension);
}
uint64_t CDISASM_CALL cdisasm_ia64_form_ignored_mask(const cdisasm_ia64_form *form, unsigned word)
{
    uint64_t used;
    unsigned i, j;
    if (!form || word > 1 || form->operand_count > CDISASM_IA64_MAX_OPERANDS) return 0;
    if (word && !(form->units & CDISASM_IA64_UNIT_X)) return 0;
    used = word ? form->extension_mask : form->mask | (form->predicated ? UINT64_C(63) : 0);
    for (i = 0; i < form->operand_count; i++) {
        const cdisasm_ia64_form_operand *op = &form->operand[i];
        if (!valid_operand(op)) return 0;
        for (j = 0; j < op->field_count; j++) {
            const cdisasm_ia64_field *f = &op->field[j];
            if (f->word == word) used |= low_mask(f->width) << f->lsb;
        }
    }
    return low_mask(41) & ~used;
}
static uint64_t slot_bits(const uint8_t *code, unsigned slot)
{
    uint64_t value = 0;
    unsigned bit;
    for (bit = 0; bit < 41; bit++) {
        unsigned pos = 5 + 41 * slot + bit;
        value |= (uint64_t)(((unsigned)code[pos / 8] >> (pos % 8)) & 1u) << bit;
    }
    return value;
}
static void decode_operation(cdisasm_ia64_instruction *ins)
{
    unsigned unit = ins->unit == 1 ? 0 : ins->unit == 2 ? 1 : ins->unit == 4 ? 2 : ins->unit == 8 ? 3 : 4;
    const uint16_t *bucket = ia64_dispatch[unit][ins->word >> 37];
    unsigned i, j;
    /* SDM3 Chapter 4 pp3:299-300: unassigned opcode extensions and invalid
     * constant fields are illegal encodings in the supported vocabulary.
     * Keep their raw words for diagnostics, just as for operand illegality. */
    ins->status = CDISASM_STATUS_INVALID_INSTRUCTION;
    for (i = 0; i < bucket[1]; i++) {
        const cdisasm_ia64_form *f = &ia64_forms[ia64_dispatch_indices[bucket[0] + i]];
        if ((ins->word & f->mask) != f->match || (ins->extension & f->extension_mask) != f->extension_match) continue;
        ins->form_id = f->id;
        ins->semantic_id = f->semantic_id;
        ins->profile_mask = f->profile_mask;
        ins->native_profile_mask = f->native_profile_mask;
        ins->qp = f->predicated ? (uint8_t)(ins->word & 63) : 0;
        ins->operand_count = f->operand_count;
        for (j = 0; j < f->operand_count; j++) {
            const cdisasm_ia64_form_operand *o = &f->operand[j];
            cdisasm_ia64_operand *v = &ins->operand[j];
            v->kind = o->kind;
            v->bits = o->bits;
            v->is_signed = o->is_signed;
            v->shift = o->shift;
            v->raw = cdisasm_ia64_field_get(ins->word, ins->extension, o);
            v->value = v->raw ^ o->value_xor;
            if (o->is_signed && (v->value & (UINT64_C(1) << (o->bits - 1)))) v->value |= ~low_mask(o->bits);
            v->value = (v->value << o->shift) + (uint64_t)(int64_t)o->bias;
            if (o->kind == CDISASM_IA64_OP_ALLOC_OUT && j) v->value -= ins->operand[j - 1].value;
            if ((o->kind == CDISASM_IA64_OP_TARGET || o->kind == CDISASM_IA64_OP_TAG)) v->target = ins->bundle_address + v->value;
        }
        {
            uint64_t values[CDISASM_IA64_MAX_OPERANDS] = {0};
            for (j = 0; j < f->operand_count; j++) values[j] = ins->operand[j].value;
            ins->native_profile_mask = cdisasm_ia64_native_profiles(f->id, values, f->operand_count);
            ins->status = (cdisasm_ia64_check_operands(f->id, values, f->operand_count, ins->qp) &
                           (CDISASM_IA64_OPERAND_BAD_VALUE | CDISASM_IA64_OPERAND_BAD_RELATION))
                              ? CDISASM_STATUS_INVALID_INSTRUCTION : CDISASM_STATUS_OK;
        }
        return;
    }
}
uint32_t CDISASM_CALL cdisasm_ia64_decode_bundle(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address, const cdisasm_decode_flags *flags,
                                                 cdisasm_ia64_bundle *out)
{
    unsigned i, slot = 0;
    const cdisasm_ia64_template *t;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    out->status = CDISASM_STATUS_INVALID_ARGUMENT;
    if (!code || !valid_cpu(cpu) || (mode != 0 && mode != 64) || (address & 15)) return 0;
    if (flags)
        for (i = 0; i < CDISASM_DECODE_FLAGS_BITMAP_COUNT; i++)
            if (flags->bitmap[i]) return 0;
    if (size < 16) {
        out->status = CDISASM_STATUS_TRUNCATED;
        return 0;
    }
    out->cpu_id = cpu;
    out->address = address;
    memcpy(out->bytes, code, 16);
    out->template_value = code[0] & 31;
    t = &ia64_templates[out->template_value];
    if (!t->valid) {
        out->status = CDISASM_STATUS_INVALID_INSTRUCTION;
        return 0;
    }
    out->logical_count = t->logical_count;
    out->stop_mask = t->stop_mask;
    out->status = CDISASM_STATUS_OK;
    for (i = 0; i < t->logical_count; i++) {
        cdisasm_ia64_instruction *ins = &out->instruction[i];
        ins->cpu_id = cpu;
        ins->bundle_address = address;
        ins->address = address + slot;
        ins->slot_index = (uint8_t)slot;
        ins->slot_span = t->unit[slot] == CDISASM_IA64_UNIT_L ? 2 : 1;
        ins->unit = t->unit[slot + ins->slot_span - 1];
        ins->word = slot_bits(code, slot + ins->slot_span - 1);
        if (ins->slot_span == 2) ins->extension = slot_bits(code, slot);
        ins->stop_after = (uint8_t)((t->stop_mask >> (slot + ins->slot_span - 1)) & 1);
        decode_operation(ins);
        if (ins->status != CDISASM_STATUS_OK) out->status = ins->status;
        slot += ins->slot_span;
    }
    return out->status == CDISASM_STATUS_OK ? 16 : 0;
}
cdisasm_status CDISASM_CALL cdisasm_ia64_decode_slot(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_ia64_cursor *cursor, cdisasm_ia64_instruction *out)
{
    cdisasm_ia64_bundle b;
    unsigned i;
    if (!out) return CDISASM_STATUS_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    out->status = CDISASM_STATUS_INVALID_ARGUMENT;
    if (!cursor || !code || cursor->slot > 2 || (cursor->bundle_offset & 15) || cursor->bundle_offset > size || cursor->bundle_offset > UINT64_MAX - address ||
        cursor->bundle_offset > SIZE_MAX - 16)
        return out->status;
    (void)cdisasm_ia64_decode_bundle(cpu, mode, code + cursor->bundle_offset, size - cursor->bundle_offset, address + cursor->bundle_offset, flags, &b);
    if (!b.logical_count) {
        out->status = b.status;
        return out->status;
    }
    if (b.logical_count == 2 && cursor->slot == 2) {
        out->status = CDISASM_IA64_STATUS_CONTINUATION;
        return out->status;
    }
    for (i = 0; i < b.logical_count; i++)
        if (b.instruction[i].slot_index == cursor->slot) {
            *out = b.instruction[i];
            if (out->status == CDISASM_STATUS_OK) {
                cursor->slot = (uint8_t)(cursor->slot + out->slot_span);
                if (cursor->slot == 3) {
                    cursor->slot = 0;
                    cursor->bundle_offset += 16;
                }
            }
            return out->status;
        }
    return out->status;
}
