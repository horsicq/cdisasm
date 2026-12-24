/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AMDGPU decoder: per CPU, a table of forms (encoding, opcode) derived
 * from LLVM 21 (tools/data/amdgpu/). Each form has an operand template;
 * the template's operand classes say which field values are valid, and
 * which source selects a 32-bit literal. */
#include "cdisasm_amdgpu_internal.h"

#include <string.h>


static const char *const amdgpu_cpu_names[CDISASM_AMDGPU_CPU_COUNT] = {"gfx6", "gfx7", "gfx8", "gfx9", "gfx90a", "gfx942", "gfx10.1", "gfx10.3", "gfx11", "gfx12"};
static const char *const amdgpu_llvm_names[CDISASM_AMDGPU_CPU_COUNT] = {"gfx600", "gfx700", "gfx803", "gfx900", "gfx90a", "gfx942", "gfx1010", "gfx1030", "gfx1100", "gfx1200"};
static const char *const amdgpu_enc_names[CDISASM_AMDGPU_ENC_COUNT] = {"SOP2", "SOPK", "SOP1",  "SOPC", "SOPP",  "SMRD", "SMEM",    "VOP2",   "VOP1",
                                                                       "VOPC", "VOP3", "VOP3P", "VINTRP", "DS",  "FLAT", "SCRATCH", "GLOBAL", "MUBUF",
                                                                       "MTBUF", "MIMG", "EXP",  "VOPD",  "VINTERP", "LDSDIR", "VSAMPLE"};
/* LLVM processor names -> CPU ordinal */
static const struct {
    const char *name;
    uint8_t cpu;
} amdgpu_aliases[] = {{"gfx600", 0},  {"gfx601", 0},  {"gfx602", 0},  {"tahiti", 0},  {"gfx700", 1},  {"gfx701", 1},  {"gfx702", 1},  {"gfx703", 1},
                      {"gfx704", 1},  {"gfx705", 1},  {"bonaire", 1}, {"gfx801", 2},  {"gfx802", 2},  {"gfx803", 2},  {"gfx805", 2},  {"gfx810", 2},
                      {"fiji", 2},    {"gfx900", 3},  {"gfx902", 3},  {"gfx904", 3},  {"gfx906", 3},  {"gfx909", 3},  {"gfx90c", 3},
                      {"gfx940", 5},  {"gfx10.1", 6}, {"gfx1010", 6}, {"gfx1011", 6}, {"gfx1012", 6}, {"gfx1013", 6}, {"gfx10", 6},   {"gfx1030", 7},
                      {"gfx1031", 7}, {"gfx1032", 7}, {"gfx1033", 7}, {"gfx1034", 7}, {"gfx1035", 7}, {"gfx1036", 7}, {"gfx1100", 8}, {"gfx1101", 8},
                      {"gfx1102", 8}, {"gfx1103", 8}, {"gfx1150", 8}, {"gfx1151", 8}, {"gfx1152", 8}, {"gfx1153", 8}, {"gfx1200", 9}, {"gfx1201", 9},
                      {"amdgpu", 3},  {"gcn", 3}};

static int amdgpu_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_amdgpu_cpu_name(cdisasm_amdgpu_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_AMDGPU || ordinal >= CDISASM_AMDGPU_CPU_COUNT) return NULL;
    return amdgpu_cpu_names[ordinal];
}

const char *CDISASM_CALL cdisasm_amdgpu_cpu_llvm_name(cdisasm_amdgpu_cpu_id cpu_id)
{
    return cdisasm_amdgpu_cpu_name(cpu_id) ? amdgpu_llvm_names[cpu_id & 0xFFFFu] : NULL;
}

cdisasm_amdgpu_cpu_id CDISASM_CALL cdisasm_amdgpu_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_AMDGPU_CPU_COUNT; ++i)
        if (amdgpu_lower_equal(name, amdgpu_cpu_names[i]) || amdgpu_lower_equal(name, amdgpu_llvm_names[i])) return CDISASM_CPU_GROUP_AMDGPU | i;
    for (i = 0; i < sizeof(amdgpu_aliases) / sizeof(amdgpu_aliases[0]); ++i)
        if (amdgpu_lower_equal(name, amdgpu_aliases[i].name)) return CDISASM_CPU_GROUP_AMDGPU | amdgpu_aliases[i].cpu;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_amdgpu_cpu_decode_flag_mask(cdisasm_amdgpu_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_amdgpu_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_form_count(void)
{
    return AMDGPU_FORM_COUNT;
}

const cdisasm_amdgpu_form *CDISASM_CALL cdisasm_amdgpu_forms(void)
{
    return amdgpu_forms;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_cpu_forms(cdisasm_amdgpu_cpu_id cpu_id, uint32_t *first)
{
    uint32_t c;
    if (!cdisasm_amdgpu_cpu_name(cpu_id)) return 0;
    c = cpu_id & 0xFFFFu;
    if (first) *first = amdgpu_cpu_first[c];
    return amdgpu_cpu_first[c + 1] - amdgpu_cpu_first[c];
}

const char *CDISASM_CALL cdisasm_amdgpu_name(uint32_t name_id)
{
    return name_id < AMDGPU_NAME_COUNT ? amdgpu_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_name_count(void)
{
    return AMDGPU_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_amdgpu_encoding_name(uint32_t encoding)
{
    return encoding < CDISASM_AMDGPU_ENC_COUNT ? amdgpu_enc_names[encoding] : NULL;
}

const uint16_t *CDISASM_CALL cdisasm_amdgpu_template(uint32_t template_id)
{
    return template_id < AMDGPU_TEMPLATE_COUNT ? amdgpu_templates[template_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_form_sample(uint32_t form_id, uint32_t *dwords, uint32_t capacity)
{
    uint32_t n, i;
    if (form_id >= AMDGPU_FORM_COUNT) return 0;
    n = amdgpu_sample_first[form_id + 1] - amdgpu_sample_first[form_id];
    for (i = 0; i < n && i < capacity && dwords; ++i) dwords[i] = amdgpu_samples[amdgpu_sample_first[form_id] + i];
    return n;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_field_width(uint32_t field)
{
    uint32_t w = 0, i;
    if (!field || field > AMDGPU_FIELD_COUNT) return 0;
    for (i = 0; i < 3; ++i) w += amdgpu_field_table[field - 1].width[i];
    return w;
}

void CDISASM_CALL cdisasm_amdgpu_field_set(uint32_t *dwords, uint32_t dword_count, uint32_t field, uint32_t value)
{
    const amdgpu_field *f;
    uint32_t at = 0, s, i;
    if (!dwords || !field || field > AMDGPU_FIELD_COUNT) return;
    f = &amdgpu_field_table[field - 1];
    for (s = 0; s < 3 && f->width[s]; ++s)
        for (i = 0; i < f->width[s]; ++i, ++at) {
            uint32_t b = f->pos[s] + i;
            if (b / 32 >= dword_count) continue;
            if ((value >> at) & 1u) dwords[b / 32] |= 1u << (b % 32);
            else dwords[b / 32] &= ~(1u << (b % 32));
        }
}

uint32_t CDISASM_CALL cdisasm_amdgpu_field_get(const uint32_t *dwords, uint32_t dword_count, uint32_t field)
{
    if (!dwords || !field || field > AMDGPU_FIELD_COUNT) return 0;
    return amdgpu_field_get(dwords, dword_count, field - 1u);
}

uint32_t CDISASM_CALL cdisasm_amdgpu_role_field(uint32_t cpu, uint32_t encoding, const char *role)
{
    static const char *const names[AMDGPU_R_COUNT] = {"offen", "idxen", "tfe", "lds", "glc", "nv", "dmask", "d16", "saddr", "soe", "imm",
                                                      "soffset", "offset", "compr", "sve", "en", "lwe", "r128", "a16", "nsa", "vaddr", "vdata", "dim"};
    uint32_t i;
    if (!role || cpu >= CDISASM_AMDGPU_CPU_COUNT || encoding >= CDISASM_AMDGPU_ENC_COUNT) return 0;
    for (i = 0; i < AMDGPU_R_COUNT; ++i)
        if (!strcmp(names[i], role)) return amdgpu_roles[cpu][encoding][i];
    return 0;
}

int CDISASM_CALL cdisasm_amdgpu_srcmod(uint32_t srcmod, cdisasm_amdgpu_srcmod_info *info)
{
    const amdgpu_srcmod *m;
    if (!info) return 0;
    memset(info, 0, sizeof(*info));
    if (!srcmod || srcmod > AMDGPU_SRCMOD_COUNT) return 0;
    m = &amdgpu_srcmods[srcmod - 1];
    info->neg_field = m->neg_field, info->abs_field = m->abs_field, info->sext_field = m->sext_field;
    info->neg_bit = m->neg_bit, info->abs_bit = m->abs_bit, info->sext_bit = m->sext_bit;
    return 1;
}

int CDISASM_CALL cdisasm_amdgpu_class_takes_literal(uint32_t class_id)
{
    const amdgpu_class *c = amdgpu_class_at(class_id);
    return c && (c->kind == AMDGPU_CK_SRC || c->kind == AMDGPU_CK_SDWA);
}

int CDISASM_CALL cdisasm_amdgpu_class_acc(uint32_t class_id, uint32_t *field, uint32_t *bit)
{
    const amdgpu_class *c = amdgpu_class_at(class_id);
    if (field) *field = 0;
    if (bit) *bit = 0;
    if (!c || !c->accf) return 0;
    if (c->accf == 0xFFFFu) return 2;
    if (field) *field = c->accf;
    if (bit) *bit = c->accb;
    return 1;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_memory_acc_bit(uint32_t cpu, uint32_t encoding)
{
    if (cpu != 4u && cpu != 5u) return 0;
    switch (encoding) {
        case CDISASM_AMDGPU_ENC_MUBUF:
        case CDISASM_AMDGPU_ENC_MTBUF:
        case CDISASM_AMDGPU_ENC_FLAT:
        case CDISASM_AMDGPU_ENC_GLOBAL:
        case CDISASM_AMDGPU_ENC_SCRATCH: return 56;
        case CDISASM_AMDGPU_ENC_MIMG: return 17;
        default: return 0;
    }
}

int CDISASM_CALL cdisasm_amdgpu_map_info(uint32_t map_id, const char **prefix, uint32_t *bits, int *is_signed, int *is_hex, int *omit_zero)
{
    const amdgpu_map *m;
    if (map_id >= AMDGPU_MAP_COUNT) return 0;
    m = &amdgpu_maps[map_id];
    if (prefix) *prefix = m->kind == AMDGPU_MAP_TABLE ? "" : amdgpu_strings[m->first];
    if (bits) *bits = m->bits;
    if (is_signed) *is_signed = m->kind == AMDGPU_MAP_SDEC;
    if (is_hex) *is_hex = m->kind == AMDGPU_MAP_HEX;
    if (omit_zero) *omit_zero = m->omit_zero;
    return m->kind == AMDGPU_MAP_TABLE ? 1 : 2;
}

/* ---- shared helpers (also used by the formatter) ---- */

uint32_t amdgpu_field_get(const uint32_t *dw, uint32_t ndw, uint32_t field)
{
    const amdgpu_field *f = &amdgpu_field_table[field];
    uint32_t v = 0, at = 0, s, i;
    for (s = 0; s < 3 && f->width[s]; ++s)
        for (i = 0; i < f->width[s]; ++i, ++at) {
            uint32_t b = f->pos[s] + i;
            if (b / 32 < ndw && ((dw[b / 32] >> (b % 32)) & 1u)) v |= 1u << at;
        }
    return v;
}

int amdgpu_bitmap_has(uint32_t bitmap_plus_one, uint32_t value)
{
    if (!bitmap_plus_one || value >= 512) return 0;
    return (amdgpu_bitmaps[bitmap_plus_one - 1][value / 32] >> (value % 32)) & 1u;
}

const amdgpu_class *amdgpu_class_at(uint32_t id)
{
    return id < AMDGPU_CLASS_COUNT ? &amdgpu_classes[id] : NULL;
}

const char *amdgpu_class_name(uint32_t id)
{
    return id < AMDGPU_CLASS_NAME_COUNT ? amdgpu_class_names[id] : "";
}

const char *amdgpu_reg_name(uint32_t cpu, uint32_t code, uint32_t width)
{
    if (cpu >= CDISASM_AMDGPU_CPU_COUNT) return NULL;
    if (width == 1 && code < 256) return amdgpu_reg32[cpu][code];
    if (width == 2 && code < 256) return amdgpu_reg64[cpu][code];
    return NULL;
}

const amdgpu_encinfo *amdgpu_encinfo_at(uint32_t cpu, uint32_t enc, uint32_t variant)
{
    uint32_t i;
    for (i = 0; i < AMDGPU_ENCINFO_COUNT; ++i)
        if (amdgpu_encinfos[i].cpu == cpu && amdgpu_encinfos[i].encoding == enc && amdgpu_encinfos[i].variant == variant) return &amdgpu_encinfos[i];
    return NULL;
}

/* ---- decoding ---- */

static int amdgpu_find_form(uint32_t cpu, uint32_t enc, uint32_t variant, uint32_t opcode)
{
    uint32_t lo = amdgpu_cpu_first[cpu], hi = amdgpu_cpu_first[cpu + 1];
    uint32_t key = enc << 18 | variant << 16 | opcode;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        const cdisasm_amdgpu_form *f = &amdgpu_forms[mid];
        uint32_t k = (uint32_t)f->encoding << 18 | (f->flags >> 30) << 16 | f->opcode;
        if (k < key) lo = mid + 1;
        else hi = mid;
    }
    if (lo < amdgpu_cpu_first[cpu + 1]) {
        const cdisasm_amdgpu_form *f = &amdgpu_forms[lo];
        if (f->encoding == enc && (f->flags >> 30) == variant && f->opcode == opcode) return (int)lo;
    }
    return -1;
}

/* Encoding of dword 0 for the CPU (tables generated from the field lists). */
static const amdgpu_encinfo *amdgpu_classify(uint32_t cpu, uint32_t d0)
{
    uint32_t i;
    const amdgpu_encinfo *best = NULL;
    for (i = 0; i < AMDGPU_ENCINFO_COUNT; ++i) {
        const amdgpu_encinfo *e = &amdgpu_encinfos[i];
        if (e->cpu != cpu || e->variant) continue;
        if ((d0 & e->mask) == e->match && (!best || e->mask_bits > best->mask_bits)) best = e;
    }
    return best;
}

uint32_t amdgpu_dword0_mask(uint32_t cpu, uint32_t d0)
{
    const amdgpu_encinfo *e = amdgpu_classify(cpu, d0);
    return e ? e->mask : 0u;
}

static uint32_t amdgpu_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* The variant of a VOP1/VOP2/VOPC word by its src0 field. */
static uint32_t amdgpu_vop_variant(uint32_t cpu, uint32_t src0)
{
    if (cpu < 2) return CDISASM_AMDGPU_VARIANT_NONE;
    if (src0 == 0xF9 && amdgpu_cpu_has_sdwa[cpu]) return CDISASM_AMDGPU_VARIANT_SDWA;
    if (src0 == 0xFA) return CDISASM_AMDGPU_VARIANT_DPP;
    if ((src0 == 0xE9 || src0 == 0xEA) && cpu >= 6) return CDISASM_AMDGPU_VARIANT_DPP8;
    return CDISASM_AMDGPU_VARIANT_NONE;
}

uint32_t CDISASM_CALL cdisasm_amdgpu_decode(cdisasm_amdgpu_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                           const cdisasm_decode_flags *flags, cdisasm_amdgpu_instruction *in)
{
    uint32_t cpu, d0, variant = 0, opcode, ndw, len, i;
    const amdgpu_encinfo *e, *ev;
    const cdisasm_amdgpu_form *form;
    int id;
    (void)mode;
    (void)flags;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_amdgpu_cpu_name(cpu_id) || !code || code_size < 4) return 0;
    cpu = cpu_id & 0xFFFFu;
    d0 = amdgpu_rd32(code);
    e = amdgpu_classify(cpu, d0);
    if (!e) return 0;
    ev = e;
    if (e->src0_field) {
        variant = amdgpu_vop_variant(cpu, amdgpu_field_get(&d0, 1, e->src0_field - 1u));
        if (variant) {
            ev = amdgpu_encinfo_at(cpu, e->encoding, variant);
            if (!ev) variant = 0, ev = e;
        }
    }
    ndw = ev->dwords;
    {
        /* the opcode can have bits beyond dword 0 (gfx10 MTBUF bit 53) */
        uint32_t w[CDISASM_AMDGPU_MAX_DWORDS] = {0};
        for (i = 0; i < ndw && i < CDISASM_AMDGPU_MAX_DWORDS && 4u * i + 4u <= code_size; ++i) w[i] = amdgpu_rd32(code + 4 * i);
        opcode = ev->opcode_field ? amdgpu_field_get(w, CDISASM_AMDGPU_MAX_DWORDS, ev->opcode_field - 1u) : 0;
    }
    id = amdgpu_find_form(cpu, e->encoding, variant, opcode);
    if (id < 0 && variant) {
        /* no SDWA/DPP form of this opcode: LLVM decodes the 32-bit form */
        variant = 0, ev = e, ndw = e->dwords;
        id = amdgpu_find_form(cpu, e->encoding, 0, opcode);
    }
    if (id < 0 || code_size < 4u * ndw) {
        memset(in, 0, sizeof(*in));
        return 0;
    }
    for (i = 0; i < ndw; ++i) in->dword[i] = amdgpu_rd32(code + 4 * i);
    form = &amdgpu_forms[id];
    in->address = address;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->encoding = form->encoding;
    in->variant = (uint8_t)variant;
    in->cpu = (uint8_t)cpu;
    len = amdgpu_operands(in, ndw, code, code_size);
    if (!len && variant) {
        /* an invalid SDWA/DPP word: LLVM tries the 32-bit form next */
        int id0 = amdgpu_find_form(cpu, e->encoding, 0, opcode);
        if (id0 >= 0) {
            memset(in, 0, sizeof(*in));
            for (i = 0; i < e->dwords; ++i) in->dword[i] = amdgpu_rd32(code + 4 * i);
            form = &amdgpu_forms[id0];
            in->address = address;
            in->form_id = (uint16_t)id0;
            in->name_id = form->name_id;
            in->encoding = form->encoding;
            in->variant = 0;
            in->cpu = (uint8_t)cpu;
            len = amdgpu_operands(in, e->dwords, code, code_size);
        }
    }
    if (!len) {
        memset(in, 0, sizeof(*in));
        return 0;
    }
    in->length = (uint8_t)len;
    return len;
}

/* template walking is part of the core: the decoder helpers use it without the format layer */
uint32_t CDISASM_CALL cdisasm_amdgpu_item_size(const uint16_t *t)
{
    if (!t) return 0;
    switch (*t) {
        case AMDGPU_T_TEXT: return 2;
        case AMDGPU_T_OPND: return 4;
        case AMDGPU_T_MOD: return 3;
        case AMDGPU_T_ZERO: return 2;
        case AMDGPU_T_ZBIT: return 3;
        case AMDGPU_T_SPECIAL: return 3;
        case AMDGPU_T_LITK: return 2;
        default: return 0;
    }
}
