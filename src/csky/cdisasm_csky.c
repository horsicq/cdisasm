/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * C-SKY decoder: a table of decode cells (tools/data/csky/), looked up per
 * distinct mask; among the cells that match and are enabled by the ISA
 * flags the one with the lowest level is the instruction. */
#include "cdisasm/cdisasm_csky.h"

#include <string.h>

#include "generated/csky_forms.inc"

typedef struct csky_cpu {
    const char *name;
    uint32_t version;
    uint64_t isa;       /* csky-elf-as -march=<name> */
    uint32_t registers; /* general registers objdump knows for the CPU */
} csky_cpu;

#define CSKY_REGS_801 UINT32_C(0x0380E1FF) /* r0-r8, r13-r15, r23-r25 */
#define CSKY_REGS_802 UINT32_C(0x4380FFFF) /* r0-r15, r23-r25, r30 */

static const csky_cpu csky_cpus[CDISASM_CSKY_CPU_COUNT] = {
    {"ck510", 1, UINT64_C(0x1), UINT32_C(0xFFFFFFFF)},      {"ck610", 1, UINT64_C(0x4001), UINT32_C(0xFFFFFFFF)},
    {"ck801", 2, UINT64_C(0x802), CSKY_REGS_801},           {"ck802", 2, UINT64_C(0x2806), CSKY_REGS_802},
    {"ck803", 2, UINT64_C(0xA84E), UINT32_C(0xFFFFFFFF)},   {"ck807", 2, UINT64_C(0xB1B81E), UINT32_C(0xFFFFFFFF)},
    {"ck810", 2, UINT64_C(0xB1B83E), UINT32_C(0xFFFFFFFF)}, {"ck860", 2, UINT64_C(0x81BBFE), UINT32_C(0xFFFFFFFF)},
};

static const csky_cpu *csky_cpu_of(cdisasm_csky_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_CSKY || (cpu_id & 0xFFFFu) >= CDISASM_CSKY_CPU_COUNT) return NULL;
    return &csky_cpus[cpu_id & 0xFFFFu];
}

static int csky_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_csky_cpu_name(cdisasm_csky_cpu_id cpu_id)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    return cpu ? cpu->name : NULL;
}

cdisasm_csky_cpu_id CDISASM_CALL cdisasm_csky_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_CSKY_CPU_COUNT; ++i)
        if (csky_lower_equal(name, csky_cpus[i].name)) return CDISASM_CPU_GROUP_CSKY | i;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_csky_cpu_version(cdisasm_csky_cpu_id cpu_id)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    return cpu ? cpu->version : 0u;
}

uint64_t CDISASM_CALL cdisasm_csky_cpu_isa(cdisasm_csky_cpu_id cpu_id)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    return cpu ? cpu->isa : 0u;
}

uint32_t CDISASM_CALL cdisasm_csky_cpu_registers(cdisasm_csky_cpu_id cpu_id)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    return cpu ? cpu->registers : 0u;
}

cdisasm_status CDISASM_CALL cdisasm_csky_cpu_decode_flag_mask(cdisasm_csky_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode & ~(uint32_t)(CDISASM_CSKY_MODE_BIG | CDISASM_CSKY_MODE_CPU_ISA)) return CDISASM_STATUS_INVALID_ARGUMENT;
    return csky_cpu_of(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_csky_form_count(void)
{
    return CDISASM_CSKY_FORM_COUNT;
}

const cdisasm_csky_form *CDISASM_CALL cdisasm_csky_forms(void)
{
    return csky_forms;
}

uint32_t CDISASM_CALL cdisasm_csky_spec_count(void)
{
    return CDISASM_CSKY_SPEC_COUNT;
}

const cdisasm_csky_spec *CDISASM_CALL cdisasm_csky_specs(void)
{
    return csky_specs;
}

const char *CDISASM_CALL cdisasm_csky_name(uint32_t name_id)
{
    return name_id < CDISASM_CSKY_NAME_COUNT ? csky_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_csky_name_count(void)
{
    return CDISASM_CSKY_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_csky_template(uint32_t template_id)
{
    return template_id < CDISASM_CSKY_TEMPLATE_COUNT ? csky_templates[template_id] : NULL;
}

const char *CDISASM_CALL cdisasm_csky_register_class(uint32_t reg_class)
{
    return reg_class < CDISASM_CSKY_CLASS_COUNT ? csky_classes[reg_class] : NULL;
}

uint32_t CDISASM_CALL cdisasm_csky_register_class_count(void)
{
    return CDISASM_CSKY_CLASS_COUNT;
}

static int csky_enabled(const cdisasm_csky_form *form, uint64_t isa)
{
    return form->req ? (isa & form->req) == form->req : (isa & form->isa) != 0;
}

static uint32_t csky_lookup(uint32_t word, uint64_t isa, const uint32_t *masks, uint32_t mask_count, const uint16_t *first, const uint32_t *match,
                            const uint16_t *form)
{
    uint32_t m, best = 0xFFFFFFFFu, best_level = 0xFFFFFFFFu;
    for (m = 0; m < mask_count; ++m) {
        uint32_t key = word & masks[m];
        uint32_t lo = first[m], hi = first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        for (; lo < first[m + 1] && match[lo] == key; ++lo) {
            const cdisasm_csky_form *f = &csky_forms[form[lo]];
            if (f->level < best_level && csky_enabled(f, isa)) best = form[lo], best_level = f->level;
        }
    }
    return best;
}

uint32_t CDISASM_CALL cdisasm_csky_find_form(uint32_t version, uint32_t size, uint32_t bits, uint64_t isa)
{
    if (version == 1 && size == 2)
        return csky_lookup(bits & 0xFFFFu, isa, csky_v1_16_masks, CSKY_V1_16_MASK_COUNT, csky_v1_16_first, csky_v1_16_match, csky_v1_16_form);
    if (version == 2 && size == 2 && (bits & 0xC000u) != 0xC000u)
        return csky_lookup(bits & 0xFFFFu, isa, csky_v2_16_masks, CSKY_V2_16_MASK_COUNT, csky_v2_16_first, csky_v2_16_match, csky_v2_16_form);
    if (version == 2 && size == 4 && (bits & UINT32_C(0xC0000000)) == UINT32_C(0xC0000000))
        return csky_lookup(bits, isa, csky_v2_32_masks, CSKY_V2_32_MASK_COUNT, csky_v2_32_first, csky_v2_32_match, csky_v2_32_form);
    return 0xFFFFFFFFu;
}

/* add +- the fields, without the PC part */
static int64_t csky_field(const cdisasm_csky_spec *spec, uint32_t bits)
{
    uint32_t raw = 0, i;
    int64_t v;
    for (i = 0; i < spec->piece_count; ++i) {
        const cdisasm_csky_piece *p = &spec->piece[i];
        raw += ((bits >> p->lsb) & ((p->width >= 32 ? 0u : (UINT32_C(1) << p->width)) - 1u)) << p->shift;
    }
    v = (int64_t)raw;
    if (spec->sign_bits && spec->sign_bits < 32 && (raw >> (spec->sign_bits - 1u)) & 1u) v -= INT64_C(1) << spec->sign_bits;
    return (spec->flags & CDISASM_CSKY_SPEC_NEGATE) ? (int64_t)spec->add - v : (int64_t)spec->add + v;
}

static uint64_t csky_pc_part(const cdisasm_csky_spec *spec, uint64_t address)
{
    if (spec->flags & CDISASM_CSKY_SPEC_PC) return address;
    if (spec->flags & CDISASM_CSKY_SPEC_PC4) return address & ~UINT64_C(3);
    if (spec->flags & CDISASM_CSKY_SPEC_PC2_4) return (address + 2) & ~UINT64_C(3);
    return 0;
}

int64_t CDISASM_CALL cdisasm_csky_spec_value(const cdisasm_csky_spec *spec, uint32_t bits, uint64_t address)
{
    int64_t v;
    if (!spec) return 0;
    v = csky_field(spec, bits);
    if (spec->flags & CDISASM_CSKY_SPEC_PCREL) return (int64_t)(uint32_t)((uint32_t)v + (uint32_t)csky_pc_part(spec, address));
    return (int64_t)(int32_t)(uint32_t)v;
}

static uint32_t csky_general_class(void)
{
    static uint32_t cached = 0xFFFFFFFFu;
    if (cached == 0xFFFFFFFFu) {
        uint32_t i, found = CDISASM_CSKY_CLASS_COUNT;
        for (i = 0; i < CDISASM_CSKY_CLASS_COUNT; ++i)
            if (csky_classes[i][0] == 'r' && !csky_classes[i][1]) found = i;
        cached = found;
    }
    return cached;
}

static int csky_ends(const char *text, const char *end)
{
    size_t n = strlen(text), m = strlen(end);
    return n >= m && !strcmp(text + n - m, end);
}

uint32_t CDISASM_CALL cdisasm_csky_decode_bits(cdisasm_csky_cpu_id cpu_id, uint64_t isa, uint32_t bits, uint32_t size, uint64_t address,
                                              cdisasm_csky_instruction *in)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    const cdisasm_csky_form *form;
    uint32_t id, i, n = 0;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cpu) return 0;
    id = cdisasm_csky_find_form(cpu->version, size, bits, isa);
    if (id == 0xFFFFFFFFu) return 0;
    form = &csky_forms[id];
    in->address = address;
    in->bits = bits;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->size = form->size;
    in->version = form->version;
    in->flags = form->form_flags;
    for (i = 0; i < form->spec_count && n < CDISASM_CSKY_MAX_OPERANDS; ++i) {
        const cdisasm_csky_spec *spec = &csky_specs[form->spec[i]];
        cdisasm_csky_operand *op = &in->operand[n];
        int64_t v = cdisasm_csky_spec_value(spec, bits, address);
        switch (spec->kind) {
            case CDISASM_CSKY_OPK_REG:
                op->type = CDISASM_CSKY_OP_REG;
                op->reg_class = spec->reg_class;
                op->value = v;
                if (spec->reg_class == csky_general_class() && (v < 0 || v > 31 || !((cpu->registers >> v) & 1u))) op->flags |= CDISASM_CSKY_OPF_UNKNOWN_REGISTER;
                break;
            case CDISASM_CSKY_OPK_DEC:
            case CDISASM_CSKY_OPK_HEX:
                if (spec->flags & CDISASM_CSKY_SPEC_PCREL) {
                    op->type = CDISASM_CSKY_OP_TARGET;
                    in->branch_target = (uint64_t)v;
                } else {
                    op->type = CDISASM_CSKY_OP_IMM;
                }
                if (spec->kind == CDISASM_CSKY_OPK_HEX) op->flags |= CDISASM_CSKY_OPF_HEX;
                op->value = v;
                break;
            case CDISASM_CSKY_OPK_POOL:
            case CDISASM_CSKY_OPK_LIT:
            case CDISASM_CSKY_OPK_FPOOL:
                op->type = spec->kind == CDISASM_CSKY_OPK_POOL ? CDISASM_CSKY_OP_POOL : spec->kind == CDISASM_CSKY_OPK_LIT ? CDISASM_CSKY_OP_LIT : CDISASM_CSKY_OP_FPOOL;
                op->value = v;
                op->offset = (int32_t)csky_field(spec, bits);
                in->pool_address = (uint64_t)v;
                in->flags |= CDISASM_CSKY_INSN_POOL;
                in->literal_size = 4;
                if (spec->kind == CDISASM_CSKY_OPK_FPOOL && (csky_ends(csky_names[form->name_id], "d") || csky_ends(csky_names[form->name_id], "64")))
                    in->literal_size = 8;
                break;
            case CDISASM_CSKY_OPK_FMANT:
                op->type = CDISASM_CSKY_OP_FIMM;
                op->value = v;
                if (i + 2 < form->spec_count + 0u && csky_specs[form->spec[i + 1]].kind == CDISASM_CSKY_OPK_FEXP &&
                    csky_specs[form->spec[i + 2]].kind == CDISASM_CSKY_OPK_FSIGN) {
                    op->exponent = (uint8_t)cdisasm_csky_spec_value(&csky_specs[form->spec[i + 1]], bits, address);
                    if (cdisasm_csky_spec_value(&csky_specs[form->spec[i + 2]], bits, address)) op->value = -v;
                    i += 2;
                }
                break;
            default: continue;
        }
        ++n;
    }
    in->operand_count = (uint8_t)n;
    return form->size;
}

static uint32_t csky_halfword(const uint8_t *code, uint32_t mode)
{
    return (mode & CDISASM_CSKY_MODE_BIG) ? (uint32_t)code[0] << 8 | code[1] : (uint32_t)code[1] << 8 | code[0];
}

uint32_t CDISASM_CALL cdisasm_csky_length(cdisasm_csky_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    if (!cpu || !code || code_size < 2) return 0;
    if (cpu->version == 2 && (csky_halfword(code, mode) & 0xC000u) == 0xC000u) return code_size < 4 ? 0u : 4u;
    return 2;
}

uint32_t CDISASM_CALL cdisasm_csky_decode_isa(cdisasm_csky_cpu_id cpu_id, uint32_t mode, uint64_t isa, const uint8_t *code, size_t code_size, uint64_t address,
                                             cdisasm_csky_instruction *instruction)
{
    uint32_t size, bits;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    size = cdisasm_csky_length(cpu_id, mode, code, code_size);
    if (!size) return 0;
    bits = csky_halfword(code, mode);
    if (size == 4) bits = bits << 16 | csky_halfword(code + 2, mode);
    return cdisasm_csky_decode_bits(cpu_id, isa, bits, size, address, instruction);
}

uint32_t CDISASM_CALL cdisasm_csky_decode(cdisasm_csky_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_csky_instruction *instruction)
{
    const csky_cpu *cpu = csky_cpu_of(cpu_id);
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cpu) return 0;
    return cdisasm_csky_decode_isa(cpu_id, mode, (mode & CDISASM_CSKY_MODE_CPU_ISA) ? cpu->isa : CDISASM_CSKY_ISA_DEFAULT, code, code_size, address, instruction);
}

int CDISASM_CALL cdisasm_csky_set_literal(cdisasm_csky_instruction *in, uint32_t mode, const uint8_t *data)
{
    uint64_t v = 0;
    uint32_t i;
    if (!in || !data || !in->literal_size || in->literal_size > 8) return 0;
    for (i = 0; i < in->literal_size; ++i) {
        uint32_t at = (mode & CDISASM_CSKY_MODE_BIG) ? (uint32_t)in->literal_size - 1u - i : i;
        v |= (uint64_t)data[at] << (8u * i);
    }
    in->literal = v;
    in->flags |= CDISASM_CSKY_INSN_LITERAL;
    return 1;
}
