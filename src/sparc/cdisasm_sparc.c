/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPARC decoder: a table of forms (tools/data/sparc/), bucketed by
 * op/op2/op3, the form with the most fixed bits first. */
#include "cdisasm/cdisasm_sparc.h"

#include <string.h>

#include "generated/sparc_forms.inc"

/* Names (also used by the xxasm encoder, so not in the formatter). */
static const char *const sparc_gpr[32] = {"%g0", "%g1", "%g2", "%g3", "%g4", "%g5", "%g6", "%g7", "%o0", "%o1", "%o2",
                                          "%o3", "%o4", "%o5", "%sp", "%o7", "%l0", "%l1", "%l2", "%l3", "%l4", "%l5",
                                          "%l6", "%l7", "%i0", "%i1", "%i2", "%i3", "%i4", "%i5", "%fp", "%i7"};
static const char *const sparc_placeholders[CDISASM_SPARC_PH_COUNT] = {
    "rd", "rs1", "rs2", "rdp", "fsrd", "fsrs1", "fsrs2", "fsrs3", "fdrd", "fdrs1", "fdrs2", "fdrs3", "fqrd", "fqrs1", "fqrs2", "fqrs3",
    "crd", "cprd", "simm13", "uimm13", "shcnt6", "imm22", "const22", "uimm11", "uimm10", "simm5", "simm5_9", "uimm3", "mrr", "mri",
    "mr", "jrr", "jri", "asi", "trr", "tri", "d30", "d22", "d19", "d16", "d10", "fcc20", "fcc25", "pf", "membar", "asr_rs1", "asr_rd"};
static const char *const sparc_membar[7] = {"#LoadLoad", "#StoreLoad", "#LoadStore", "#StoreStore", "#Lookaside", "#MemIssue", "#Sync"};

const char *CDISASM_CALL cdisasm_sparc_placeholder_name(uint32_t placeholder)
{
    return placeholder < CDISASM_SPARC_PH_COUNT ? sparc_placeholders[placeholder] : NULL;
}

const char *CDISASM_CALL cdisasm_sparc_gpr_name(uint32_t reg)
{
    return reg < 32 ? sparc_gpr[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_sparc_asi_name(uint32_t asi)
{
    switch (asi) {
        case 0x04: return "#ASI_N";
        case 0x0C: return "#ASI_N_L";
        case 0x10: return "#ASI_AIUP";
        case 0x11: return "#ASI_AIUS";
        case 0x18: return "#ASI_AIUP_L";
        case 0x19: return "#ASI_AIUS_L";
        case 0x80: return "#ASI_P";
        case 0x81: return "#ASI_S";
        case 0x82: return "#ASI_PNF";
        case 0x83: return "#ASI_SNF";
        case 0x88: return "#ASI_P_L";
        case 0x89: return "#ASI_S_L";
        case 0x8A: return "#ASI_PNF_L";
        case 0x8B: return "#ASI_SNF_L";
        default: return NULL;
    }
}

const char *CDISASM_CALL cdisasm_sparc_prefetch_name(uint32_t fcn)
{
    switch (fcn) {
        case 0: return "#n_reads";
        case 1: return "#one_read";
        case 2: return "#n_writes";
        case 3: return "#one_write";
        case 4: return "#page";
        case 17: return "#unified";
        case 20: return "#n_reads_strong";
        case 21: return "#one_read_strong";
        case 22: return "#n_writes_strong";
        case 23: return "#one_write_strong";
        default: return NULL;
    }
}

const char *CDISASM_CALL cdisasm_sparc_membar_name(uint32_t bit)
{
    return bit < 7 ? sparc_membar[bit] : NULL;
}

static const char *const sparc_cpu_names[CDISASM_SPARC_CPU_COUNT] = {"v8", "leon4", "v9", "ultrasparc", "ultrasparc3",
                                                                     "niagara", "niagara3", "niagara4", "sparcel"};
static const char *const sparc_feature_names[CDISASM_SPARC_FEATURE_COUNT] = {"v9", "vis", "vis2", "vis3", "ua2005",
                                                                             "ua2007", "osa2011", "crypto", "hasleoncasa"};

#define SP_F(x) CDISASM_SPARC_FEATURE_##x
#define SP_US (SP_F(V9) | SP_F(VIS))
#define SP_US3 (SP_US | SP_F(VIS2))
#define SP_N1 (SP_US3 | SP_F(UA2005))
#define SP_N3 (SP_N1 | SP_F(VIS3) | SP_F(UA2007))
#define SP_N4 (SP_N3 | SP_F(OSA2011) | SP_F(CRYPTO))

static const uint32_t sparc_cpu_features[CDISASM_SPARC_CPU_COUNT] = {0, SP_F(CASA), SP_F(V9), SP_US, SP_US3, SP_N1, SP_N3, SP_N4, 0};

/* LLVM -mcpu names and the class they decode like (llvm-objdump-21). */
static const struct {
    const char *name;
    uint8_t cpu;
} sparc_cpu_aliases[] = {
    {"sparc", 0},       {"sparcv8", 0},     {"generic", 0},     {"v7", 0},          {"at697e", 0},      {"at697f", 0},
    {"f934", 0},        {"hypersparc", 0},  {"leon2", 0},       {"leon3", 0},       {"sparclet", 0},    {"sparclite", 0},
    {"sparclite86x", 0}, {"supersparc", 0}, {"tsc701", 0},      {"ut699", 0},       {"gr712rc", 1},     {"gr740", 1},
    {"ma2080", 1},      {"ma2085", 1},      {"ma2100", 1},      {"ma2150", 1},      {"ma2155", 1},      {"ma2450", 1},
    {"ma2455", 1},      {"ma2480", 1},      {"ma2485", 1},      {"ma2x5x", 1},      {"ma2x8x", 1},      {"myriad2", 1},
    {"myriad2.1", 1},   {"myriad2.2", 1},   {"myriad2.3", 1},   {"sparcv9", 2},     {"sparc64", 2},     {"niagara2", 5},
    {"all", 7},
};

static int sparc_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_sparc_cpu_name(cdisasm_sparc_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_SPARC || ordinal >= CDISASM_SPARC_CPU_COUNT) return NULL;
    return sparc_cpu_names[ordinal];
}

cdisasm_sparc_cpu_id CDISASM_CALL cdisasm_sparc_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_SPARC_CPU_COUNT; ++i)
        if (sparc_lower_equal(name, sparc_cpu_names[i])) return CDISASM_CPU_GROUP_SPARC | i;
    for (i = 0; i < sizeof(sparc_cpu_aliases) / sizeof(sparc_cpu_aliases[0]); ++i)
        if (sparc_lower_equal(name, sparc_cpu_aliases[i].name)) return CDISASM_CPU_GROUP_SPARC | sparc_cpu_aliases[i].cpu;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_sparc_cpu_features(cdisasm_sparc_cpu_id cpu_id)
{
    if (!cdisasm_sparc_cpu_name(cpu_id)) return 0;
    return sparc_cpu_features[cpu_id & 0xFFFFu];
}

int CDISASM_CALL cdisasm_sparc_cpu_is_v9(cdisasm_sparc_cpu_id cpu_id)
{
    return (cdisasm_sparc_cpu_features(cpu_id) & CDISASM_SPARC_FEATURE_V9) != 0;
}

int CDISASM_CALL cdisasm_sparc_cpu_is_little_endian(cdisasm_sparc_cpu_id cpu_id)
{
    return cpu_id == CDISASM_SPARC_CPU_SPARCEL;
}

const char *CDISASM_CALL cdisasm_sparc_feature_name(uint32_t feature_bit)
{
    uint32_t i;
    for (i = 0; i < CDISASM_SPARC_FEATURE_COUNT; ++i)
        if (feature_bit == (UINT32_C(1) << i)) return sparc_feature_names[i];
    return NULL;
}

uint32_t CDISASM_CALL cdisasm_sparc_feature_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_SPARC_FEATURE_COUNT; ++i)
        if (sparc_lower_equal(name, sparc_feature_names[i])) return UINT32_C(1) << i;
    if (sparc_lower_equal(name, "casa") || sparc_lower_equal(name, "leoncasa")) return CDISASM_SPARC_FEATURE_CASA;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_sparc_cpu_decode_flag_mask(cdisasm_sparc_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    uint32_t width = mode & 0xFFu;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (!cdisasm_sparc_cpu_name(cpu_id)) return CDISASM_STATUS_INVALID_ARGUMENT;
    if ((width != 0 && width != 32 && width != 64) || (mode & ~(0xFFu | CDISASM_SPARC_MODE_LITTLE_ENDIAN))) return CDISASM_STATUS_INVALID_ARGUMENT;
    return CDISASM_STATUS_OK;
}

uint32_t CDISASM_CALL cdisasm_sparc_form_count(void)
{
    return CDISASM_SPARC_FORM_COUNT;
}

const cdisasm_sparc_form *CDISASM_CALL cdisasm_sparc_forms(void)
{
    return sparc_forms;
}

const char *CDISASM_CALL cdisasm_sparc_name(uint32_t name_id)
{
    return name_id < CDISASM_SPARC_NAME_COUNT ? sparc_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_sparc_name_count(void)
{
    return CDISASM_SPARC_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_sparc_template(uint32_t template_id)
{
    return template_id < CDISASM_SPARC_TEMPLATE_COUNT ? sparc_templates[template_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_sparc_template_count(void)
{
    return CDISASM_SPARC_TEMPLATE_COUNT;
}

static uint32_t sparc_bucket(uint32_t word)
{
    uint32_t op = word >> 30;
    if (op == 0) return (word >> 22) & 7u;
    if (op == 1) return 8u;
    return (op == 2 ? 9u : 73u) + ((word >> 19) & 0x3Fu);
}

uint32_t CDISASM_CALL cdisasm_sparc_find_form(uint32_t word, uint32_t features)
{
    uint32_t b = sparc_bucket(word), i;
    for (i = sparc_bucket_first[b]; i < sparc_bucket_first[b + 1]; ++i) {
        const cdisasm_sparc_form *f = &sparc_forms[i];
        if ((word & f->mask) != f->match) continue;
        if (f->any && !(features & f->any)) continue;
        if (features & f->none) continue;
        return i;
    }
    return 0xFFFFFFFFu;
}

static int64_t sparc_sx(uint32_t v, uint32_t width)
{
    uint32_t sign = UINT32_C(1) << (width - 1);
    v &= (UINT32_C(1) << width) - 1u;
    return (int64_t)(int32_t)((v ^ sign) - sign);
}

static uint8_t sparc_fpr(uint32_t v)
{
    return (uint8_t)((v & 0x1Eu) | ((v & 1u) << 5));
}

static void sparc_operand(uint32_t ph, uint32_t word, uint64_t address, int wide, cdisasm_sparc_operand *op)
{
    uint32_t rd = (word >> 25) & 31u, rs1 = (word >> 14) & 31u, rs2 = word & 31u;
    int64_t disp = 0;
    memset(op, 0, sizeof(*op));
    op->placeholder = (uint8_t)ph;
    switch (ph) {
        case CDISASM_SPARC_PH_RD: op->type = CDISASM_SPARC_OP_GPR; op->reg = (uint8_t)rd; break;
        case CDISASM_SPARC_PH_RS1: op->type = CDISASM_SPARC_OP_GPR; op->reg = (uint8_t)rs1; break;
        case CDISASM_SPARC_PH_RS2: op->type = CDISASM_SPARC_OP_GPR; op->reg = (uint8_t)rs2; break;
        case CDISASM_SPARC_PH_RDP: op->type = CDISASM_SPARC_OP_GPR_PAIR; op->reg = (uint8_t)(rd & 30u); op->size = 8; break;
        case CDISASM_SPARC_PH_FSRD: case CDISASM_SPARC_PH_FSRS1: case CDISASM_SPARC_PH_FSRS2: case CDISASM_SPARC_PH_FSRS3:
        case CDISASM_SPARC_PH_FDRD: case CDISASM_SPARC_PH_FDRS1: case CDISASM_SPARC_PH_FDRS2: case CDISASM_SPARC_PH_FDRS3:
        case CDISASM_SPARC_PH_FQRD: case CDISASM_SPARC_PH_FQRS1: case CDISASM_SPARC_PH_FQRS2: case CDISASM_SPARC_PH_FQRS3: {
            static const uint8_t shift[4] = {25, 14, 0, 9};
            uint32_t k = ph - CDISASM_SPARC_PH_FSRD, v = (word >> shift[k & 3u]) & 31u;
            op->type = CDISASM_SPARC_OP_FPR;
            op->size = (uint8_t)(4u << (k >> 2));
            op->reg = (uint8_t)(k < 4 ? v : sparc_fpr(v));
            break;
        }
        case CDISASM_SPARC_PH_CRD: op->type = CDISASM_SPARC_OP_CPR; op->reg = (uint8_t)rd; op->size = 4; break;
        case CDISASM_SPARC_PH_CPRD: op->type = CDISASM_SPARC_OP_CPR; op->reg = (uint8_t)(rd & 30u); op->size = 8; break;
        case CDISASM_SPARC_PH_SIMM13: op->type = CDISASM_SPARC_OP_IMM; op->value = sparc_sx(word, 13); break;
        case CDISASM_SPARC_PH_UIMM13: op->type = CDISASM_SPARC_OP_IMM; op->value = word & 0x1FFFu; break;
        case CDISASM_SPARC_PH_SHCNT6: op->type = CDISASM_SPARC_OP_IMM; op->value = word & 0x3Fu; break;
        case CDISASM_SPARC_PH_IMM22: case CDISASM_SPARC_PH_CONST22: op->type = CDISASM_SPARC_OP_IMM; op->value = word & 0x3FFFFFu; break;
        case CDISASM_SPARC_PH_UIMM11: op->type = CDISASM_SPARC_OP_IMM; op->value = word & 0x7FFu; break;
        case CDISASM_SPARC_PH_UIMM10: op->type = CDISASM_SPARC_OP_IMM; op->value = word & 0x3FFu; break;
        case CDISASM_SPARC_PH_SIMM5: op->type = CDISASM_SPARC_OP_IMM; op->value = sparc_sx(word, 5); break;
        case CDISASM_SPARC_PH_SIMM5_9: op->type = CDISASM_SPARC_OP_IMM; op->value = sparc_sx(word >> 9, 5); break;
        case CDISASM_SPARC_PH_UIMM3: op->type = CDISASM_SPARC_OP_IMM; op->value = word & 7u; break;
        case CDISASM_SPARC_PH_MRR: case CDISASM_SPARC_PH_JRR: case CDISASM_SPARC_PH_MR:
            op->type = CDISASM_SPARC_OP_MEM; op->reg = (uint8_t)rs1; op->index = (uint8_t)(ph == CDISASM_SPARC_PH_MR ? 0 : rs2); break;
        case CDISASM_SPARC_PH_MRI: case CDISASM_SPARC_PH_JRI:
            op->type = CDISASM_SPARC_OP_MEM; op->reg = (uint8_t)rs1; op->has_imm = 1; op->value = sparc_sx(word, 13); break;
        case CDISASM_SPARC_PH_ASI: op->type = CDISASM_SPARC_OP_ASI; op->value = (word >> 5) & 0xFFu; break;
        case CDISASM_SPARC_PH_TRR: op->type = CDISASM_SPARC_OP_TRAP; op->reg = (uint8_t)rs1; op->index = (uint8_t)rs2; break;
        case CDISASM_SPARC_PH_TRI: op->type = CDISASM_SPARC_OP_TRAP; op->reg = (uint8_t)rs1; op->has_imm = 1; op->value = word & 0x7Fu; break;
        case CDISASM_SPARC_PH_D30: disp = sparc_sx(word, 30); goto target;
        case CDISASM_SPARC_PH_D22: disp = sparc_sx(word, 22); goto target;
        case CDISASM_SPARC_PH_D19: disp = sparc_sx(word, 19); goto target;
        case CDISASM_SPARC_PH_D16: disp = sparc_sx(((word >> 20) & 3u) << 14 | (word & 0x3FFFu), 16); goto target;
        case CDISASM_SPARC_PH_D10: disp = sparc_sx(((word >> 19) & 3u) << 8 | ((word >> 5) & 0xFFu), 10); goto target;
        target:
            op->type = CDISASM_SPARC_OP_TARGET;
            op->value = disp * 4;
            op->target = address + (uint64_t)op->value;
            if (!wide) op->target &= 0xFFFFFFFFu;
            break;
        case CDISASM_SPARC_PH_FCC20: op->type = CDISASM_SPARC_OP_FCC; op->reg = (uint8_t)((word >> 20) & 3u); break;
        case CDISASM_SPARC_PH_FCC25: op->type = CDISASM_SPARC_OP_FCC; op->reg = (uint8_t)((word >> 25) & 3u); break;
        case CDISASM_SPARC_PH_PF: op->type = CDISASM_SPARC_OP_PREFETCH; op->value = rd; break;
        case CDISASM_SPARC_PH_MEMBAR: op->type = CDISASM_SPARC_OP_MEMBAR; op->value = word & 0x1FFFu; break;
        case CDISASM_SPARC_PH_ASR_RS1: op->type = CDISASM_SPARC_OP_ASR; op->reg = (uint8_t)rs1; break;
        case CDISASM_SPARC_PH_ASR_RD: op->type = CDISASM_SPARC_OP_ASR; op->reg = (uint8_t)rd; break;
        default: break;
    }
}

uint32_t CDISASM_CALL cdisasm_sparc_decode_word(uint32_t features, int wide, uint32_t word, uint64_t address, cdisasm_sparc_instruction *in)
{
    uint32_t id, count = 0;
    const cdisasm_sparc_form *form;
    const unsigned char *t;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!wide) address &= 0xFFFFFFFFu;
    id = cdisasm_sparc_find_form(word, features);
    if (id == 0xFFFFFFFFu) return 0;
    form = &sparc_forms[id];
    in->address = address;
    in->word = word;
    in->features = features;
    in->wide = (uint8_t)(wide != 0);
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->template_id = form->template_id;
    in->flags = form->flags;
    for (t = (const unsigned char *)sparc_templates[form->template_id]; *t; ++t) {
        if (*t < 0x80u || count >= CDISASM_SPARC_MAX_OPERANDS) continue;
        sparc_operand(*t - 0x80u, word, address, wide, &in->operand[count]);
        if (in->operand[count].type == CDISASM_SPARC_OP_TARGET) in->branch_target = in->operand[count].target;
        ++count;
    }
    in->operand_count = (uint8_t)count;
    return 4;
}

uint32_t CDISASM_CALL cdisasm_sparc_decode(cdisasm_sparc_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_sparc_instruction *instruction)
{
    uint32_t word, width = mode & 0xFFu;
    int wide;
    (void)flags;
    if (instruction) memset(instruction, 0, sizeof(*instruction));
    if (!instruction || !code || code_size < 4 || !cdisasm_sparc_cpu_name(cpu_id)) return 0;
    if (width != 0 && width != 32 && width != 64) return 0;
    if ((mode & CDISASM_SPARC_MODE_LITTLE_ENDIAN) || cdisasm_sparc_cpu_is_little_endian(cpu_id))
        word = (uint32_t)code[0] | (uint32_t)code[1] << 8 | (uint32_t)code[2] << 16 | (uint32_t)code[3] << 24;
    else
        word = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | (uint32_t)code[3];
    wide = width ? width == 64 : cdisasm_sparc_cpu_is_v9(cpu_id);
    return cdisasm_sparc_decode_word(cdisasm_sparc_cpu_features(cpu_id), wide, word, address, instruction);
}
