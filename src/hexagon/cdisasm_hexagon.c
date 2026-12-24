/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Hexagon packet decoder: forms (tools/data/hexagon/) looked up by bits
 * 31:21 with the most fixed bits first; duplex halves by direct 13-bit
 * tables; parse bits, constant extenders and new-value operands are
 * resolved per packet the way llvm-objdump does. */
#include "cdisasm/cdisasm_hexagon.h"

#include <string.h>

#include "generated/hexagon_forms.inc"

static const char *const hexagon_cpu_names[CDISASM_HEXAGON_CPU_COUNT] = {
    "hexagon",        "hexagonv5",      "hexagonv55",     "hexagonv60",     "hexagonv62",      "hexagonv65",     "hexagonv66",     "hexagonv67",
    "hexagonv67t",    "hexagonv68",     "hexagonv69",     "hexagonv71",     "hexagonv71t",     "hexagonv73",     "hexagonv75",     "hexagonv79",
    "hexagonv60-hvx", "hexagonv62-hvx", "hexagonv65-hvx", "hexagonv66-hvx", "hexagonv67-hvx",  "hexagonv67t-hvx", "hexagonv68-hvx", "hexagonv69-hvx",
    "hexagonv71-hvx", "hexagonv71t-hvx", "hexagonv73-hvx", "hexagonv75-hvx", "hexagonv79-hvx"};
static const char *const hexagon_llvm_features[CDISASM_HEXAGON_CPU_COUNT] = {
    "+hvxv79,+hvx-length128b,+audio,+hvx-ieee-fp,+hvx-qfloat,+zreg,+cabac", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "+hvxv60,+hvx-length128b", "+hvxv62,+hvx-length128b", "+hvxv65,+hvx-length128b", "+hvxv66,+hvx-length128b", "+hvxv67,+hvx-length128b",
    "+hvxv67,+hvx-length128b", "+hvxv68,+hvx-length128b", "+hvxv69,+hvx-length128b", "+hvxv71,+hvx-length128b", "+hvxv71,+hvx-length128b",
    "+hvxv73,+hvx-length128b", "+hvxv75,+hvx-length128b", "+hvxv79,+hvx-length128b"};
/* duplex class -> (high group, low group) */
static const uint8_t hexagon_duplex_hi[15] = {0, 0, 1, 4, 4, 4, 4, 4, 0, 1, 2, 2, 0, 1, 3};
static const uint8_t hexagon_duplex_lo[15] = {0, 1, 1, 4, 0, 1, 2, 3, 2, 2, 2, 3, 3, 3, 3};

static int hexagon_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_hexagon_cpu_name(cdisasm_hexagon_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_HEXAGON || ordinal >= CDISASM_HEXAGON_CPU_COUNT) return NULL;
    return hexagon_cpu_names[ordinal];
}

cdisasm_hexagon_cpu_id CDISASM_CALL cdisasm_hexagon_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_HEXAGON_CPU_COUNT; ++i)
        if (hexagon_lower_equal(name, hexagon_cpu_names[i])) return CDISASM_CPU_GROUP_HEXAGON | i;
    if (hexagon_lower_equal(name, "qdsp6") || hexagon_lower_equal(name, "hexagon-all")) return CDISASM_HEXAGON_CPU_ALL;
    if (hexagon_lower_equal(name, "generic")) return CDISASM_HEXAGON_CPU_V68;
    return 0;
}

const char *CDISASM_CALL cdisasm_hexagon_cpu_llvm_cpu(cdisasm_hexagon_cpu_id cpu_id)
{
    static const char *const cpus[CDISASM_HEXAGON_CPU_COUNT] = {
        "hexagonv79", "hexagonv5",  "hexagonv55", "hexagonv60",  "hexagonv62", "hexagonv65", "hexagonv66", "hexagonv67", "hexagonv67t", "hexagonv68",
        "hexagonv69", "hexagonv71", "hexagonv71t", "hexagonv73", "hexagonv75", "hexagonv79", "hexagonv60", "hexagonv62", "hexagonv65",  "hexagonv66",
        "hexagonv67", "hexagonv67t", "hexagonv68", "hexagonv69", "hexagonv71", "hexagonv71t", "hexagonv73", "hexagonv75", "hexagonv79"};
    if (!cdisasm_hexagon_cpu_name(cpu_id)) return NULL;
    return cpus[cpu_id & 0xFFFFu];
}

const char *CDISASM_CALL cdisasm_hexagon_cpu_llvm_features(cdisasm_hexagon_cpu_id cpu_id)
{
    if (!cdisasm_hexagon_cpu_name(cpu_id)) return NULL;
    return hexagon_llvm_features[cpu_id & 0xFFFFu];
}

cdisasm_status CDISASM_CALL cdisasm_hexagon_cpu_decode_flag_mask(cdisasm_hexagon_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_hexagon_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_hexagon_form_count(void)
{
    return CDISASM_HEXAGON_FORM_COUNT;
}
const cdisasm_hexagon_form *CDISASM_CALL cdisasm_hexagon_forms(void)
{
    return hexagon_forms;
}
const uint16_t *CDISASM_CALL cdisasm_hexagon_form_operand_ids(void)
{
    return hexagon_operand_ids;
}
const cdisasm_hexagon_form_operand *CDISASM_CALL cdisasm_hexagon_form_operands(void)
{
    return hexagon_operands;
}
const cdisasm_hexagon_component *CDISASM_CALL cdisasm_hexagon_components(void)
{
    return hexagon_components;
}
const cdisasm_hexagon_segment *CDISASM_CALL cdisasm_hexagon_segments(void)
{
    return hexagon_segments;
}
const int16_t *CDISASM_CALL cdisasm_hexagon_invalid_values(void)
{
    return hexagon_invalid;
}
const uint8_t *CDISASM_CALL cdisasm_hexagon_conflicts(void)
{
    return hexagon_conflicts;
}
const char *CDISASM_CALL cdisasm_hexagon_text(uint32_t offset)
{
    return offset < HEXAGON_TEXT_SIZE ? hexagon_text_pool + offset : NULL;
}

int CDISASM_CALL cdisasm_hexagon_duplex_groups(uint32_t duplex_class, uint32_t *high, uint32_t *low)
{
    if (duplex_class >= 15) return 0;
    if (high) *high = hexagon_duplex_hi[duplex_class];
    if (low) *low = hexagon_duplex_lo[duplex_class];
    return 1;
}

int64_t CDISASM_CALL cdisasm_hexagon_component_value(const cdisasm_hexagon_component *component, uint32_t word)
{
    int64_t v;
    uint32_t i;
    if (!component) return 0;
    v = component->bias;
    for (i = 0; i < component->segment_count; ++i) {
        const cdisasm_hexagon_segment *s = &hexagon_segments[component->first_segment + i];
        uint32_t part = s->width >= 32 ? word >> s->pos : (word >> s->pos) & ((UINT32_C(1) << s->width) - 1u);
        v += (int64_t)part * s->weight;
    }
    return v;
}

static int hexagon_cpu_bit(cdisasm_hexagon_cpu_id cpu_id, uint32_t *bit)
{
    if (!cdisasm_hexagon_cpu_name(cpu_id)) return 0;
    *bit = UINT32_C(1) << (cpu_id & 0xFFFFu);
    return 1;
}

/* Register names as llvm-objdump prints them (constant tables). */
static const char *const hexagon_ctl[32] = {"sa0",       "lc0",       "sa1",        "lc1",        "p3:0",       "c5",         "m0",        "m1",
                                            "usr",       "pc",        "ugp",        "gp",         "cs0",        "cs1",        "upcyclelo", "upcyclehi",
                                            "framelimit", "framekey", "pktcountlo", "pktcounthi", "c20",        "c21",        "c22",       "c23",
                                            "c24",       "c25",       "c26",        "c27",        "c28",        "c29",        "utimerlo",  "utimerhi"};
static const char *const hexagon_guest[32] = {"gelr",     "gsr",      "gosp",     "gbadva",   "g4",       "g5",        "g6",        "g7",
                                              "g8",       "g9",       "g10",      "g11",      "g12",      "g13",       "g14",       "g15",
                                              "gpmucnt4", "gpmucnt5", "gpmucnt6", "gpmucnt7", "g20",      "g21",       "g22",       "g23",
                                              "gpcyclelo", "gpcyclehi", "gpmucnt0", "gpmucnt1", "gpmucnt2", "gpmucnt3", "g30",      "g31"};

static const char *const hexagon_sys[128] = {
    "sgp0", "sgp1", "stid", "elr", "badva0", "badva1", "ssr", "ccr", "htid", "badva",
    "imask", "s11", "s12", "s13", "s14", "s15", "evb", "modectl", "syscfg", "s19",
    "s20", "vid", "s22", "s23", "s24", "s25", "s26", "cfgbase", "diag", "rev",
    "pcyclelo", "pcyclehi", "isdbst", "isdbcfg0", "isdbcfg1", "s35", "brkptpc0", "brkptcfg0", "brkptpc1", "brkptcfg1",
    "isdbmbxin", "isdbmbxout", "isdben", "isdbgpr", "s44", "s45", "s46", "s47", "pmucnt0", "pmucnt1",
    "pmucnt2", "pmucnt3", "pmuevtcfg", "pmucfg", "s54", "s55", "s56", "s57", "s58", "s59",
    "s60", "s61", "s62", "s63", "s64", "s65", "s66", "s67", "s68", "s69",
    "s70", "s71", "s72", "s73", "s74", "s75", "s76", "s77", "s78", "s79",
    "s80", "s81", "s82", "s83", "s84", "s85", "s86", "s87", "s88", "s89",
    "s90", "s91", "s92", "s93", "s94", "s95", "s96", "s97", "s98", "s99",
    "s100", "s101", "s102", "s103", "s104", "s105", "s106", "s107", "s108", "s109",
    "s110", "s111", "s112", "s113", "s114", "s115", "s116", "s117", "s118", "s119",
    "s120", "s121", "s122", "s123", "s124", "s125", "s126", "s127"};
static const char *const hexagon_gpr[32] = {
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9",
    "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19",
    "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29",
    "r30", "r31"};
static const char *const hexagon_vec[32] = {
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9",
    "v10", "v11", "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19",
    "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29",
    "v30", "v31"};
static const char *const hexagon_pred[4] = {"p0", "p1", "p2", "p3"};
static const char *const hexagon_qreg[4] = {"q0", "q1", "q2", "q3"};

const char *CDISASM_CALL cdisasm_hexagon_register_name(uint32_t kind, uint32_t reg)
{
    switch (kind) {
        case CDISASM_HEXAGON_OP_R: return reg < 32 ? hexagon_gpr[reg] : NULL;
        case CDISASM_HEXAGON_OP_P: return reg < 4 ? hexagon_pred[reg] : NULL;
        case CDISASM_HEXAGON_OP_C: return reg < 32 ? hexagon_ctl[reg] : NULL;
        case CDISASM_HEXAGON_OP_S: return reg < 128 ? hexagon_sys[reg] : NULL;
        case CDISASM_HEXAGON_OP_G: return reg < 32 ? hexagon_guest[reg] : NULL;
        case CDISASM_HEXAGON_OP_V: return reg < 32 ? hexagon_vec[reg] : NULL;
        case CDISASM_HEXAGON_OP_Q: return reg < 4 ? hexagon_qreg[reg] : NULL;
        default: return NULL;
    }
}

/* context: 1 = new-value consumers allowed, 2 = after an immext (extender-only forms allowed),
 * 4 = only the rows of words that llvm-objdump decodes on this CPU and then rejects with their packet */
static uint32_t hexagon_lookup(uint32_t bit, uint32_t word, int context)
{
    uint32_t b = word >> 21, i;
    for (i = hexagon_bucket_first[b]; i < hexagon_bucket_first[b + 1]; ++i) {
        const cdisasm_hexagon_form *f = &hexagon_forms[hexagon_bucket_forms[i]];
        if ((word & f->mask) != f->match || !(f->cpus & bit)) continue;
        if (!(f->flags & CDISASM_HEXAGON_FLAG_REJECTED) != !(context & 4)) continue;
        if (f->form_class == CDISASM_HEXAGON_FORM_NEW && !(context & 1)) continue;
        if (f->form_class == CDISASM_HEXAGON_FORM_EXT && !(context & 2)) continue;
        return hexagon_bucket_forms[i];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_hexagon_find_form(cdisasm_hexagon_cpu_id cpu_id, uint32_t word, int context)
{
    uint32_t bit;
    if (!hexagon_cpu_bit(cpu_id, &bit)) return 0xFFFFFFFFu;
    return hexagon_lookup(bit, word | 0xC000u, context & 3);
}

uint32_t CDISASM_CALL cdisasm_hexagon_find_subform(uint32_t group, uint32_t value)
{
    uint32_t s;
    if (group > CDISASM_HEXAGON_GROUP_A || value > 0x1FFFu) return 0xFFFFFFFFu;
    s = hexagon_sub_lookup[group][value];
    return s ? HEXAGON_WORD_FORM_COUNT + s - 1u : 0xFFFFFFFFu;
}

/* Fills the operands of insn from its form; 0 when an operand value is invalid. */
/* 1 ok, 0 invalid encoding, -1 two operands name one register (the word decodes; llvm-objdump's checker rejects the packet) */
static int hexagon_operands_of(cdisasm_hexagon_insn *insn, const cdisasm_hexagon_form *f, uint32_t bits, uint64_t address)
{
    uint32_t i, k;
    int rejected = 0;
    insn->operand_count = f->operand_count;
    for (i = 0; i < f->operand_count; ++i) {
        const cdisasm_hexagon_form_operand *spec = &hexagon_operands[hexagon_operand_ids[f->first_operand + i]];
        cdisasm_hexagon_operand *op = &insn->operand[i];
        int64_t v0 = cdisasm_hexagon_component_value(&hexagon_components[spec->first_component], bits);
        int64_t v1 = spec->component_count > 1 ? cdisasm_hexagon_component_value(&hexagon_components[spec->first_component + 1], bits) : 0;
        memset(op, 0, sizeof(*op));
        op->kind = spec->kind;
        for (k = 0; k < spec->invalid_count; ++k)
            if (hexagon_invalid[spec->first_invalid + k] == v0) {
                if (k < (uint32_t)(spec->invalid_count - spec->checker_count)) return 0;
                rejected = 1;
            }
        switch (spec->kind) {
            case CDISASM_HEXAGON_OP_IMM:
            case CDISASM_HEXAGON_OP_IMMD:
            case CDISASM_HEXAGON_OP_NEW:
            case CDISASM_HEXAGON_OP_NEW_V: op->value = v0; break;
            case CDISASM_HEXAGON_OP_ADDR:
                op->value = v0;
                op->target = (address + (uint64_t)v0) & 0xFFFFFFFFu;
                break;
            case CDISASM_HEXAGON_OP_PNEW:
                if (v0 < 0 || v0 > 3) return 0;
                op->kind = CDISASM_HEXAGON_OP_P;
                op->reg = (uint8_t)v0;
                op->flags |= CDISASM_HEXAGON_OPERAND_PNEW;
                break;
            default:
                if (v0 < 0 || v0 > 255 || v1 < 0 || v1 > 255) return 0;
                op->reg = (uint8_t)v0;
                op->reg2 = (uint8_t)v1;
                break;
        }
    }
    for (k = 0; k < f->conflict_count; ++k) {
        const cdisasm_hexagon_operand *a = &insn->operand[hexagon_conflicts[2 * (f->first_conflict + k)]];
        const cdisasm_hexagon_operand *b = &insn->operand[hexagon_conflicts[2 * (f->first_conflict + k) + 1]];
        int pa = a->kind == CDISASM_HEXAGON_OP_RR || a->kind == CDISASM_HEXAGON_OP_VV || a->kind == CDISASM_HEXAGON_OP_CC ||
                 a->kind == CDISASM_HEXAGON_OP_SS || a->kind == CDISASM_HEXAGON_OP_GG;
        int pb = b->kind == CDISASM_HEXAGON_OP_RR || b->kind == CDISASM_HEXAGON_OP_VV || b->kind == CDISASM_HEXAGON_OP_CC ||
                 b->kind == CDISASM_HEXAGON_OP_SS || b->kind == CDISASM_HEXAGON_OP_GG;
        if (a->reg == b->reg || (pb && a->reg == b->reg2) || (pa && a->reg2 == b->reg) || (pa && pb && a->reg2 == b->reg2)) return -1;
    }
    return rejected ? -1 : 1;
}

static uint32_t hexagon_flags(const cdisasm_hexagon_form *f)
{
    return f->flags;
}

/* Applies the extender payload to the form's extendable operand; 0 when the form takes none. */
static int hexagon_extend(cdisasm_hexagon_insn *insn, const cdisasm_hexagon_form *f, uint64_t payload, uint64_t address)
{
    if (f->ext == CDISASM_HEXAGON_EXT_NONE) return 0;
    insn->flags |= CDISASM_HEXAGON_FLAG_EXTENDED;
    if (f->ext == CDISASM_HEXAGON_EXT_SILENT) return 1;
    if (f->ext == CDISASM_HEXAGON_EXT_PAYLOAD) {
        insn->value = payload;
        return 1;
    }
    if (f->ext < insn->operand_count) {
        cdisasm_hexagon_operand *op = &insn->operand[f->ext];
        const cdisasm_hexagon_form_operand *spec = &hexagon_operands[hexagon_operand_ids[f->first_operand + f->ext]];
        const cdisasm_hexagon_component *c = &hexagon_components[spec->first_component];
        int64_t scale = 0;
        uint32_t i;
        uint64_t v;
        for (i = 0; i < c->segment_count; ++i) {
            int64_t w = hexagon_segments[c->first_segment + i].weight;
            if (w < 0) w = -w;
            if (w && (!scale || w < scale)) scale = w;
        }
        if (!scale) scale = 1;
        v = (payload | ((uint64_t)(op->value / scale) & 0x3Fu)) & 0xFFFFFFFFu;
        op->flags |= CDISASM_HEXAGON_OPERAND_EXTENDED;
        op->value = (int64_t)(int32_t)(uint32_t)v;
        if (op->kind == CDISASM_HEXAGON_OP_ADDR) op->target = (address + v) & 0xFFFFFFFFu;
    }
    return 1;
}

/* Resolves new-value operands against the earlier instructions of the packet:
 * field = 2*d (+1 to name the other register of an HVX pair producer), d = 1..3
 * instructions back, constant extenders not counted. */
static int hexagon_resolve_new(cdisasm_hexagon_packet *p, uint32_t index)
{
    cdisasm_hexagon_insn *insn = &p->insn[index];
    uint32_t i;
    for (i = 0; i < insn->operand_count; ++i) {
        cdisasm_hexagon_operand *op = &insn->operand[i];
        uint32_t distance, seen = 0, field;
        int32_t j;
        const cdisasm_hexagon_form *pf;
        const cdisasm_hexagon_operand *src;
        int need_vector;
        if (op->kind != CDISASM_HEXAGON_OP_NEW && op->kind != CDISASM_HEXAGON_OP_NEW_V) continue;
        need_vector = op->kind == CDISASM_HEXAGON_OP_NEW_V;
        field = (uint32_t)op->value & 7u;
        distance = field >> 1;
        if (!distance) return 0;
        {
            /* llvm-objdump's look-back (probed): a vector consumer does not count scalar instructions or
             * extenders; a scalar consumer does not count an extender unless it extends a vector instruction */
            uint32_t lookback = distance, offset = 0;
            int prev_vector = 0;
            (void)seen;
            for (j = (int32_t)index - 1; j >= 0; --j) {
                int immext = p->insn[j].kind == CDISASM_HEXAGON_INSN_IMMEXT;
                int cur_vector = !immext && p->insn[j].kind == CDISASM_HEXAGON_INSN_WORD && (hexagon_forms[p->insn[j].form_id].cpus & 0xFFFEu) == 0;
                ++offset;
                if (need_vector && !cur_vector) ++lookback;
                if (immext && need_vector == prev_vector) ++lookback;
                prev_vector = cur_vector;
                if (offset == lookback) break;
            }
        }
        if (j < 0 || p->insn[j].kind != CDISASM_HEXAGON_INSN_WORD) return 0;
        pf = &hexagon_forms[p->insn[j].form_id];
        op->flags |= CDISASM_HEXAGON_OPERAND_NEW;
        op->target = (uint64_t)j;
        if (pf->new_producer == 0xFE) {
            if (field & 1u) return 0;
            op->kind = CDISASM_HEXAGON_OP_VTMP;
            continue;
        }
        if (pf->new_producer >= p->insn[j].operand_count) return 0;
        src = &p->insn[j].operand[pf->new_producer];
        if (need_vector && src->kind != CDISASM_HEXAGON_OP_V && src->kind != CDISASM_HEXAGON_OP_VV) return 0;
        op->kind = src->kind;
        op->reg = src->reg;
        op->reg2 = src->reg2;
        if (src->kind == CDISASM_HEXAGON_OP_VV && (src->reg == src->reg2 + 1 || src->reg + 1 == src->reg2)) {
            /* a pair: an even field names the second printed register, an odd one the first */
            op->kind = CDISASM_HEXAGON_OP_V;
            op->reg = (field & 1u) ? src->reg : src->reg2;
            op->reg2 = 0;
        } else if (field & 1u) {
            return 0;
        }
    }
    return 1;
}

/* Packet rules llvm-objdump's checker applies after decoding (the subset
 * cdisasm models): a pN.new predicate needs an instruction of the packet
 * that writes pN. */
static int hexagon_packet_rules(const cdisasm_hexagon_packet *p)
{
    uint32_t written = 0, need = 0, i, k;
    for (i = 0; i < p->insn_count; ++i) {
        const cdisasm_hexagon_insn *insn = &p->insn[i];
        const cdisasm_hexagon_form *f;
        if (insn->kind == CDISASM_HEXAGON_INSN_IMMEXT) continue;
        f = &hexagon_forms[insn->form_id];
        need |= f->pnew_fixed;
        if (f->pwrite == 0xFF) continue;
        if (f->pwrite & 0x80u) written |= f->pwrite & 0xFu;
        else if (f->pwrite < insn->operand_count) written |= 1u << (insn->operand[f->pwrite].reg & 3u);
    }
    for (i = 0; i < p->insn_count; ++i)
        for (k = 0; k < p->insn[i].operand_count; ++k)
            if ((p->insn[i].operand[k].flags & CDISASM_HEXAGON_OPERAND_PNEW) && !(written & (1u << p->insn[i].operand[k].reg))) return 0;
    if (need & ~written) return 0;
    {
        /* branches: at most two, and two only when both are direct and the first is conditional */
        uint32_t nb = 0, bad = 0;
        for (i = 0; i < p->insn_count; ++i) {
            uint32_t fl = p->insn[i].flags;
            if (p->insn[i].kind == CDISASM_HEXAGON_INSN_IMMEXT || !(fl & (CDISASM_HEXAGON_FLAG_BRANCH | CDISASM_HEXAGON_FLAG_CALL | CDISASM_HEXAGON_FLAG_RETURN))) continue;
            if (fl & (CDISASM_HEXAGON_FLAG_INDIRECT | CDISASM_HEXAGON_FLAG_RETURN)) bad = 1;
            if (nb == 0 && !(fl & CDISASM_HEXAGON_FLAG_CONDITIONAL)) bad = 1;
            ++nb;
        }
        if (nb > 2 || (nb == 2 && bad)) return 0;
        /* a packet that ends a hardware loop has no other branch */
        if (nb && (((p->words[0] >> 14) & 3u) == 2 || ((p->words[1] >> 14) & 3u) == 2)) return 0;
    }
    return 1;
}

/* Whether llvm-objdump decodes the word at all (it may still reject the packet). */
static int hexagon_alone_valid(uint32_t bit, uint32_t w, uint64_t address, uint32_t prior, int pending)
{
    cdisasm_hexagon_insn insn;
    uint32_t id;
    if (((w >> 14) & 3u) == 0) {
        uint32_t cls = ((w >> 29) << 1) | ((w >> 13) & 1u), half;
        if (cls >= 15) return 0;
        for (half = 0; half < 2; ++half) {
            uint32_t value = half ? w & 0x1FFFu : (w >> 16) & 0x1FFFu;
            id = cdisasm_hexagon_find_subform(half ? hexagon_duplex_lo[cls] : hexagon_duplex_hi[cls], value);
            memset(&insn, 0, sizeof(insn));
            if (id == 0xFFFFFFFFu || hexagon_operands_of(&insn, &hexagon_forms[id], value, address) == 0) return 0;
            if (!half && pending && hexagon_forms[id].ext == CDISASM_HEXAGON_EXT_NONE) return 0;
        }
        return 1;
    }
    if ((w >> 28) == 0) return !pending;
    id = hexagon_lookup(bit, w | 0xC000u, pending ? 3 : 1);
    if (id == 0xFFFFFFFFu) {
        id = hexagon_lookup(bit, w | 0xC000u, (pending ? 3 : 1) | 4);
        return id != 0xFFFFFFFFu && !(pending && hexagon_forms[id].ext == CDISASM_HEXAGON_EXT_NONE);
    }
    if (pending && hexagon_forms[id].ext == CDISASM_HEXAGON_EXT_NONE) return 0;
    memset(&insn, 0, sizeof(insn));
    if (hexagon_operands_of(&insn, &hexagon_forms[id], w, address) == 0) return 0;
    {
        /* a new-value operand is decoded against the earlier words: it must name one of them */
        uint32_t k;
        for (k = 0; k < insn.operand_count; ++k)
            if (insn.operand[k].kind == CDISASM_HEXAGON_OP_NEW || insn.operand[k].kind == CDISASM_HEXAGON_OP_NEW_V) {
                uint32_t v = (uint32_t)insn.operand[k].value & 7u;
                if ((v & 1u) || !v || v / 2u > prior) return 0;
            }
    }
    return 1;
}

uint32_t CDISASM_CALL cdisasm_hexagon_decode(cdisasm_hexagon_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                            const cdisasm_decode_flags *flags, cdisasm_hexagon_packet *packet)
{
    uint32_t bit, n = 0, done = 0;
    int pending = 0, skip = 0;
    uint32_t prior = 0; /* instruction words (not extenders) before the current one */
    uint64_t payload = 0;
    (void)flags;
    (void)mode;
    if (!packet) return 0;
    memset(packet, 0, sizeof(*packet));
    packet->address = address;
    if (!hexagon_cpu_bit(cpu_id, &bit) || !code) return 0;
    while (!done) {
        uint32_t w, parse;
        if (code_size < 4u * (n + 1)) {
            /* truncated: llvm-objdump prints one <unknown> for the rest */
            packet->fail_length = (uint32_t)(code_size > 0xFFFFFFF0u ? 0xFFFFFFF0u : code_size);
            return 0;
        }
        w = (uint32_t)code[4 * n] | (uint32_t)code[4 * n + 1] << 8 | (uint32_t)code[4 * n + 2] << 16 | (uint32_t)code[4 * n + 3] << 24;
        packet->fail_length = 4 * (n + 1);
        parse = (w >> 14) & 3u;
        if (n < CDISASM_HEXAGON_MAX_WORDS) packet->words[n] = w;
        if (parse == 2 && n >= 2) return 0;
        if (skip || n >= CDISASM_HEXAGON_MAX_WORDS) {
            /* llvm-objdump reads an over-long or rejected packet to its end and skips all of it */
            if (!hexagon_alone_valid(bit, w, address, prior, pending)) return 0;
            pending = (w >> 28) == 0 && parse != 0;
            if ((w >> 28) != 0 || ((w >> 14) & 3u) == 0) ++prior;
            if (parse == 3 || parse == 0) return 0;
            ++n;
            continue;
        }
        if (packet->insn_count + 2u > CDISASM_HEXAGON_MAX_INSNS) return 0;
        if (parse == 0) {
            /* duplex */
            uint32_t cls = ((w >> 29) << 1) | ((w >> 13) & 1u), half;
            if (cls >= 15) return 0;
            for (half = 0; half < 2; ++half) {
                uint32_t value = half ? w & 0x1FFFu : (w >> 16) & 0x1FFFu;
                uint32_t group = half ? hexagon_duplex_lo[cls] : hexagon_duplex_hi[cls];
                uint32_t id = cdisasm_hexagon_find_subform(group, value);
                cdisasm_hexagon_insn *insn = &packet->insn[packet->insn_count];
                const cdisasm_hexagon_form *f;
                if (id == 0xFFFFFFFFu) return 0;
                f = &hexagon_forms[id];
                if (!(f->cpus & bit)) return 0;
                insn->word = w;
                insn->form_id = (uint16_t)id;
                insn->kind = (uint8_t)(half ? CDISASM_HEXAGON_INSN_DUPLEX_LO : CDISASM_HEXAGON_INSN_DUPLEX_HI);
                insn->word_index = (uint8_t)n;
                insn->flags = hexagon_flags(f);
                if (hexagon_operands_of(insn, f, value, address) <= 0) return 0;
                if (!half && pending) {
                    if (!hexagon_extend(insn, f, payload, address)) return 0;
                    pending = 0;
                }
                packet->insn_count++;
            }
            done = 1;
        } else if ((w >> 28) == 0) {
            cdisasm_hexagon_insn *insn = &packet->insn[packet->insn_count];
            if (pending) return 0;
            insn->word = w;
            insn->form_id = 0xFFFF;
            insn->kind = CDISASM_HEXAGON_INSN_IMMEXT;
            insn->word_index = (uint8_t)n;
            payload = ((uint64_t)((w >> 16) & 0xFFFu) << 14 | (w & 0x3FFFu)) << 6;
            insn->value = payload;
            pending = 1;
            packet->insn_count++;
        } else {
            cdisasm_hexagon_insn *insn = &packet->insn[packet->insn_count];
            uint32_t id = hexagon_lookup(bit, w | 0xC000u, pending ? 3 : 1);
            const cdisasm_hexagon_form *f;
            if (id == 0xFFFFFFFFu && hexagon_lookup(bit, w | 0xC000u, (pending ? 3 : 1) | 4) != 0xFFFFFFFFu) {
                /* decoded by llvm-objdump, but not available on this CPU: the packet is rejected */
                if (parse == 3) return 0;
                if (pending && hexagon_forms[hexagon_lookup(bit, w | 0xC000u, 7)].ext == CDISASM_HEXAGON_EXT_NONE) return 0;
                pending = 0;
                skip = 1;
                ++prior;
                ++n;
                continue;
            }
            if (id == 0xFFFFFFFFu) return 0; /* also an extender-only form without its immext */
            f = &hexagon_forms[id];
            insn->word = w;
            insn->form_id = (uint16_t)id;
            insn->kind = CDISASM_HEXAGON_INSN_WORD;
            insn->word_index = (uint8_t)n;
            insn->flags = hexagon_flags(f);
            {
                int r = hexagon_operands_of(insn, f, w, address);
                if (r < 0) {
                    if (parse == 3) return 0;
                    if (pending && f->ext == CDISASM_HEXAGON_EXT_NONE) return 0; /* immext before a non-extendable word */
                    pending = 0;
                    skip = 1;
                    ++prior;
                    ++n;
                    continue;
                }
                if (!r) return 0;
            }
            if (pending) {
                if (!hexagon_extend(insn, f, payload, address)) return 0;
                pending = 0;
            }
            if (f->form_class == CDISASM_HEXAGON_FORM_NEW && !hexagon_resolve_new(packet, packet->insn_count)) return 0;
            packet->insn_count++;
        }
        if (parse == 3) done = 1;
        if ((w >> 28) != 0 || parse == 0) ++prior;
        ++n;
    }
    if (n > CDISASM_HEXAGON_MAX_WORDS) return 0;
    packet->fail_length = 4 * n;
    if (!hexagon_packet_rules(packet)) return 0;
    packet->fail_length = 0;
    packet->word_count = (uint8_t)n;
    if (((packet->words[0] >> 14) & 3u) == 2) packet->packet_flags |= CDISASM_HEXAGON_PACKET_ENDLOOP0;
    if (n > 1 && ((packet->words[1] >> 14) & 3u) == 2) packet->packet_flags |= CDISASM_HEXAGON_PACKET_ENDLOOP1;
    packet->length = 4 * n;
    return packet->length;
}
