/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C6000 decoder: a table of forms (tools/data/tic6x/), looked up per
 * distinct mask, the mask with the most fixed bits first. 32-bit and compact
 * forms have separate lookups; a compact opcode is looked up together with
 * the expansion bits of its fetch packet header. Operands are described by
 * generic bit extractors, so that xxasm can invert them. */
#include "cdisasm/cdisasm_tic6x.h"

#include <string.h>

typedef struct tic6x_seg {
    uint8_t src, width, dst, sign;
} tic6x_seg;

typedef struct tic6x_table {
    uint8_t count;
    uint8_t bits[5];
    uint16_t first;
} tic6x_table;

typedef struct tic6x_slot {
    uint16_t first;
    uint8_t count;
    uint16_t table; /* 0xFFFF: none */
    int32_t add;
} tic6x_slot;

typedef struct tic6x_ctrl {
    const char *name;
    uint8_t crlo;
    uint32_t read_crhi, write_crhi;
    uint8_t cpus;
} tic6x_ctrl;

#include "generated/tic6x_forms.inc"

#define TIC6X_SLOT_COUNT ((uint32_t)(sizeof(tic6x_slots) / sizeof(tic6x_slots[0])))

static const char *const tic6x_cpu_names[CDISASM_TIC6X_CPU_COUNT] = {"c62x", "c64x", "c64x+", "c67x", "c67x+", "c674x"};

static int tic6x_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_tic6x_cpu_name(cdisasm_tic6x_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_TIC6X || (cpu_id & 0xFFFFu) >= CDISASM_TIC6X_CPU_COUNT) return NULL;
    return tic6x_cpu_names[cpu_id & 0xFFFFu];
}

cdisasm_tic6x_cpu_id CDISASM_CALL cdisasm_tic6x_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_TIC6X_CPU_COUNT; ++i)
        if (tic6x_lower_equal(name, tic6x_cpu_names[i])) return CDISASM_CPU_GROUP_TIC6X | i;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_tic6x_cpu_bit(cdisasm_tic6x_cpu_id cpu_id)
{
    return cdisasm_tic6x_cpu_name(cpu_id) ? CDISASM_TIC6X_CPUBIT(cpu_id) : 0u;
}

static int tic6x_mode_valid(uint32_t mode)
{
    if (mode & ~(uint32_t)(CDISASM_TIC6X_MODE_BIG | CDISASM_TIC6X_MODE_STRICT | CDISASM_TIC6X_MODE_PARALLEL | CDISASM_TIC6X_MODE_II_MASK |
                           CDISASM_TIC6X_MODE_SPAN_MASK))
        return 0;
    if (((mode & CDISASM_TIC6X_MODE_II_MASK) >> CDISASM_TIC6X_MODE_II_SHIFT) > 14u) return 0;
    return ((mode & CDISASM_TIC6X_MODE_SPAN_MASK) >> CDISASM_TIC6X_MODE_SPAN_SHIFT) <= CDISASM_TIC6X_SPLOOP_LOOKBACK;
}

cdisasm_status CDISASM_CALL cdisasm_tic6x_cpu_decode_flag_mask(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (!tic6x_mode_valid(mode)) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_tic6x_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_tic6x_form_count(void)
{
    return CDISASM_TIC6X_FORM_COUNT;
}

const cdisasm_tic6x_form *CDISASM_CALL cdisasm_tic6x_forms(void)
{
    return tic6x_forms;
}

const cdisasm_tic6x_operand_desc *CDISASM_CALL cdisasm_tic6x_operand_descs(void)
{
    return tic6x_operands;
}

const char *CDISASM_CALL cdisasm_tic6x_name(uint32_t name_id)
{
    return name_id < CDISASM_TIC6X_NAME_COUNT ? tic6x_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_tic6x_name_count(void)
{
    return CDISASM_TIC6X_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_tic6x_control_register_count(void)
{
    return CDISASM_TIC6X_CTRL_COUNT;
}

const char *CDISASM_CALL cdisasm_tic6x_control_register_name(uint32_t index)
{
    return index < CDISASM_TIC6X_CTRL_COUNT ? tic6x_ctrls[index].name : NULL;
}

uint32_t CDISASM_CALL cdisasm_tic6x_control_register_cpus(uint32_t index)
{
    return index < CDISASM_TIC6X_CTRL_COUNT ? tic6x_ctrls[index].cpus : 0u;
}

uint32_t CDISASM_CALL cdisasm_tic6x_control_register_info(uint32_t index, uint32_t *read_crhi, uint32_t *write_crhi)
{
    if (index >= CDISASM_TIC6X_CTRL_COUNT) return 0xFFFFFFFFu;
    if (read_crhi) *read_crhi = tic6x_ctrls[index].read_crhi;
    if (write_crhi) *write_crhi = tic6x_ctrls[index].write_crhi;
    return tic6x_ctrls[index].crlo;
}

uint32_t CDISASM_CALL cdisasm_tic6x_fcyc_bits(uint32_t ii)
{
    if (ii <= 1u) return 0;
    if (ii <= 2u) return 1;
    if (ii <= 4u) return 2;
    if (ii <= 8u) return 3;
    return 4;
}

int64_t CDISASM_CALL cdisasm_tic6x_slot_value(uint32_t slot, uint32_t input)
{
    const tic6x_slot *s;
    uint32_t value = 0, i;
    int is_signed = 0;
    if (slot >= TIC6X_SLOT_COUNT) return 0;
    s = &tic6x_slots[slot];
    if (s->table != 0xFFFFu) {
        const tic6x_table *t = &tic6x_tables[s->table];
        uint32_t index = 0;
        for (i = 0; i < t->count; ++i) index |= ((input >> t->bits[i]) & 1u) << i;
        return (int64_t)tic6x_table_values[t->first + index] + s->add;
    }
    for (i = 0; i < s->count; ++i) {
        const tic6x_seg *g = &tic6x_segs[s->first + i];
        if (g->sign) {
            is_signed = 1;
            if ((input >> g->src) & 1u) value |= UINT32_C(0xFFFFFFFF) << g->dst;
        } else {
            uint32_t field = g->width >= 32u ? input >> g->src : (input >> g->src) & ((UINT32_C(1) << g->width) - 1u);
            value |= field << g->dst;
        }
    }
    return (is_signed ? (int64_t)(int32_t)value : (int64_t)value) + s->add;
}

uint32_t CDISASM_CALL cdisasm_tic6x_slot_bits(uint32_t slot)
{
    const tic6x_slot *s;
    uint32_t bits = 0, i;
    if (slot >= TIC6X_SLOT_COUNT) return 0;
    s = &tic6x_slots[slot];
    if (s->table != 0xFFFFu) {
        const tic6x_table *t = &tic6x_tables[s->table];
        for (i = 0; i < t->count; ++i) bits |= UINT32_C(1) << t->bits[i];
        return bits;
    }
    for (i = 0; i < s->count; ++i) {
        const tic6x_seg *g = &tic6x_segs[s->first + i];
        bits |= (g->width >= 32u ? UINT32_C(0xFFFFFFFF) : ((UINT32_C(1) << g->width) - 1u)) << g->src;
    }
    return bits;
}

int CDISASM_CALL cdisasm_tic6x_slot_encode(uint32_t slot, int64_t value, uint32_t *input)
{
    const tic6x_slot *s;
    uint32_t bits, in, i;
    if (slot >= TIC6X_SLOT_COUNT || !input) return 0;
    s = &tic6x_slots[slot];
    bits = cdisasm_tic6x_slot_bits(slot);
    in = *input & ~bits;
    if (s->table != 0xFFFFu) {
        const tic6x_table *t = &tic6x_tables[s->table];
        uint32_t index, found = 0xFFFFFFFFu;
        for (index = 0; index < (1u << t->count); ++index)
            if ((int64_t)tic6x_table_values[t->first + index] + s->add == value) {
                found = index;
                break;
            }
        if (found == 0xFFFFFFFFu) return 0;
        for (i = 0; i < t->count; ++i) in |= ((found >> i) & 1u) << t->bits[i];
    } else {
        uint32_t v = (uint32_t)(value - s->add);
        for (i = 0; i < s->count; ++i) {
            const tic6x_seg *g = &tic6x_segs[s->first + i];
            uint32_t mask = g->width >= 32u ? UINT32_C(0xFFFFFFFF) : ((UINT32_C(1) << g->width) - 1u);
            in |= ((v >> g->dst) & mask) << g->src;
        }
    }
    if (cdisasm_tic6x_slot_value(slot, in) != value) return 0;
    *input = in;
    return 1;
}

uint32_t CDISASM_CALL cdisasm_tic6x_side_value(const cdisasm_tic6x_side_desc *side, uint32_t input)
{
    if (!side) return 0;
    switch (side->kind) {
        case 1: return 1;
        case 2: return (input >> side->b1) & 1u;
        case 3: return ((input >> side->b1) & 1u) ^ 1u;
        case 4: return ((input >> side->b1) ^ (input >> side->b2)) & 1u;
        default: return 0;
    }
}

static uint32_t tic6x_lookup(uint32_t word, int conditional_ok, const uint32_t *masks, uint32_t mask_count, const uint16_t *first, const uint32_t *match,
                             const uint16_t *form)
{
    uint32_t m;
    for (m = 0; m < mask_count; ++m) {
        uint32_t key = word & masks[m];
        uint32_t lo = first[m], hi = first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < first[m + 1] && match[lo] == key) {
            /* a form with the creg/z field does not exist for 0001 and 111x */
            if (tic6x_forms[form[lo]].condition == 1u && !conditional_ok) continue;
            return form[lo];
        }
    }
    return 0xFFFFFFFFu;
}

static uint32_t tic6x_compact_input(uint32_t bits, uint32_t header)
{
    return (bits & 0xFFFFu) | ((header >> 14) & 0x3Fu) << 16;
}

uint32_t CDISASM_CALL cdisasm_tic6x_find_form(uint32_t bits, int compact, uint32_t header)
{
    uint32_t nibble = bits >> 28;
    if (compact)
        return bits > 0xFFFFu ? 0xFFFFFFFFu
                              : tic6x_lookup(tic6x_compact_input(bits, header), 1, tic6x_c_masks, TIC6X_C_MASK_COUNT, tic6x_c_first, tic6x_c_match,
                                             tic6x_c_form);
    return tic6x_lookup(bits, nibble != 1u && nibble < 14u, tic6x_w_masks, TIC6X_W_MASK_COUNT, tic6x_w_first, tic6x_w_match, tic6x_w_form);
}

static void tic6x_reg(cdisasm_tic6x_operand *op, uint8_t type, const cdisasm_tic6x_operand_desc *d, uint32_t in)
{
    uint32_t n = (uint32_t)cdisasm_tic6x_slot_value(d->slot, in);
    op->type = type;
    op->reg = (uint8_t)(type == CDISASM_TIC6X_OP_PAIR ? n & ~1u : n);
    op->side = (uint8_t)cdisasm_tic6x_side_value(&d->side, in);
}

static int tic6x_mem32(cdisasm_tic6x_operand *op, uint32_t w, uint32_t scale, int nonaligned)
{
    uint32_t mode = (w >> 9) & 15u, offset = (w >> 13) & 31u, y = (w >> 7) & 1u;
    if ((mode & 10u) == 2u) return 0; /* modes 2, 3, 6, 7 do not exist */
    op->type = CDISASM_TIC6X_OP_MEM;
    op->mem_mode = (uint8_t)mode;
    op->reg = (uint8_t)((w >> 18) & 31u);
    op->side = (uint8_t)y;
    if (mode & 4u) {
        op->flags = CDISASM_TIC6X_OPF_INDEX;
        op->index = (uint8_t)offset;
        op->index_side = (uint8_t)y;
        if (!nonaligned || ((w >> 23) & 1u)) op->flags |= CDISASM_TIC6X_OPF_BRACKETS;
    } else if (nonaligned) {
        op->value = offset;
        if ((w >> 23) & 1u) op->flags = CDISASM_TIC6X_OPF_BRACKETS;
    } else {
        op->value = (int64_t)(offset << scale);
    }
    return 1;
}

static int tic6x_control(cdisasm_tic6x_operand *op, uint32_t crlo, uint32_t crhi, int write)
{
    uint32_t i;
    for (i = 0; i < CDISASM_TIC6X_CTRL_COUNT; ++i)
        if (tic6x_ctrls[i].crlo == crlo && (((write ? tic6x_ctrls[i].write_crhi : tic6x_ctrls[i].read_crhi) >> crhi) & 1u)) {
            op->type = CDISASM_TIC6X_OP_CTRL;
            op->value = i;
            return 1;
        }
    return 0;
}

static uint32_t tic6x_reverse(uint32_t value, uint32_t bits)
{
    uint32_t result = 0, i;
    for (i = 0; i < bits; ++i)
        if ((value >> i) & 1u) result |= 1u << (bits - 1u - i);
    return result;
}

static int tic6x_operand(const cdisasm_tic6x_operand_desc *d, uint32_t in, uint32_t mode, uint32_t field, int has_header, uint64_t address,
                         cdisasm_tic6x_operand *op)
{
    uint32_t ii = (mode & CDISASM_TIC6X_MODE_II_MASK) >> CDISASM_TIC6X_MODE_II_SHIFT, n;
    memset(op, 0, sizeof(*op));
    switch (d->kind) {
        case CDISASM_TIC6X_OPK_REG: tic6x_reg(op, CDISASM_TIC6X_OP_REG, d, in); return 1;
        case CDISASM_TIC6X_OPK_PAIR: tic6x_reg(op, CDISASM_TIC6X_OP_PAIR, d, in); return 1;
        case CDISASM_TIC6X_OPK_IMM: op->type = CDISASM_TIC6X_OP_IMM, op->value = cdisasm_tic6x_slot_value(d->slot, in); return 1;
        case CDISASM_TIC6X_OPK_TARGET:
            op->type = CDISASM_TIC6X_OP_TARGET;
            op->value = (int64_t)(uint32_t)((uint32_t)(address & ~UINT64_C(31)) + (uint32_t)cdisasm_tic6x_slot_value(d->slot, in));
            return 1;
        case CDISASM_TIC6X_OPK_TARGETH: {
            /* in a fetch packet with a header the displacement counts 16-bit units */
            int64_t displacement = cdisasm_tic6x_slot_value(d->slot, in);
            op->type = CDISASM_TIC6X_OP_TARGET;
            op->value = (int64_t)(uint32_t)((uint32_t)(address & ~UINT64_C(31)) + (uint32_t)(has_header ? displacement / 2 : displacement));
            return 1;
        }
        case CDISASM_TIC6X_OPK_UNITS: op->type = CDISASM_TIC6X_OP_UNITS, op->value = cdisasm_tic6x_slot_value(d->slot, in); return 1;
        case CDISASM_TIC6X_OPK_NAME: op->type = CDISASM_TIC6X_OP_CTRL, op->value = d->attr; return 1;
        case CDISASM_TIC6X_OPK_MEMC:
        case CDISASM_TIC6X_OPK_MEMR:
            op->type = CDISASM_TIC6X_OP_MEM;
            op->mem_mode = d->attr & 15u;
            op->reg = (uint8_t)cdisasm_tic6x_slot_value(d->slot, in);
            op->side = (uint8_t)cdisasm_tic6x_side_value(&d->side, in);
            if (d->kind == CDISASM_TIC6X_OPK_MEMR) {
                op->flags = CDISASM_TIC6X_OPF_INDEX | ((d->attr >> 4) == 2u ? 0u : CDISASM_TIC6X_OPF_BRACKETS);
                op->index = (uint8_t)cdisasm_tic6x_slot_value(d->slot2, in);
                op->index_side = (uint8_t)cdisasm_tic6x_side_value(&d->side2, in);
            } else {
                op->flags = (d->attr >> 4) == 1u ? CDISASM_TIC6X_OPF_BRACKETS : 0u;
                op->value = cdisasm_tic6x_slot_value(d->slot2, in);
            }
            return 1;
        case CDISASM_TIC6X_OPK_MEM32: return tic6x_mem32(op, in, d->attr, 0);
        case CDISASM_TIC6X_OPK_MEMN: return tic6x_mem32(op, in, d->attr, 1);
        case CDISASM_TIC6X_OPK_MEM15:
            op->type = CDISASM_TIC6X_OP_MEM;
            op->mem_mode = CDISASM_TIC6X_MEM_POS;
            op->reg = (uint8_t)(14u + ((in >> 7) & 1u));
            op->side = 1;
            op->value = (int64_t)(((in >> 8) & 0x7FFFu) << d->attr);
            return 1;
        case CDISASM_TIC6X_OPK_ATOM:
            op->type = CDISASM_TIC6X_OP_MEM;
            op->mem_mode = CDISASM_TIC6X_MEM_PLAIN;
            op->reg = (uint8_t)cdisasm_tic6x_slot_value(d->slot, in);
            op->side = 1;
            return 1;
        case CDISASM_TIC6X_OPK_CTRLR: return tic6x_control(op, (in >> 18) & 31u, (in >> 13) & 31u, 0);
        case CDISASM_TIC6X_OPK_CTRLW: return tic6x_control(op, (in >> 23) & 31u, (in >> 13) & 31u, 1);
        case CDISASM_TIC6X_OPK_FSTG:
        case CDISASM_TIC6X_OPK_FCYC:
            /* the split of the 6-bit field depends on the SPLOOP before it */
            if (!ii || ii > 14u) return 0;
            n = cdisasm_tic6x_fcyc_bits(ii);
            op->type = CDISASM_TIC6X_OP_IMM;
            op->value = d->kind == CDISASM_TIC6X_OPK_FCYC ? (int64_t)(field & ((1u << n) - 1u)) : (int64_t)tic6x_reverse(field >> n, 6u - n);
            return 1;
        default: return 0;
    }
}

static int tic6x_headers_allowed(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode)
{
    return !(mode & CDISASM_TIC6X_MODE_STRICT) || cpu_id == CDISASM_TIC6X_CPU_C64XP || cpu_id == CDISASM_TIC6X_CPU_C674X;
}

uint32_t CDISASM_CALL cdisasm_tic6x_decode_slot(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, uint32_t bits, int compact, uint32_t header, uint64_t address,
                                               cdisasm_tic6x_slot *slot)
{
    /* SPKERNEL's fstg/fcyc field: bits 27..22, or bits 15, 14, 9..7 and 0 of the compact form */
    uint32_t id, i, in, field = compact ? (bits & 1u) | ((bits >> 7) & 7u) << 1 | ((bits >> 14) & 3u) << 4 : (bits >> 22) & 63u;
    const cdisasm_tic6x_form *form;
    cdisasm_tic6x_slot out;
    if (!slot) return 0;
    memset(slot, 0, sizeof(*slot));
    slot->address = address;
    slot->bits = bits;
    if (!cdisasm_tic6x_cpu_name(cpu_id)) return 0;
    if (compact && (!CDISASM_TIC6X_IS_HEADER(header) || !tic6x_headers_allowed(cpu_id, mode))) return 0;
    id = cdisasm_tic6x_find_form(bits, compact, header);
    if (id == 0xFFFFFFFFu) return 0;
    form = &tic6x_forms[id];
    if ((mode & CDISASM_TIC6X_MODE_STRICT) && !(form->cpus & cdisasm_tic6x_cpu_bit(cpu_id))) return 0;
    in = compact ? tic6x_compact_input(bits, header) : bits;
    memset(&out, 0, sizeof(out));
    out.address = address;
    out.bits = bits;
    out.form_id = (uint16_t)id;
    out.name_id = form->name_id;
    out.size = compact ? 2 : 4;
    out.operand_count = form->operand_count;
    out.flags = form->form_flags;
    out.unit = form->unit;
    if (form->unit) {
        out.unit_side = (uint8_t)(1u + cdisasm_tic6x_side_value(&form->unit_side, in));
        if (form->has_cross) out.cross = (uint8_t)cdisasm_tic6x_side_value(&form->cross, in);
        if (form->has_data_side) out.data_side = (uint8_t)(1u + cdisasm_tic6x_side_value(&form->data_side, in));
    }
    out.condition = form->condition == 1u ? (uint8_t)(bits >> 28) : form->condition;
    if (out.condition || (form->form_flags & CDISASM_TIC6X_FORM_CONDITIONAL)) out.flags |= CDISASM_TIC6X_SLOT_CONDITIONAL;
    for (i = 0; i < form->operand_count; ++i) {
        if (!tic6x_operand(&tic6x_operands[form->operand_first + i], in, mode, field, CDISASM_TIC6X_IS_HEADER(header), address, &out.operand[i])) return 0;
        if (out.operand[i].type == CDISASM_TIC6X_OP_TARGET) out.branch_target = (uint64_t)out.operand[i].value;
    }
    if (mode & CDISASM_TIC6X_MODE_STRICT) {
        /* as gas: A0 is a condition register from C64x on (not on C67x+), A16..B31 exist on all but C62x and C67x */
        int small = cpu_id == CDISASM_TIC6X_CPU_C62X || cpu_id == CDISASM_TIC6X_CPU_C67X;
        if ((out.condition == CDISASM_TIC6X_COND_A0 || out.condition == CDISASM_TIC6X_COND_NA0) && (small || cpu_id == CDISASM_TIC6X_CPU_C67XP)) return 0;
        /* as gas: the unsigned constant of CMPGTU and CMPLTU has four bits before the C64x */
        if ((small || cpu_id == CDISASM_TIC6X_CPU_C67XP) && out.operand[0].type == CDISASM_TIC6X_OP_IMM && out.operand[0].value > 15 &&
            (!strcmp(tic6x_names[form->name_id], "cmpgtu") || !strcmp(tic6x_names[form->name_id], "cmpltu")))
            return 0;
        for (i = 0; i < form->operand_count; ++i) {
            const cdisasm_tic6x_operand *op = &out.operand[i];
            if (op->type == CDISASM_TIC6X_OP_CTRL && !(tic6x_ctrls[op->value].cpus & cdisasm_tic6x_cpu_bit(cpu_id))) return 0;
            if (!small) continue;
            if ((op->type == CDISASM_TIC6X_OP_REG || op->type == CDISASM_TIC6X_OP_PAIR || op->type == CDISASM_TIC6X_OP_MEM) && op->reg > 15u) return 0;
            if (op->type == CDISASM_TIC6X_OP_MEM && (op->flags & CDISASM_TIC6X_OPF_INDEX) && op->index > 15u) return 0;
        }
    }
    /* returns: "b b3", and "b irp" / "b nrp" from an interrupt */
    if ((form->form_flags & CDISASM_TIC6X_FORM_INDIRECT) && !(form->form_flags & CDISASM_TIC6X_FORM_CALL) && !out.condition &&
        ((out.operand[0].type == CDISASM_TIC6X_OP_REG && out.operand[0].side == 1u && out.operand[0].reg == 3u) ||
         out.operand[0].type == CDISASM_TIC6X_OP_CTRL))
        out.flags |= CDISASM_TIC6X_SLOT_RETURN;
    if (CDISASM_TIC6X_IS_HEADER(header) && CDISASM_TIC6X_HEADER_PROT(header)) out.flags |= CDISASM_TIC6X_SLOT_PROTECTED;
    *slot = out;
    return out.size;
}

/* The SPLOOP state after one instruction: an SPLOOP sets the interval and the
 * span of CDISASM_TIC6X_SPLOOP_LOOKBACK instructions in which objdump finds
 * it; every other instruction uses up one of the span (a span of 0 with an
 * interval, as set by the caller, does not end). */
static uint32_t tic6x_advance(uint32_t mode, const cdisasm_tic6x_slot *slot)
{
    uint32_t span = (mode & CDISASM_TIC6X_MODE_SPAN_MASK) >> CDISASM_TIC6X_MODE_SPAN_SHIFT;
    if (slot->size && (slot->flags & CDISASM_TIC6X_FORM_SPLOOP) && slot->operand[0].type == CDISASM_TIC6X_OP_IMM && slot->operand[0].value >= 1 &&
        slot->operand[0].value <= 14)
        return (mode & ~(CDISASM_TIC6X_MODE_II_MASK | CDISASM_TIC6X_MODE_SPAN_MASK)) | CDISASM_TIC6X_MODE_II(slot->operand[0].value) |
               CDISASM_TIC6X_SPLOOP_LOOKBACK << CDISASM_TIC6X_MODE_SPAN_SHIFT;
    if (!span) return mode;
    mode = (mode & ~CDISASM_TIC6X_MODE_SPAN_MASK) | (span - 1u) << CDISASM_TIC6X_MODE_SPAN_SHIFT;
    if (span == 1u) mode &= ~CDISASM_TIC6X_MODE_II_MASK;
    return mode;
}

/* mode1: the mode for the second slot of a pair when the first is no SPLOOP */
static uint32_t tic6x_decode_word(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, uint32_t mode1, uint32_t word, uint32_t header, uint64_t address,
                                  cdisasm_tic6x_instruction *in)
{
    uint32_t position = (uint32_t)(address & 31u), ok = 1, p0, p1;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_tic6x_cpu_name(cpu_id) || (address & 3u)) return 0;
    if (!CDISASM_TIC6X_IS_HEADER(header) || !tic6x_headers_allowed(cpu_id, mode)) header = 0;
    in->address = address;
    in->word = word;
    in->header = header;
    if (header && position == 28u) {
        in->flags = CDISASM_TIC6X_INSN_HEADER;
        return 4;
    }
    if (header && ((CDISASM_TIC6X_HEADER_LAYOUT(header) >> (position / 4u)) & 1u)) {
        in->flags = CDISASM_TIC6X_INSN_PAIR;
        in->slot_count = 2;
        p0 = (header >> (position / 2u)) & 1u;
        p1 = (header >> (position / 2u + 1u)) & 1u;
        if (!cdisasm_tic6x_decode_slot(cpu_id, mode, word & 0xFFFFu, 1, header, address, &in->slot[0])) ok = 0;
        /* an SPLOOP in the first slot sets the interval for an SPKERNEL in the second */
        if (mode1 == mode || (in->slot[0].size && (in->slot[0].flags & CDISASM_TIC6X_FORM_SPLOOP))) mode1 = tic6x_advance(mode1, &in->slot[0]);
        if (!cdisasm_tic6x_decode_slot(cpu_id, mode1, word >> 16, 1, header, address + 2, &in->slot[1])) ok = 0;
        if (mode & CDISASM_TIC6X_MODE_PARALLEL) in->slot[0].flags |= CDISASM_TIC6X_SLOT_PARALLEL_PREV;
        if (p0) in->slot[0].flags |= CDISASM_TIC6X_SLOT_PARALLEL, in->slot[1].flags |= CDISASM_TIC6X_SLOT_PARALLEL_PREV;
        if (p1) in->slot[1].flags |= CDISASM_TIC6X_SLOT_PARALLEL;
        return ok ? 4u : 0u;
    }
    in->slot_count = 1;
    if (!cdisasm_tic6x_decode_slot(cpu_id, mode, word, 0, header, address, &in->slot[0])) ok = 0;
    if (mode & CDISASM_TIC6X_MODE_PARALLEL) in->slot[0].flags |= CDISASM_TIC6X_SLOT_PARALLEL_PREV;
    if (word & 1u) in->slot[0].flags |= CDISASM_TIC6X_SLOT_PARALLEL;
    return ok ? 4u : 0u;
}

uint32_t CDISASM_CALL cdisasm_tic6x_decode_word(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, uint32_t word, uint32_t header, uint64_t address,
                                               cdisasm_tic6x_instruction *in)
{
    return tic6x_decode_word(cpu_id, mode, mode, word, header, address, in);
}

uint32_t CDISASM_CALL cdisasm_tic6x_next_mode(uint32_t mode, const cdisasm_tic6x_instruction *in)
{
    uint32_t i;
    if (!in) return mode;
    for (i = 0; i < in->slot_count && i < 2u; ++i) mode = tic6x_advance(mode, &in->slot[i]);
    if (in->slot_count) {
        if (in->slot[in->slot_count - 1u].flags & CDISASM_TIC6X_SLOT_PARALLEL) mode |= CDISASM_TIC6X_MODE_PARALLEL;
        else mode &= ~CDISASM_TIC6X_MODE_PARALLEL;
    }
    return mode;
}

static uint32_t tic6x_read(const uint8_t *p, uint32_t mode)
{
    if (mode & CDISASM_TIC6X_MODE_BIG) return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
    return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | (uint32_t)p[0];
}

static int tic6x_is_spkernel(uint32_t bits, int compact, uint32_t header)
{
    uint32_t id = cdisasm_tic6x_find_form(bits, compact, header);
    return id != 0xFFFFFFFFu && tic6x_forms[id].operand_count == 2u && tic6x_operands[tic6x_forms[id].operand_first].kind == CDISASM_TIC6X_OPK_FSTG;
}

static uint32_t tic6x_buffer_header(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, const uint8_t *buffer, size_t buffer_size, uint64_t base_address, size_t offset)
{
    uint32_t position = (uint32_t)((base_address + offset) & 31u), header;
    if (offset < position || buffer_size - (offset - position) < 32) return 0;
    header = tic6x_read(buffer + offset - position + 28u, mode);
    return CDISASM_TIC6X_IS_HEADER(header) && tic6x_headers_allowed(cpu_id, mode) ? header : 0;
}

static uint32_t tic6x_sploop_interval(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, uint32_t bits, int compact, uint32_t header)
{
    cdisasm_tic6x_slot slot;
    if (!cdisasm_tic6x_decode_slot(cpu_id, mode, bits, compact, header, 0, &slot) || !(slot.flags & CDISASM_TIC6X_FORM_SPLOOP)) return 0;
    /* objdump passes over the compact SPLOOPs with an interval of 15 or 16 */
    return slot.operand[0].value >= 1 && slot.operand[0].value <= 14 ? (uint32_t)slot.operand[0].value : 0u;
}

/* The interval of the nearest SPLOOP before the word at `offset`, looking back
 * at most `limit` instructions (a header is none), as objdump does. */
static uint32_t tic6x_find_sploop(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, const uint8_t *buffer, size_t buffer_size, uint64_t base_address, size_t offset,
                                  uint32_t limit)
{
    uint32_t steps = 0, ii;
    while (offset >= 4 && steps < limit) {
        uint32_t header, word, position;
        offset -= 4;
        position = (uint32_t)((base_address + offset) & 31u);
        header = tic6x_buffer_header(cpu_id, mode, buffer, buffer_size, base_address, offset);
        if (header && position == 28u) continue;
        word = tic6x_read(buffer + offset, mode);
        if (header && ((CDISASM_TIC6X_HEADER_LAYOUT(header) >> (position / 4u)) & 1u)) {
            ++steps;
            if ((ii = tic6x_sploop_interval(cpu_id, mode, word >> 16, 1, header)) != 0) return ii;
            if (steps >= limit) break;
            ++steps;
            if ((ii = tic6x_sploop_interval(cpu_id, mode, word & 0xFFFFu, 1, header)) != 0) return ii;
        } else {
            ++steps;
            if ((ii = tic6x_sploop_interval(cpu_id, mode, word, 0, header)) != 0) return ii;
        }
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_tic6x_decode(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                          const cdisasm_decode_flags *flags, cdisasm_tic6x_instruction *instruction)
{
    uint32_t header = 0, to_header = 28u - (uint32_t)(address & 31u);
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!tic6x_mode_valid(mode) || !cdisasm_tic6x_cpu_name(cpu_id) || !code || code_size < 4 || (address & 3u)) return 0;
    if (code_size >= (size_t)to_header + 4u) header = tic6x_read(code + to_header, mode);
    return cdisasm_tic6x_decode_word(cpu_id, mode, tic6x_read(code, mode), header, address, instruction);
}

uint32_t CDISASM_CALL cdisasm_tic6x_decode_buffer(cdisasm_tic6x_cpu_id cpu_id, uint32_t mode, const uint8_t *buffer, size_t buffer_size, uint64_t base_address,
                                                 size_t offset, cdisasm_tic6x_instruction *instruction)
{
    uint64_t address = base_address + offset;
    uint32_t position = (uint32_t)(address & 31u), header = 0, parallel = 0, mode1, word;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!tic6x_mode_valid(mode) || !cdisasm_tic6x_cpu_name(cpu_id) || !buffer || (address & 3u) || offset > buffer_size || buffer_size - offset < 4)
        return 0;
    header = tic6x_buffer_header(cpu_id, mode, buffer, buffer_size, base_address, offset);
    if (position) {
        if (offset >= 4) {
            uint32_t previous = position / 4u - 1u;
            if (header && ((CDISASM_TIC6X_HEADER_LAYOUT(header) >> previous) & 1u)) parallel = (header >> (previous * 2u + 1u)) & 1u;
            else parallel = tic6x_read(buffer + offset - 4, mode) & 1u;
        }
    } else if (offset >= 32) {
        /* the last instruction of the previous fetch packet: before its header when it has one */
        uint32_t last = tic6x_read(buffer + offset - 4, mode);
        if (CDISASM_TIC6X_IS_HEADER(last) && tic6x_headers_allowed(cpu_id, mode))
            parallel = ((CDISASM_TIC6X_HEADER_LAYOUT(last) >> 6) & 1u) ? (last >> 13) & 1u : tic6x_read(buffer + offset - 8, mode) & 1u;
        else parallel = last & 1u;
    }
    mode = parallel ? mode | CDISASM_TIC6X_MODE_PARALLEL : mode & ~CDISASM_TIC6X_MODE_PARALLEL;
    mode &= ~(CDISASM_TIC6X_MODE_II_MASK | CDISASM_TIC6X_MODE_SPAN_MASK);
    mode1 = mode;
    word = tic6x_read(buffer + offset, mode);
    /* SPKERNEL: the interval of the SPLOOP before it */
    if (header && position != 28u && ((CDISASM_TIC6X_HEADER_LAYOUT(header) >> (position / 4u)) & 1u)) {
        if (tic6x_is_spkernel(word & 0xFFFFu, 1, header))
            mode |= CDISASM_TIC6X_MODE_II(tic6x_find_sploop(cpu_id, mode, buffer, buffer_size, base_address, offset, CDISASM_TIC6X_SPLOOP_LOOKBACK));
        if (tic6x_is_spkernel(word >> 16, 1, header))
            mode1 |= CDISASM_TIC6X_MODE_II(tic6x_find_sploop(cpu_id, mode, buffer, buffer_size, base_address, offset, CDISASM_TIC6X_SPLOOP_LOOKBACK - 1u));
    } else if (tic6x_is_spkernel(word, 0, header)) {
        mode |= CDISASM_TIC6X_MODE_II(tic6x_find_sploop(cpu_id, mode, buffer, buffer_size, base_address, offset, CDISASM_TIC6X_SPLOOP_LOOKBACK));
    }
    return tic6x_decode_word(cpu_id, mode, mode1, word, header, address, instruction);
}
