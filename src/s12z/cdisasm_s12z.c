/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * NXP S12Z decoder: one form per opcode (tools/data/s12z/); the form's
 * operand tokens say which bytes follow. Postbyte families (shifts,
 * multiply/divide, bit, bit-field, loop, PSH/PUL, TFR/EXG/CLB) have their
 * own decoders. */
#include "cdisasm/cdisasm_s12z.h"

#include <string.h>

#include "generated/s12z_forms.inc"

static const char *const s12z_registers[CDISASM_S12Z_REG_COUNT] = {"d2", "d3", "d4", "d5", "d0", "d1", "d6", "d7",
                                                                   "x",  "y",  "s",  "p",  "cch", "ccl", "ccw"};
static const uint8_t s12z_register_sizes[CDISASM_S12Z_REG_COUNT] = {2, 2, 2, 2, 1, 1, 4, 4, 3, 3, 3, 3, 1, 1, 2};

typedef struct s12z_state {
    const uint8_t *code;
    size_t size;
    uint32_t pos;
    cdisasm_s12z_instruction *in;
} s12z_state;

static int s12z_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_s12z_cpu_name(cdisasm_s12z_cpu_id cpu_id)
{
    return cpu_id == CDISASM_S12Z_CPU_S12Z ? "s12z" : NULL;
}

cdisasm_s12z_cpu_id CDISASM_CALL cdisasm_s12z_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (s12z_lower_equal(name, "s12z") || s12z_lower_equal(name, "cpu12z") || s12z_lower_equal(name, "generic")) return CDISASM_S12Z_CPU_S12Z;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_s12z_cpu_decode_flag_mask(cdisasm_s12z_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_s12z_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_s12z_form_count(void)
{
    return CDISASM_S12Z_FORM_COUNT;
}

const cdisasm_s12z_form *CDISASM_CALL cdisasm_s12z_forms(void)
{
    return s12z_forms;
}

const char *CDISASM_CALL cdisasm_s12z_name(uint32_t name_id)
{
    return name_id < CDISASM_S12Z_NAME_COUNT ? s12z_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_s12z_name_count(void)
{
    return CDISASM_S12Z_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_s12z_name_id(const char *name)
{
    uint32_t i;
    if (!name) return 0xFFFFFFFFu;
    for (i = 0; i < CDISASM_S12Z_NAME_COUNT; ++i)
        if (!strcmp(name, s12z_names[i])) return i;
    return 0xFFFFFFFFu;
}

const char *CDISASM_CALL cdisasm_s12z_register_name(uint32_t reg)
{
    return reg < CDISASM_S12Z_REG_COUNT ? s12z_registers[reg] : NULL;
}

uint32_t CDISASM_CALL cdisasm_s12z_register_size(uint32_t reg)
{
    return reg < CDISASM_S12Z_REG_COUNT ? s12z_register_sizes[reg] : 0;
}

uint32_t CDISASM_CALL cdisasm_s12z_find_form(uint32_t page, uint32_t opcode)
{
    uint8_t id;
    if (opcode > 0xFFu || (page != 1u && page != 2u)) return 0xFFFFFFFFu;
    id = page == 1u ? s12z_page1_form[opcode] : s12z_page2_form[opcode];
    return id == 0xFFu ? 0xFFFFFFFFu : id;
}

static int s12z_need(const s12z_state *st, uint32_t count)
{
    return (size_t)st->pos + count <= st->size;
}

/* big-endian unsigned value of count bytes */
static uint32_t s12z_get(s12z_state *st, uint32_t count)
{
    uint32_t v = 0;
    while (count--) v = v << 8 | st->code[st->pos++];
    return v;
}

static int32_t s12z_sign(uint32_t value, uint32_t bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1u);
    return bits >= 32u ? (int32_t)value : (int32_t)((value ^ sign) - sign);
}

static cdisasm_s12z_operand *s12z_new(s12z_state *st, uint8_t kind)
{
    cdisasm_s12z_operand *op;
    if (st->in->operand_count >= CDISASM_S12Z_MAX_OPERANDS) return NULL;
    op = &st->in->operand[st->in->operand_count++];
    op->kind = kind;
    return op;
}

static int s12z_reg(s12z_state *st, uint32_t reg)
{
    cdisasm_s12z_operand *op = s12z_new(st, CDISASM_S12Z_KIND_REG);
    if (!op) return 0;
    op->reg = (uint8_t)reg;
    return 1;
}

static int s12z_imm(s12z_state *st, int64_t value)
{
    cdisasm_s12z_operand *op = s12z_new(st, CDISASM_S12Z_KIND_IMM);
    if (!op) return 0;
    op->value = value;
    return 1;
}

/* signed immediate of count bytes */
static int s12z_imm_bytes(s12z_state *st, uint32_t count)
{
    if (!s12z_need(st, count)) return 0;
    return s12z_imm(st, s12z_sign(s12z_get(st, count), count * 8u));
}

/* The general operand at code[0]; returns its length or 0 (truncated). */
static uint32_t s12z_operand_at(const uint8_t *code, size_t size, cdisasm_s12z_operand *op)
{
    static const uint8_t base[4] = {CDISASM_S12Z_REG_X, CDISASM_S12Z_REG_Y, CDISASM_S12Z_REG_S, CDISASM_S12Z_REG_P};
    uint32_t xb, rr, low, length = 1, i, v = 0;
    memset(op, 0, sizeof(*op));
    if (size < 1) return 0;
    xb = code[0];
    rr = (xb >> 4) & 3u;
    low = xb & 15u;
    if (xb < 0x40u) length = 2;
    else if (xb >= 0x80u && xb < 0xC0u) length = xb & 8u ? 1u : 3u;
    else if (xb >= 0xC0u) {
        if (low >= 8u) length = rr < 2u ? 1u : rr == 2u ? 4u : (low == 0xBu || low == 0xFu) ? 1u : (low == 0xAu || low == 0xEu) ? 4u : 3u;
        else if ((low & 3u) == 3u) length = 1;
        else length = (low & 3u) == 2u ? 4u : 2u;
    }
    if (size < length) return 0;
    for (i = 1; i < length; ++i) v = v << 8 | code[i];
    op->xb = (uint8_t)length;
    if (xb < 0x40u) {
        op->kind = CDISASM_S12Z_KIND_EXT;
        op->value = (int64_t)(xb << 8 | v);
    } else if (xb < 0x70u) {
        op->kind = CDISASM_S12Z_KIND_IDX;
        op->reg = base[rr];
        op->value = low;
    } else if (xb < 0x80u) {
        op->kind = CDISASM_S12Z_KIND_IMM;
        op->value = low ? (int64_t)low : -1;
    } else if (xb < 0xC0u) {
        if (!(xb & 8u)) {
            op->kind = CDISASM_S12Z_KIND_IDX;
            op->reg = (uint8_t)(xb & 7u);
            op->value = (int64_t)(rr << 16 | v);
        } else if (rr == 3u) {
            op->kind = CDISASM_S12Z_KIND_REG;
            op->reg = (uint8_t)(xb & 7u);
        } else {
            op->kind = CDISASM_S12Z_KIND_REGIDX;
            op->index = (uint8_t)(xb & 7u);
            op->reg = base[rr];
        }
    } else if (low < 8u) {
        if ((low & 3u) == 3u) {
            /* c3 (-x) d3 (-y) e3 (+x) f3 (+y); c7 (x-) d7 (y-) e7 (x+) f7 (y+) */
            op->kind = (uint8_t)(low == 3u ? (rr < 2u ? CDISASM_S12Z_KIND_PREDEC : CDISASM_S12Z_KIND_PREINC)
                                           : (rr < 2u ? CDISASM_S12Z_KIND_POSTDEC : CDISASM_S12Z_KIND_POSTINC));
            op->reg = rr & 1u ? CDISASM_S12Z_REG_Y : CDISASM_S12Z_REG_X;
        } else {
            op->kind = low & 4u ? CDISASM_S12Z_KIND_IDX_IND : CDISASM_S12Z_KIND_IDX;
            op->reg = base[rr];
            op->value = (low & 3u) == 2u ? s12z_sign(v, 24) : (low & 1u) ? (int64_t)v - 256 : (int64_t)v;
        }
    } else if (rr < 2u) {
        op->kind = CDISASM_S12Z_KIND_REGIDX_IND;
        op->index = (uint8_t)(xb & 7u);
        op->reg = base[rr];
    } else if (rr == 2u) {
        op->kind = CDISASM_S12Z_KIND_IDX;
        op->reg = (uint8_t)(xb & 7u);
        op->value = s12z_sign(v, 24);
    } else if (low == 0xBu || low == 0xFu) {
        op->kind = low == 0xBu ? CDISASM_S12Z_KIND_PREDEC : CDISASM_S12Z_KIND_POSTINC;
        op->reg = CDISASM_S12Z_REG_S;
    } else if (low == 0xAu || low == 0xEu) {
        op->kind = low == 0xAu ? CDISASM_S12Z_KIND_EXT : CDISASM_S12Z_KIND_EXT_IND;
        op->value = (int64_t)v;
    } else {
        /* f8 f9 fc fd: bit 0 is address bit 16, bit 2 is bit 17 */
        op->kind = CDISASM_S12Z_KIND_EXT;
        op->value = (int64_t)((xb & 1u) << 16 | (xb & 4u) << 15 | v);
    }
    return length;
}

uint32_t CDISASM_CALL cdisasm_s12z_decode_operand(const uint8_t *code, size_t code_size, cdisasm_s12z_operand *operand)
{
    cdisasm_s12z_operand local;
    if (!code) return 0;
    return s12z_operand_at(code, code_size, operand ? operand : &local);
}

static cdisasm_s12z_operand *s12z_opr(s12z_state *st)
{
    cdisasm_s12z_operand *op = s12z_new(st, 0);
    uint32_t length;
    if (!op) return NULL;
    length = s12z_operand_at(st->code + st->pos, st->size - st->pos, op);
    if (!length) return NULL;
    st->pos += length;
    return op;
}

/* 7-bit or 15-bit displacement from the instruction's address */
static int s12z_rel(s12z_state *st)
{
    cdisasm_s12z_operand *op = s12z_new(st, CDISASM_S12Z_KIND_REL);
    int32_t d;
    if (!op || !s12z_need(st, 1)) return 0;
    if (st->code[st->pos] & 0x80u) {
        if (!s12z_need(st, 2)) return 0;
        d = s12z_sign(s12z_get(st, 2) & 0x7FFFu, 15);
    } else d = s12z_sign(s12z_get(st, 1), 7);
    op->rel = d;
    op->value = (int64_t)((st->in->address + (uint64_t)(int64_t)d) & UINT64_C(0xFFFFFF));
    st->in->branch_target = (uint64_t)op->value;
    return 1;
}

/* A shift count operand: #n from a 0x7N postbyte and the low bit, or a general operand. */
static int s12z_shift_count(s12z_state *st, uint32_t low_bit)
{
    uint32_t xb;
    if (!s12z_need(st, 1)) return 0;
    xb = st->code[st->pos];
    if ((xb & 0xF0u) == 0x70u) {
        ++st->pos;
        return s12z_imm(st, (int64_t)((xb & 15u) << 1 | low_bit));
    }
    return s12z_opr(st) != NULL;
}

static int s12z_shift(s12z_state *st, uint32_t opcode)
{
    uint32_t sb, mode, n, size;
    if (!s12z_need(st, 1)) return 0;
    sb = st->code[st->pos++];
    mode = (sb >> 4) & 3u;
    n = (sb >> 3) & 1u;
    size = (sb & 3u) + 1u;
    st->in->name_id = (uint16_t)(S12Z_NAME_LSR + (sb >> 6));
    switch (mode) {
        case 0: return s12z_reg(st, opcode & 7u) && s12z_reg(st, sb & 7u) && s12z_imm(st, (int64_t)n + 1);
        case 1: return s12z_reg(st, opcode & 7u) && s12z_reg(st, sb & 7u) && s12z_shift_count(st, n);
        case 2:
            st->in->size[0] = (uint8_t)size;
            if (sb & 4u) {
                st->in->name_id = (uint16_t)(sb & 0x40u ? S12Z_NAME_ROL : S12Z_NAME_ROR);
                return s12z_opr(st) != NULL;
            }
            return s12z_reg(st, opcode & 7u) && s12z_opr(st) && s12z_imm(st, (int64_t)n + 1);
        default:
            st->in->size[0] = (uint8_t)size;
            if (sb & 4u) {
                cdisasm_s12z_operand *op = s12z_opr(st);
                if (!op) return 0;
                if (op->kind == CDISASM_S12Z_KIND_REG) st->in->size[0] = 0;
                return s12z_imm(st, (int64_t)n + 1);
            }
            return s12z_reg(st, opcode & 7u) && s12z_opr(st) && s12z_shift_count(st, n);
    }
}

static int s12z_mul(s12z_state *st, uint32_t opcode, const cdisasm_s12z_form *form)
{
    uint32_t mb, size;
    if (!s12z_need(st, 1)) return 0;
    mb = st->code[st->pos++];
    st->in->name_id = (uint16_t)(form->name_id + (mb >> 7));
    if (!s12z_reg(st, opcode & 7u)) return 0;
    if (!(mb & 0x40u)) return s12z_reg(st, (mb >> 3) & 7u) && s12z_reg(st, mb & 7u);
    if ((mb & 3u) == 2u) {
        st->in->size[0] = (uint8_t)(((mb >> 4) & 3u) + 1u);
        st->in->size[1] = (uint8_t)(((mb >> 2) & 3u) + 1u);
        return s12z_opr(st) && s12z_opr(st);
    }
    size = mb & 3u;
    st->in->size[0] = (uint8_t)(size + 1u);
    if (!s12z_reg(st, (mb >> 3) & 7u)) return 0;
    if (mb & 4u) return s12z_imm_bytes(st, size == 3u ? 4u : size + 1u);
    return s12z_opr(st) != NULL;
}

/* BCLR/BSET/BTGL and BRCLR/BRSET bit operand (bm, then the general operand) */
static int s12z_bit(s12z_state *st)
{
    uint32_t bm, low;
    cdisasm_s12z_operand *op;
    if (!s12z_need(st, 1)) return 0;
    bm = st->code[st->pos++];
    low = bm & 15u;
    if (!(bm & 0x80u) || (bm & 7u) >= 6u) return s12z_reg(st, bm & 7u) && s12z_imm(st, (int64_t)(bm >> 3));
    op = s12z_opr(st);
    if (!op) return 0;
    st->in->size[0] = (uint8_t)(low >= 8u ? CDISASM_S12Z_SIZE_L : low >= 2u ? CDISASM_S12Z_SIZE_W : CDISASM_S12Z_SIZE_B);
    if (low == 1u || (low & 7u) == 4u || (low & 7u) == 5u) {
        /* 0001 (.b), 010x (.w), 110x (.l): the bit number is in a D register;
         * no suffix when the operand is a register itself */
        if (op->kind == CDISASM_S12Z_KIND_REG) st->in->size[0] = 0;
        return s12z_reg(st, (bm >> 4) & 7u);
    }
    /* immediate bit number: .b iii, .w (bit 0)iii, .l (bits 1..0)iii */
    return s12z_imm(st, (int64_t)((low < 2u ? 0u : low < 8u ? low & 1u : low & 3u) << 3 | ((bm >> 4) & 7u)));
}

static int s12z_bitfield(s12z_state *st, uint32_t bb, uint32_t byte)
{
    cdisasm_s12z_operand *op = s12z_new(st, CDISASM_S12Z_KIND_BITFIELD);
    if (!op) return 0;
    op->width = (uint8_t)((bb & 3u) << 3 | byte >> 5);
    op->offset = (uint8_t)(byte & 31u);
    return 1;
}

static int s12z_bf(s12z_state *st, uint32_t opcode)
{
    uint32_t bb, mode, byte = 0;
    if (!s12z_need(st, 1)) return 0;
    bb = st->code[st->pos++];
    mode = (bb >> 4) & 7u;
    st->in->name_id = (uint16_t)(S12Z_NAME_BFEXT + (bb >> 7));
    if (mode & 2u) {
        if (!s12z_need(st, 1)) return 0;
        byte = st->code[st->pos++];
    }
    if (mode < 4u) {
        if (!s12z_reg(st, opcode & 7u) || !s12z_reg(st, (bb >> 2) & 7u)) return 0;
        return mode & 2u ? s12z_bitfield(st, bb, byte) : s12z_reg(st, bb & 3u);
    }
    st->in->size[0] = (uint8_t)(((bb >> 2) & 3u) + 1u);
    if (mode & 1u) {
        if (!s12z_opr(st) || !s12z_reg(st, opcode & 7u)) return 0;
    } else if (!s12z_reg(st, opcode & 7u) || !s12z_opr(st)) return 0;
    return mode & 2u ? s12z_bitfield(st, bb, byte) : s12z_reg(st, bb & 3u);
}

static int s12z_loop(s12z_state *st)
{
    uint32_t lb, cc;
    if (!s12z_need(st, 1)) return 0;
    lb = st->code[st->pos++];
    cc = (lb >> 4) & 7u;
    if (cc >= 6u) return 0;
    st->in->name_id = (uint16_t)(S12Z_NAME_TBNE + (lb >> 7) * 6u + cc);
    if (!(lb & 8u)) {
        if (!s12z_reg(st, lb & 7u)) return 0;
    } else if (!(lb & 4u)) {
        if (!s12z_reg(st, lb & 1u ? CDISASM_S12Z_REG_Y : CDISASM_S12Z_REG_X)) return 0;
    } else {
        st->in->size[0] = (uint8_t)((lb & 3u) + 1u);
        if (!s12z_opr(st)) return 0;
    }
    return s12z_rel(st);
}

static int s12z_pair(s12z_state *st, uint32_t *first, uint32_t *second)
{
    uint32_t b;
    if (!s12z_need(st, 1)) return 0;
    b = st->code[st->pos++];
    *first = b >> 4;
    *second = b & 15u;
    if (*first >= CDISASM_S12Z_REG_COUNT || *second >= CDISASM_S12Z_REG_COUNT) return 0;
    return s12z_reg(st, *first) && s12z_reg(st, *second);
}

static int s12z_token(s12z_state *st, const cdisasm_s12z_form *form, uint32_t token, uint32_t opcode)
{
    cdisasm_s12z_operand *op;
    uint32_t a, b;
    switch (token) {
        case CDISASM_S12Z_TOKEN_DI: return s12z_reg(st, opcode & 7u);
        case CDISASM_S12Z_TOKEN_XY: return s12z_reg(st, opcode & 1u ? CDISASM_S12Z_REG_Y : CDISASM_S12Z_REG_X);
        case CDISASM_S12Z_TOKEN_X: return s12z_reg(st, CDISASM_S12Z_REG_X);
        case CDISASM_S12Z_TOKEN_Y: return s12z_reg(st, CDISASM_S12Z_REG_Y);
        case CDISASM_S12Z_TOKEN_S: return s12z_reg(st, CDISASM_S12Z_REG_S);
        case CDISASM_S12Z_TOKEN_D6: return s12z_reg(st, CDISASM_S12Z_REG_D6);
        case CDISASM_S12Z_TOKEN_IMMR: return s12z_imm_bytes(st, s12z_register_sizes[opcode & 7u]);
        case CDISASM_S12Z_TOKEN_IMM8: return s12z_imm_bytes(st, 1);
        case CDISASM_S12Z_TOKEN_IMM16: return s12z_imm_bytes(st, 2);
        case CDISASM_S12Z_TOKEN_IMM24: return s12z_imm_bytes(st, 3);
        case CDISASM_S12Z_TOKEN_IMM32: return s12z_imm_bytes(st, 4);
        case CDISASM_S12Z_TOKEN_IMM8U: return s12z_need(st, 1) && s12z_imm(st, (int64_t)s12z_get(st, 1));
        case CDISASM_S12Z_TOKEN_IMM18: return s12z_need(st, 2) && s12z_imm(st, (int64_t)(((opcode >> 4) & 3u) << 16 | s12z_get(st, 2)));
        case CDISASM_S12Z_TOKEN_OPR:
            op = s12z_opr(st);
            if (op && (form->flags & CDISASM_S12Z_FLAG_BRANCH) && op->kind == CDISASM_S12Z_KIND_EXT) st->in->branch_target = (uint64_t)op->value;
            return op != NULL;
        case CDISASM_S12Z_TOKEN_EXT24:
            if (!s12z_need(st, 3) || !(op = s12z_new(st, CDISASM_S12Z_KIND_EXT))) return 0;
            op->value = (int64_t)s12z_get(st, 3);
            if (form->flags & CDISASM_S12Z_FLAG_BRANCH) st->in->branch_target = (uint64_t)op->value;
            return 1;
        case CDISASM_S12Z_TOKEN_REL: return s12z_rel(st);
        case CDISASM_S12Z_TOKEN_IDX8:
            if (!s12z_need(st, 1) || !(op = s12z_new(st, CDISASM_S12Z_KIND_IDX))) return 0;
            op->reg = (uint8_t)(CDISASM_S12Z_REG_X + (opcode & 3u));
            op->value = s12z_sign(s12z_get(st, 1), 8);
            return 1;
        case CDISASM_S12Z_TOKEN_TRAP: return s12z_imm(st, (int64_t)opcode);
        case CDISASM_S12Z_TOKEN_SHIFT: return s12z_shift(st, opcode);
        case CDISASM_S12Z_TOKEN_MUL: return s12z_mul(st, opcode, form);
        case CDISASM_S12Z_TOKEN_BIT: return s12z_bit(st);
        case CDISASM_S12Z_TOKEN_BRBIT: return s12z_bit(st) && s12z_rel(st);
        case CDISASM_S12Z_TOKEN_BF: return s12z_bf(st, opcode);
        case CDISASM_S12Z_TOKEN_LOOP: return s12z_loop(st);
        case CDISASM_S12Z_TOKEN_PSHPUL:
            if (!s12z_need(st, 1) || !(op = s12z_new(st, CDISASM_S12Z_KIND_REGLIST))) return 0;
            a = s12z_get(st, 1);
            st->in->name_id = (uint16_t)(S12Z_NAME_PSH + (a >> 7));
            op->group = (uint8_t)((a >> 6) & 1u);
            op->value = (int64_t)(a & 0x3Fu);
            return 1;
        case CDISASM_S12Z_TOKEN_TFR:
        case CDISASM_S12Z_TOKEN_CLB: return s12z_pair(st, &a, &b);
        case CDISASM_S12Z_TOKEN_EXG:
            if (!s12z_pair(st, &a, &b)) return 0;
            /* a smaller source is sign-extended */
            st->in->name_id = (uint16_t)(S12Z_NAME_EXG + (s12z_register_sizes[a] < s12z_register_sizes[b] ? 1u : 0u));
            return 1;
        default: return 0;
    }
}

uint32_t CDISASM_CALL cdisasm_s12z_decode(cdisasm_s12z_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                         uint64_t address, const cdisasm_decode_flags *flags, cdisasm_s12z_instruction *instruction)
{
    const cdisasm_s12z_form *form;
    s12z_state st;
    uint32_t id, page = 1, opcode, i;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_s12z_cpu_name(cpu_id) || !code || code_size < 1) return 0;
    st.code = code;
    st.size = code_size < CDISASM_S12Z_MAX_LENGTH ? code_size : CDISASM_S12Z_MAX_LENGTH;
    st.pos = 1;
    st.in = instruction;
    opcode = code[0];
    if (opcode == 0x1Bu) {
        if (st.size < 2) return 0;
        page = 2;
        opcode = code[1];
        st.pos = 2;
    }
    id = cdisasm_s12z_find_form(page, opcode);
    if (id == 0xFFFFFFFFu) return 0;
    form = &s12z_forms[id];
    instruction->address = address;
    instruction->cpu_id = cpu_id;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->flags = form->flags;
    instruction->size[0] = form->size;
    for (i = 0; i < form->token_count; ++i)
        if (!s12z_token(&st, form, form->token[i], opcode)) {
            memset(instruction, 0, sizeof(*instruction));
            return 0;
        }
    instruction->length = (uint8_t)st.pos;
    memcpy(instruction->bytes, code, st.pos);
    return st.pos;
}
