/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * VE formatter: llvm-objdump syntax. */
#include "cdisasm/cdisasm_ve.h"

#include <stdio.h>
#include <string.h>

typedef struct ve_buf {
    char *text;
    size_t capacity, length;
} ve_buf;

static void ve_put(ve_buf *b, const char *s)
{
    for (; *s; ++s, ++b->length)
        if (b->length + 1 < b->capacity) b->text[b->length] = *s;
    if (b->capacity) b->text[b->length < b->capacity ? b->length : b->capacity - 1] = 0;
}

static void ve_num(ve_buf *b, int64_t v)
{
    char t[32];
    snprintf(t, sizeof(t), "%lld", (long long)v);
    ve_put(b, t);
}

static void ve_reg(ve_buf *b, const char *prefix, unsigned v)
{
    char t[16];
    snprintf(t, sizeof(t), "%%%s%u", prefix, v);
    ve_put(b, t);
}

static void ve_op(ve_buf *b, const cdisasm_ve_operand *op)
{
    char t[32];
    switch (op->type) {
        case CDISASM_VE_OP_SREG: ve_reg(b, "s", op->reg); break;
        case CDISASM_VE_OP_VREG:
            if (op->reg == 255u) ve_put(b, "%vix");
            else ve_reg(b, "v", op->reg);
            break;
        case CDISASM_VE_OP_VMREG: ve_reg(b, "vm", op->reg); break;
        case CDISASM_VE_OP_MISC:
            ve_put(b, "%");
            ve_put(b, cdisasm_ve_misc_register_name(op->reg));
            break;
        case CDISASM_VE_OP_IMM: ve_num(b, op->value); break;
        case CDISASM_VE_OP_MIMM:
            snprintf(t, sizeof(t), "(%lld)%u", (long long)op->value, (unsigned)op->reg);
            ve_put(b, t);
            break;
        case CDISASM_VE_OP_MEM:
            if (op->printer == CDISASM_VE_PK_MASX && op->index_kind == 2 && op->index == 0 && !op->base_kind) {
                ve_num(b, op->value);
                break;
            }
            if (op->printer != CDISASM_VE_PK_MHM && op->printer != CDISASM_VE_PK_MASX && !op->base_kind) {
                ve_num(b, op->value);
                break;
            }
            if (op->value) ve_num(b, op->value);
            ve_put(b, "(");
            if (op->printer == CDISASM_VE_PK_MASX) {
                if (op->index_kind == 1) ve_reg(b, "s", (unsigned)op->index);
                else if (op->index) ve_num(b, op->index);
            }
            if (op->base_kind) {
                if (op->printer != CDISASM_VE_PK_MRRM && op->printer != CDISASM_VE_PK_MHM) ve_put(b, ", ");
                ve_reg(b, "s", op->reg);
            }
            ve_put(b, ")");
            break;
        case CDISASM_VE_OP_VIDX:
            if (op->reg == 255u) ve_put(b, "%vix");
            else ve_reg(b, "v", op->reg);
            ve_put(b, "(");
            if (op->index_kind == 1) ve_reg(b, "s", (unsigned)op->index);
            else ve_num(b, op->index);
            ve_put(b, ")");
            break;
        case CDISASM_VE_OP_VPAIR:
            ve_put(b, "(");
            if (op->reg == 255u) ve_put(b, "%vix");
            else ve_reg(b, "v", op->reg);
            ve_put(b, ", ");
            if (op->index == 255) ve_put(b, "%vix");
            else ve_reg(b, "v", (unsigned)op->index);
            ve_put(b, ")");
            break;
        default: break;
    }
}

size_t CDISASM_CALL cdisasm_ve_format_operand(const cdisasm_ve_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    ve_buf b;
    (void)options;
    b.text = text, b.capacity = text ? capacity : 0, b.length = 0;
    if (b.capacity) text[0] = 0;
    if (!in || index >= in->operand_count) return 0;
    ve_op(&b, &in->operand[index]);
    return b.length;
}

size_t CDISASM_CALL cdisasm_ve_format(const cdisasm_ve_instruction *in, uint32_t options, char *text, size_t capacity)
{
    ve_buf b;
    uint32_t i;
    const char *name;
    (void)options;
    b.text = text, b.capacity = text ? capacity : 0, b.length = 0;
    if (b.capacity) text[0] = 0;
    if (!in || !(name = cdisasm_ve_name(in->name_id))) return 0;
    ve_put(&b, name);
    for (i = 0; i < in->operand_count; ++i) {
        ve_put(&b, i ? ", " : " ");
        ve_op(&b, &in->operand[i]);
    }
    return b.length;
}
