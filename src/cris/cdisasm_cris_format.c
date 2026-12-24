/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Axis CRIS text, as GNU objdump prints it (registers with "$"). */
#include "cdisasm/cdisasm_cris.h"

#include <stdio.h>
#include <string.h>

typedef struct cris_buf {
    char *text;
    size_t capacity, length;
} cris_buf;

static void cris_put(cris_buf *b, const char *s)
{
    size_t n = strlen(s);
    if (b->capacity && b->length + 1u < b->capacity) {
        size_t room = b->capacity - 1u - b->length;
        memcpy(b->text + b->length, s, n < room ? n : room);
        b->text[b->length + (n < room ? n : room)] = 0;
    }
    b->length += n;
}

static void cris_putf(cris_buf *b, const char *fmt, long long v)
{
    char t[32];
    snprintf(t, sizeof(t), fmt, v);
    cris_put(b, t);
}

static cdisasm_cris_cpu_id cris_cpu(const cdisasm_cris_instruction *in)
{
    return CDISASM_CPU_GROUP_CRIS | in->cpu;
}

static void cris_reg(cris_buf *b, const cdisasm_cris_instruction *in, uint32_t r)
{
    cris_put(b, "$");
    cris_put(b, cdisasm_cris_register_name(cris_cpu(in), r & 15u));
}

static const char *cris_size_suffix(uint32_t size)
{
    return size == 1u ? ".b" : size == 2u ? ".w" : ".d";
}

static void cris_operand(cris_buf *b, const cdisasm_cris_instruction *in, const cdisasm_cris_operand *o)
{
    switch (o->type) {
        case CDISASM_CRIS_OP_REG:
            cris_reg(b, in, o->reg);
            if (o->size) cris_put(b, cris_size_suffix(o->size));
            break;
        case CDISASM_CRIS_OP_SREG:
            cris_put(b, "$");
            cris_put(b, cdisasm_cris_special_register_name(cris_cpu(in), o->reg));
            break;
        case CDISASM_CRIS_OP_SUPREG: cris_putf(b, "$s%lld", (long long)o->reg); break;
        case CDISASM_CRIS_OP_IMM:
        case CDISASM_CRIS_OP_TARGET: cris_putf(b, "0x%llx", (long long)(uint32_t)o->value); break;
        case CDISASM_CRIS_OP_SIMM: cris_putf(b, "%lld", (long long)o->value); break;
        case CDISASM_CRIS_OP_BUG: cris_put(b, "bug0x2a"); break;
        case CDISASM_CRIS_OP_DOT:
            if (o->value) cris_putf(b, ".+%lld", (long long)o->value);
            else cris_put(b, ".");
            break;
        case CDISASM_CRIS_OP_FLAGS: {
            static const char v10[] = "cvznxibm", v32[] = "cvznxiup";
            const char *names = in->cpu == 2 ? v32 : v10;
            char t[9];
            uint32_t i, n = 0;
            for (i = 0; i < 8u; ++i)
                if (o->value & (1 << i)) t[n++] = names[i];
            t[n] = 0;
            cris_put(b, t);
            break;
        }
        case CDISASM_CRIS_OP_MEM:
            cris_put(b, "[");
            if (o->mem == CDISASM_CRIS_MEM_IND || o->mem == CDISASM_CRIS_MEM_POSTINC) {
                cris_reg(b, in, o->reg);
                if (o->mem == CDISASM_CRIS_MEM_POSTINC) cris_put(b, "+");
                cris_put(b, "]");
                break;
            }
            if (o->assign) {
                cris_reg(b, in, o->reg);
                cris_put(b, "=");
            }
            switch (o->mem) {
                case CDISASM_CRIS_MEM_OFFSET:
                    cris_reg(b, in, o->index);
                    if (o->hex) cris_putf(b, "+0x%llx", (long long)(uint32_t)o->value);
                    else cris_putf(b, o->value < 0 ? "%lld" : "+%lld", (long long)o->value);
                    break;
                case CDISASM_CRIS_MEM_INDEX:
                    cris_reg(b, in, o->index);
                    cris_put(b, "+");
                    cris_reg(b, in, (uint32_t)o->value);
                    cris_put(b, cris_size_suffix(o->size));
                    break;
                case CDISASM_CRIS_MEM_MEMOFF:
                    cris_reg(b, in, o->index);
                    cris_put(b, "+[");
                    cris_reg(b, in, (uint32_t)o->value);
                    cris_put(b, o->postinc ? "+]" : "]");
                    cris_put(b, cris_size_suffix(o->size));
                    break;
                case CDISASM_CRIS_MEM_DIP_IND:
                    cris_put(b, "[");
                    cris_reg(b, in, o->index);
                    cris_put(b, o->postinc ? "+]" : "]");
                    break;
                case CDISASM_CRIS_MEM_ABS: cris_putf(b, "0x%llx", (long long)(uint32_t)o->value); break;
                default: break;
            }
            cris_put(b, "]");
            break;
        default: break;
    }
}

size_t CDISASM_CALL cdisasm_cris_format_operand(const cdisasm_cris_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    cris_buf b;
    (void)options;
    if (!in || index >= in->operand_count || (capacity && !text)) return 0;
    b.text = text, b.capacity = capacity, b.length = 0;
    if (capacity) text[0] = 0;
    cris_operand(&b, in, &in->operand[index]);
    return b.length < capacity ? b.length : 0;
}

size_t CDISASM_CALL cdisasm_cris_format(const cdisasm_cris_instruction *in, uint32_t options, char *text, size_t capacity)
{
    cris_buf b;
    uint32_t i;
    const char *name;
    (void)options;
    if (!in || !in->size || (capacity && !text)) return 0;
    name = cdisasm_cris_name(in->name_id);
    if (!name) return 0;
    b.text = text, b.capacity = capacity, b.length = 0;
    if (capacity) text[0] = 0;
    cris_put(&b, name);
    for (i = 0; i < in->operand_count; ++i) {
        if (in->operand[i].type == CDISASM_CRIS_OP_FLAGS && !in->operand[i].value) continue;
        cris_put(&b, i ? "," : " ");
        cris_operand(&b, in, &in->operand[i]);
    }
    return b.length < capacity ? b.length : 0;
}
