/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * z/Architecture text: "lg %r1,8(%r2,%r15)", "jne 0x1000". */
#include "cdisasm/cdisasm_s390x.h"

#include <stdio.h>
#include <string.h>

typedef struct s390x_text {
    char *p;
    size_t cap, n;
} s390x_text;

static void s390x_put(s390x_text *t, const char *s)
{
    while (*s) {
        if (t->n + 1 < t->cap) t->p[t->n] = *s;
        ++t->n;
        ++s;
    }
    if (t->cap) t->p[t->n < t->cap ? t->n : t->cap - 1] = 0;
}

static void s390x_num(s390x_text *t, long long v)
{
    char b[32];
    snprintf(b, sizeof(b), "%lld", v);
    s390x_put(t, b);
}

static void s390x_reg(s390x_text *t, char kind, unsigned reg)
{
    char b[8];
    snprintf(b, sizeof(b), "%%%c%u", kind, reg);
    s390x_put(t, b);
}

static void s390x_operand(s390x_text *t, const cdisasm_s390x_operand *op)
{
    char b[32];
    switch (op->type) {
        case CDISASM_S390X_OP_GPR: s390x_reg(t, 'r', op->reg); break;
        case CDISASM_S390X_OP_GPR0:
            if (op->reg) s390x_reg(t, 'r', op->reg);
            else s390x_put(t, "0");
            break;
        case CDISASM_S390X_OP_FPR: s390x_reg(t, 'f', op->reg); break;
        case CDISASM_S390X_OP_VR: s390x_reg(t, 'v', op->reg); break;
        case CDISASM_S390X_OP_FVR: s390x_reg(t, op->reg < 16 ? 'f' : 'v', op->reg); break;
        case CDISASM_S390X_OP_AR: s390x_reg(t, 'a', op->reg); break;
        case CDISASM_S390X_OP_CR: s390x_reg(t, 'c', op->reg); break;
        case CDISASM_S390X_OP_UIMM:
        case CDISASM_S390X_OP_SIMM: s390x_num(t, (long long)op->value); break;
        case CDISASM_S390X_OP_REL:
            snprintf(b, sizeof(b), "0x%llx", (unsigned long long)op->target);
            s390x_put(t, b);
            break;
        case CDISASM_S390X_OP_MEM_X:
            s390x_num(t, (long long)op->value);
            if (op->index || op->base) {
                s390x_put(t, "(");
                if (op->index) {
                    s390x_reg(t, 'r', op->index);
                    s390x_put(t, ",");
                }
                if (op->base) s390x_reg(t, 'r', op->base);
                else s390x_put(t, "0");
                s390x_put(t, ")");
            }
            break;
        case CDISASM_S390X_OP_MEM_B:
            s390x_num(t, (long long)op->value);
            if (op->base) {
                s390x_put(t, "(");
                s390x_reg(t, 'r', op->base);
                s390x_put(t, ")");
            }
            break;
        case CDISASM_S390X_OP_MEM_L:
        case CDISASM_S390X_OP_MEM_R:
        case CDISASM_S390X_OP_MEM_V:
            s390x_num(t, (long long)op->value);
            s390x_put(t, "(");
            if (op->type == CDISASM_S390X_OP_MEM_L) s390x_num(t, (long long)op->length);
            else s390x_reg(t, op->type == CDISASM_S390X_OP_MEM_V ? 'v' : 'r', op->type == CDISASM_S390X_OP_MEM_V ? op->index : op->reg);
            if (op->base) {
                s390x_put(t, ",");
                s390x_reg(t, 'r', op->base);
            } else if (op->type == CDISASM_S390X_OP_MEM_V) {
                s390x_put(t, ",0");
            }
            s390x_put(t, ")");
            break;
        default: break;
    }
}

size_t CDISASM_CALL cdisasm_s390x_format_operand(const cdisasm_s390x_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                               size_t capacity)
{
    s390x_text t = {text, capacity, 0};
    (void)options;
    if (!instruction || !instruction->length || index >= instruction->operand_count || (capacity && !text)) return 0;
    if (capacity) text[0] = 0;
    s390x_operand(&t, &instruction->operand[index]);
    return t.n < capacity ? t.n : 0;
}

size_t CDISASM_CALL cdisasm_s390x_format(const cdisasm_s390x_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    s390x_text t = {text, capacity, 0};
    const char *name;
    uint32_t i;
    (void)options;
    if (!instruction || !instruction->length || !text || !capacity) return 0;
    name = cdisasm_s390x_name(instruction->name_id);
    if (!name) return 0;
    text[0] = 0;
    s390x_put(&t, name);
    for (i = 0; i < instruction->printed_count; ++i) {
        s390x_put(&t, i ? "," : " ");
        s390x_operand(&t, &instruction->operand[i]);
    }
    return t.n < capacity ? t.n : 0;
}
