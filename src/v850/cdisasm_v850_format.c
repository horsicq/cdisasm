/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas/NEC V850 formatter: the text GNU objdump prints. */
#include "cdisasm/cdisasm_v850.h"

#include <stdio.h>
#include <string.h>

static size_t v850_put(char *text, size_t capacity, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (text && capacity) {
        size_t room = at < capacity ? capacity - at - 1u : 0u;
        size_t k = n < room ? n : room;
        if (at < capacity) {
            memcpy(text + at, s, k);
            text[at + k] = 0;
        }
    }
    return at + n;
}

static const char *v850_reg(uint64_t r)
{
    const char *n = cdisasm_v850_reg_name((uint32_t)(r & 31u));
    return n ? n : "?";
}

/* "{r20 - r21, r23, lp}": registers in ascending order, runs of consecutive numbers as "a - b" */
static void v850_list(char *buf, size_t size, uint32_t list)
{
    uint32_t present = 0, r, at = 0;
    int first = 1;
    for (r = 0; r < 12u; ++r)
        if ((list >> r) & 1u) present |= UINT32_C(1) << cdisasm_v850_list_register(r);
    buf[at++] = '{';
    for (r = 0; r < 32u && at + 16u < size; ++r) {
        uint32_t e = r;
        if (!((present >> r) & 1u)) continue;
        while (e + 1u < 32u && ((present >> (e + 1u)) & 1u)) ++e;
        if (!first) buf[at++] = ',', buf[at++] = ' ';
        first = 0;
        if (e > r) at += (uint32_t)snprintf(buf + at, size - at, "%s - %s", v850_reg(r), v850_reg(e));
        else at += (uint32_t)snprintf(buf + at, size - at, "%s", v850_reg(r));
        r = e;
    }
    buf[at++] = '}';
    buf[at] = 0;
}

static size_t v850_operand_text(const cdisasm_v850_operand *op, char *buf, size_t size)
{
    const char *n;
    buf[0] = 0;
    switch (op->type) {
        case CDISASM_V850_OPK_REG: snprintf(buf, size, "%s", v850_reg((uint64_t)op->value)); break;
        case CDISASM_V850_OPK_VREG: snprintf(buf, size, "vr%u", (unsigned)(op->value & 31)); break;
        case CDISASM_V850_OPK_IMM: snprintf(buf, size, "%lld", (long long)op->value); break;
        case CDISASM_V850_OPK_HEX:
        case CDISASM_V850_OPK_PCREL:
        case CDISASM_V850_OPK_PCNEG: snprintf(buf, size, "0x%x", (unsigned)(uint32_t)op->value); break;
        case CDISASM_V850_OPK_MEM: snprintf(buf, size, "%lld[%s]", (long long)op->value, v850_reg(op->reg)); break;
        case CDISASM_V850_OPK_MEMI: snprintf(buf, size, "[%s]", v850_reg(op->reg)); break;
        case CDISASM_V850_OPK_LIST: v850_list(buf, size, (uint32_t)op->value); break;
        case CDISASM_V850_OPK_COND: snprintf(buf, size, "%s", cdisasm_v850_cond_name((uint32_t)op->value & 15u)); break;
        case CDISASM_V850_OPK_FCOND: snprintf(buf, size, "%s", cdisasm_v850_fcond_name((uint32_t)op->value & 15u)); break;
        case CDISASM_V850_OPK_SREG:
            /* objdump: "<invalid s-reg number>" for selID != 0; cdisasm prints the regID */
            if (op->reg == 0u) snprintf(buf, size, "%s", cdisasm_v850_sreg_name((uint32_t)op->value & 31u));
            else snprintf(buf, size, "%u", (unsigned)(op->value & 31));
            break;
        case CDISASM_V850_OPK_CACHE:
            n = cdisasm_v850_cache_name((uint32_t)op->value);
            if (n) snprintf(buf, size, "%s", n);
            else snprintf(buf, size, "%u", (unsigned)op->value);
            break;
        case CDISASM_V850_OPK_PREF:
            n = cdisasm_v850_pref_name((uint32_t)op->value);
            if (n) snprintf(buf, size, "%s", n);
            else snprintf(buf, size, "%u", (unsigned)op->value);
            break;
        case CDISASM_V850_OPK_RANGE: snprintf(buf, size, "%s-%s", v850_reg((uint64_t)op->value), v850_reg(op->reg)); break;
        case CDISASM_V850_OPK_WIDTH: snprintf(buf, size, "%llu", (unsigned long long)(uint64_t)op->value); break;
        default: return 0;
    }
    return strlen(buf);
}

size_t CDISASM_CALL cdisasm_v850_format_operand(const cdisasm_v850_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                               size_t capacity)
{
    char buf[96];
    (void)options;
    if (text && capacity) text[0] = 0;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_V850_MAX_OPERANDS) return 0;
    if (!v850_operand_text(&instruction->operand[index], buf, sizeof(buf))) return 0;
    return v850_put(text, capacity, 0, buf);
}

size_t CDISASM_CALL cdisasm_v850_format(const cdisasm_v850_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    const char *name;
    size_t at = 0;
    uint32_t i;
    char buf[96];
    (void)options;
    if (text && capacity) text[0] = 0;
    if (!instruction || !instruction->length) return 0;
    name = cdisasm_v850_name(instruction->name_id);
    if (!name) return 0;
    at = v850_put(text, capacity, at, name);
    for (i = 0; i < instruction->operand_count && i < CDISASM_V850_MAX_OPERANDS; ++i) {
        if (!v850_operand_text(&instruction->operand[i], buf, sizeof(buf))) return 0;
        at = v850_put(text, capacity, at, i ? ", " : " ");
        at = v850_put(text, capacity, at, buf);
    }
    return at;
}
