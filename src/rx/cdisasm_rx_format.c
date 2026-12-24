/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas RX formatter: the text GNU objdump prints. */
#include "cdisasm/cdisasm_rx.h"

#include <stdio.h>
#include <string.h>

static const char *const rx_suffix_names[7] = {"", ".b", ".w", ".l", ".ub", ".uw", ".d"};

static size_t rx_put(char *text, size_t capacity, size_t at, const char *s)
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

/* objdump: values in -999..999 in decimal, others as 32-bit hexadecimal */
static void rx_number(char *buf, size_t size, int64_t v)
{
    int32_t s = (int32_t)(uint32_t)v;
    if (s >= -999 && s <= 999) snprintf(buf, size, "%d", (int)s);
    else snprintf(buf, size, "0x%x", (unsigned)(uint32_t)v);
}

static size_t rx_operand_text(const cdisasm_rx_operand *op, char *buf, size_t size)
{
    char num[24];
    buf[0] = 0;
    switch (op->type) {
        case CDISASM_RX_OP_REG: snprintf(buf, size, "r%u", (unsigned)op->reg); break;
        case CDISASM_RX_OP_MEM:
            if (op->has_disp) snprintf(buf, size, "%u[r%u]%s", (unsigned)(uint32_t)op->value, (unsigned)op->reg, rx_suffix_names[op->suffix % 7u]);
            else snprintf(buf, size, "[r%u]%s", (unsigned)op->reg, rx_suffix_names[op->suffix % 7u]);
            break;
        case CDISASM_RX_OP_IMM:
            rx_number(num, sizeof(num), op->value);
            snprintf(buf, size, "#%s", num);
            break;
        case CDISASM_RX_OP_TARGET: snprintf(buf, size, "0x%x", (unsigned)(uint32_t)op->value); break;
        case CDISASM_RX_OP_RANGE: snprintf(buf, size, "r%u-r%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_RX_OP_CREG: snprintf(buf, size, "%s", cdisasm_rx_creg_name(op->reg) ? cdisasm_rx_creg_name(op->reg) : "?"); break;
        case CDISASM_RX_OP_PSW: snprintf(buf, size, "%s", cdisasm_rx_psw_name(op->reg) ? cdisasm_rx_psw_name(op->reg) : "?"); break;
        case CDISASM_RX_OP_ACC: snprintf(buf, size, "a%u", (unsigned)op->reg); break;
        case CDISASM_RX_OP_INDEX: snprintf(buf, size, "[r%u, r%u]", (unsigned)op->reg2, (unsigned)op->reg); break;
        case CDISASM_RX_OP_POSTINC: snprintf(buf, size, "[r%u+]", (unsigned)op->reg); break;
        case CDISASM_RX_OP_PREDEC: snprintf(buf, size, "[-r%u]", (unsigned)op->reg); break;
        case CDISASM_RX_OP_IND: snprintf(buf, size, "[r%u]", (unsigned)op->reg); break;
        case CDISASM_RX_OP_DREG: snprintf(buf, size, "dr%u", (unsigned)op->reg); break;
        case CDISASM_RX_OP_DREGH: snprintf(buf, size, "drh%u", (unsigned)op->reg); break;
        case CDISASM_RX_OP_DREGL: snprintf(buf, size, "drl%u", (unsigned)op->reg); break;
        case CDISASM_RX_OP_DCREG: snprintf(buf, size, "%s", cdisasm_rx_dcreg_name(op->reg) ? cdisasm_rx_dcreg_name(op->reg) : "?"); break;
        case CDISASM_RX_OP_DRANGE: snprintf(buf, size, "dr%u-dr%u", (unsigned)op->reg, (unsigned)op->reg2); break;
        case CDISASM_RX_OP_DCRANGE:
            snprintf(buf, size, "%s-%s", cdisasm_rx_dcreg_name(op->reg) ? cdisasm_rx_dcreg_name(op->reg) : "?",
                     cdisasm_rx_dcreg_name(op->reg2) ? cdisasm_rx_dcreg_name(op->reg2) : "?");
            break;
        default: return 0;
    }
    return strlen(buf);
}

size_t CDISASM_CALL cdisasm_rx_format_operand(const cdisasm_rx_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char buf[64];
    (void)options;
    if (!instruction || index >= instruction->operand_count || index >= CDISASM_RX_MAX_OPERANDS) return 0;
    if (!rx_operand_text(&instruction->operand[index], buf, sizeof(buf))) return 0;
    return rx_put(text, capacity, 0, buf);
}

size_t CDISASM_CALL cdisasm_rx_format(const cdisasm_rx_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    const char *name;
    size_t at = 0;
    uint32_t i;
    char buf[64];
    (void)options;
    if (text && capacity) text[0] = 0;
    if (!instruction || !instruction->length) return 0;
    name = cdisasm_rx_name(instruction->name_id);
    if (!name) return 0;
    if (instruction->flags & CDISASM_RX_FLAG_NOP_ALIAS) at = rx_put(text, capacity, at, "nop ; ");
    at = rx_put(text, capacity, at, name);
    for (i = 0; i < instruction->operand_count && i < CDISASM_RX_MAX_OPERANDS; ++i) {
        if (!rx_operand_text(&instruction->operand[i], buf, sizeof(buf))) return 0;
        at = rx_put(text, capacity, at, i ? ", " : " ");
        at = rx_put(text, capacity, at, buf);
    }
    return at;
}
