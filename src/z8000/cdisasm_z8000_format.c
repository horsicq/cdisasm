/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Zilog Z8000 text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_z8000.h"

#include <stdio.h>
#include <string.h>

static const char *const z8000_cc[16] = {"f", "lt", "le", "ule", "ov/pe", "mi", "eq", "c/ult", "t", "ge", "gt", "ugt", "nov/po", "pl", "ne", "nc/uge"};
static const char *const z8000_ctl[8] = {"<invld>", "flags", "fcw", "refresh", "psapseg", "psapoff", "nspseg", "nspoff"};

const char *CDISASM_CALL cdisasm_z8000_condition_name(uint32_t cc)
{
    return cc < 16 ? z8000_cc[cc] : NULL;
}

const char *CDISASM_CALL cdisasm_z8000_control_name(uint32_t reg)
{
    return reg < 8 ? z8000_ctl[reg] : NULL;
}

/* RA: "rN" or "rrN" */
static int z8000_ra(char *t, size_t c, uint32_t reg, int seg)
{
    return snprintf(t, c, seg ? "rr%u" : "r%u", (unsigned)reg);
}

static size_t z8000_operand(const cdisasm_z8000_operand *op, int seg, char *t, size_t c)
{
    int n = 0;
    switch (op->type) {
        case CDISASM_Z8000_OP_R8: n = snprintf(t, c, "r%c%u", op->reg & 8 ? 'l' : 'h', (unsigned)(op->reg & 7)); break;
        case CDISASM_Z8000_OP_R16: n = snprintf(t, c, "r%u", (unsigned)op->reg); break;
        case CDISASM_Z8000_OP_R32: n = snprintf(t, c, "rr%u", (unsigned)op->reg); break;
        case CDISASM_Z8000_OP_R64: n = snprintf(t, c, "rq%u", (unsigned)op->reg); break;
        case CDISASM_Z8000_OP_RA: n = z8000_ra(t, c, op->reg, seg); break;
        case CDISASM_Z8000_OP_IR: n = snprintf(t, c, seg ? "@rr%u" : "@r%u", (unsigned)op->reg); break;
        case CDISASM_Z8000_OP_IO: n = snprintf(t, c, "@r%u", (unsigned)op->reg); break;
        case CDISASM_Z8000_OP_DA: n = snprintf(t, c, "0x%x", (unsigned)op->value); break;
        case CDISASM_Z8000_OP_X: n = snprintf(t, c, "0x%x(r%u)", (unsigned)op->value, (unsigned)op->index); break;
        case CDISASM_Z8000_OP_BA: n = snprintf(t, c, seg ? "rr%u(#0x%x)" : "r%u(#0x%x)", (unsigned)op->reg, (unsigned)op->value); break;
        case CDISASM_Z8000_OP_BX: n = snprintf(t, c, seg ? "rr%u(r%u)" : "r%u(r%u)", (unsigned)op->reg, (unsigned)op->index); break;
        case CDISASM_Z8000_OP_IM8:
        case CDISASM_Z8000_OP_IM16:
        case CDISASM_Z8000_OP_IM32:
        case CDISASM_Z8000_OP_IMF:
        case CDISASM_Z8000_OP_IMF1:
        case CDISASM_Z8000_OP_SHL:
        case CDISASM_Z8000_OP_SHR: n = snprintf(t, c, "#0x%x", (unsigned)op->value); break;
        case CDISASM_Z8000_OP_CC: n = snprintf(t, c, "%s", z8000_cc[op->value & 15u]); break;
        case CDISASM_Z8000_OP_FLAGS: {
            static const char *const names[4] = {"c", "z", "s", "p"};
            uint32_t b;
            t[0] = 0;
            for (b = 0; b < 4; ++b)
                if (op->value & (8u >> b)) n += snprintf(t + n, c > (size_t)n ? c - (size_t)n : 0, "%s%s", n ? "," : "", names[b]);
            break;
        }
        case CDISASM_Z8000_OP_INT:
            if (!(op->value & 2u) && !(op->value & 1u)) n = snprintf(t, c, "vi,nvi");
            else if (!(op->value & 2u)) n = snprintf(t, c, "vi");
            else if (!(op->value & 1u)) n = snprintf(t, c, "nvi");
            else if (c) t[0] = 0;
            break;
        case CDISASM_Z8000_OP_CTL: n = snprintf(t, c, "%s", z8000_ctl[op->value & 7u]); break;
        case CDISASM_Z8000_OP_CTLB: n = snprintf(t, c, "flags"); break;
        case CDISASM_Z8000_OP_REL7:
        case CDISASM_Z8000_OP_REL8:
        case CDISASM_Z8000_OP_REL12:
        case CDISASM_Z8000_OP_REL16: n = snprintf(t, c, "0x%llx", (unsigned long long)op->target); break;
        default:
            if (c) t[0] = 0;
            break;
    }
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_z8000_format_operand(const cdisasm_z8000_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                size_t capacity)
{
    char tmp[64];
    size_t n;
    (void)options;
    if (!instruction || index >= instruction->operand_count) return 0;
    n = z8000_operand(&instruction->operand[index], instruction->segmented != 0, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_z8000_format(const cdisasm_z8000_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t i;
    const char *name;
    int first = 1;
    if (!instruction || !instruction->length || instruction->form_id >= cdisasm_z8000_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_z8000_name(instruction->name_id);
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name ? name : "?");
    for (i = 0; i < instruction->operand_count && at < sizeof(buffer); ++i) {
        char op[64];
        size_t n = cdisasm_z8000_format_operand(instruction, i, options, op, sizeof(op));
        if (!n) continue;
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, "%s%s", first ? " " : (options & CDISASM_Z8000_FORMAT_SPACE) ? ", " : ",", op);
        first = 0;
    }
    if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
