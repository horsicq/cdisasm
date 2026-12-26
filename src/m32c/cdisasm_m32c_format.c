/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * M16C / M32C text, as GNU objdump prints it (labels with "0x"). */
#include "cdisasm/cdisasm_m32c.h"

#include <stdio.h>
#include <string.h>

static const char *m32c_reg(uint32_t reg)
{
    const char *name = cdisasm_m32c_register_name(reg);
    return name ? name : "?";
}

/* operand_count of a decoded instruction; a damaged structure must not make the formatter read past operand[] */
static uint32_t m32c_operand_count(const cdisasm_m32c_instruction *in)
{
    return in->operand_count < CDISASM_M32C_MAX_OPERANDS ? in->operand_count : CDISASM_M32C_MAX_OPERANDS;
}

static size_t m32c_operand_text(const cdisasm_m32c_operand *op, const cdisasm_m32c_operand *next, char *text, size_t capacity)
{
    char t[96], bit[24] = "";
    size_t n = 0;
    uint32_t i;
    const char *s;
    long long v = (long long)op->value;
    if (op->bit != CDISASM_M32C_NO_BIT) snprintf(bit, sizeof(bit), "%u,", (unsigned)op->bit);
    t[0] = 0;
    switch (op->mode) {
        case CDISASM_M32C_AM_FIXED:
            s = cdisasm_m32c_fixed_text((uint32_t)op->value);
            snprintf(t, sizeof(t), "%s", s ? s : "?");
            break;
        case CDISASM_M32C_AM_REG:
            if (op->kind == CDISASM_M32C_OPK_BIT && op->bitstyle == 1) snprintf(t, sizeof(t), "0x%llx,%s", v, m32c_reg(op->reg));
            else snprintf(t, sizeof(t), "%s%s", bit, m32c_reg(op->reg));
            break;
        case CDISASM_M32C_AM_AN: snprintf(t, sizeof(t), "%s[%s]", bit, m32c_reg(op->reg)); break;
        case CDISASM_M32C_AM_DSP_AN:
        case CDISASM_M32C_AM_DSP_SB: snprintf(t, sizeof(t), "%s0x%llx[%s]", bit, v, m32c_reg(op->reg)); break;
        case CDISASM_M32C_AM_DSP_FB:
        case CDISASM_M32C_AM_DSP_SP: snprintf(t, sizeof(t), "%s%lld[%s]", bit, v, m32c_reg(op->reg)); break;
        case CDISASM_M32C_AM_ABS: snprintf(t, sizeof(t), "%s0x%llx", bit, v); break;
        case CDISASM_M32C_AM_IMM:
            if (op->kind == CDISASM_M32C_OPK_IMM) {
                if (op->sub == CDISASM_M32C_IMM_HEX) snprintf(t, sizeof(t), "#0x%llx", v);
                else snprintf(t, sizeof(t), "#%lld", v);
            } else if (op->sub == CDISASM_M32C_FIMM_HEX) snprintf(t, sizeof(t), "#0x%llx", v);
            else if (op->sub == CDISASM_M32C_FIMM_PLAIN || op->sub == CDISASM_M32C_FIMM_BTSTS) snprintf(t, sizeof(t), "%lld", v);
            else if (op->sub == CDISASM_M32C_FIMM_BITNO)
                snprintf(t, sizeof(t), next && (next->mode == CDISASM_M32C_AM_REG || next->mode == CDISASM_M32C_AM_AN) ? "0x%llx" : "%lld", v);
            else snprintf(t, sizeof(t), "#%lld", v);
            break;
        case CDISASM_M32C_AM_LABEL: snprintf(t, sizeof(t), "0x%llx", (unsigned long long)op->value); break;
        case CDISASM_M32C_AM_CREG:
            s = cdisasm_m32c_creg_name(op->sub, (uint32_t)op->value);
            snprintf(t, sizeof(t), "%s", s ? s : "?");
            break;
        case CDISASM_M32C_AM_FLAG: snprintf(t, sizeof(t), "%c", "cdzsboiu"[op->value & 7]); break;
        case CDISASM_M32C_AM_REGLIST:
            /* printed from r0 to fb */
            if (!(s = cdisasm_m32c_reglist_name(op->sub, 0))) { /* not a decoded instruction */
                snprintf(t, sizeof(t), "?");
                break;
            }
            for (i = 0; i < 8u; ++i) {
                uint32_t b = s[0] == 'f' ? 7u - i : i;
                if (!(op->value >> b & 1)) continue;
                n += (size_t)snprintf(t + n, sizeof(t) - n, "%s%s", n ? "," : "", cdisasm_m32c_reglist_name(op->sub, b));
            }
            break;
        default: snprintf(t, sizeof(t), "?"); break;
    }
    if (text && capacity) snprintf(text, capacity, "%s", t);
    return strlen(t);
}

size_t CDISASM_CALL cdisasm_m32c_format_operand(const cdisasm_m32c_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    (void)options;
    if (!in || !in->length || index >= m32c_operand_count(in)) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    return m32c_operand_text(&in->operand[index], index + 1u < m32c_operand_count(in) ? &in->operand[index + 1u] : NULL, text, capacity);
}

size_t CDISASM_CALL cdisasm_m32c_format(const cdisasm_m32c_instruction *in, uint32_t options, char *text, size_t capacity)
{
    char buffer[256];
    size_t at;
    uint32_t i, printed = 0, count;
    const char *name;
    (void)options;
    if (!in || !in->length || !(name = cdisasm_m32c_name(in->name_id))) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name);
    count = m32c_operand_count(in);
    for (i = 0; i < count; ++i) {
        char t[104];
        if (in->operand[i].mode == CDISASM_M32C_AM_NONE) continue; /* KEY */
        m32c_operand_text(&in->operand[i], i + 1u < count ? &in->operand[i + 1u] : NULL, t, sizeof(t));
        if (!t[0]) continue; /* an empty register list */
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, "%s%s", printed ? "," : " ", t);
        ++printed;
    }
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
