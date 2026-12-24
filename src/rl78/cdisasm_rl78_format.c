/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * RL78 text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_rl78.h"

#include <stdio.h>
#include <string.h>

static const char *const rl78_mems[4] = {"[hl]", "[de]", "[hl+b]", "[hl+c]"};

static size_t rl78_operand_text(const cdisasm_rl78_operand *op, char *text, size_t capacity)
{
    char t[48];
    const char *es = op->es ? "es:" : "";
    const char *name;
    uint32_t w = op->raw;
    switch (op->kind) {
        case CDISASM_RL78_OPK_IMM8: snprintf(t, sizeof(t), "#%u", (unsigned)w); break;
        case CDISASM_RL78_OPK_IMM16: snprintf(t, sizeof(t), w < 1000u ? "#%u" : "#0x%x", (unsigned)w); break;
        case CDISASM_RL78_OPK_SADDR:
        case CDISASM_RL78_OPK_SFRX: snprintf(t, sizeof(t), "0x%llx", (unsigned long long)op->value); break;
        case CDISASM_RL78_OPK_SFR:
        case CDISASM_RL78_OPK_SFRP:
            name = op->kind == CDISASM_RL78_OPK_SFR ? cdisasm_rl78_sfr_name(w) : cdisasm_rl78_sfrp_name(w);
            if (name) snprintf(t, sizeof(t), "%s", name);
            else snprintf(t, sizeof(t), "0x%llx", (unsigned long long)op->value);
            break;
        case CDISASM_RL78_OPK_ABS16W:
            if (w == 0xFFF8u) {
                snprintf(t, sizeof(t), "%ssp", es);
                break;
            }
            /* fall through */
        case CDISASM_RL78_OPK_ABS16:
        case CDISASM_RL78_OPK_ABS16N:
        case CDISASM_RL78_OPK_ABS16C: snprintf(t, sizeof(t), "%s!0x%llx", es, (unsigned long long)op->value); break;
        case CDISASM_RL78_OPK_ABS20: snprintf(t, sizeof(t), "!!0x%x", (unsigned)w); break;
        case CDISASM_RL78_OPK_REL8: snprintf(t, sizeof(t), "$0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_RL78_OPK_REL16: snprintf(t, sizeof(t), "$!0x%llx", (unsigned long long)(uint64_t)op->value); break;
        case CDISASM_RL78_OPK_HLD: snprintf(t, sizeof(t), "%s[hl+%u]", es, (unsigned)w); break;
        case CDISASM_RL78_OPK_DED: snprintf(t, sizeof(t), "%s[de+%u]", es, (unsigned)w); break;
        case CDISASM_RL78_OPK_SPD:
        case CDISASM_RL78_OPK_SPDN: snprintf(t, sizeof(t), "%s[sp+%u]", es, (unsigned)w); break;
        case CDISASM_RL78_OPK_WB: snprintf(t, sizeof(t), "%s%u[b]", es, (unsigned)w); break;
        case CDISASM_RL78_OPK_WC: snprintf(t, sizeof(t), "%s%u[c]", es, (unsigned)w); break;
        case CDISASM_RL78_OPK_WBC: snprintf(t, sizeof(t), "%s%u[bc]", es, (unsigned)w); break;
        case CDISASM_RL78_OPK_REG: snprintf(t, sizeof(t), "%s", cdisasm_rl78_register_name(w) ? cdisasm_rl78_register_name(w) : "?"); break;
        case CDISASM_RL78_OPK_SHIFT: snprintf(t, sizeof(t), "%u", (unsigned)w); break;
        case CDISASM_RL78_OPK_CALLT: snprintf(t, sizeof(t), "[0x%x]", (unsigned)w); break;
        case CDISASM_RL78_OPK_BANK: snprintf(t, sizeof(t), "rb%u", (unsigned)w); break;
        case CDISASM_RL78_OPK_MEM: snprintf(t, sizeof(t), "%s%s", es, rl78_mems[w & 3u]); break;
        default: snprintf(t, sizeof(t), "?"); break;
    }
    if (op->bit != CDISASM_RL78_NO_BIT) {
        size_t n = strlen(t);
        snprintf(t + n, sizeof(t) - n, ".%u", (unsigned)op->bit);
    }
    if (text && capacity) snprintf(text, capacity, "%s", t);
    return strlen(t);
}

size_t CDISASM_CALL cdisasm_rl78_format_operand(const cdisasm_rl78_instruction *in, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    (void)options;
    if (!in || !in->length || index >= in->operand_count) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    return rl78_operand_text(&in->operand[index], text, capacity);
}

size_t CDISASM_CALL cdisasm_rl78_format(const cdisasm_rl78_instruction *in, uint32_t options, char *text, size_t capacity)
{
    char buffer[160];
    size_t at;
    uint32_t i;
    const char *name;
    (void)options;
    if (!in || !in->length || !(name = cdisasm_rl78_name(in->name_id))) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    at = (size_t)snprintf(buffer, sizeof(buffer), "%s", name);
    for (i = 0; i < in->operand_count; ++i) {
        char t[64];
        rl78_operand_text(&in->operand[i], t, sizeof(t));
        at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, "%s%s", i ? ", " : " ", t);
    }
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
