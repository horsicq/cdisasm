/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * MCS-51 text in the common Intel/Keil style (see cdisasm_mcs51.h). */
#include "cdisasm/cdisasm_mcs51.h"

#include <stdio.h>
#include <string.h>

static size_t mcs51_put(char *text, size_t capacity, const char *s, int upper)
{
    size_t n = strlen(s), i;
    if (capacity) {
        size_t m = n < capacity ? n : capacity - 1u;
        for (i = 0; i < m; ++i) text[i] = upper && s[i] >= 'a' && s[i] <= 'z' ? (char)(s[i] - 'a' + 'A') : s[i];
        text[m] = 0;
    }
    return n;
}

static size_t mcs51_bit(const cdisasm_mcs51_instruction *in, uint32_t bit, uint32_t options, char *text, size_t capacity)
{
    int numeric = (options & CDISASM_MCS51_FORMAT_NUMERIC) != 0, upper = (options & CDISASM_MCS51_FORMAT_UPPER) != 0;
    uint32_t byte = bit < 0x80u ? 0x20u + (bit >> 3) : bit & 0xF8u;
    const char *name = numeric || !(options & CDISASM_MCS51_FORMAT_BITNAMES) ? NULL : cdisasm_mcs51_bit_name(in->cpu_id, bit);
    const char *sfr = numeric || bit < 0x80u ? NULL : cdisasm_mcs51_sfr_name(in->cpu_id, byte);
    char buffer[24];
    if (name) return mcs51_put(text, capacity, name, upper);
    /* numbers stay lower case ("0x2f.7"); names follow FORMAT_UPPER */
    if (options & CDISASM_MCS51_FORMAT_BITADDR) snprintf(buffer, sizeof(buffer), "0x%02x", (unsigned)bit);
    else if (sfr) snprintf(buffer, sizeof(buffer), "%s.%u", sfr, (unsigned)(bit & 7u));
    else snprintf(buffer, sizeof(buffer), "0x%02x.%u", (unsigned)byte, (unsigned)(bit & 7u));
    return mcs51_put(text, capacity, buffer, upper && sfr && !(options & CDISASM_MCS51_FORMAT_BITADDR));
}

static size_t mcs51_operand(const cdisasm_mcs51_instruction *in, const cdisasm_mcs51_operand *op, uint32_t options, char *text, size_t capacity)
{
    int upper = (options & CDISASM_MCS51_FORMAT_UPPER) != 0;
    char buffer[32];
    const char *fixed = NULL;
    int name = 1; /* a register or SFR name (FORMAT_UPPER applies), not a number */
    switch (op->kind) {
        case CDISASM_MCS51_KIND_A: fixed = "a"; break;
        case CDISASM_MCS51_KIND_C: fixed = "c"; break;
        case CDISASM_MCS51_KIND_AB: fixed = "ab"; break;
        case CDISASM_MCS51_KIND_DPTR: fixed = "dptr"; break;
        case CDISASM_MCS51_KIND_ATDPTR: fixed = "@dptr"; break;
        case CDISASM_MCS51_KIND_ATADPTR: fixed = "@a+dptr"; break;
        case CDISASM_MCS51_KIND_ATAPC: fixed = "@a+pc"; break;
        case CDISASM_MCS51_KIND_RN: snprintf(buffer, sizeof(buffer), "r%u", (unsigned)op->reg); break;
        case CDISASM_MCS51_KIND_ATRI: snprintf(buffer, sizeof(buffer), "@r%u", (unsigned)op->reg); break;
        case CDISASM_MCS51_KIND_DIRECT: {
            const char *sfr = options & CDISASM_MCS51_FORMAT_NUMERIC ? NULL : cdisasm_mcs51_sfr_name(in->cpu_id, op->value);
            if (sfr) fixed = sfr;
            else snprintf(buffer, sizeof(buffer), "0x%02x", (unsigned)op->value), name = 0;
            break;
        }
        case CDISASM_MCS51_KIND_BIT: return mcs51_bit(in, op->value, options, text, capacity);
        case CDISASM_MCS51_KIND_NBIT: {
            size_t n = mcs51_put(text, capacity, "/", 0);
            return n + mcs51_bit(in, op->value, options, capacity > 1 ? text + 1 : NULL, capacity > 1 ? capacity - 1u : 0);
        }
        case CDISASM_MCS51_KIND_IMM8: snprintf(buffer, sizeof(buffer), "#0x%02x", (unsigned)op->value), name = 0; break;
        case CDISASM_MCS51_KIND_IMM16: snprintf(buffer, sizeof(buffer), "#0x%04x", (unsigned)op->value), name = 0; break;
        case CDISASM_MCS51_KIND_REL:
            name = 0;
            if (options & CDISASM_MCS51_FORMAT_RELATIVE)
                snprintf(buffer, sizeof(buffer), op->offset < 0 ? "$-%d" : "$+%d", op->offset < 0 ? -op->offset : op->offset);
            else snprintf(buffer, sizeof(buffer), "0x%04x", (unsigned)op->value);
            break;
        case CDISASM_MCS51_KIND_ADDR11:
        case CDISASM_MCS51_KIND_ADDR16: snprintf(buffer, sizeof(buffer), "0x%04x", (unsigned)op->value), name = 0; break;
        default: fixed = "?"; break;
    }
    return mcs51_put(text, capacity, fixed ? fixed : buffer, upper && name);
}

size_t CDISASM_CALL cdisasm_mcs51_format_operand(const cdisasm_mcs51_instruction *instruction, uint32_t index, uint32_t options,
                                                char *text, size_t capacity)
{
    if (!instruction || !instruction->length || index >= instruction->operand_count) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    return mcs51_operand(instruction, &instruction->operand[index], options, text, text ? capacity : 0);
}

size_t CDISASM_CALL cdisasm_mcs51_format(const cdisasm_mcs51_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[96];
    size_t pos;
    uint32_t i;
    const char *name;
    if (!instruction || !instruction->length) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    name = cdisasm_mcs51_name(instruction->name_id);
    pos = mcs51_put(buffer, sizeof(buffer), name ? name : "?", (options & CDISASM_MCS51_FORMAT_UPPER) != 0);
    for (i = 0; i < instruction->operand_count && pos + 2u < sizeof(buffer); ++i) {
        pos += mcs51_put(buffer + pos, sizeof(buffer) - pos, i ? ", " : " ", 0);
        if (pos < sizeof(buffer)) pos += mcs51_operand(instruction, &instruction->operand[i], options, buffer + pos, sizeof(buffer) - pos);
    }
    if (pos >= sizeof(buffer)) pos = sizeof(buffer) - 1u;
    if (text && capacity) {
        size_t n = pos < capacity ? pos : capacity - 1u;
        memcpy(text, buffer, n);
        text[n] = 0;
    }
    return pos;
}
