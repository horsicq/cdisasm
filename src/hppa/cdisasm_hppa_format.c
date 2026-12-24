/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * PA-RISC text, as GNU objdump prints it. */
#include "cdisasm/cdisasm_hppa.h"

#include <stdio.h>
#include <string.h>

/* r2 = return pointer, r27 = data pointer, r28/r29 = return values, r30 = stack pointer */
static const char *const hppa_gpr[32] = {"r0",  "r1",  "rp",  "r3",  "r4",  "r5",  "r6",  "r7",  "r8",  "r9",   "r10",
                                         "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20",  "r21",
                                         "r22", "r23", "r24", "r25", "r26", "dp",  "ret0", "ret1", "sp", "r31"};
static const char *const hppa_gpr_numeric[32] = {"r0",  "r1",  "r2",  "r3",  "r4",  "r5",  "r6",  "r7",  "r8",  "r9",  "r10",
                                                 "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21",
                                                 "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31"};
/* control registers: cr0 recovery counter, cr8/9/12/13 protection IDs, cr10 coprocessor
 * configuration, cr11 shift amount, cr14 interruption vector, cr15 external interrupt
 * enable mask, cr16 interval timer, cr17-cr22 interruption state, cr23 external interrupt
 * request, cr24-cr31 temporaries */
static const char *const hppa_cr[32] = {"rctr", "cr1",  "cr2",  "cr3",  "cr4",  "cr5",  "cr6",  "cr7", "pidr1", "pidr2", "ccr",
                                        "sar",  "pidr3", "pidr4", "iva", "eiem", "itmr", "pcsq", "pcoq", "iir",  "isr",   "ior",
                                        "ipsw", "eirr", "tr0",  "tr1",  "tr2",  "tr3",  "tr4",  "tr5",  "tr6",   "tr7"};

/* Floating-point register index = register * 2 + (1 for the right half); fr0 to fr3
 * hold the status and exception registers, which objdump prints as fr0 and fpe1-fpe7. */
static const char *hppa_fpr_name(uint32_t index, uint32_t options, char *buffer, size_t capacity)
{
    if (index >= 64) return NULL;
    if (options & CDISASM_HPPA_FORMAT_PERCENT) {
        snprintf(buffer, capacity, "%%fr%u%s", (unsigned)(index >> 1), (index & 1u) ? "R" : "");
        return buffer;
    }
    if (index == 0) return "fr0";
    if (index < 8) {
        snprintf(buffer, capacity, "fpe%u", (unsigned)index);
        return buffer;
    }
    snprintf(buffer, capacity, "fr%u%s", (unsigned)(index >> 1), (index & 1u) ? "R" : "");
    return buffer;
}

const char *CDISASM_CALL cdisasm_hppa_register_name(uint32_t kind, uint32_t reg, uint32_t options)
{
    static char buffer[16];
    switch (kind) {
        case CDISASM_HPPA_TOKEN_GPR:
            if (reg >= 32) return NULL;
            if (options & CDISASM_HPPA_FORMAT_PERCENT) {
                snprintf(buffer, sizeof(buffer), "%%%s", (options & CDISASM_HPPA_FORMAT_NUMERIC) ? hppa_gpr_numeric[reg] : hppa_gpr[reg]);
                return buffer;
            }
            return (options & CDISASM_HPPA_FORMAT_NUMERIC) ? hppa_gpr_numeric[reg] : hppa_gpr[reg];
        case CDISASM_HPPA_TOKEN_FPR:
        case CDISASM_HPPA_TOKEN_FPR_HALF: return hppa_fpr_name(reg, options, buffer, sizeof(buffer));
        case CDISASM_HPPA_TOKEN_FPR_X:
            /* GNU objdump leaves out the R half of fmpyadd/fmpysub single operands */
            return hppa_fpr_name((options & CDISASM_HPPA_FORMAT_PERCENT) ? reg : (reg & ~1u), options, buffer, sizeof(buffer));
        case CDISASM_HPPA_TOKEN_SR:
        case CDISASM_HPPA_TOKEN_SR_OPT:
            if (reg >= 8) return NULL;
            snprintf(buffer, sizeof(buffer), "%ssr%u", (options & CDISASM_HPPA_FORMAT_PERCENT) ? "%" : "", (unsigned)reg);
            return buffer;
        case CDISASM_HPPA_TOKEN_CR:
            if (reg >= 32) return NULL;
            if (options & CDISASM_HPPA_FORMAT_PERCENT) {
                /* GNU as has no %rctr and %ccr: cr0 and cr10 by number */
                if ((options & CDISASM_HPPA_FORMAT_NUMERIC) || reg == 0 || reg == 10) snprintf(buffer, sizeof(buffer), "%%cr%u", (unsigned)reg);
                else snprintf(buffer, sizeof(buffer), "%%%s", hppa_cr[reg]);
                return buffer;
            }
            if (options & CDISASM_HPPA_FORMAT_NUMERIC) {
                snprintf(buffer, sizeof(buffer), "cr%u", (unsigned)reg);
                return buffer;
            }
            return hppa_cr[reg];
        default: return NULL;
    }
}

static size_t hppa_hex(char *text, size_t capacity, int64_t v, int is_signed, uint32_t options)
{
    const char *p = (options & CDISASM_HPPA_FORMAT_HEX_PREFIX) ? "0x" : "";
    int n;
    if (is_signed && v < 0) n = snprintf(text, capacity, "-%s%llx", p, (unsigned long long)(0 - (uint64_t)v));
    else n = snprintf(text, capacity, "%s%llx", p, (unsigned long long)(uint64_t)v);
    return n < 0 ? 0 : (size_t)n;
}

static size_t hppa_field(const cdisasm_hppa_instruction *in, const cdisasm_hppa_field_value *f, uint32_t options, char *text, size_t capacity)
{
    const cdisasm_hppa_token *tok = &cdisasm_hppa_tokens()[f->token];
    const char *s;
    char reg[16];
    int n = 0;
    if (capacity) text[0] = 0;
    switch (f->kind) {
        case CDISASM_HPPA_TOKEN_GPR:
        case CDISASM_HPPA_TOKEN_FPR:
        case CDISASM_HPPA_TOKEN_FPR_HALF:
        case CDISASM_HPPA_TOKEN_FPR_X:
        case CDISASM_HPPA_TOKEN_SR:
        case CDISASM_HPPA_TOKEN_CR:
            s = cdisasm_hppa_register_name(f->kind, f->reg, options);
            snprintf(reg, sizeof(reg), "%s", s ? s : "?");
            n = snprintf(text, capacity, "%s", reg);
            break;
        case CDISASM_HPPA_TOKEN_SR_OPT:
            if (!f->reg) break;
            s = cdisasm_hppa_register_name(CDISASM_HPPA_TOKEN_SR, f->reg, options);
            n = snprintf(text, capacity, "%s,", s ? s : "?");
            break;
        case CDISASM_HPPA_TOKEN_UHEX: return hppa_hex(text, capacity, f->value, 0, options);
        case CDISASM_HPPA_TOKEN_SHEX: return hppa_hex(text, capacity, f->value, 1, options);
        case CDISASM_HPPA_TOKEN_UHEX_SUB: return hppa_hex(text, capacity, f->value, 1, options);
        case CDISASM_HPPA_TOKEN_UDEC: n = snprintf(text, capacity, "%llu", (unsigned long long)(uint64_t)f->value); break;
        case CDISASM_HPPA_TOKEN_SDEC: n = snprintf(text, capacity, "%lld", (long long)f->value); break;
        case CDISASM_HPPA_TOKEN_UDEC_SUB: n = snprintf(text, capacity, "%lld", (long long)f->value); break;
        case CDISASM_HPPA_TOKEN_REL: n = snprintf(text, capacity, "0x%llx", (unsigned long long)f->target); break;
        case CDISASM_HPPA_TOKEN_TABLE:
            s = cdisasm_hppa_table_entry(tok->table, (uint32_t)f->value);
            n = snprintf(text, capacity, "%s", s ? s : "(null)");
            break;
        default: break;
    }
    (void)in;
    return n < 0 ? 0 : (size_t)n;
}

size_t CDISASM_CALL cdisasm_hppa_format_field(const cdisasm_hppa_instruction *instruction, uint32_t index, uint32_t options, char *text, size_t capacity)
{
    char tmp[64];
    size_t n;
    if (!instruction || index >= instruction->field_count) return 0;
    n = hppa_field(instruction, &instruction->field[index], options, tmp, sizeof(tmp));
    if (text && capacity) snprintf(text, capacity, "%s", tmp);
    return n;
}

size_t CDISASM_CALL cdisasm_hppa_format(const cdisasm_hppa_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    char buffer[192];
    size_t at = 0;
    uint32_t k = 0;
    const uint8_t *t;
    if (!instruction || instruction->form_id >= cdisasm_hppa_form_count()) {
        if (text && capacity) text[0] = 0;
        return 0;
    }
    for (t = cdisasm_hppa_templates() + cdisasm_hppa_forms()[instruction->form_id].text; *t && at < sizeof(buffer) - 1; ++t) {
        if (*t == CDISASM_HPPA_TEMPLATE_TOKEN) {
            ++t;
            if (k < instruction->field_count) at += hppa_field(instruction, &instruction->field[k], options, buffer + at, sizeof(buffer) - at);
            ++k;
            if (at >= sizeof(buffer)) at = sizeof(buffer) - 1;
            continue;
        }
        buffer[at++] = (char)*t;
    }
    buffer[at] = 0;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}
