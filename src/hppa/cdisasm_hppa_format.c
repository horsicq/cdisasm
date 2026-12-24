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

/* Every name as a constant string (no static buffer, so formatting is
 * thread-safe and a returned name stays valid). Floating-point register
 * index = register * 2 + (1 for the right half); fr0 to fr3 hold the status
 * and exception registers, which objdump prints as fr0 and fpe1-fpe7. */
static const char *const hppa_gpr_percent[32] = {
    "%r0", "%r1", "%rp", "%r3", "%r4", "%r5", "%r6", "%r7",
    "%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15",
    "%r16", "%r17", "%r18", "%r19", "%r20", "%r21", "%r22", "%r23",
    "%r24", "%r25", "%r26", "%dp", "%ret0", "%ret1", "%sp", "%r31",
};
static const char *const hppa_gpr_numeric_percent[32] = {
    "%r0", "%r1", "%r2", "%r3", "%r4", "%r5", "%r6", "%r7",
    "%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15",
    "%r16", "%r17", "%r18", "%r19", "%r20", "%r21", "%r22", "%r23",
    "%r24", "%r25", "%r26", "%r27", "%r28", "%r29", "%r30", "%r31",
};
static const char *const hppa_fpr[64] = {
    "fr0", "fpe1", "fpe2", "fpe3", "fpe4", "fpe5", "fpe6", "fpe7",
    "fr4", "fr4R", "fr5", "fr5R", "fr6", "fr6R", "fr7", "fr7R",
    "fr8", "fr8R", "fr9", "fr9R", "fr10", "fr10R", "fr11", "fr11R",
    "fr12", "fr12R", "fr13", "fr13R", "fr14", "fr14R", "fr15", "fr15R",
    "fr16", "fr16R", "fr17", "fr17R", "fr18", "fr18R", "fr19", "fr19R",
    "fr20", "fr20R", "fr21", "fr21R", "fr22", "fr22R", "fr23", "fr23R",
    "fr24", "fr24R", "fr25", "fr25R", "fr26", "fr26R", "fr27", "fr27R",
    "fr28", "fr28R", "fr29", "fr29R", "fr30", "fr30R", "fr31", "fr31R",
};
static const char *const hppa_fpr_percent[64] = {
    "%fr0", "%fr0R", "%fr1", "%fr1R", "%fr2", "%fr2R", "%fr3", "%fr3R",
    "%fr4", "%fr4R", "%fr5", "%fr5R", "%fr6", "%fr6R", "%fr7", "%fr7R",
    "%fr8", "%fr8R", "%fr9", "%fr9R", "%fr10", "%fr10R", "%fr11", "%fr11R",
    "%fr12", "%fr12R", "%fr13", "%fr13R", "%fr14", "%fr14R", "%fr15", "%fr15R",
    "%fr16", "%fr16R", "%fr17", "%fr17R", "%fr18", "%fr18R", "%fr19", "%fr19R",
    "%fr20", "%fr20R", "%fr21", "%fr21R", "%fr22", "%fr22R", "%fr23", "%fr23R",
    "%fr24", "%fr24R", "%fr25", "%fr25R", "%fr26", "%fr26R", "%fr27", "%fr27R",
    "%fr28", "%fr28R", "%fr29", "%fr29R", "%fr30", "%fr30R", "%fr31", "%fr31R",
};
static const char *const hppa_sr[8] = {
    "sr0", "sr1", "sr2", "sr3", "sr4", "sr5", "sr6", "sr7",
};
static const char *const hppa_sr_percent[8] = {
    "%sr0", "%sr1", "%sr2", "%sr3", "%sr4", "%sr5", "%sr6", "%sr7",
};
static const char *const hppa_cr_numeric[32] = {
    "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7",
    "cr8", "cr9", "cr10", "cr11", "cr12", "cr13", "cr14", "cr15",
    "cr16", "cr17", "cr18", "cr19", "cr20", "cr21", "cr22", "cr23",
    "cr24", "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
};
static const char *const hppa_cr_numeric_percent[32] = {
    "%cr0", "%cr1", "%cr2", "%cr3", "%cr4", "%cr5", "%cr6", "%cr7",
    "%cr8", "%cr9", "%cr10", "%cr11", "%cr12", "%cr13", "%cr14", "%cr15",
    "%cr16", "%cr17", "%cr18", "%cr19", "%cr20", "%cr21", "%cr22", "%cr23",
    "%cr24", "%cr25", "%cr26", "%cr27", "%cr28", "%cr29", "%cr30", "%cr31",
};
static const char *const hppa_cr_percent[32] = {
    "%cr0", "%cr1", "%cr2", "%cr3", "%cr4", "%cr5", "%cr6", "%cr7",
    "%pidr1", "%pidr2", "%cr10", "%sar", "%pidr3", "%pidr4", "%iva", "%eiem",
    "%itmr", "%pcsq", "%pcoq", "%iir", "%isr", "%ior", "%ipsw", "%eirr",
    "%tr0", "%tr1", "%tr2", "%tr3", "%tr4", "%tr5", "%tr6", "%tr7",
};

const char *CDISASM_CALL cdisasm_hppa_register_name(uint32_t kind, uint32_t reg, uint32_t options)
{
    int percent = (options & CDISASM_HPPA_FORMAT_PERCENT) != 0, numeric = (options & CDISASM_HPPA_FORMAT_NUMERIC) != 0;
    switch (kind) {
        case CDISASM_HPPA_TOKEN_GPR:
            if (reg >= 32) return NULL;
            if (percent) return numeric ? hppa_gpr_numeric_percent[reg] : hppa_gpr_percent[reg];
            return numeric ? hppa_gpr_numeric[reg] : hppa_gpr[reg];
        case CDISASM_HPPA_TOKEN_FPR:
        case CDISASM_HPPA_TOKEN_FPR_HALF:
            if (reg >= 64) return NULL;
            return percent ? hppa_fpr_percent[reg] : hppa_fpr[reg];
        case CDISASM_HPPA_TOKEN_FPR_X:
            /* GNU objdump leaves out the R half of fmpyadd/fmpysub single operands */
            if (reg >= 64) return NULL;
            return percent ? hppa_fpr_percent[reg] : hppa_fpr[reg & ~1u];
        case CDISASM_HPPA_TOKEN_SR:
        case CDISASM_HPPA_TOKEN_SR_OPT:
            if (reg >= 8) return NULL;
            return percent ? hppa_sr_percent[reg] : hppa_sr[reg];
        case CDISASM_HPPA_TOKEN_CR:
            if (reg >= 32) return NULL;
            /* GNU as has no %rctr and %ccr: cr0 and cr10 by number */
            if (percent) return numeric ? hppa_cr_numeric_percent[reg] : hppa_cr_percent[reg];
            return numeric ? hppa_cr_numeric[reg] : hppa_cr[reg];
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
