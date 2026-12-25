/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * TMS320C54x decoder: a table of forms (tools/data/tic54x/), looked up per
 * distinct mask of the opcode word, the mask with the most fixed bits first. */
#include "cdisasm/cdisasm_tic54x.h"

#include <stdio.h>
#include <string.h>

#include "generated/tic54x_forms.inc"

/* Memory-mapped register names as objdump prints them (TI's names; 0x1f prints "m1f"). */
static const char *const tic54x_mmr[0x59] = {
    "imr", "ifr", NULL, NULL, NULL, NULL, "st0", "st1",
    "al", "ah", "ag", "bl", "bh", "bg", "t", "trn",
    "ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7",
    "sp", "bk", "brc", "rsa", "rea", "pmst", "xpc", "m1f",
    "drr0", "dxr0", "spc0", "spce0", "tim", "prd", "tcr", NULL,
    "swwsr", "bscr", NULL, NULL, "hpic", NULL, NULL, NULL,
    "drr1", "dxr1", "spc1", "tcsr", "trta", "trad", NULL, NULL,
    "axr0", "bkx0", "arr0", "bkr0", "axr1", "bkx1", "arr1", "bkr1",
    "bdrr1", "bdxr1", "bspc1", "bspce1", NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    "clkmd"};
static const char *const tic54x_registers[CDISASM_TIC54X_REG_COUNT] = {"t", "trn", "asm", "ts", "dp", "arp"};
static const char *const tic54x_st0_bits[16] = {NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "ovb", "ova", "c", "tc", NULL, NULL, NULL};
static const char *const tic54x_st1_bits[16] = {NULL, NULL, NULL, NULL, NULL, "cmpt", "frct", "c16", "sxm", "ovm", NULL, "intm", "hm", "xf", "cpl", "braf"};
static const char *const tic54x_cc[16] = {"??", "??", "ageq", "alt", "aneq", "aeq", "agt", "aleq", "??", "??", "bgeq", "blt", "bneq", "beq", "bgt", "bleq"};

const char *CDISASM_CALL cdisasm_tic54x_mmr_name(uint32_t address)
{
    return address < sizeof(tic54x_mmr) / sizeof(tic54x_mmr[0]) ? tic54x_mmr[address] : NULL;
}

const char *CDISASM_CALL cdisasm_tic54x_register_name(uint32_t reg)
{
    return reg < CDISASM_TIC54X_REG_COUNT ? tic54x_registers[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_tic54x_status_bit_name(uint32_t status, uint32_t bit)
{
    if (status > 1u || bit > 15u) return NULL;
    return status ? tic54x_st1_bits[bit] : tic54x_st0_bits[bit];
}

const char *CDISASM_CALL cdisasm_tic54x_cc_name(uint32_t cc)
{
    return cc < 16u ? tic54x_cc[cc] : NULL;
}

size_t CDISASM_CALL cdisasm_tic54x_condition_text(uint32_t cond, char *text, size_t capacity)
{
    char buffer[40];
    size_t at = 0;
    const char *part[3] = {NULL, NULL, NULL};
    char acc[8];
    uint32_t i, n = 0;
    cond &= 0xFFu;
    if (!(cond & 0x7Fu)) {
        part[n++] = "unc";
    } else if (cond & 0x40u) {
        /* accumulator tests: bit 3 a/b, bits 2..0 comparison with 0, bit 5 overflow test, bit 4 its sense */
        static const char *const test[8] = {NULL, "??", "geq", "lt", "neq", "eq", "gt", "leq"};
        char ab = (cond & 8u) ? 'b' : 'a';
        if (test[cond & 7u]) {
            snprintf(acc, sizeof(acc), "%c%s", ab, test[cond & 7u]);
            part[n++] = acc;
        }
        if (cond & 0x20u) part[n++] = (cond & 0x10u) ? (ab == 'a' ? "aov" : "bov") : (ab == 'a' ? "anov" : "bnov");
    } else {
        /* status tests: TC (bits 5..4), C (3..2), BIO (1..0); 3 tests "set", 1 and 2 "clear" */
        static const char *const tc[4] = {NULL, "ntc", "ntc", "tc"}, *const c[4] = {NULL, "nc", "nc", "c"}, *const bio[4] = {NULL, "nbio", "nbio", "bio"};
        if (tc[(cond >> 4) & 3u]) part[n++] = tc[(cond >> 4) & 3u];
        if (c[(cond >> 2) & 3u]) part[n++] = c[(cond >> 2) & 3u];
        if (bio[cond & 3u]) part[n++] = bio[cond & 3u];
    }
    buffer[0] = 0;
    for (i = 0; i < n; ++i) at += (size_t)snprintf(buffer + at, sizeof(buffer) - at, "%s%s", i ? ", " : "", part[i]);
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return at;
}

static int tic54x_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_tic54x_cpu_name(cdisasm_tic54x_cpu_id cpu_id)
{
    return cpu_id == CDISASM_TIC54X_CPU_C54X ? "tms320c54x" : NULL;
}

cdisasm_tic54x_cpu_id CDISASM_CALL cdisasm_tic54x_cpu_from_name(const char *name)
{
    if (!name) return 0;
    if (tic54x_lower_equal(name, "tms320c54x") || tic54x_lower_equal(name, "c54x") || tic54x_lower_equal(name, "tic54x")) return CDISASM_TIC54X_CPU_C54X;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_tic54x_cpu_decode_flag_mask(cdisasm_tic54x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode & ~(uint32_t)CDISASM_TIC54X_MODE_BIG) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cdisasm_tic54x_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_tic54x_form_count(void)
{
    return CDISASM_TIC54X_FORM_COUNT;
}

const cdisasm_tic54x_form *CDISASM_CALL cdisasm_tic54x_forms(void)
{
    return tic54x_forms;
}

const char *CDISASM_CALL cdisasm_tic54x_name(uint32_t name_id)
{
    return name_id < CDISASM_TIC54X_NAME_COUNT ? tic54x_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_tic54x_name_count(void)
{
    return CDISASM_TIC54X_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_tic54x_find_form(uint32_t opcode)
{
    uint32_t m;
    if (opcode > 0xFFFFu) return 0xFFFFFFFFu;
    for (m = 0; m < TIC54X_MASK_COUNT; ++m) {
        uint32_t key = opcode & tic54x_masks[m];
        uint32_t lo = tic54x_first[m], hi = tic54x_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (tic54x_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < tic54x_first[m + 1] && tic54x_match[lo] == key) return tic54x_form_of[lo];
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_tic54x_find_form2(uint32_t opcode, uint32_t second)
{
    uint32_t id = cdisasm_tic54x_find_form(opcode), i;
    if (id == 0xFFFFFFFFu || !tic54x_forms[id].mask2) return id;
    for (i = 0; i < CDISASM_TIC54X_FORM_COUNT; ++i)
        if (tic54x_forms[i].mask2 && tic54x_forms[i].match == tic54x_forms[id].match && (second & tic54x_forms[i].mask2) == tic54x_forms[i].match2) return i;
    return 0xFFFFFFFFu;
}

static int tic54x_has_smem(const cdisasm_tic54x_form *form)
{
    uint32_t i;
    for (i = 0; i < form->kind_count; ++i)
        if (form->kind[i] == CDISASM_TIC54X_OPK_SMEM) return 1;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_tic54x_length(uint32_t opcode)
{
    uint32_t id = cdisasm_tic54x_find_form(opcode);
    if (id == 0xFFFFFFFFu) return 0;
    return (uint32_t)tic54x_forms[id].words + ((tic54x_has_smem(&tic54x_forms[id]) && (opcode & 0xE0u) == 0xE0u) ? 1u : 0u);
}

static int32_t tic54x_sext(uint32_t value, unsigned bits)
{
    uint32_t sign = UINT32_C(1) << (bits - 1);
    value &= (sign << 1) - 1u;
    return (int32_t)((value ^ sign) - sign);
}

static void tic54x_xymem(uint32_t field, cdisasm_tic54x_operand *op)
{
    static const uint8_t mode[4] = {CDISASM_TIC54X_MOD_PLAIN, CDISASM_TIC54X_MOD_DEC, CDISASM_TIC54X_MOD_INC, CDISASM_TIC54X_MOD_ADD0_CIRC};
    op->type = CDISASM_TIC54X_OP_INDIRECT;
    op->mode = mode[(field >> 2) & 3u];
    op->reg = (uint8_t)(2u + (field & 3u));
}

uint32_t CDISASM_CALL cdisasm_tic54x_decode_words(const uint16_t *words, size_t word_count, uint64_t address, cdisasm_tic54x_instruction *in)
{
    static const uint8_t idle_k[4] = {1, 3, 2, 3};
    const cdisasm_tic54x_form *form;
    uint32_t id, w, length, lk = 0, ext = 0, i, n = 0;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    in->name2_id = CDISASM_TIC54X_NO_NAME;
    if (!words || !word_count) return 0;
    w = words[0];
    id = cdisasm_tic54x_find_form(w);
    if (id == 0xFFFFFFFFu) return 0;
    form = &tic54x_forms[id];
    length = cdisasm_tic54x_length(w);
    if (word_count < length) return 0;
    if (length > form->words) lk = words[1];
    if (form->words == 2) ext = words[length - 1];
    if (form->mask2) {
        id = cdisasm_tic54x_find_form2(w, ext);
        if (id == 0xFFFFFFFFu) return 0;
        form = &tic54x_forms[id];
    }
    in->address = address;
    for (i = 0; i < length; ++i) in->words[i] = words[i];
    in->word_count = (uint8_t)length;
    in->size = (uint8_t)(2u * length);
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->name2_id = form->name2_id;
    in->flags = form->form_flags;
    for (i = 0; i < form->kind_count; ++i) {
        cdisasm_tic54x_operand *op = &in->operand[n];
        uint32_t a8 = (w >> 8) & 1u, a9 = (w >> 9) & 1u, x8 = (ext >> 8) & 1u, x9 = (ext >> 9) & 1u;
        switch (form->kind[i]) {
            case CDISASM_TIC54X_OPK_SMEM:
                if (!(w & 0x80u)) op->type = CDISASM_TIC54X_OP_DIRECT, op->value = (int32_t)(w & 0x7Fu);
                else if (((w >> 3) & 15u) == CDISASM_TIC54X_MOD_ABSOLUTE) op->type = CDISASM_TIC54X_OP_ABSOLUTE, op->value = (int32_t)lk;
                else op->type = CDISASM_TIC54X_OP_INDIRECT, op->mode = (uint8_t)((w >> 3) & 15u), op->reg = (uint8_t)(w & 7u), op->value = (int32_t)lk;
                break;
            case CDISASM_TIC54X_OPK_MMR: op->type = CDISASM_TIC54X_OP_MMR, op->value = (int32_t)(w & 0x7Fu); break;
            case CDISASM_TIC54X_OPK_MMRX: op->type = CDISASM_TIC54X_OP_MMR, op->value = (int32_t)(0x10u + ((w >> 4) & 15u)); break;
            case CDISASM_TIC54X_OPK_MMRY: op->type = CDISASM_TIC54X_OP_MMR, op->value = (int32_t)(0x10u + (w & 15u)); break;
            case CDISASM_TIC54X_OPK_XMEM: tic54x_xymem(w >> 4, op); break;
            case CDISASM_TIC54X_OPK_YMEM: tic54x_xymem(w, op); break;
            case CDISASM_TIC54X_OPK_A8: op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)a8; break;
            case CDISASM_TIC54X_OPK_A9: op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)a9; break;
            case CDISASM_TIC54X_OPK_A8N: op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)(a8 ^ 1u); break;
            case CDISASM_TIC54X_OPK_DOPT:
                if (a8 == a9) continue;
                op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)a8;
                break;
            case CDISASM_TIC54X_OPK_LA: op->type = CDISASM_TIC54X_OP_ACC, op->reg = 0; break;
            case CDISASM_TIC54X_OPK_LB: op->type = CDISASM_TIC54X_OP_ACC, op->reg = 1; break;
            case CDISASM_TIC54X_OPK_T: op->type = CDISASM_TIC54X_OP_REG, op->reg = CDISASM_TIC54X_REG_T; break;
            case CDISASM_TIC54X_OPK_TRN: op->type = CDISASM_TIC54X_OP_REG, op->reg = CDISASM_TIC54X_REG_TRN; break;
            case CDISASM_TIC54X_OPK_ASM: op->type = CDISASM_TIC54X_OP_REG, op->reg = CDISASM_TIC54X_REG_ASM; break;
            case CDISASM_TIC54X_OPK_TS: op->type = CDISASM_TIC54X_OP_REG, op->reg = CDISASM_TIC54X_REG_TS; break;
            case CDISASM_TIC54X_OPK_DP: op->type = CDISASM_TIC54X_OP_REG, op->reg = CDISASM_TIC54X_REG_DP; break;
            case CDISASM_TIC54X_OPK_ARP: op->type = CDISASM_TIC54X_OP_REG, op->reg = CDISASM_TIC54X_REG_ARP; break;
            case CDISASM_TIC54X_OPK_S16: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = 16; break;
            case CDISASM_TIC54X_OPK_SHIFT:
                if (!(w & 0x1Fu)) continue;
                op->type = CDISASM_TIC54X_OP_NUMBER, op->value = tic54x_sext(w, 5);
                break;
            case CDISASM_TIC54X_OPK_SHIFTA: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = tic54x_sext(w, 5); break;
            case CDISASM_TIC54X_OPK_SHFT:
                if (!(w & 0xFu)) continue;
                op->type = CDISASM_TIC54X_OP_NUMBER, op->value = (int32_t)(w & 0xFu);
                break;
            case CDISASM_TIC54X_OPK_SHFTA:
            case CDISASM_TIC54X_OPK_BITC: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = (int32_t)(w & 0xFu); break;
            case CDISASM_TIC54X_OPK_K8: op->type = CDISASM_TIC54X_OP_IMM, op->value = (int32_t)(w & 0xFFu); break;
            case CDISASM_TIC54X_OPK_K9: op->type = CDISASM_TIC54X_OP_IMM, op->value = (int32_t)(w & 0x1FFu); break;
            case CDISASM_TIC54X_OPK_K3: op->type = CDISASM_TIC54X_OP_IMM, op->value = (int32_t)(w & 7u); break;
            case CDISASM_TIC54X_OPK_K5S: op->type = CDISASM_TIC54X_OP_IMM, op->value = tic54x_sext(w, 5); break;
            case CDISASM_TIC54X_OPK_FRAME: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = tic54x_sext(w, 8); break;
            case CDISASM_TIC54X_OPK_K5: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = (int32_t)(w & 0x1Fu); break;
            case CDISASM_TIC54X_OPK_LKS: op->type = CDISASM_TIC54X_OP_IMM, op->value = tic54x_sext(ext, 16); break;
            case CDISASM_TIC54X_OPK_LKU: op->type = CDISASM_TIC54X_OP_IMM, op->value = (int32_t)ext; break;
            case CDISASM_TIC54X_OPK_ADDR: op->type = CDISASM_TIC54X_OP_ADDRESS, op->value = (int32_t)ext; break;
            case CDISASM_TIC54X_OPK_PA: op->type = CDISASM_TIC54X_OP_PORT, op->value = (int32_t)ext; break;
            case CDISASM_TIC54X_OPK_FAR: op->type = CDISASM_TIC54X_OP_ADDRESS, op->value = (int32_t)((w & 0x7Fu) << 16 | ext); break;
            case CDISASM_TIC54X_OPK_COND: op->type = CDISASM_TIC54X_OP_COND, op->value = (int32_t)(w & 0xFFu); break;
            case CDISASM_TIC54X_OPK_CC4: op->type = CDISASM_TIC54X_OP_CC, op->value = (int32_t)(w & 0xFu); break;
            case CDISASM_TIC54X_OPK_CMPCC: op->type = CDISASM_TIC54X_OP_CMPCC, op->value = (int32_t)((w >> 8) & 3u); break;
            case CDISASM_TIC54X_OPK_AR: op->type = CDISASM_TIC54X_OP_AR, op->reg = (uint8_t)(w & 7u); break;
            case CDISASM_TIC54X_OPK_SBIT: op->type = CDISASM_TIC54X_OP_SBIT, op->reg = (uint8_t)a9, op->value = (int32_t)(w & 0xFu); break;
            case CDISASM_TIC54X_OPK_IDLEK: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = idle_k[(w >> 8) & 3u]; break;
            case CDISASM_TIC54X_OPK_XCN: op->type = CDISASM_TIC54X_OP_NUMBER, op->value = (int32_t)(1u + a9); break;
            case CDISASM_TIC54X_OPK_XSHIFT:
                if (!(ext & 0x1Fu)) continue;
                op->type = CDISASM_TIC54X_OP_NUMBER, op->value = tic54x_sext(ext, 5);
                break;
            case CDISASM_TIC54X_OPK_XA8: op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)x8; break;
            case CDISASM_TIC54X_OPK_XA9: op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)x9; break;
            case CDISASM_TIC54X_OPK_XDOPT:
                if (x8 == x9) continue;
                op->type = CDISASM_TIC54X_OP_ACC, op->reg = (uint8_t)x8;
                break;
            case CDISASM_TIC54X_OPK_PAR: in->parallel_split = (uint8_t)n; continue;
            default: continue;
        }
        if (op->type == CDISASM_TIC54X_OP_ADDRESS &&
            ((form->form_flags & (CDISASM_TIC54X_FORM_BRANCH | CDISASM_TIC54X_FORM_CALL)) || (form->form_flags & CDISASM_TIC54X_FORM_REPEAT))) {
            in->branch_target = (uint64_t)(uint32_t)op->value;
            in->has_target = 1;
        }
        ++n;
    }
    in->operand_count = (uint8_t)n;
    if (form->name2_id == CDISASM_TIC54X_NO_NAME) in->parallel_split = (uint8_t)n;
    return length;
}

uint32_t CDISASM_CALL cdisasm_tic54x_decode(cdisasm_tic54x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                           const cdisasm_decode_flags *flags, cdisasm_tic54x_instruction *instruction)
{
    uint16_t words[3] = {0, 0, 0};
    size_t count = code_size / 2, i;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    instruction->name2_id = CDISASM_TIC54X_NO_NAME;
    if (!cdisasm_tic54x_cpu_name(cpu_id) || !code || (mode & ~(uint32_t)CDISASM_TIC54X_MODE_BIG)) return 0;
    if (count > 3) count = 3;
    for (i = 0; i < count; ++i)
        words[i] = (mode & CDISASM_TIC54X_MODE_BIG) ? (uint16_t)((uint16_t)code[2 * i] << 8 | code[2 * i + 1]) : (uint16_t)((uint16_t)code[2 * i + 1] << 8 | code[2 * i]);
    return 2u * cdisasm_tic54x_decode_words(words, count, address, instruction);
}
