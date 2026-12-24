/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* RISC-V formatter (GNU objdump conventions): "addi a0,a1,-1",
 * "lw a0,8(sp)", "lui a0,0x12345", "beq a0,a1,0x1008", "fadd.s fa0,fa1,fa2,rtz". */
#include "cdisasm/cdisasm_riscv.h"

#include <stdio.h>
#include <string.h>

typedef struct riscv_text {
    char *out;
    size_t capacity;
    size_t length;
    int ok;
} riscv_text;

static void riscv_put(riscv_text *t, const char *s)
{
    size_t n = strlen(s);
    if (!t->ok) return;
    if (t->length + n + 1 > t->capacity) {
        t->ok = 0;
        return;
    }
    memcpy(t->out + t->length, s, n + 1);
    t->length += n;
}

static void riscv_putf(riscv_text *t, const char *format, long long value)
{
    char buffer[48];
    snprintf(buffer, sizeof(buffer), format, value);
    riscv_put(t, buffer);
}

static void riscv_hex(riscv_text *t, uint64_t value)
{
    char buffer[32];
    snprintf(buffer, sizeof(buffer), "0x%llx", (unsigned long long)value);
    riscv_put(t, buffer);
}

static const char *const riscv_x_abi[32] = {"zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
                                            "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"};
static const char *const riscv_f_abi[32] = {"ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0",
                                            "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5",
                                            "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "ft8", "ft9", "ft10", "ft11"};

const char *CDISASM_CALL cdisasm_riscv_register_name(uint32_t type, uint32_t reg, uint32_t options)
{
    static const char *const x_num[32] = {"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                                          "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "x31"};
    static const char *const f_num[32] = {"f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15",
                                          "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31"};
    static const char *const v_num[32] = {"v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
                                          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31"};
    int numeric = (options & CDISASM_RISCV_FORMAT_NUMERIC_REGISTERS) != 0;
    if (reg > 31) return NULL;
    switch (type) {
        case CDISASM_RISCV_OP_X: case CDISASM_RISCV_OP_XC: case CDISASM_RISCV_OP_XP: case CDISASM_RISCV_OP_BASE: case CDISASM_RISCV_OP_BASEC:
        case CDISASM_RISCV_OP_BASESP:
            return numeric ? x_num[reg] : riscv_x_abi[reg];
        case CDISASM_RISCV_OP_F: case CDISASM_RISCV_OP_FC: return numeric ? f_num[reg] : riscv_f_abi[reg];
        case CDISASM_RISCV_OP_V: case CDISASM_RISCV_OP_V0: return v_num[reg];
        default: return NULL;
    }
}

/* Zfa fli constants (Zfa specification, FLI table). */
static const char *const riscv_fli[32] = {"-1.0", "min", "1.52587890625e-05", "3.0517578125e-05", "0.00390625", "0.0078125", "0.0625", "0.125",
                                          "0.25", "0.3125", "0.375", "0.4375", "0.5", "0.625", "0.75", "0.875",
                                          "1.0", "1.25", "1.5", "1.75", "2.0", "2.5", "3.0", "4.0",
                                          "8.0", "16.0", "128.0", "256.0", "32768.0", "65536.0", "inf", "nan"};

static void riscv_fence_set(riscv_text *t, uint32_t value)
{
    if (!value) {
        riscv_put(t, "0");
        return;
    }
    if (value & 8u) riscv_put(t, "i");
    if (value & 4u) riscv_put(t, "o");
    if (value & 2u) riscv_put(t, "r");
    if (value & 1u) riscv_put(t, "w");
}

static void riscv_vtype(riscv_text *t, uint32_t vtype)
{
    static const char *const lmul[8] = {"m1", "m2", "m4", "m8", NULL, "mf8", "mf4", "mf2"};
    unsigned sew = (vtype >> 3) & 7u;
    if (vtype > 0xffu || sew > 3 || !lmul[vtype & 7u]) {
        riscv_putf(t, "%lld", (long long)vtype);
        return;
    }
    riscv_putf(t, "e%lld", 8ll << sew);
    riscv_put(t, ",");
    riscv_put(t, lmul[vtype & 7u]);
    riscv_put(t, (vtype & 0x40u) ? ",ta" : ",tu");
    riscv_put(t, (vtype & 0x80u) ? ",ma" : ",mu");
}

static void riscv_operand(riscv_text *t, const cdisasm_riscv_instruction *in, const cdisasm_riscv_operand *op, uint32_t options)
{
    static const char *const rms[8] = {"rne", "rtz", "rdn", "rup", "rmm", NULL, NULL, "dyn"};
    static const char *const literals[6] = {"sp", "rtz", "v0", "zero", "ra", "t0"};
    const char *name;
    switch (op->type) {
        case CDISASM_RISCV_OP_X: case CDISASM_RISCV_OP_XC: case CDISASM_RISCV_OP_XP: case CDISASM_RISCV_OP_F: case CDISASM_RISCV_OP_FC:
        case CDISASM_RISCV_OP_V: case CDISASM_RISCV_OP_V0:
            name = cdisasm_riscv_register_name(op->type, op->reg, options);
            if (!name) t->ok = 0;
            else riscv_put(t, name);
            break;
        case CDISASM_RISCV_OP_BASE: case CDISASM_RISCV_OP_BASEC: case CDISASM_RISCV_OP_BASESP:
            name = cdisasm_riscv_register_name(op->type, op->reg, options);
            if (!name) {
                t->ok = 0;
                break;
            }
            riscv_put(t, "(");
            riscv_put(t, name);
            riscv_put(t, ")");
            break;
        case CDISASM_RISCV_OP_SIMM: case CDISASM_RISCV_OP_UIMM: case CDISASM_RISCV_OP_NZSIMM: case CDISASM_RISCV_OP_NZUIMM: case CDISASM_RISCV_OP_ZIMM:
        case CDISASM_RISCV_OP_SIMM5: case CDISASM_RISCV_OP_UIMM5: case CDISASM_RISCV_OP_MEM:
            riscv_putf(t, "%lld", (long long)op->imm);
            break;
        case CDISASM_RISCV_OP_TARGET: riscv_hex(t, op->target); break;
        case CDISASM_RISCV_OP_HI: case CDISASM_RISCV_OP_CHI: riscv_hex(t, (uint64_t)op->imm); break;
        case CDISASM_RISCV_OP_CSR:
            name = cdisasm_riscv_csr_name(op->value, in->xlen);
            if (name) riscv_put(t, name);
            else riscv_hex(t, op->value);
            break;
        case CDISASM_RISCV_OP_RM:
            if (op->value > 7 || !rms[op->value]) t->ok = 0;
            else riscv_put(t, rms[op->value]);
            break;
        case CDISASM_RISCV_OP_FENCE: riscv_fence_set(t, op->value); break;
        case CDISASM_RISCV_OP_LIT: riscv_put(t, op->value < 6 ? literals[op->value] : "?"); break;
        case CDISASM_RISCV_OP_FLI: riscv_put(t, riscv_fli[op->value & 31u]); break;
        case CDISASM_RISCV_OP_VM: riscv_put(t, "v0.t"); break;
        case CDISASM_RISCV_OP_VTYPEI: riscv_vtype(t, op->value); break;
        default: t->ok = 0;
    }
}

/* Operands printed without a separator, or not at all. */
static int riscv_attached(const cdisasm_riscv_instruction *in, unsigned index)
{
    unsigned type = in->operand[index].type;
    /* A base register follows its offset directly ("8(sp)"); alone it is "(a0)". */
    return (type == CDISASM_RISCV_OP_BASE || type == CDISASM_RISCV_OP_BASEC || type == CDISASM_RISCV_OP_BASESP) && index > 0 &&
           in->operand[index - 1].type == CDISASM_RISCV_OP_MEM;
}

static int riscv_hidden(const cdisasm_riscv_instruction *in, unsigned index)
{
    const cdisasm_riscv_operand *op = &in->operand[index];
    /* Dynamic rounding and an unmasked vector operation are not printed. */
    return (op->type == CDISASM_RISCV_OP_RM && op->value == 7) || (op->type == CDISASM_RISCV_OP_VM && op->value == 1) ||
           (op->type == CDISASM_RISCV_OP_MEM && op->value == 1);
}

size_t CDISASM_CALL cdisasm_riscv_format_operand(const cdisasm_riscv_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                               size_t capacity)
{
    riscv_text t;
    if (!instruction || !text || !capacity || index >= instruction->operand_count) return 0;
    t.out = text;
    t.capacity = capacity;
    t.length = 0;
    t.ok = 1;
    text[0] = 0;
    riscv_operand(&t, instruction, &instruction->operand[index], options);
    if (!t.ok) {
        text[0] = 0;
        return 0;
    }
    return t.length;
}

/* ---- pseudo-instructions ---------------------------------------------------
 * Compressed instructions print as their 32-bit equivalents and then as the
 * pseudo-instructions of the Unprivileged ISA "RISC-V Assembly Programmer's
 * Handbook" table (li, mv, not, neg, seqz, beqz, j, ret, csrr, fmv.s, ...)
 * and the vector pseudo-instructions of V 1.0 (vmmv.m, vneg.v, ...). */

typedef struct riscv_view {
    const char *name;
    unsigned count;
    cdisasm_riscv_operand op[CDISASM_RISCV_MAX_OPERANDS];
    char name_buffer[16]; /* built alias names (fmv.d, ...) */
} riscv_view;

/* Compressed form -> base mnemonic and operand template: a digit copies
 * operand N, z = x0, r = ra, m = zero offset, b<N> = operand N as a base
 * register, k<value> = immediate. "" with name NULL: the base drops "c.". */
static const struct {
    const char *compressed;
    const char *base;
    const char *operands;
} riscv_expansions[] = {
    {"c.addi4spn", "addi", "0,1,2"}, {"c.nop", "addi", "z,z,k0"}, {"c.addi", "addi", "0,0,1"}, {"c.addiw", "addiw", "0,0,1"},
    {"c.li", "addi", "0,z,1"}, {"c.addi16sp", "addi", "0,0,1"}, {"c.lui", "lui", "0,1"}, {"c.srli", "srli", "0,0,1"},
    {"c.srai", "srai", "0,0,1"}, {"c.andi", "andi", "0,0,1"}, {"c.sub", "sub", "0,0,1"}, {"c.xor", "xor", "0,0,1"},
    {"c.or", "or", "0,0,1"}, {"c.and", "and", "0,0,1"}, {"c.subw", "subw", "0,0,1"}, {"c.addw", "addw", "0,0,1"},
    {"c.mul", "mul", "0,0,1"}, {"c.j", "jal", "z,0"}, {"c.jal", "jal", "r,0"}, {"c.beqz", "beq", "0,z,1"},
    {"c.bnez", "bne", "0,z,1"}, {"c.slli", "slli", "0,0,1"}, {"c.jr", "jalr", "z,m,b0"}, {"c.jalr", "jalr", "r,m,b0"},
    {"c.mv", "mv", "0,1"}, {"c.add", "add", "0,0,1"}, {"c.ebreak", "ebreak", ""}, {"c.unimp", "unimp", ""},
    {"c.zext.b", "andi", "0,0,k255"}, {"c.sext.b", "sext.b", "0,0"}, {"c.zext.h", "zext.h", "0,0"}, {"c.sext.h", "sext.h", "0,0"},
    {"c.sspush", "sspush", "0"}, {"c.sspopchk", "sspopchk", "0"}, {"c.zext.w", "add.uw", "0,0,z"},
    {"c.not", "xori", "0,0,k-1"},
    {"c.lw", "lw", "0,1,2"}, {"c.ld", "ld", "0,1,2"}, {"c.flw", "flw", "0,1,2"}, {"c.fld", "fld", "0,1,2"},
    {"c.sw", "sw", "0,1,2"}, {"c.sd", "sd", "0,1,2"}, {"c.fsw", "fsw", "0,1,2"}, {"c.fsd", "fsd", "0,1,2"},
    {"c.lwsp", "lw", "0,1,2"}, {"c.ldsp", "ld", "0,1,2"}, {"c.flwsp", "flw", "0,1,2"}, {"c.fldsp", "fld", "0,1,2"},
    {"c.swsp", "sw", "0,1,2"}, {"c.sdsp", "sd", "0,1,2"}, {"c.fswsp", "fsw", "0,1,2"}, {"c.fsdsp", "fsd", "0,1,2"},
    {"c.lbu", "lbu", "0,1,2"}, {"c.lhu", "lhu", "0,1,2"}, {"c.lh", "lh", "0,1,2"}, {"c.sb", "sb", "0,1,2"}, {"c.sh", "sh", "0,1,2"},
};

static cdisasm_riscv_operand riscv_reg_operand(unsigned type, unsigned reg)
{
    cdisasm_riscv_operand op;
    memset(&op, 0, sizeof(op));
    op.type = (uint8_t)type;
    op.reg = (uint8_t)reg;
    return op;
}

static cdisasm_riscv_operand riscv_imm_operand(unsigned type, int64_t imm)
{
    cdisasm_riscv_operand op;
    memset(&op, 0, sizeof(op));
    op.type = (uint8_t)type;
    op.imm = imm;
    return op;
}

/* The 32-bit form of a compressed operand (x8+r, sp literal, ...). */
static cdisasm_riscv_operand riscv_widen(const cdisasm_riscv_operand *op)
{
    cdisasm_riscv_operand out = *op;
    switch (op->type) {
        case CDISASM_RISCV_OP_XC: out.type = CDISASM_RISCV_OP_X; break;
        case CDISASM_RISCV_OP_FC: out.type = CDISASM_RISCV_OP_F; break;
        case CDISASM_RISCV_OP_BASEC: case CDISASM_RISCV_OP_BASESP: out.type = CDISASM_RISCV_OP_BASE; break;
        case CDISASM_RISCV_OP_LIT:
            if (op->value == CDISASM_RISCV_LIT_SP) out = riscv_reg_operand(CDISASM_RISCV_OP_X, 2);
            else if (op->value == CDISASM_RISCV_LIT_RA) out = riscv_reg_operand(CDISASM_RISCV_OP_X, 1);
            else if (op->value == CDISASM_RISCV_LIT_T0) out = riscv_reg_operand(CDISASM_RISCV_OP_X, 5);
            break;
        case CDISASM_RISCV_OP_NZSIMM: case CDISASM_RISCV_OP_UIMM: case CDISASM_RISCV_OP_NZUIMM: out.type = CDISASM_RISCV_OP_SIMM; break;
        case CDISASM_RISCV_OP_CHI: out.type = CDISASM_RISCV_OP_HI; break;
        default: break;
    }
    return out;
}

static int riscv_expand(const cdisasm_riscv_instruction *in, const char *name, riscv_view *view)
{
    size_t i;
    /* HINT encodings with rd = x0 (and the c.ntl.* hints) stay compressed. */
    if (in->length == 2 && (in->flags & CDISASM_RISCV_FLAG_HINT)) return 0;
    if (in->length == 2 && in->operand_count && in->operand[0].type == CDISASM_RISCV_OP_X && in->operand[0].reg == 0 &&
        (!strcmp(name, "c.li") || !strcmp(name, "c.lui") || !strcmp(name, "c.slli") || !strcmp(name, "c.mv") || !strcmp(name, "c.add")))
        return 0;
    for (i = 0; i < sizeof(riscv_expansions) / sizeof(riscv_expansions[0]); ++i) {
        const char *p = riscv_expansions[i].operands;
        if (strcmp(name, riscv_expansions[i].compressed)) continue;
        view->name = riscv_expansions[i].base;
        view->count = 0;
        while (*p) {
            cdisasm_riscv_operand op;
            if (*p >= '0' && *p <= '9') op = riscv_widen(&in->operand[*p++ - '0']);
            else if (*p == 'z') op = riscv_reg_operand(CDISASM_RISCV_OP_X, 0), ++p;
            else if (*p == 'r') op = riscv_reg_operand(CDISASM_RISCV_OP_X, 1), ++p;
            else if (*p == 'm') op = riscv_imm_operand(CDISASM_RISCV_OP_MEM, 0), ++p;
            else if (*p == 'b') {
                op = riscv_reg_operand(CDISASM_RISCV_OP_BASE, in->operand[p[1] - '0'].reg);
                p += 2;
            } else if (*p == 'k') {
                long long v = 0;
                int negative = 0;
                ++p;
                if (*p == '-') negative = 1, ++p;
                while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
                op = riscv_imm_operand(CDISASM_RISCV_OP_SIMM, negative ? -v : v);
            } else {
                return 0;
            }
            if (*p == ',') ++p;
            if (view->count >= CDISASM_RISCV_MAX_OPERANDS) return 0;
            view->op[view->count++] = op;
        }
        return 1;
    }
    return 0;
}

static int riscv_is_x(const cdisasm_riscv_operand *op, unsigned reg)
{
    return op->type == CDISASM_RISCV_OP_X && op->reg == reg;
}

static int riscv_same_reg(const cdisasm_riscv_operand *a, const cdisasm_riscv_operand *b)
{
    return a->type == b->type && a->reg == b->reg;
}

/* Keeps operands `keep` ("02": operands 0 and 2) under the name `name`. */
static void riscv_pick(riscv_view *view, const char *name, const char *keep)
{
    cdisasm_riscv_operand ops[CDISASM_RISCV_MAX_OPERANDS];
    unsigned n = 0;
    for (; *keep; ++keep) ops[n++] = view->op[*keep - '0'];
    memcpy(view->op, ops, sizeof(ops[0]) * n);
    view->count = n;
    view->name = name;
}

static int riscv_is_imm(const cdisasm_riscv_operand *op, int64_t value)
{
    return (op->type == CDISASM_RISCV_OP_SIMM || op->type == CDISASM_RISCV_OP_UIMM || op->type == CDISASM_RISCV_OP_SIMM5 ||
            op->type == CDISASM_RISCV_OP_MEM || op->type == CDISASM_RISCV_OP_ZIMM) &&
           op->imm == value;
}

static void riscv_alias(riscv_view *v, uint32_t xlen)
{
    const char *n = v->name;
    cdisasm_riscv_operand *o = v->op;
    char fp[16];
    if ((!strcmp(n, "sfence.vma") || !strcmp(n, "hfence.vvma") || !strcmp(n, "hfence.gvma")) && v->count == 2 && riscv_is_x(&o[1], 0)) {
        riscv_pick(v, n, riscv_is_x(&o[0], 0) ? "" : "0");
        return;
    }
    if (!strncmp(n, "vl", 2) && strlen(n) == 8 && n[3] == 'r' && n[4] == 'e' && n[5] == '8' && !strcmp(n + 6, ".v")) {
        static const char *const whole[9] = {NULL, "vl1r.v", "vl2r.v", NULL, "vl4r.v", NULL, NULL, NULL, "vl8r.v"};
        unsigned k = (unsigned)(n[2] - '0');
        if (k < 9 && whole[k]) { v->name = whole[k]; return; }
    }
    /* Integer. */
    if (!strcmp(n, "addi") && v->count == 3) {
        if (riscv_is_x(&o[0], 0) && riscv_is_x(&o[1], 0) && riscv_is_imm(&o[2], 0)) riscv_pick(v, "nop", "");
        else if (riscv_is_x(&o[1], 0)) riscv_pick(v, "li", "02");
        else if (riscv_is_imm(&o[2], 0)) riscv_pick(v, "mv", "01");
        return;
    }
    if (!strcmp(n, "addiw") && riscv_is_imm(&o[2], 0)) { riscv_pick(v, "sext.w", "01"); return; }
    if (!strcmp(n, "xori") && riscv_is_imm(&o[2], -1)) { riscv_pick(v, "not", "01"); return; }
    if (!strcmp(n, "sub") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "neg", "02"); return; }
    if (!strcmp(n, "subw") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "negw", "02"); return; }
    if (!strcmp(n, "sltiu") && riscv_is_imm(&o[2], 1)) { riscv_pick(v, "seqz", "01"); return; }
    if (!strcmp(n, "sltu") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "snez", "02"); return; }
    if (!strcmp(n, "slt") && riscv_is_x(&o[2], 0)) { riscv_pick(v, "sltz", "01"); return; }
    if (!strcmp(n, "slt") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "sgtz", "02"); return; }
    if (!strcmp(n, "andi") && riscv_is_imm(&o[2], 255)) { riscv_pick(v, "zext.b", "01"); return; }
    if (!strcmp(n, "add.uw") && riscv_is_x(&o[2], 0)) { riscv_pick(v, "zext.w", "01"); return; }
    /* Branches and jumps. */
    if (!strcmp(n, "beq") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "beqz", "02"); return; }
    if (!strcmp(n, "bne") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "bnez", "02"); return; }
    if (!strcmp(n, "bge") && riscv_is_x(&o[0], 0)) { riscv_pick(v, "blez", "12"); return; }
    if (!strcmp(n, "bge") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "bgez", "02"); return; }
    if (!strcmp(n, "blt") && riscv_is_x(&o[1], 0)) { riscv_pick(v, "bltz", "02"); return; }
    if (!strcmp(n, "blt") && riscv_is_x(&o[0], 0)) { riscv_pick(v, "bgtz", "12"); return; }
    if (!strcmp(n, "jal") && riscv_is_x(&o[0], 0)) { riscv_pick(v, "j", "1"); return; }
    if (!strcmp(n, "jal") && riscv_is_x(&o[0], 1)) { riscv_pick(v, "jal", "1"); return; }
    if (!strcmp(n, "jalr") && v->count == 3 && (riscv_is_x(&o[0], 0) || riscv_is_x(&o[0], 1))) {
        const char *name = riscv_is_x(&o[0], 0) ? "jr" : "jalr";
        if (riscv_is_imm(&o[1], 0) && riscv_is_x(&o[0], 0) && o[2].reg == 1) riscv_pick(v, "ret", "");
        else if (riscv_is_imm(&o[1], 0)) { o[2].type = CDISASM_RISCV_OP_X; riscv_pick(v, name, "2"); }
        else riscv_pick(v, name, "12");
        return;
    }
    if (!strcmp(n, "jalr") && v->count == 3 && riscv_is_imm(&o[1], 0)) { o[2].type = CDISASM_RISCV_OP_X; riscv_pick(v, "jalr", "02"); return; }
    if (!strcmp(n, "fence") && o[0].value == 15 && o[1].value == 15) { riscv_pick(v, "fence", ""); return; }
    /* CSRs. */
    if ((!strcmp(n, "csrrs") || !strcmp(n, "csrrw") || !strcmp(n, "csrrc") || !strcmp(n, "csrrwi") || !strcmp(n, "csrrsi") || !strcmp(n, "csrrci")) &&
        v->count == 3) {
        uint32_t csr = o[1].value;
        int rd0 = riscv_is_x(&o[0], 0);
        int imm = n[5] == 'i';
        if (!strcmp(n, "csrrw") && rd0 && csr == 0xc00 && riscv_is_x(&o[2], 0)) { riscv_pick(v, "unimp", ""); return; }
        if (!strcmp(n, "csrrs") && riscv_is_x(&o[2], 0)) {
            static const struct { uint16_t csr; const char *name; } reads[] = {
                {0xc00, "rdcycle"}, {0xc01, "rdtime"}, {0xc02, "rdinstret"}, {0xc80, "rdcycleh"}, {0xc81, "rdtimeh"}, {0xc82, "rdinstreth"},
                {0x003, "frcsr"}, {0x002, "frrm"}, {0x001, "frflags"}};
            size_t k;
            for (k = 0; k < sizeof(reads) / sizeof(reads[0]); ++k)
                if (reads[k].csr == csr && (csr < 0xc80 || xlen == 32)) { riscv_pick(v, reads[k].name, "0"); return; }
            riscv_pick(v, "csrr", "01");
            return;
        }
        if ((!strcmp(n, "csrrw") || !strcmp(n, "csrrwi")) && (csr == 0x003 || csr == 0x002 || csr == 0x001)) {
            static const char *const writes[4][2] = {{NULL, NULL}, {"fsflags", "fsflagsi"}, {"fsrm", "fsrmi"}, {"fscsr", NULL}};
            const char *name = writes[csr][imm];
            if (name) { riscv_pick(v, name, rd0 ? "2" : "02"); return; }
        }
        if (rd0) {
            static const char *const plain[] = {"csrw", "csrs", "csrc", "csrwi", "csrsi", "csrci"};
            unsigned k = (unsigned)(n[4] == 'w' ? 0 : n[4] == 's' ? 1 : 2) + (imm ? 3u : 0u);
            riscv_pick(v, plain[k], "12");
        }
        return;
    }
    /* Floating point: fmv/fneg/fabs with equal sources. */
    if (!strncmp(n, "fsgnj", 5) && v->count == 3 && riscv_same_reg(&o[1], &o[2])) {
        const char *kind = n[5] == '.' ? "fmv" : n[5] == 'n' ? "fneg" : n[5] == 'x' ? "fabs" : NULL;
        const char *precision = strchr(n, '.');
        if (kind && precision && strlen(kind) + strlen(precision) < sizeof(fp)) {
            char *out = v->name_buffer;
            strcpy(out, kind);
            strcat(out, precision);
            riscv_pick(v, out, "01");
        }
        return;
    }
    /* Vector (V 1.0 pseudo-instructions). */
    if (!strcmp(n, "vmand.mm") && riscv_same_reg(&o[1], &o[2])) { riscv_pick(v, "vmmv.m", "01"); return; }
    if (!strcmp(n, "vmnand.mm") && riscv_same_reg(&o[1], &o[2])) { riscv_pick(v, "vmnot.m", "01"); return; }
    if (!strcmp(n, "vmxor.mm") && riscv_same_reg(&o[0], &o[1]) && riscv_same_reg(&o[1], &o[2])) { riscv_pick(v, "vmclr.m", "0"); return; }
    if (!strcmp(n, "vmxnor.mm") && riscv_same_reg(&o[0], &o[1]) && riscv_same_reg(&o[1], &o[2])) { riscv_pick(v, "vmset.m", "0"); return; }
    if (!strcmp(n, "vrsub.vx") && riscv_is_x(&o[2], 0)) { riscv_pick(v, "vneg.v", v->count > 3 ? "013" : "01"); return; }
    if (!strcmp(n, "vxor.vi") && o[2].imm == -1) { riscv_pick(v, "vnot.v", v->count > 3 ? "013" : "01"); return; }
    if (!strcmp(n, "vwadd.vx") && riscv_is_x(&o[2], 0)) { riscv_pick(v, "vwcvt.x.x.v", v->count > 3 ? "013" : "01"); return; }
    if (!strcmp(n, "vwaddu.vx") && riscv_is_x(&o[2], 0)) { riscv_pick(v, "vwcvtu.x.x.v", v->count > 3 ? "013" : "01"); return; }
    if (!strcmp(n, "vnsrl.wx") && riscv_is_x(&o[2], 0)) { riscv_pick(v, "vncvt.x.x.w", v->count > 3 ? "013" : "01"); return; }
    if (!strcmp(n, "vfsgnjn.vv") && riscv_same_reg(&o[1], &o[2])) { riscv_pick(v, "vfneg.v", v->count > 3 ? "013" : "01"); return; }
    if (!strcmp(n, "vfsgnjx.vv") && riscv_same_reg(&o[1], &o[2])) { riscv_pick(v, "vfabs.v", v->count > 3 ? "013" : "01"); return; }
}

static void riscv_emit(riscv_text *t, const cdisasm_riscv_instruction *in, const char *name, const cdisasm_riscv_operand *ops, unsigned count,
                       uint32_t options)
{
    cdisasm_riscv_instruction view = *in;
    unsigned i, printed = 0;
    memcpy(view.operand, ops, sizeof(ops[0]) * count);
    view.operand_count = (uint8_t)count;
    riscv_put(t, name);
    for (i = 0; i < count; ++i) {
        if (riscv_hidden(&view, i)) continue;
        if (!riscv_attached(&view, i)) riscv_put(t, printed ? "," : " ");
        riscv_operand(t, &view, &view.operand[i], options);
        ++printed;
    }
}

size_t CDISASM_CALL cdisasm_riscv_format(const cdisasm_riscv_instruction *instruction, uint32_t options, char *text, size_t capacity)
{
    riscv_text t;
    const char *name;
    if (!instruction || !text || !capacity || !instruction->length) return 0;
    name = cdisasm_riscv_name(instruction->name_id);
    if (!name) return 0;
    t.out = text;
    t.capacity = capacity;
    t.length = 0;
    t.ok = 1;
    text[0] = 0;
    if (options & CDISASM_RISCV_FORMAT_ALIASES) {
        riscv_view view;
        unsigned i;
        if (!riscv_expand(instruction, name, &view)) {
            view.name = name;
            view.count = instruction->operand_count;
            for (i = 0; i < view.count; ++i) view.op[i] = instruction->operand[i];
        }
        riscv_alias(&view, instruction->xlen);
        riscv_emit(&t, instruction, view.name, view.op, view.count, options);
    } else {
        riscv_emit(&t, instruction, name, instruction->operand, instruction->operand_count, options);
    }
    if (!t.ok) {
        text[0] = 0;
        return 0;
    }
    return t.length;
}
