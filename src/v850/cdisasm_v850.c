/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Renesas/NEC V850 decoder: a table of halfword-pattern forms
 * (tools/data/v850/), tried per opcode bucket (bits 10..5 of the first
 * halfword), the form with the most fixed bits first. */
#include "cdisasm/cdisasm_v850.h"

#include <string.h>

#include "generated/v850_forms.inc"

static const char *const v850_cpu_names[CDISASM_V850_CPU_COUNT] = {"v850", "v850e", "v850e2", "v850e2v3", "v850e3v5"};
static const char *const v850_reg_names[32] = {"r0",  "r1",  "r2",  "sp",  "gp",  "r5",  "r6",  "r7",  "r8",  "r9", "r10",
                                               "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21",
                                               "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "ep",  "lp"};
static const char *const v850_cond_names[16] = {"v", "c/l", "z", "nh", "s/n", "t", "lt", "le", "nv", "nc/nl", "nz", "h", "ns/p", "sa", "ge", "gt"};
static const char *const v850_fcond_names[16] = {"f/t",  "un/or",    "eq/neq", "ueq/ogl", "olt/uge", "ult/oge", "ole/ugt", "ule/ogt",
                                                 "sf/st", "ngle/gle", "seq/sne", "ngl/gl", "lt/nlt",  "nge/ge",  "le/nle",  "ngt/gt"};
static const char *const v850_sreg_names[32] = {
    "eipc/vip/mpm", "eipsw/mpc", "fepc/tid", "fepsw/ppa", "ecr/vmecr", "psw/vmtid", "sr6/fpsr/vmadr/dcc", "sr7/fpepc/dc0",
    "sr8/fpst/vpecr/dcv1", "sr9/fpcc/vptid", "sr10/fpcfg/vpadr/spal", "sr11/spau", "sr12/vdecr/ipa0l", "eiic/vdtid/ipa0u", "feic/ipa1l", "dbic/ipa1u",
    "ctpc/ipa2l", "ctpsw/ipa2u", "dbpc/ipa3l", "dbpsw/ipa3u", "ctbp/dpa0l", "dir/dpa0u", "bpc/dpa0u", "asid/dpa1l",
    "bpav/dpa1u", "bpam/dpa2l", "bpdv/dpa2u", "bpdm/dpa3l", "eiwr/dpa3u", "fewr", "dbwr", "bsel"};
/* list12 value bit -> register (bit 0 is hw0 bit 0 = r30) */
static const uint8_t v850_list_regs[12] = {31, 29, 28, 23, 22, 21, 20, 27, 26, 25, 24, 30};

static int v850_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_v850_cpu_name(cdisasm_v850_cpu_id cpu_id)
{
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_V850) return NULL;
    return (cpu_id & 0xFFFFu) < CDISASM_V850_CPU_COUNT ? v850_cpu_names[cpu_id & 0xFFFFu] : NULL;
}

cdisasm_v850_cpu_id CDISASM_CALL cdisasm_v850_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    if (v850_lower_equal(name, "v850-rh850")) return CDISASM_V850_CPU_V850;
    if (v850_lower_equal(name, "v850e1")) return CDISASM_V850_CPU_V850E;
    if (v850_lower_equal(name, "v850e2v4")) return CDISASM_V850_CPU_V850E3V5;
    for (i = 0; i < CDISASM_V850_CPU_COUNT; ++i)
        if (v850_lower_equal(name, v850_cpu_names[i])) return CDISASM_CPU_GROUP_V850 | i;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_v850_cpu_decode_flag_mask(cdisasm_v850_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_v850_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_v850_form_count(void)
{
    return CDISASM_V850_FORM_COUNT;
}

const cdisasm_v850_form *CDISASM_CALL cdisasm_v850_forms(void)
{
    return v850_forms;
}

uint32_t CDISASM_CALL cdisasm_v850_expr_count(void)
{
    return CDISASM_V850_EXPR_COUNT;
}

const cdisasm_v850_expr *CDISASM_CALL cdisasm_v850_exprs(void)
{
    return v850_exprs;
}

const char *CDISASM_CALL cdisasm_v850_name(uint32_t name_id)
{
    return name_id < CDISASM_V850_NAME_COUNT ? v850_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_v850_name_count(void)
{
    return CDISASM_V850_NAME_COUNT;
}

const char *CDISASM_CALL cdisasm_v850_reg_name(uint32_t reg)
{
    return reg < 32u ? v850_reg_names[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_v850_cond_name(uint32_t cond)
{
    return cond < 16u ? v850_cond_names[cond] : NULL;
}

const char *CDISASM_CALL cdisasm_v850_fcond_name(uint32_t cond)
{
    return cond < 16u ? v850_fcond_names[cond] : NULL;
}

const char *CDISASM_CALL cdisasm_v850_sreg_name(uint32_t reg)
{
    return reg < 32u ? v850_sreg_names[reg] : NULL;
}

const char *CDISASM_CALL cdisasm_v850_cache_name(uint32_t op)
{
    switch (op) {
        case 0: return "chbii";
        case 4: return "chbid";
        case 6: return "chbiwbd";
        case 7: return "chbwbd";
        case 32: return "cibii";
        case 36: return "cibid";
        case 38: return "cibiwbd";
        case 39: return "cibwbd";
        case 64: return "cfali";
        case 68: return "cfald";
        case 96: return "cisti";
        case 97: return "cildi";
        case 100: return "cistd";
        case 101: return "cildd";
        default: return NULL;
    }
}

const char *CDISASM_CALL cdisasm_v850_pref_name(uint32_t op)
{
    return op == 0u ? "prefi" : op == 4u ? "prefd" : NULL;
}

uint32_t CDISASM_CALL cdisasm_v850_list_register(uint32_t bit)
{
    return bit < 12u ? v850_list_regs[bit] : 0u;
}

uint64_t CDISASM_CALL cdisasm_v850_expr_raw(const cdisasm_v850_expr *expr, uint64_t word)
{
    uint64_t v = 0;
    uint32_t i;
    if (!expr) return 0;
    for (i = 0; i < expr->segments && i < CDISASM_V850_MAX_SEGMENTS; ++i) {
        uint32_t w = expr->seg[i].width;
        v = (v << w) | ((word >> expr->seg[i].pos) & ((UINT64_C(1) << w) - 1u));
    }
    return v;
}

uint32_t CDISASM_CALL cdisasm_v850_expr_width(const cdisasm_v850_expr *expr)
{
    uint32_t i, n = 0;
    if (!expr || expr->is_const) return 0;
    for (i = 0; i < expr->segments && i < CDISASM_V850_MAX_SEGMENTS; ++i) n += expr->seg[i].width;
    return n;
}

int64_t CDISASM_CALL cdisasm_v850_expr_value(const cdisasm_v850_expr *expr, uint64_t word)
{
    uint64_t raw;
    uint32_t n;
    int64_t v;
    if (!expr) return 0;
    if (expr->is_const) return expr->bias;
    raw = cdisasm_v850_expr_raw(expr, word);
    n = cdisasm_v850_expr_width(expr);
    if (expr->is_signed && n && n < 64u && ((raw >> (n - 1u)) & 1u)) v = (int64_t)raw - (int64_t)(UINT64_C(1) << n);
    else v = (int64_t)raw;
    return v * expr->scale + expr->bias;
}

void CDISASM_CALL cdisasm_v850_expr_put(const cdisasm_v850_expr *expr, uint64_t *word, uint64_t raw)
{
    int32_t i;
    if (!expr || !word || expr->is_const) return;
    /* the last segment holds the least significant bits */
    for (i = (int32_t)expr->segments - 1; i >= 0; --i) {
        uint32_t w = expr->seg[i].width;
        uint64_t m = ((UINT64_C(1) << w) - 1u) << expr->seg[i].pos;
        *word = (*word & ~m) | ((raw << expr->seg[i].pos) & m);
        raw >>= w;
    }
}

static int v850_form_matches(const cdisasm_v850_form *f, uint64_t w, uint32_t cpu_bit)
{
    uint32_t c;
    if (!(f->cpus & cpu_bit) || (w & f->mask) != f->match) return 0;
    for (c = 0; c < f->condition_count; ++c) {
        uint64_t r = cdisasm_v850_expr_raw(&v850_exprs[f->cond_expr[c]], w);
        if (f->cond_not_equal[c] ? r == f->cond_value[c] : r != f->cond_value[c]) return 0;
    }
    return 1;
}

static uint64_t v850_word(const uint8_t *code, size_t code_size)
{
    uint64_t w = 0;
    size_t i, n = code_size < 8u ? code_size : 8u;
    for (i = 0; i < n; ++i) w |= (uint64_t)code[i] << (8u * i);
    return w;
}

uint32_t CDISASM_CALL cdisasm_v850_find_form(cdisasm_v850_cpu_id cpu_id, const uint8_t *code, size_t code_size)
{
    uint64_t w;
    uint32_t k, bucket, cpu_bit;
    if (!cdisasm_v850_cpu_name(cpu_id) || !code || code_size < 2u) return 0xFFFFFFFFu;
    cpu_bit = 1u << (cpu_id & 0xFFFFu);
    w = v850_word(code, code_size);
    bucket = (uint32_t)(w >> 5) & 63u;
    for (k = v850_bucket_first[bucket]; k < v850_bucket_first[bucket + 1u]; ++k) {
        const cdisasm_v850_form *f = &v850_forms[v850_bucket_forms[k]];
        if (v850_form_matches(f, w, cpu_bit)) return f->length <= code_size ? v850_bucket_forms[k] : 0xFFFFFFFFu;
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_v850_decode(cdisasm_v850_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_v850_instruction *instruction)
{
    const cdisasm_v850_form *f;
    uint32_t id, i;
    uint64_t w;
    (void)mode;
    (void)flags;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    id = cdisasm_v850_find_form(cpu_id, code, code_size);
    if (id == 0xFFFFFFFFu) return 0;
    f = &v850_forms[id];
    w = v850_word(code, f->length);
    instruction->address = address;
    memcpy(instruction->bytes, code, f->length);
    instruction->length = f->length;
    instruction->operand_count = f->operand_count;
    instruction->cpus = f->cpus;
    instruction->flags = f->flags;
    if (f->flags & (CDISASM_V850_FLAG_INDIRECT | CDISASM_V850_FLAG_RETURN | CDISASM_V850_FLAG_CALL | CDISASM_V850_FLAG_LOOP))
        instruction->flags |= CDISASM_V850_FLAG_BRANCH;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = f->name_id;
    for (i = 0; i < f->operand_count; ++i) {
        cdisasm_v850_operand *op = &instruction->operand[i];
        int64_t a = cdisasm_v850_expr_value(&v850_exprs[f->expr_a[i]], w);
        int64_t b = f->expr_b[i] ? cdisasm_v850_expr_value(&v850_exprs[f->expr_b[i]], w) : 0;
        op->type = f->kind[i];
        op->value = a;
        switch (f->kind[i]) {
            case CDISASM_V850_OPK_PCREL:
                op->value = (int64_t)((address + (uint64_t)a) & 0xFFFFFFFFu);
                instruction->branch_target = (uint64_t)op->value;
                break;
            case CDISASM_V850_OPK_PCNEG:
                op->value = (int64_t)((address - (uint64_t)a) & 0xFFFFFFFFu);
                instruction->branch_target = (uint64_t)op->value;
                break;
            case CDISASM_V850_OPK_MEM:
            case CDISASM_V850_OPK_SREG:
            case CDISASM_V850_OPK_RANGE: op->reg = (uint8_t)b; break;
            case CDISASM_V850_OPK_MEMI: op->reg = (uint8_t)a; break;
            case CDISASM_V850_OPK_WIDTH: op->value = (int64_t)((uint64_t)a - (uint64_t)b + 1u); break;
            default: break;
        }
    }
    return f->length;
}
