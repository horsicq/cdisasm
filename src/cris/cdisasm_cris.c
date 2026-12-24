/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Axis CRIS decoder: a table of forms (tools/data/cris/), looked up per
 * distinct mask, the mask with the most fixed bits first, then by CPU. A
 * v0..v10 address prefix (bdap, biap, dip) is decoded with the instruction
 * whose memory operand it modifies. */
#include "cdisasm/cdisasm_cris.h"

#include <string.h>

#include "generated/cris_forms.inc"

static const char *const cris_cpu_names[CDISASM_CRIS_CPU_COUNT] = {"cris", "cris:common_v10_v32", "crisv32"};

static const char *const cris_registers_v10[16] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
                                                   "r8", "r9", "r10", "r11", "r12", "r13", "sp", "pc"};
static const char *const cris_registers_v32[16] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
                                                   "r8", "r9", "r10", "r11", "r12", "r13", "sp", "acr"};
static const char *const cris_special_v10[16] = {"p0", "vr", "p2", "p3", "p4", "ccr", "dcr0", "dcr1/mof",
                                                 "p8", "ibr", "irp", "srp", "bar/dtp0", "dccr/dtp1", "brp", "usp"};
static const char *const cris_special_v32[16] = {"bz", "vr", "pid", "srs", "wz", "exs", "eda", "mof",
                                                 "dz", "ebp", "erp", "srp", "nrp", "ccs", "usp", "spc"};
static const uint8_t cris_special_size_v10[16] = {1, 1, 1, 1, 2, 2, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4};

static int cris_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

static int cris_index(cdisasm_cris_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_CRIS || (cpu_id & 0xFFFFu) >= CDISASM_CRIS_CPU_COUNT) return -1;
    return (int)(cpu_id & 0xFFFFu);
}

const char *CDISASM_CALL cdisasm_cris_cpu_name(cdisasm_cris_cpu_id cpu_id)
{
    int i = cris_index(cpu_id);
    return i < 0 ? NULL : cris_cpu_names[i];
}

cdisasm_cris_cpu_id CDISASM_CALL cdisasm_cris_cpu_from_name(const char *name)
{
    static const struct {
        const char *name;
        uint32_t index;
    } aliases[] = {{"cris", 0}, {"v0_v10", 0}, {"v10", 0}, {"crisv10", 0}, {"cris:common_v10_v32", 1}, {"common_v10_v32", 1},
                   {"criscommon", 1}, {"crisv32", 2}, {"v32", 2}};
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < sizeof(aliases) / sizeof(aliases[0]); ++i)
        if (cris_lower_equal(name, aliases[i].name)) return CDISASM_CPU_GROUP_CRIS | aliases[i].index;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_cris_cpu_bit(cdisasm_cris_cpu_id cpu_id)
{
    int i = cris_index(cpu_id);
    return i < 0 ? 0u : 1u << i;
}

cdisasm_status CDISASM_CALL cdisasm_cris_cpu_decode_flag_mask(cdisasm_cris_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode) return CDISASM_STATUS_INVALID_ARGUMENT;
    return cris_index(cpu_id) >= 0 ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

const char *CDISASM_CALL cdisasm_cris_register_name(cdisasm_cris_cpu_id cpu_id, uint32_t reg)
{
    int i = cris_index(cpu_id);
    if (i < 0 || reg > 15u) return NULL;
    return i == 2 ? cris_registers_v32[reg] : cris_registers_v10[reg];
}

const char *CDISASM_CALL cdisasm_cris_special_register_name(cdisasm_cris_cpu_id cpu_id, uint32_t reg)
{
    int i = cris_index(cpu_id);
    if (i < 0 || reg > 15u) return NULL;
    return i == 2 ? cris_special_v32[reg] : cris_special_v10[reg];
}

uint32_t CDISASM_CALL cdisasm_cris_special_register_size(cdisasm_cris_cpu_id cpu_id, uint32_t reg)
{
    int i = cris_index(cpu_id);
    if (i < 0 || reg > 15u) return 0;
    return i == 2 ? 4u : cris_special_size_v10[reg];
}

uint32_t CDISASM_CALL cdisasm_cris_form_count(void)
{
    return CDISASM_CRIS_FORM_COUNT;
}

const cdisasm_cris_form *CDISASM_CALL cdisasm_cris_forms(void)
{
    return cris_forms;
}

const char *CDISASM_CALL cdisasm_cris_name(uint32_t name_id)
{
    return name_id < CDISASM_CRIS_NAME_COUNT ? cris_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_cris_name_count(void)
{
    return CDISASM_CRIS_NAME_COUNT;
}

static uint32_t cris_find(cdisasm_cris_cpu_id cpu_id, uint32_t opcode, uint32_t skip, uint32_t want);

uint32_t CDISASM_CALL cdisasm_cris_find_form(cdisasm_cris_cpu_id cpu_id, uint32_t opcode)
{
    return cris_find(cpu_id, opcode, 0, 0);
}

/* skip: form flags to pass over; want: flags the form must have (PAIR
 * forms are found only when wanted) */
static uint32_t cris_find(cdisasm_cris_cpu_id cpu_id, uint32_t opcode, uint32_t skip, uint32_t want)
{
    uint32_t m, bit = cdisasm_cris_cpu_bit(cpu_id);
    if (!bit || opcode > 0xFFFFu) return 0xFFFFFFFFu;
    if (!(want & CDISASM_CRIS_FORM_PAIR)) skip |= CDISASM_CRIS_FORM_PAIR;
    for (m = 0; m < CRIS_MASK_COUNT; ++m) {
        uint16_t key = (uint16_t)(opcode & cris_masks[m]);
        uint32_t lo = cris_first[m], hi = cris_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2u;
            if (cris_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        for (; lo < cris_first[m + 1] && cris_match[lo] == key; ++lo)
            if ((cris_forms[cris_form_of[lo]].cpus & bit) && !(cris_forms[cris_form_of[lo]].form_flags & skip) &&
                (cris_forms[cris_form_of[lo]].form_flags & want) == want)
                return cris_form_of[lo];
    }
    return 0xFFFFFFFFu;
}

static uint32_t cris_le16(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8;
}

static uint32_t cris_le32(const uint8_t *p)
{
    return cris_le16(p) | cris_le16(p + 2) << 16;
}

static int cris_has_kind(const cdisasm_cris_form *f, uint8_t kind)
{
    uint32_t i;
    for (i = 0; i < f->operand_count; ++i)
        if (f->operand_kind[i] == kind) return 1;
    return 0;
}

/* Bytes the immediate of an M operand takes (in the stream) for a form. */
static uint32_t cris_imm_bytes(int cpu, const cdisasm_cris_form *f, uint32_t opcode)
{
    uint32_t size = f->size;
    if (size == 0xFFu) size = cpu == 2 ? 4u : cris_special_size_v10[opcode >> 12];
    return size == 4u ? 4u : 2u;
}

/* Bytes of the operand (1, 2, 4) of a form. */
static uint32_t cris_imm_bytes4(int cpu, const cdisasm_cris_form *f, uint32_t opcode)
{
    uint32_t size = f->size;
    if (size == 0xFFu) size = cpu == 2 ? 4u : cris_special_size_v10[opcode >> 12];
    return size;
}

/* Size (bytes) of a prefix in the stream; 0 when truncated. */
static uint32_t cris_prefix_size(int cpu, const cdisasm_cris_form *f, uint32_t opcode, size_t avail)
{
    uint32_t n = 2;
    if ((f->form_flags & (CDISASM_CRIS_FORM_PREFIX_BDAP | CDISASM_CRIS_FORM_PREFIX_DIP)) && (opcode & 0x0400u) && (opcode & 15u) == 15u)
        n += cris_imm_bytes(cpu, f, opcode);
    return n <= avail ? n : 0u;
}

static int64_t cris_sext(uint32_t v, uint32_t bits)
{
    uint32_t m = 1u << (bits - 1u);
    v &= (bits == 32u ? 0xFFFFFFFFu : (1u << bits) - 1u);
    return (int64_t)(int32_t)((v ^ m) - m);
}

uint32_t CDISASM_CALL cdisasm_cris_decode(cdisasm_cris_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                         const cdisasm_decode_flags *flags, cdisasm_cris_instruction *in)
{
    int cpu = cris_index(cpu_id);
    uint32_t id, op, size, i, pre_op = 0;
    const cdisasm_cris_form *f, *pf = NULL;
    const uint8_t *p = code;
    size_t avail = code_size;
    (void)flags;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    in->prefix_form_id = 0xFFFFu;
    if (cpu < 0 || mode || !code || code_size < 2) return 0;
    op = cris_le16(code);
    id = cdisasm_cris_find_form(cpu_id, op);
    if (id == 0xFFFFFFFFu) return 0;
    f = &cris_forms[id];
    if (f->form_flags & CDISASM_CRIS_FORM_PREFIX) {
        uint32_t ps = cris_prefix_size(cpu, f, op, code_size);
        if (ps && ps + 2u <= code_size) {
            uint32_t op2 = cris_le16(code + ps), id2 = cris_find(cpu_id, op2, CDISASM_CRIS_FORM_ALIAS, 0);
            if (id2 != 0xFFFFFFFFu && cris_has_kind(&cris_forms[id2], CDISASM_CRIS_OPK_M) &&
                !((f->form_flags & CDISASM_CRIS_FORM_PREFIX_DIP) && (op2 & 0x0400u))) {
                pf = f, pre_op = op;
                in->prefix_form_id = (uint16_t)id;
                in->prefix = (uint16_t)op;
                in->prefix_size = (uint8_t)ps;
                p = code + ps, avail = code_size - ps;
                op = op2, id = id2, f = &cris_forms[id2];
                /* push: bdap -N,R + move Rd/Pd,[$sp+] (N: the register's size); objdump
                 * prints push whatever R is */
                if ((pre_op & 0x0F00u) == 0x0100u) {
                    uint32_t pid = cris_find(cpu_id, op2, 0, CDISASM_CRIS_FORM_PAIR);
                    if (pid != 0xFFFFFFFFu && (uint32_t)(256u - (pre_op & 0xFFu)) == cris_imm_bytes4(cpu, &cris_forms[pid], op2))
                        id = pid, f = &cris_forms[pid], pf = NULL;
                }
            }
        }
    }
    in->address = address;
    in->opcode = (uint16_t)op;
    in->form_id = (uint16_t)id;
    in->name_id = f->name_id;
    in->flags = f->form_flags;
    in->cpu = (uint8_t)cpu;
    in->operand_count = f->operand_count;
    size = 2;
    for (i = 0; i < f->operand_count; ++i) {
        cdisasm_cris_operand *o = &in->operand[i];
        uint32_t rs = op & 15u, rd = op >> 12;
        uint64_t insn_address = address + in->prefix_size;
        switch (f->operand_kind[i]) {
            case CDISASM_CRIS_OPK_R0: o->type = CDISASM_CRIS_OP_REG, o->reg = (uint8_t)rs; break;
            case CDISASM_CRIS_OPK_R12: o->type = CDISASM_CRIS_OP_REG, o->reg = (uint8_t)rd; break;
            case CDISASM_CRIS_OPK_RS12: o->type = CDISASM_CRIS_OP_REG, o->reg = (uint8_t)rd, o->size = f->size; break;
            case CDISASM_CRIS_OPK_P12: o->type = CDISASM_CRIS_OP_SREG, o->reg = (uint8_t)rd; break;
            case CDISASM_CRIS_OPK_S12: o->type = CDISASM_CRIS_OP_SUPREG, o->reg = (uint8_t)rd; break;
            case CDISASM_CRIS_OPK_ACR: o->type = CDISASM_CRIS_OP_REG, o->reg = 15; break;
            case CDISASM_CRIS_OPK_MI: o->type = CDISASM_CRIS_OP_MEM, o->mem = CDISASM_CRIS_MEM_IND, o->reg = (uint8_t)rs; break;
            case CDISASM_CRIS_OPK_M:
                o->type = CDISASM_CRIS_OP_MEM;
                o->reg = (uint8_t)rs;
                if (pf) {
                    uint32_t prs = pre_op & 15u, prd = pre_op >> 12;
                    o->assign = (op & 0x0400u) ? 1u : 0u;
                    if (pf->form_flags & CDISASM_CRIS_FORM_PREFIX_Q) {
                        o->mem = CDISASM_CRIS_MEM_OFFSET, o->index = (uint8_t)prd, o->value = cris_sext(pre_op, 8);
                    } else if (pf->form_flags & CDISASM_CRIS_FORM_PREFIX_BIAP) {
                        o->mem = CDISASM_CRIS_MEM_INDEX, o->index = (uint8_t)prs, o->value = prd, o->size = pf->size;
                    } else if (pf->form_flags & CDISASM_CRIS_FORM_PREFIX_BDAP) {
                        o->index = (uint8_t)prd; /* base */
                        if ((pre_op & 0x0400u) && prs == 15u) {
                            o->mem = CDISASM_CRIS_MEM_OFFSET;
                            if (pf->size == 4u) o->value = (int64_t)cris_le32(code + 2), o->hex = 1;
                            else o->value = cris_sext(cris_le16(code + 2), 16);
                        } else {
                            o->mem = CDISASM_CRIS_MEM_MEMOFF, o->value = prs, o->size = pf->size, o->postinc = (pre_op & 0x0400u) ? 1u : 0u;
                        }
                    } else { /* dip */
                        if ((pre_op & 0x0400u) && prs == 15u) o->mem = CDISASM_CRIS_MEM_ABS, o->value = (int64_t)cris_le32(code + 2);
                        else o->mem = CDISASM_CRIS_MEM_DIP_IND, o->index = (uint8_t)prs, o->postinc = (pre_op & 0x0400u) ? 1u : 0u;
                    }
                } else if (!(op & 0x0400u)) {
                    o->mem = CDISASM_CRIS_MEM_IND;
                } else if (rs != 15u) {
                    o->mem = CDISASM_CRIS_MEM_POSTINC;
                } else if (f->form_flags & CDISASM_CRIS_FORM_BUG) {
                    o->type = CDISASM_CRIS_OP_BUG;
                } else {
                    uint32_t n = cris_imm_bytes(cpu, f, op);
                    if (avail < 2u + n) return 0;
                    o->size = (uint8_t)n;
                    if (n == 4u) o->value = (int64_t)cris_le32(p + 2);
                    else o->value = (int64_t)cris_le16(p + 2);
                    if (f->form_flags & CDISASM_CRIS_FORM_SIGNED) o->type = CDISASM_CRIS_OP_SIMM, o->value = cris_sext((uint32_t)o->value, n * 8u);
                    else o->type = CDISASM_CRIS_OP_IMM;
                    if (!(f->form_flags & CDISASM_CRIS_FORM_STORE)) size = 2u + n;
                }
                break;
            case CDISASM_CRIS_OPK_O8: o->type = CDISASM_CRIS_OP_SIMM, o->value = cris_sext(op, 8); break;
            case CDISASM_CRIS_OPK_U6: o->type = CDISASM_CRIS_OP_SIMM, o->value = op & 63u; break;
            case CDISASM_CRIS_OPK_S6: o->type = CDISASM_CRIS_OP_SIMM, o->value = cris_sext(op, 6); break;
            case CDISASM_CRIS_OPK_U5: o->type = CDISASM_CRIS_OP_SIMM, o->value = op & 31u; break;
            case CDISASM_CRIS_OPK_U4: o->type = CDISASM_CRIS_OP_SIMM, o->value = op & 15u; break;
            case CDISASM_CRIS_OPK_FLAGS: o->type = CDISASM_CRIS_OP_FLAGS, o->value = (int64_t)((rd << 4) | rs); break;
            case CDISASM_CRIS_OPK_LAPCQ:
                o->type = CDISASM_CRIS_OP_TARGET, o->value = (int64_t)(uint32_t)(insn_address + 2u * rs);
                break;
            case CDISASM_CRIS_OPK_BR8: {
                uint32_t b = op & 0xFFu;
                int64_t d = (b & 1u) ? (int64_t)(b & 0xFEu) - 256 : (int64_t)b;
                if (op == 0) {
                    o->type = CDISASM_CRIS_OP_DOT, o->value = cpu == 2 ? 0 : 2;
                    in->branch_target = insn_address + (uint64_t)o->value;
                    break;
                }
                o->type = CDISASM_CRIS_OP_TARGET, o->value = (int64_t)(uint32_t)(insn_address + (cpu == 2 ? 0 : 2) + (uint64_t)d);
                in->branch_target = (uint64_t)o->value;
                break;
            }
            case CDISASM_CRIS_OPK_BR16:
                if (avail < 4u) return 0;
                o->type = CDISASM_CRIS_OP_TARGET;
                o->value = (int64_t)(uint32_t)(insn_address + (cpu == 2 ? 0 : 4) + (uint64_t)cris_sext(cris_le16(p + 2), 16));
                in->branch_target = (uint64_t)o->value;
                size = 4;
                break;
            case CDISASM_CRIS_OPK_BR32:
                if (avail < 6u) return 0;
                o->type = CDISASM_CRIS_OP_TARGET, o->value = (int64_t)(uint32_t)(insn_address + cris_le32(p + 2));
                in->branch_target = (uint64_t)o->value;
                size = 6;
                break;
            default: break;
        }
    }
    if (pf && (f->form_flags & CDISASM_CRIS_FORM_THREE) && !(op & 0x0400u) && (op & 15u) != (op >> 12) && in->operand_count < CDISASM_CRIS_MAX_OPERANDS) {
        cdisasm_cris_operand *o = &in->operand[in->operand_count++];
        o->type = CDISASM_CRIS_OP_REG, o->reg = (uint8_t)(op & 15u);
    }
    in->size = (uint8_t)(size + in->prefix_size);
    return in->size;
}
