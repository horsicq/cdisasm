/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * MicroBlaze decoder: a table of forms (tools/data/microblaze/), looked up
 * per distinct mask, the mask with the most fixed bits first. */
#include "cdisasm/cdisasm_microblaze.h"

#include <stdio.h>
#include <string.h>

#include "generated/microblaze_forms.inc"

static const char *const microblaze_cpu_names[CDISASM_MICROBLAZE_CPU_COUNT] = {"microblaze"};

/* Special registers objdump names (UG984 table 2-6); every other number of
 * mfs below 0x2000 prints "rpc", as does every other number mts accepts. */
static const struct {
    uint16_t number;
    const char *name;
} microblaze_special[] = {{0x0000, "rpc"},   {0x0001, "rmsr"},  {0x0003, "rear"},   {0x0005, "resr"},   {0x0007, "rfsr"},
                          {0x000B, "rbtr"},  {0x000D, "redr"},  {0x0800, "rslr"},   {0x0802, "rshr"},   {0x1000, "rpid"},
                          {0x1001, "rzpr"},  {0x1002, "rtlbx"}, {0x1003, "rtlblo"}, {0x1004, "rtlbhi"}, {0x1005, "rtlbsx"}};
#define MICROBLAZE_SPECIAL_COUNT (sizeof(microblaze_special) / sizeof(microblaze_special[0]))

static int microblaze_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_microblaze_cpu_name(cdisasm_microblaze_cpu_id cpu_id)
{
    if ((cpu_id & UINT32_C(0xFFFF0000)) != CDISASM_CPU_GROUP_MICROBLAZE || (cpu_id & 0xFFFFu) >= CDISASM_MICROBLAZE_CPU_COUNT) return NULL;
    return microblaze_cpu_names[cpu_id & 0xFFFFu];
}

cdisasm_microblaze_cpu_id CDISASM_CALL cdisasm_microblaze_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_MICROBLAZE_CPU_COUNT; ++i)
        if (microblaze_lower_equal(name, microblaze_cpu_names[i])) return CDISASM_CPU_GROUP_MICROBLAZE | i;
    return 0;
}

cdisasm_status CDISASM_CALL cdisasm_microblaze_cpu_decode_flag_mask(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (mode & ~(uint32_t)(CDISASM_MICROBLAZE_MODE_LITTLE | CDISASM_MICROBLAZE_MODE_STRICT)) return CDISASM_STATUS_INVALID_ARGUMENT;
    if (!cdisasm_microblaze_cpu_name(cpu_id)) return CDISASM_STATUS_INVALID_ARGUMENT;
    flags->bitmap[0] = CDISASM_MICROBLAZE_DECODE_MASK;
    return CDISASM_STATUS_OK;
}

uint32_t CDISASM_CALL cdisasm_microblaze_form_count(void)
{
    return CDISASM_MICROBLAZE_FORM_COUNT;
}

const cdisasm_microblaze_form *CDISASM_CALL cdisasm_microblaze_forms(void)
{
    return microblaze_forms;
}

const char *CDISASM_CALL cdisasm_microblaze_name(uint32_t name_id)
{
    return name_id < CDISASM_MICROBLAZE_NAME_COUNT ? microblaze_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_microblaze_name_count(void)
{
    return CDISASM_MICROBLAZE_NAME_COUNT;
}

uint32_t CDISASM_CALL cdisasm_microblaze_operand_bits(uint32_t kind)
{
    switch (kind) {
        case CDISASM_MICROBLAZE_OPK_RD:
        case CDISASM_MICROBLAZE_OPK_MBAR: return UINT32_C(0x03E00000);
        case CDISASM_MICROBLAZE_OPK_RA: return UINT32_C(0x001F0000);
        case CDISASM_MICROBLAZE_OPK_RB: return UINT32_C(0x0000F800);
        case CDISASM_MICROBLAZE_OPK_IMM:
        case CDISASM_MICROBLAZE_OPK_REL:
        case CDISASM_MICROBLAZE_OPK_IMMHI: return UINT32_C(0x0000FFFF);
        case CDISASM_MICROBLAZE_OPK_UIMM15: return UINT32_C(0x00007FFF);
        case CDISASM_MICROBLAZE_OPK_IMM5: return UINT32_C(0x0000001F);
        case CDISASM_MICROBLAZE_OPK_WIDTH: return UINT32_C(0x000007C0);
        case CDISASM_MICROBLAZE_OPK_IWIDTH: return UINT32_C(0x000007DF);
        case CDISASM_MICROBLAZE_OPK_FSL: return UINT32_C(0x0000000F);
        case CDISASM_MICROBLAZE_OPK_SPRF:
        case CDISASM_MICROBLAZE_OPK_SPRT: return UINT32_C(0x00003FFF);
        default: return 0;
    }
}

size_t CDISASM_CALL cdisasm_microblaze_special_register_name(uint32_t number, int to_register, char *text, size_t capacity, int *named)
{
    char buffer[16];
    size_t i;
    int n, known = 0;
    const char *name = "rpc";
    if (text && capacity) text[0] = 0;
    if (named) *named = 0;
    if (number > 0x3FFFu) return 0;
    if (to_register && (number & 0x27F0u)) return 0; /* mts: the form fixes these bits */
    if (number & 0x2000u) {
        n = snprintf(buffer, sizeof(buffer), "rpvr%u", (unsigned)(number & 0x1FFFu));
        known = (number & 0x1FFFu) < 13u; /* UG984: PVR0..PVR12 */
    } else {
        for (i = 0; i < MICROBLAZE_SPECIAL_COUNT; ++i)
            if (microblaze_special[i].number == number) name = microblaze_special[i].name, known = 1;
        n = snprintf(buffer, sizeof(buffer), "%s", name);
    }
    if (named) *named = known;
    if (text && capacity) snprintf(text, capacity, "%s", buffer);
    return n < 0 ? 0 : (size_t)n;
}

uint32_t CDISASM_CALL cdisasm_microblaze_special_register_number(const char *name)
{
    size_t i;
    if (!name) return 0xFFFFFFFFu;
    for (i = 0; i < MICROBLAZE_SPECIAL_COUNT; ++i)
        if (microblaze_lower_equal(name, microblaze_special[i].name)) return microblaze_special[i].number;
    if ((name[0] == 'r' || name[0] == 'R') && (name[1] == 'p' || name[1] == 'P') && (name[2] == 'v' || name[2] == 'V') &&
        (name[3] == 'r' || name[3] == 'R') && name[4]) {
        uint32_t value = 0;
        const char *p = name + 4;
        if (p[0] == '0' && p[1]) return 0xFFFFFFFFu;
        for (; *p; ++p) {
            if (*p < '0' || *p > '9') return 0xFFFFFFFFu;
            value = value * 10u + (uint32_t)(*p - '0');
            if (value > 0x1FFFu) return 0xFFFFFFFFu;
        }
        return 0x2000u | value;
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_microblaze_find_form(uint32_t mode, uint32_t word)
{
    uint32_t m, skip = (mode & CDISASM_MICROBLAZE_MODE_STRICT) ? CDISASM_MICROBLAZE_FORM_OBJDUMP : CDISASM_MICROBLAZE_FORM_STRICT;
    for (m = 0; m < MICROBLAZE_MASK_COUNT; ++m) {
        uint32_t key = word & microblaze_masks[m];
        uint32_t lo = microblaze_first[m], hi = microblaze_first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (microblaze_match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < microblaze_first[m + 1] && microblaze_match[lo] == key && !(microblaze_forms[microblaze_form_of[lo]].form_flags & skip))
            return microblaze_form_of[lo];
    }
    return 0xFFFFFFFFu;
}

static int64_t microblaze_sext16(uint32_t value)
{
    return (int64_t)(int16_t)(uint16_t)value;
}

uint32_t CDISASM_CALL cdisasm_microblaze_decode_word(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, uint32_t word, uint64_t address, int has_imm,
                                                    uint32_t imm_high, cdisasm_microblaze_instruction *in)
{
    const cdisasm_microblaze_form *form;
    uint32_t id, i, strict = mode & CDISASM_MICROBLAZE_MODE_STRICT;
    int takes_imm = 0;
    if (!in) return 0;
    memset(in, 0, sizeof(*in));
    if (!cdisasm_microblaze_cpu_name(cpu_id)) return 0;
    id = cdisasm_microblaze_find_form(mode, word);
    if (id == 0xFFFFFFFFu) return 0;
    form = &microblaze_forms[id];
    if (strict && (word & form->ignored)) return 0;
    in->address = address;
    in->word = word;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->size = 4;
    in->operand_count = form->operand_count;
    in->flags = form->form_flags;
    for (i = 0; i < form->operand_count; ++i) {
        cdisasm_microblaze_operand *op = &in->operand[i];
        switch (form->operand_kind[i]) {
            case CDISASM_MICROBLAZE_OPK_RD: op->type = CDISASM_MICROBLAZE_OP_REG, op->reg = (uint8_t)((word >> 21) & 31u); break;
            case CDISASM_MICROBLAZE_OPK_RA: op->type = CDISASM_MICROBLAZE_OP_REG, op->reg = (uint8_t)((word >> 16) & 31u); break;
            case CDISASM_MICROBLAZE_OPK_RB: op->type = CDISASM_MICROBLAZE_OP_REG, op->reg = (uint8_t)((word >> 11) & 31u); break;
            case CDISASM_MICROBLAZE_OPK_IMM: op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = microblaze_sext16(word), takes_imm = 1; break;
            case CDISASM_MICROBLAZE_OPK_REL: op->type = CDISASM_MICROBLAZE_OP_REL, op->value = microblaze_sext16(word), takes_imm = 1; break;
            case CDISASM_MICROBLAZE_OPK_IMMHI: op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = microblaze_sext16(word); break;
            case CDISASM_MICROBLAZE_OPK_UIMM15: op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = (int64_t)(word & 0x7FFFu); break;
            case CDISASM_MICROBLAZE_OPK_IMM5: op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = (int64_t)(word & 31u); break;
            case CDISASM_MICROBLAZE_OPK_WIDTH:
                op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = (int64_t)((word >> 6) & 31u);
                if (strict && (op->value < 1 || op->value + (int64_t)(word & 31u) > 32)) return memset(in, 0, sizeof(*in)), 0u;
                break;
            case CDISASM_MICROBLAZE_OPK_IWIDTH:
                op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = (int64_t)((word >> 6) & 31u) - (int64_t)(word & 31u) + 1;
                if (strict && op->value < 1) return memset(in, 0, sizeof(*in)), 0u;
                break;
            case CDISASM_MICROBLAZE_OPK_FSL: op->type = CDISASM_MICROBLAZE_OP_FSL, op->value = (int64_t)(word & 15u); break;
            case CDISASM_MICROBLAZE_OPK_SPRF:
            case CDISASM_MICROBLAZE_OPK_SPRT: {
                int named = 0;
                op->type = CDISASM_MICROBLAZE_OP_SPR, op->value = (int64_t)(word & 0x3FFFu);
                if (!cdisasm_microblaze_special_register_name(word & 0x3FFFu, form->operand_kind[i] == CDISASM_MICROBLAZE_OPK_SPRT, NULL, 0, &named) ||
                    (strict && !named))
                    return memset(in, 0, sizeof(*in)), 0u;
                break;
            }
            case CDISASM_MICROBLAZE_OPK_MBAR: op->type = CDISASM_MICROBLAZE_OP_IMM, op->value = (int64_t)((word >> 21) & 31u); break;
            default: break;
        }
    }
    if (takes_imm) {
        if (has_imm) {
            in->imm32 = (int64_t)(int32_t)((imm_high & 0xFFFFu) << 16 | (word & 0xFFFFu));
            in->flags |= CDISASM_MICROBLAZE_FLAG_HAS_IMM;
        } else {
            in->imm32 = microblaze_sext16(word);
        }
        if ((form->form_flags & CDISASM_MICROBLAZE_FORM_BRANCH) && !(form->form_flags & CDISASM_MICROBLAZE_FORM_INDIRECT)) {
            uint32_t target = (uint32_t)in->imm32;
            if (!(form->form_flags & CDISASM_MICROBLAZE_FORM_ABSOLUTE)) target += (uint32_t)address;
            in->branch_target = target;
            in->flags |= CDISASM_MICROBLAZE_FLAG_HAS_TARGET;
        }
    }
    return 4;
}

uint32_t CDISASM_CALL cdisasm_microblaze_decode_imm(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                   uint64_t address, int has_imm, uint32_t imm_high, cdisasm_microblaze_instruction *instruction)
{
    uint32_t word;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!cdisasm_microblaze_cpu_name(cpu_id) || !code || code_size < 4) return 0;
    if (mode & CDISASM_MICROBLAZE_MODE_LITTLE)
        word = (uint32_t)code[3] << 24 | (uint32_t)code[2] << 16 | (uint32_t)code[1] << 8 | (uint32_t)code[0];
    else
        word = (uint32_t)code[0] << 24 | (uint32_t)code[1] << 16 | (uint32_t)code[2] << 8 | (uint32_t)code[3];
    return cdisasm_microblaze_decode_word(cpu_id, mode, word, address, has_imm, imm_high, instruction);
}

uint32_t CDISASM_CALL cdisasm_microblaze_decode(cdisasm_microblaze_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                               const cdisasm_decode_flags *flags, cdisasm_microblaze_instruction *instruction)
{
    uint64_t bits = flags ? flags->bitmap[0] : 0;
    uint32_t i;
    /* only the prefix bits are decode flags here */
    if (bits & ~CDISASM_MICROBLAZE_DECODE_MASK) bits = UINT64_MAX;
    for (i = 1; flags && i < CDISASM_DECODE_FLAGS_BITMAP_COUNT; ++i)
        if (flags->bitmap[i]) bits = UINT64_MAX;
    if (bits == UINT64_MAX) {
        if (instruction) memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return cdisasm_microblaze_decode_imm(cpu_id, mode, code, code_size, address, (bits & CDISASM_MICROBLAZE_DECODE_HAS_IMM) != 0,
                                         (uint32_t)(bits >> CDISASM_MICROBLAZE_DECODE_IMM_SHIFT) & 0xFFFFu, instruction);
}

int CDISASM_CALL cdisasm_microblaze_imm_flags(const cdisasm_microblaze_instruction *instruction, cdisasm_decode_flags *flags)
{
    if (!flags) return 0;
    cdisasm_decode_flags_reset(flags);
    if (!instruction || instruction->size != 4 || !(instruction->flags & CDISASM_MICROBLAZE_FORM_PREFIX)) return 0;
    flags->bitmap[0] = CDISASM_MICROBLAZE_DECODE_HAS_IMM | (uint64_t)(instruction->word & 0xFFFFu) << CDISASM_MICROBLAZE_DECODE_IMM_SHIFT;
    return 1;
}
