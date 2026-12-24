/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * AVR decoder: a table of forms (tools/data/avr/), looked up per high byte
 * of the first word, the form with the most fixed bits first; a form
 * applies when the CPU has its feature. */
#include "cdisasm/cdisasm_avr.h"

#include <string.h>

#include "generated/avr_forms.inc"

static const char *const avr_cpu_names[CDISASM_AVR_CPU_COUNT] = {"avr6",      "avr1",      "avr2",      "avr25",     "avr3",
                                                                 "avr31",     "avr35",     "avr4",      "avr5",      "avr51",
                                                                 "avrxmega1", "avrxmega2", "avrxmega3", "avrxmega4", "avrxmega5",
                                                                 "avrxmega6", "avrxmega7", "avrtiny",   "avrxmegau", "at90s1200",
                                                                 "at86rf401", "attiny26",  "atmega8",   "atmega161", "at94k",
                                                                 "avr128da28", "avr64da28"};
static const char *const avr_feature_names[CDISASM_AVR_FEATURE_COUNT] = {
    "base", "sram", "disp6", "reddisp", "lds32", "tinyencoding", "addsubiw", "ijmpcall", "jmpcall", "lpm", "lpmx",
    "elpm", "elpmx", "movw", "mul", "break", "spm", "spmx", "eijmpcall", "des", "rmw"};

#define AVR_BIT(f) (UINT32_C(1) << CDISASM_AVR_FEATURE_##f)
#define AVR_F1 (AVR_BIT(BASE) | AVR_BIT(REDDISP) | AVR_BIT(LPM))
#define AVR_F2 (AVR_BIT(BASE) | AVR_BIT(SRAM) | AVR_BIT(DISP6) | AVR_BIT(LDS32) | AVR_BIT(ADDSUBIW) | AVR_BIT(IJMPCALL) | AVR_BIT(LPM))
#define AVR_F25 (AVR_F2 | AVR_BIT(BREAK) | AVR_BIT(LPMX) | AVR_BIT(MOVW) | AVR_BIT(SPM))
#define AVR_F3 (AVR_F2 | AVR_BIT(JMPCALL))
#define AVR_F31 (AVR_F3 | AVR_BIT(ELPM))
#define AVR_F35 (AVR_F25 | AVR_BIT(JMPCALL))
#define AVR_F4 (AVR_F25 | AVR_BIT(MUL))
#define AVR_F5 (AVR_F4 | AVR_BIT(JMPCALL))
#define AVR_F51 (AVR_F5 | AVR_BIT(ELPM) | AVR_BIT(ELPMX))
#define AVR_F6 (AVR_F51 | AVR_BIT(EIJMPCALL))
#define AVR_FX (AVR_F6 | AVR_BIT(DES) | AVR_BIT(SPMX))
#define AVR_FX3 (AVR_F5 & ~AVR_BIT(SPM))
#define AVR_FTINY (AVR_BIT(BASE) | AVR_BIT(SRAM) | AVR_BIT(REDDISP) | AVR_BIT(TINYENC) | AVR_BIT(BREAK))
#define AVR_FXU (AVR_FX | AVR_BIT(RMW))
#define AVR_F1200 (AVR_F1 & ~AVR_BIT(LPM))
#define AVR_FRF401 (AVR_F2 | AVR_BIT(LPMX) | AVR_BIT(MOVW))
#define AVR_FT26 (AVR_F2 | AVR_BIT(LPMX))
#define AVR_FM8 (AVR_F4 & ~AVR_BIT(BREAK))
#define AVR_FM161 (AVR_F5 & ~AVR_BIT(BREAK))
#define AVR_F94K (AVR_FM161 & ~AVR_BIT(SPM))
#define AVR_FDA128 (AVR_F51 | AVR_BIT(SPMX))
#define AVR_FDA64 (AVR_F5 | AVR_BIT(SPMX))

static const uint32_t avr_cpu_features[CDISASM_AVR_CPU_COUNT] = {AVR_F6, AVR_F1, AVR_F2, AVR_F25, AVR_F3, AVR_F31, AVR_F35,
                                                                 AVR_F4, AVR_F5, AVR_F51, AVR_FX, AVR_FX, AVR_FX3, AVR_FX,
                                                                 AVR_FX, AVR_FX, AVR_FX, AVR_FTINY, AVR_FXU,
                                                                 AVR_F1200, AVR_FRF401, AVR_FT26, AVR_FM8, AVR_FM161, AVR_F94K,
                                                                 AVR_FDA128, AVR_FDA64};

static int avr_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        if (c != *b) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_avr_cpu_name(cdisasm_avr_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_AVR || ordinal >= CDISASM_AVR_CPU_COUNT) return NULL;
    return avr_cpu_names[ordinal];
}

cdisasm_avr_cpu_id CDISASM_CALL cdisasm_avr_cpu_from_name(const char *name)
{
    char lower[32];
    uint32_t i, lo = 0, hi = AVR_DEVICE_COUNT;
    if (!name) return 0;
    for (i = 0; i < CDISASM_AVR_CPU_COUNT; ++i)
        if (avr_lower_equal(name, avr_cpu_names[i])) return CDISASM_CPU_GROUP_AVR | i;
    if (avr_lower_equal(name, "avr")) return CDISASM_AVR_CPU_AVR6;
    if (avr_lower_equal(name, "avrxmega")) return CDISASM_AVR_CPU_XMEGA6;
    for (i = 0; name[i] && i + 1 < sizeof(lower); ++i) lower[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] - 'A' + 'a') : name[i];
    if (name[i]) return 0;
    lower[i] = 0;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        int c = strcmp(avr_devices[mid].name, lower);
        if (!c) return CDISASM_CPU_GROUP_AVR | avr_devices[mid].family;
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_avr_device_count(void)
{
    return AVR_DEVICE_COUNT;
}

const char *CDISASM_CALL cdisasm_avr_device_name(uint32_t index, cdisasm_avr_cpu_id *cpu_id)
{
    if (index >= AVR_DEVICE_COUNT) return NULL;
    if (cpu_id) *cpu_id = CDISASM_CPU_GROUP_AVR | avr_devices[index].family;
    return avr_devices[index].name;
}

uint32_t CDISASM_CALL cdisasm_avr_cpu_features(cdisasm_avr_cpu_id cpu_id)
{
    if (!cdisasm_avr_cpu_name(cpu_id)) return 0;
    return avr_cpu_features[cpu_id & 0xFFFFu];
}

const char *CDISASM_CALL cdisasm_avr_feature_name(uint32_t feature)
{
    return feature < CDISASM_AVR_FEATURE_COUNT ? avr_feature_names[feature] : NULL;
}

int CDISASM_CALL cdisasm_avr_feature_from_name(const char *name)
{
    int i;
    if (!name) return -1;
    for (i = 0; i < (int)CDISASM_AVR_FEATURE_COUNT; ++i)
        if (avr_lower_equal(name, avr_feature_names[i])) return i;
    return -1;
}

cdisasm_status CDISASM_CALL cdisasm_avr_cpu_decode_flag_mask(cdisasm_avr_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_avr_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_avr_form_count(void)
{
    return CDISASM_AVR_FORM_COUNT;
}

const cdisasm_avr_form *CDISASM_CALL cdisasm_avr_forms(void)
{
    return avr_forms;
}

const cdisasm_avr_form_operand *CDISASM_CALL cdisasm_avr_form_operands(void)
{
    return avr_operands;
}

uint32_t CDISASM_CALL cdisasm_avr_alias_count(void)
{
    return CDISASM_AVR_ALIAS_COUNT;
}

const cdisasm_avr_alias *CDISASM_CALL cdisasm_avr_aliases(void)
{
    return avr_aliases;
}

const char *CDISASM_CALL cdisasm_avr_name(uint32_t name_id)
{
    return name_id < CDISASM_AVR_NAME_COUNT ? avr_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_avr_name_count(void)
{
    return CDISASM_AVR_NAME_COUNT;
}

int64_t CDISASM_CALL cdisasm_avr_field_value(const cdisasm_avr_field *field, uint32_t code)
{
    uint64_t value = 0;
    uint32_t i;
    if (!field) return 0;
    for (i = 0; i < field->segment_count && i < CDISASM_AVR_MAX_SEGMENTS; ++i) {
        const cdisasm_avr_segment *s = &field->segment[i];
        uint64_t part = (code >> s->pos) & ((UINT64_C(1) << s->width) - 1u);
        value |= part << s->shift;
    }
    if (field->is_signed && field->segment_count) {
        uint32_t top = field->segment[0].shift + field->segment[0].width;
        if (top < 64 && (value >> (top - 1)) & 1u) value |= ~UINT64_C(0) << top;
    }
    return (int64_t)value + field->bias;
}

uint32_t CDISASM_CALL cdisasm_avr_find_form(uint32_t first_word, uint32_t features)
{
    uint32_t hb = (first_word >> 8) & 0xFFu, i;
    for (i = avr_lookup_first[hb]; i < avr_lookup_first[hb + 1]; ++i) {
        const cdisasm_avr_form *f = &avr_forms[avr_lookup_form[i]];
        if ((first_word & f->mask) == f->match && ((features >> f->feature) & 1u)) return avr_lookup_form[i];
    }
    return 0xFFFFFFFFu;
}

static uint16_t avr_alias(uint32_t form_id, const cdisasm_avr_instruction *in)
{
    uint32_t i;
    for (i = 0; i < CDISASM_AVR_ALIAS_COUNT; ++i) {
        const cdisasm_avr_alias *a = &avr_aliases[i];
        if (a->form_id == form_id && in->operand[a->equal_a].reg == in->operand[a->equal_b].reg) return (uint16_t)(i + 1);
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_avr_decode_features(uint32_t features, const uint8_t *code, size_t code_size, uint64_t address,
                                                 cdisasm_avr_instruction *instruction)
{
    uint32_t word, id, i;
    const cdisasm_avr_form *form;
    if (!instruction) return 0;
    memset(instruction, 0, sizeof(*instruction));
    if (!code || code_size < 2) return 0;
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8;
    id = cdisasm_avr_find_form(word, features);
    if (id == 0xFFFFFFFFu) return 0;
    form = &avr_forms[id];
    if (form->length == 4) {
        if (code_size < 4) return 0;
        word |= ((uint32_t)code[2] | (uint32_t)code[3] << 8) << 16;
    }
    instruction->address = address;
    instruction->code = word;
    instruction->form_id = (uint16_t)id;
    instruction->name_id = form->name_id;
    instruction->length = form->length;
    instruction->feature = form->feature;
    instruction->flags = form->flags;
    instruction->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_avr_form_operand *spec = &avr_operands[form->operand_id[i]];
        cdisasm_avr_operand *op = &instruction->operand[i];
        int64_t v = cdisasm_avr_field_value(&spec->field, word);
        op->type = spec->kind;
        op->ptr = spec->ptr;
        switch (spec->kind) {
            case CDISASM_AVR_OP_REG: op->reg = (uint8_t)v; break;
            case CDISASM_AVR_OP_REL:
                op->value = v;
                op->target = address + 2u + (uint64_t)v;
                instruction->branch_target = op->target;
                break;
            case CDISASM_AVR_OP_ABS:
                op->value = v;
                op->target = (uint64_t)v;
                instruction->branch_target = op->target;
                break;
            default: op->value = v; break;
        }
    }
    instruction->alias_id = avr_alias(id, instruction);
    return form->length;
}

uint32_t CDISASM_CALL cdisasm_avr_decode(cdisasm_avr_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                        const cdisasm_decode_flags *flags, cdisasm_avr_instruction *instruction)
{
    uint32_t features = cdisasm_avr_cpu_features(cpu_id);
    (void)mode;
    (void)flags;
    if (!features) {
        if (instruction) memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return cdisasm_avr_decode_features(features, code, code_size, address, instruction);
}
