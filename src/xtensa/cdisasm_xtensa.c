/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * Xtensa decoder: a table of forms (tools/data/xtensa/), one table per
 * instruction size, looked up per distinct mask, the mask with the most
 * fixed bits first. */
#include "cdisasm/cdisasm_xtensa.h"

#include <string.h>

#define XT_BIT(f) (UINT64_C(1) << (f))

#include "generated/xtensa_forms.inc"

static const char *const xtensa_cpu_names[CDISASM_XTENSA_CPU_COUNT] = {"xtensa", "generic", "esp32", "esp32s2", "esp8266"};
static const char *const xtensa_feature_names[CDISASM_XTENSA_FEATURE_COUNT] = {
    "base", "density", "bool", "clamps", "coprocessor", "dcache", "debug", "dfpaccel", "div32", "exception", "extendedl32r", "fp",
    "highpriinterrupts", "highpriinterrupts-level3", "highpriinterrupts-level4", "highpriinterrupts-level5", "highpriinterrupts-level6",
    "highpriinterrupts-level7", "interrupt", "loop", "mac16", "minmax", "miscsr", "mul16", "mul32", "mul32high", "nsa", "prid",
    "regprotect", "rvector", "sext", "threadptr", "timers1", "timers2", "timers3", "windowed"};

#define XF(f) XT_BIT(CDISASM_XTENSA_FEATURE_##f)
/* Feature sets of the ESP chips (the options of their Xtensa
 * configurations that LLVM 21 knows). */
#define XT_ESP32                                                                                                                              \
    (XF(BASE) | XF(DENSITY) | XF(FP) | XF(LOOP) | XF(MAC16) | XF(WINDOWED) | XF(BOOL) | XF(SEXT) | XF(NSA) | XF(MUL16) | XF(MUL32) |        \
     XF(MUL32HIGH) | XF(DFPACCEL) | XF(THREADPTR) | XF(DIV32) | XF(DEBUG) | XF(EXCEPTION) | XF(HIGHPRIINTERRUPTS) |                          \
     XF(HIGHPRIINTERRUPTS_LEVEL7) | XF(COPROCESSOR) | XF(INTERRUPT) | XF(RVECTOR) | XF(TIMERS3) | XF(PRID) | XF(REGPROTECT) | XF(MISCSR) | \
     XF(MINMAX) | XF(CLAMPS))
#define XT_ESP32S2                                                                                                                        \
    (XF(BASE) | XF(DENSITY) | XF(WINDOWED) | XF(SEXT) | XF(NSA) | XF(MUL32) | XF(MUL32HIGH) | XF(THREADPTR) | XF(DIV32) | XF(DEBUG) | \
     XF(EXCEPTION) | XF(HIGHPRIINTERRUPTS) | XF(HIGHPRIINTERRUPTS_LEVEL7) | XF(COPROCESSOR) | XF(INTERRUPT) | XF(RVECTOR) |           \
     XF(TIMERS3) | XF(PRID) | XF(REGPROTECT) | XF(MISCSR))
#define XT_ESP8266                                                                                                                     \
    (XF(BASE) | XF(DENSITY) | XF(NSA) | XF(MUL16) | XF(MUL32) | XF(EXTENDEDL32R) | XF(DEBUG) | XF(EXCEPTION) | XF(HIGHPRIINTERRUPTS) | \
     XF(HIGHPRIINTERRUPTS_LEVEL3) | XF(INTERRUPT) | XF(RVECTOR) | XF(TIMERS1) | XF(REGPROTECT) | XF(PRID))

static const int32_t xtensa_b4const[16] = {-1, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256};
static const int32_t xtensa_b4constu[16] = {32768, 65536, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256};

static int xtensa_lower_equal(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        char c = *a >= 'A' && *a <= 'Z' ? (char)(*a - 'A' + 'a') : *a;
        char d = *b >= 'A' && *b <= 'Z' ? (char)(*b - 'A' + 'a') : *b;
        if (c == '_') c = '-';
        if (d == '_') d = '-';
        if (c != d) return 0;
    }
    return *a == *b;
}

const char *CDISASM_CALL cdisasm_xtensa_cpu_name(cdisasm_xtensa_cpu_id cpu_id)
{
    uint32_t ordinal = cpu_id & 0xFFFFu;
    if (CDISASM_CPU_GROUP_OF(cpu_id) != CDISASM_CPU_GROUP_XTENSA || ordinal >= CDISASM_XTENSA_CPU_COUNT) return NULL;
    return xtensa_cpu_names[ordinal];
}

cdisasm_xtensa_cpu_id CDISASM_CALL cdisasm_xtensa_cpu_from_name(const char *name)
{
    uint32_t i;
    if (!name) return 0;
    for (i = 0; i < CDISASM_XTENSA_CPU_COUNT; ++i)
        if (xtensa_lower_equal(name, xtensa_cpu_names[i])) return CDISASM_CPU_GROUP_XTENSA | i;
    if (xtensa_lower_equal(name, "xtensa-all") || xtensa_lower_equal(name, "all")) return CDISASM_XTENSA_CPU_ALL;
    if (xtensa_lower_equal(name, "esp32-s2")) return CDISASM_XTENSA_CPU_ESP32S2;
    if (xtensa_lower_equal(name, "lx106")) return CDISASM_XTENSA_CPU_ESP8266;
    return 0;
}

uint64_t CDISASM_CALL cdisasm_xtensa_cpu_features(cdisasm_xtensa_cpu_id cpu_id)
{
    if (!cdisasm_xtensa_cpu_name(cpu_id)) return 0;
    switch (cpu_id) {
        case CDISASM_XTENSA_CPU_GENERIC: return XF(BASE);
        case CDISASM_XTENSA_CPU_ESP32: return XT_ESP32;
        case CDISASM_XTENSA_CPU_ESP32S2: return XT_ESP32S2;
        case CDISASM_XTENSA_CPU_ESP8266: return XT_ESP8266;
        default: return CDISASM_XTENSA_FEATURES_ALL;
    }
}

const char *CDISASM_CALL cdisasm_xtensa_feature_name(uint32_t feature)
{
    return feature < CDISASM_XTENSA_FEATURE_COUNT ? xtensa_feature_names[feature] : NULL;
}

int CDISASM_CALL cdisasm_xtensa_feature_from_name(const char *name)
{
    int i;
    if (!name) return -1;
    for (i = 0; i < (int)CDISASM_XTENSA_FEATURE_COUNT; ++i)
        if (xtensa_lower_equal(name, xtensa_feature_names[i])) return i;
    return -1;
}

cdisasm_status CDISASM_CALL cdisasm_xtensa_cpu_decode_flag_mask(cdisasm_xtensa_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags)
{
    (void)mode;
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    return cdisasm_xtensa_cpu_name(cpu_id) ? CDISASM_STATUS_OK : CDISASM_STATUS_INVALID_ARGUMENT;
}

uint32_t CDISASM_CALL cdisasm_xtensa_form_count(void)
{
    return CDISASM_XTENSA_FORM_COUNT;
}

const cdisasm_xtensa_form *CDISASM_CALL cdisasm_xtensa_forms(void)
{
    return xtensa_forms;
}

const cdisasm_xtensa_form_operand *CDISASM_CALL cdisasm_xtensa_form_operands(void)
{
    return xtensa_operands;
}

uint32_t CDISASM_CALL cdisasm_xtensa_register_count(void)
{
    return CDISASM_XTENSA_REGISTER_COUNT;
}

const cdisasm_xtensa_register *CDISASM_CALL cdisasm_xtensa_registers(void)
{
    return xtensa_registers;
}

const cdisasm_xtensa_register *CDISASM_CALL cdisasm_xtensa_find_register(uint32_t form_id, uint32_t number)
{
    uint32_t i, first, count;
    if (form_id >= CDISASM_XTENSA_FORM_COUNT) return NULL;
    first = xtensa_register_first[form_id][0];
    count = xtensa_register_first[form_id][1];
    for (i = first; i < first + count; ++i)
        if (xtensa_registers[i].number == number) return &xtensa_registers[i];
    return NULL;
}

const char *CDISASM_CALL cdisasm_xtensa_name(uint32_t name_id)
{
    return name_id < CDISASM_XTENSA_NAME_COUNT ? xtensa_names[name_id] : NULL;
}

uint32_t CDISASM_CALL cdisasm_xtensa_name_count(void)
{
    return CDISASM_XTENSA_NAME_COUNT;
}

const int32_t *CDISASM_CALL cdisasm_xtensa_b4const(int is_unsigned)
{
    return is_unsigned ? xtensa_b4constu : xtensa_b4const;
}

int64_t CDISASM_CALL cdisasm_xtensa_field_value(const cdisasm_xtensa_field *field, uint32_t word)
{
    uint64_t value = 0;
    uint32_t i;
    if (!field) return 0;
    for (i = 0; i < field->segment_count; ++i) {
        const cdisasm_xtensa_segment *s = &field->segment[i];
        uint64_t part = (word >> s->pos) & ((UINT64_C(1) << s->width) - 1u);
        value |= part << s->shift;
    }
    if (field->is_signed && field->segment_count) {
        uint32_t top = field->segment[0].shift + field->segment[0].width;
        if (top < 64 && (value >> (top - 1)) & 1u) value |= ~UINT64_C(0) << top;
    }
    return (int64_t)value;
}

uint32_t CDISASM_CALL cdisasm_xtensa_length(uint64_t features, uint8_t byte0)
{
    uint32_t op0 = byte0 & 15u;
    return (features & XF(DENSITY)) && op0 >= 8u && op0 <= 13u ? 2u : 3u;
}

/* The form of a word with the most mask bits among those whose features
 * are in the mask (break.n needs Debug; without it LLVM decodes the
 * same bits as movi.n). */
static uint32_t xtensa_find(uint32_t word, uint32_t size, uint64_t features)
{
    const uint32_t *masks, *match;
    const uint16_t *first, *form;
    uint32_t m, count;
    if (size == 2) {
        masks = xtensa_masks2, match = xtensa_lookup_match2, first = xtensa_mask_first2, form = xtensa_lookup_form2, count = XTENSA_MASK_COUNT2;
        word &= 0xFFFFu;
    } else if (size == 3) {
        masks = xtensa_masks3, match = xtensa_lookup_match3, first = xtensa_mask_first3, form = xtensa_lookup_form3, count = XTENSA_MASK_COUNT3;
        word &= 0xFFFFFFu;
    } else {
        return 0xFFFFFFFFu;
    }
    for (m = 0; m < count; ++m) {
        uint32_t key = word & masks[m];
        uint32_t lo = first[m], hi = first[m + 1];
        while (lo < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (match[mid] < key) lo = mid + 1;
            else hi = mid;
        }
        if (lo < first[m + 1] && match[lo] == key) {
            const cdisasm_xtensa_form *f = &xtensa_forms[form[lo]];
            if (((features >> f->feature) & 1u) && ((features >> f->feature2) & 1u)) return form[lo];
        }
    }
    return 0xFFFFFFFFu;
}

uint32_t CDISASM_CALL cdisasm_xtensa_find_form(uint32_t word, uint32_t size)
{
    return xtensa_find(word, size, ~UINT64_C(0));
}

static void xtensa_flags(const cdisasm_xtensa_form *form, cdisasm_xtensa_instruction *in)
{
    const char *n = xtensa_names[form->name_id];
    uint32_t flags = form->size == 2 ? CDISASM_XTENSA_FLAG_NARROW : 0;
    uint32_t i;
    int rel = 0;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_xtensa_form_operand *spec = &xtensa_operands[form->operand_id[i]];
        if (spec->encoding == CDISASM_XTENSA_ENC_BRANCH || spec->encoding == CDISASM_XTENSA_ENC_CALL) rel = 1;
    }
    if (!strncmp(n, "call", 4)) {
        flags |= CDISASM_XTENSA_FLAG_BRANCH | CDISASM_XTENSA_FLAG_CALL;
        if (n[4] == 'x') flags |= CDISASM_XTENSA_FLAG_INDIRECT;
    } else if (!strcmp(n, "j")) {
        flags |= CDISASM_XTENSA_FLAG_BRANCH;
    } else if (!strcmp(n, "jx")) {
        flags |= CDISASM_XTENSA_FLAG_BRANCH | CDISASM_XTENSA_FLAG_INDIRECT;
    } else if (!strncmp(n, "loop", 4)) {
        flags |= CDISASM_XTENSA_FLAG_LOOP;
    } else if (!strcmp(n, "ret") || !strcmp(n, "ret.n") || !strcmp(n, "retw") || !strcmp(n, "retw.n") || !strcmp(n, "rfe") ||
               !strcmp(n, "rfde") || !strcmp(n, "rfi") || !strcmp(n, "rfwo") || !strcmp(n, "rfwu")) {
        flags |= CDISASM_XTENSA_FLAG_BRANCH | CDISASM_XTENSA_FLAG_INDIRECT | CDISASM_XTENSA_FLAG_RETURN;
    } else if (rel) {
        flags |= CDISASM_XTENSA_FLAG_BRANCH | CDISASM_XTENSA_FLAG_CONDITIONAL;
    }
    in->flags = flags;
}

static int xtensa_decode_word(uint64_t features, uint32_t word, uint32_t size, uint64_t address, cdisasm_xtensa_instruction *in)
{
    uint32_t id = xtensa_find(word, size, features), i;
    const cdisasm_xtensa_form *form;
    if (id == 0xFFFFFFFFu) return 0;
    form = &xtensa_forms[id];
    in->address = address;
    in->word = word;
    in->size = (uint8_t)size;
    in->form_id = (uint16_t)id;
    in->name_id = form->name_id;
    in->feature = form->feature;
    in->operand_count = form->operand_count;
    for (i = 0; i < form->operand_count; ++i) {
        const cdisasm_xtensa_form_operand *spec = &xtensa_operands[form->operand_id[i]];
        cdisasm_xtensa_operand *op = &in->operand[i];
        int64_t raw = cdisasm_xtensa_field_value(&spec->field, word);
        int64_t v = raw + spec->field.bias;
        op->type = spec->type;
        switch (spec->encoding) {
            case CDISASM_XTENSA_ENC_REG:
                op->reg = (uint8_t)v;
                if (spec->type == CDISASM_XTENSA_OP_SR || spec->type == CDISASM_XTENSA_OP_UR) {
                    const cdisasm_xtensa_register *r = cdisasm_xtensa_find_register(id, (uint32_t)v);
                    if (!r || !(r->features & features)) return 0;
                }
                break;
            case CDISASM_XTENSA_ENC_NEG: op->value = spec->field.bias - raw; break;
            case CDISASM_XTENSA_ENC_B4CONST: op->value = xtensa_b4const[raw & 15]; break;
            case CDISASM_XTENSA_ENC_B4CONSTU: op->value = xtensa_b4constu[raw & 15]; break;
            case CDISASM_XTENSA_ENC_ADDIN: op->value = raw ? raw : -1; break;
            case CDISASM_XTENSA_ENC_MOVIN: op->value = raw >= 96 ? raw - 128 : raw; break;
            case CDISASM_XTENSA_ENC_BRANCH:
                /* 32-bit address arithmetic (llvm-objdump prints branch
                 * targets modulo 2^32, call and l32r targets in 64 bits) */
                op->value = 4 + v;
                op->target = (address + 4u + (uint64_t)v) & 0xFFFFFFFFu;
                in->branch_target = op->target;
                break;
            case CDISASM_XTENSA_ENC_CALL:
                op->target = (address & ~UINT64_C(3)) + 4u + (uint64_t)v;
                op->value = (int64_t)(op->target - address);
                in->branch_target = op->target;
                break;
            case CDISASM_XTENSA_ENC_L32R:
                op->target = ((address + 3u) & ~UINT64_C(3)) + (uint64_t)((v - 0x10000) * 4);
                op->value = (int64_t)(op->target - address);
                in->branch_target = op->target;
                break;
            default: op->value = v; break;
        }
    }
    xtensa_flags(form, in);
    return 1;
}

/* LLVM's implied features: a high-priority interrupt level implies the
 * lower levels and the option, a timer count implies the lower counts. */
static uint64_t xtensa_implied(uint64_t f)
{
    uint32_t i;
    for (i = CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS_LEVEL7; i > CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS; --i)
        if (f & XT_BIT(i)) f |= XT_BIT(i - 1);
    for (i = CDISASM_XTENSA_FEATURE_TIMERS3; i > CDISASM_XTENSA_FEATURE_TIMERS1; --i)
        if (f & XT_BIT(i)) f |= XT_BIT(i - 1);
    return f;
}

uint32_t CDISASM_CALL cdisasm_xtensa_decode_features(uint64_t features, const uint8_t *code, size_t code_size, uint64_t address,
                                                    cdisasm_xtensa_instruction *instruction)
{
    uint32_t size, word;
    if (!instruction) return 0;
    features = xtensa_implied(features);
    memset(instruction, 0, sizeof(*instruction));
    if (!code || !code_size || !(features & XF(BASE))) return 0;
    size = cdisasm_xtensa_length(features, code[0]);
    if (code_size < size) return 0;
    word = (uint32_t)code[0] | (uint32_t)code[1] << 8;
    if (size == 3) word |= (uint32_t)code[2] << 16;
    if (!xtensa_decode_word(features, word, size, address, instruction)) {
        memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return size;
}

uint32_t CDISASM_CALL cdisasm_xtensa_decode(cdisasm_xtensa_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                           const cdisasm_decode_flags *flags, cdisasm_xtensa_instruction *instruction)
{
    uint64_t features = cdisasm_xtensa_cpu_features(cpu_id);
    (void)mode;
    (void)flags;
    if (!features) {
        if (instruction) memset(instruction, 0, sizeof(*instruction));
        return 0;
    }
    return cdisasm_xtensa_decode_features(features, code, code_size, address, instruction);
}
