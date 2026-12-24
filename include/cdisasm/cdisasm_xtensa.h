/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_XTENSA_H
#define CDISASM_CDISASM_XTENSA_H

/* Xtensa (little-endian): every instruction LLVM 21's Xtensa back end
 * decodes: the core ISA (24-bit), the density option (16-bit narrow
 * forms, length from op0), and the options LLVM knows: Boolean, CLAMPS,
 * Debug, Div32, Exception, single precision FP, Interrupt, Loop, MAC16,
 * MINMAX, Mul16, Mul32, Mul32High, NSA, Region Protection, SEXT,
 * THREADPTR, Windowed registers, double precision FP acceleration, and
 * the special registers of the other options (coprocessor, dcache,
 * extended L32R, high-priority interrupts, misc SRs, PRID, relocatable
 * vector, timers).
 *
 * The form table (tools/data/xtensa/xtensa_opcodes.txt) was derived by
 * sweeping every 16-bit and 24-bit encoding through llvm-objdump as a
 * black box, once per feature; tools/validation/xtensa_llvm_diff.py
 * checks this decoder against it. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_xtensa_cpu_id;

#ifndef CDISASM_CPU_GROUP_XTENSA
#define CDISASM_CPU_GROUP_XTENSA UINT32_C(0x000E0000)
#endif

/* LLVM 21 has one Xtensa CPU, "generic" (the core ISA without options);
 * the others are feature sets given to LLVM as -mattr lists. */
#define CDISASM_XTENSA_CPU_ALL (CDISASM_CPU_GROUP_XTENSA | UINT32_C(0))     /* "xtensa": every feature LLVM 21 knows */
#define CDISASM_XTENSA_CPU_GENERIC (CDISASM_CPU_GROUP_XTENSA | UINT32_C(1)) /* "generic": LLVM's generic CPU, core ISA only */
#define CDISASM_XTENSA_CPU_ESP32 (CDISASM_CPU_GROUP_XTENSA | UINT32_C(2))   /* "esp32": Xtensa LX6 as configured in the ESP32 */
#define CDISASM_XTENSA_CPU_ESP32S2 (CDISASM_CPU_GROUP_XTENSA | UINT32_C(3)) /* "esp32s2": Xtensa LX7 as configured in the ESP32-S2 */
#define CDISASM_XTENSA_CPU_ESP8266 (CDISASM_CPU_GROUP_XTENSA | UINT32_C(4)) /* "esp8266": Xtensa LX106 as configured in the ESP8266 */
#define CDISASM_XTENSA_CPU_COUNT 5u

/* Features (bit numbers of cdisasm_xtensa_cpu_features()), named as LLVM's -mattr. */
#define CDISASM_XTENSA_FEATURE_BASE 0u
#define CDISASM_XTENSA_FEATURE_DENSITY 1u
#define CDISASM_XTENSA_FEATURE_BOOL 2u
#define CDISASM_XTENSA_FEATURE_CLAMPS 3u
#define CDISASM_XTENSA_FEATURE_COPROCESSOR 4u
#define CDISASM_XTENSA_FEATURE_DCACHE 5u
#define CDISASM_XTENSA_FEATURE_DEBUG 6u
#define CDISASM_XTENSA_FEATURE_DFPACCEL 7u
#define CDISASM_XTENSA_FEATURE_DIV32 8u
#define CDISASM_XTENSA_FEATURE_EXCEPTION 9u
#define CDISASM_XTENSA_FEATURE_EXTENDEDL32R 10u
#define CDISASM_XTENSA_FEATURE_FP 11u
#define CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS 12u
#define CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS_LEVEL3 13u
#define CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS_LEVEL4 14u
#define CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS_LEVEL5 15u
#define CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS_LEVEL6 16u
#define CDISASM_XTENSA_FEATURE_HIGHPRIINTERRUPTS_LEVEL7 17u
#define CDISASM_XTENSA_FEATURE_INTERRUPT 18u
#define CDISASM_XTENSA_FEATURE_LOOP 19u
#define CDISASM_XTENSA_FEATURE_MAC16 20u
#define CDISASM_XTENSA_FEATURE_MINMAX 21u
#define CDISASM_XTENSA_FEATURE_MISCSR 22u
#define CDISASM_XTENSA_FEATURE_MUL16 23u
#define CDISASM_XTENSA_FEATURE_MUL32 24u
#define CDISASM_XTENSA_FEATURE_MUL32HIGH 25u
#define CDISASM_XTENSA_FEATURE_NSA 26u
#define CDISASM_XTENSA_FEATURE_PRID 27u
#define CDISASM_XTENSA_FEATURE_REGPROTECT 28u
#define CDISASM_XTENSA_FEATURE_RVECTOR 29u
#define CDISASM_XTENSA_FEATURE_SEXT 30u
#define CDISASM_XTENSA_FEATURE_THREADPTR 31u
#define CDISASM_XTENSA_FEATURE_TIMERS1 32u
#define CDISASM_XTENSA_FEATURE_TIMERS2 33u
#define CDISASM_XTENSA_FEATURE_TIMERS3 34u
#define CDISASM_XTENSA_FEATURE_WINDOWED 35u
#define CDISASM_XTENSA_FEATURE_COUNT 36u
#define CDISASM_XTENSA_FEATURES_ALL ((UINT64_C(1) << CDISASM_XTENSA_FEATURE_COUNT) - 1u)

/* Operand types (cdisasm_xtensa_operand.type). */
#define CDISASM_XTENSA_OP_NONE 0u
#define CDISASM_XTENSA_OP_AR 1u  /* a0-a15 */
#define CDISASM_XTENSA_OP_FR 2u  /* f0-f15 (FP) */
#define CDISASM_XTENSA_OP_BR 3u  /* b0-b15 (Boolean) */
#define CDISASM_XTENSA_OP_MR 4u  /* m0-m3 (MAC16) */
#define CDISASM_XTENSA_OP_SR 5u  /* special register number (rsr/wsr/xsr) */
#define CDISASM_XTENSA_OP_UR 6u  /* user register number (rur/wur) */
#define CDISASM_XTENSA_OP_IMM 7u /* value */
#define CDISASM_XTENSA_OP_REL 8u /* PC-relative: value = target - address, target */

/* Encodings of form operands (cdisasm_xtensa_form_operand.encoding). */
#define CDISASM_XTENSA_ENC_REG 0u      /* register number = field */
#define CDISASM_XTENSA_ENC_IMM 1u      /* value = field */
#define CDISASM_XTENSA_ENC_NEG 2u      /* value = bias - raw field (slli) */
#define CDISASM_XTENSA_ENC_B4CONST 3u  /* beqi/bnei/blti/bgei constant table */
#define CDISASM_XTENSA_ENC_B4CONSTU 4u /* bltui/bgeui constant table */
#define CDISASM_XTENSA_ENC_ADDIN 5u    /* addi.n: 0 means -1 */
#define CDISASM_XTENSA_ENC_MOVIN 6u    /* movi.n: 7 bits, 96..127 mean -32..-1 */
#define CDISASM_XTENSA_ENC_BRANCH 7u   /* target = address + 4 + field */
#define CDISASM_XTENSA_ENC_CALL 8u     /* target = (address & ~3) + 4 + field */
#define CDISASM_XTENSA_ENC_L32R 9u     /* target = ((address + 3) & ~3) + (field - 0x10000) * 4 */

/* Instruction flags. */
#define CDISASM_XTENSA_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_XTENSA_FLAG_CONDITIONAL 0x02u /* may fall through (b*, loop*) */
#define CDISASM_XTENSA_FLAG_CALL 0x04u        /* call0/4/8/12, callx0/4/8/12 */
#define CDISASM_XTENSA_FLAG_INDIRECT 0x08u    /* jx, callx* */
#define CDISASM_XTENSA_FLAG_RETURN 0x10u      /* ret, retw, ret.n, retw.n, rfe, rfde, rfi, rfwo, rfwu */
#define CDISASM_XTENSA_FLAG_LOOP 0x20u        /* loop, loopnez, loopgtz: branch_target = loop end */
#define CDISASM_XTENSA_FLAG_NARROW 0x40u      /* 16-bit density form */

#define CDISASM_XTENSA_MAX_OPERANDS 4u
#define CDISASM_XTENSA_MAX_SEGMENTS 2u

typedef struct cdisasm_xtensa_operand {
    uint8_t type; /* CDISASM_XTENSA_OP_* */
    uint8_t reg;  /* register number (AR, FR, BR, MR, SR, UR) */
    uint8_t reserved[2];
    int64_t value;   /* IMM: value; REL: offset from the address (branch: 4 + field) */
    uint64_t target; /* REL: target address */
} cdisasm_xtensa_operand;

typedef struct cdisasm_xtensa_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL target of a branch, call, loop or l32r */
    uint32_t word;          /* the instruction, byte 0 in bits 0..7 */
    uint32_t flags;         /* CDISASM_XTENSA_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t size; /* 2 or 3 */
    uint8_t operand_count;
    uint8_t feature; /* CDISASM_XTENSA_FEATURE_* the form needs */
    uint8_t reserved;
    cdisasm_xtensa_operand operand[CDISASM_XTENSA_MAX_OPERANDS];
} cdisasm_xtensa_instruction;

/* A field's raw value is the concatenation of its segments, most
 * significant first, each shifted left by its shift; signed fields are
 * sign-extended at the top segment's shift + width; then bias is added
 * (ENC_NEG: subtracted from bias). Bit positions count from bit 0 of the
 * instruction word (bit 0 of byte 0). */
typedef struct cdisasm_xtensa_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t shift;
} cdisasm_xtensa_segment;

typedef struct cdisasm_xtensa_field {
    uint8_t segment_count;
    uint8_t is_signed;
    int16_t bias;
    cdisasm_xtensa_segment segment[CDISASM_XTENSA_MAX_SEGMENTS];
} cdisasm_xtensa_field;

typedef struct cdisasm_xtensa_form_operand {
    uint8_t type;     /* CDISASM_XTENSA_OP_* */
    uint8_t encoding; /* CDISASM_XTENSA_ENC_* */
    uint8_t reserved[2];
    cdisasm_xtensa_field field;
} cdisasm_xtensa_form_operand;

typedef struct cdisasm_xtensa_form {
    uint32_t mask;
    uint32_t match;
    uint16_t name_id;
    uint8_t size;    /* 2 or 3 */
    uint8_t feature; /* CDISASM_XTENSA_FEATURE_* */
    uint8_t operand_count;
    uint8_t feature2; /* a second feature the form needs too (movf.s: fp + bool); BASE when none */
    uint8_t reserved[2];
    uint16_t operand_id[CDISASM_XTENSA_MAX_OPERANDS]; /* into cdisasm_xtensa_form_operands() */
} cdisasm_xtensa_form;

/* A special or user register a form accepts: rsr/wsr/xsr and rur/wur
 * accept only listed numbers, each with the features that enable it
 * (any one of them is enough). */
typedef struct cdisasm_xtensa_register {
    uint16_t form_id;
    uint8_t number;
    uint8_t reserved;
    uint64_t features; /* any of these CDISASM_XTENSA_FEATURE_* bits */
    const char *name;
} cdisasm_xtensa_register;

/* "xtensa", "generic", "esp32", "esp32s2", "esp8266". */
CDISASM_API const char *CDISASM_CALL cdisasm_xtensa_cpu_name(cdisasm_xtensa_cpu_id cpu_id);
CDISASM_API cdisasm_xtensa_cpu_id CDISASM_CALL cdisasm_xtensa_cpu_from_name(const char *name);
/* Feature bitmask of a CPU; 0 when the ID is not an Xtensa CPU (BASE is always set otherwise). */
CDISASM_API uint64_t CDISASM_CALL cdisasm_xtensa_cpu_features(cdisasm_xtensa_cpu_id cpu_id);
CDISASM_API const char *CDISASM_CALL cdisasm_xtensa_feature_name(uint32_t feature);
CDISASM_API int CDISASM_CALL cdisasm_xtensa_feature_from_name(const char *name);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_xtensa_cpu_decode_flag_mask(cdisasm_xtensa_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its size (2 or 3), or 0 when invalid,
 * truncated or not available on the CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_decode(cdisasm_xtensa_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                       const cdisasm_decode_flags *flags, cdisasm_xtensa_instruction *instruction);
/* Same, for a feature mask. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_decode_features(uint64_t features, const uint8_t *code, size_t code_size, uint64_t address,
                                                                cdisasm_xtensa_instruction *instruction);
/* Size of the instruction starting with this byte: 2 for op0 8..13 when
 * the density option is in the features, 3 otherwise. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_length(uint64_t features, uint8_t byte0);
/* Form of a word (size 2: the low 16 bits) or 0xFFFFFFFF, ignoring features and registers. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_find_form(uint32_t word, uint32_t size);

CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_form_count(void);
CDISASM_API const cdisasm_xtensa_form *CDISASM_CALL cdisasm_xtensa_forms(void);
CDISASM_API const cdisasm_xtensa_form_operand *CDISASM_CALL cdisasm_xtensa_form_operands(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_register_count(void);
CDISASM_API const cdisasm_xtensa_register *CDISASM_CALL cdisasm_xtensa_registers(void);
/* The register entry of a form for a number, NULL when the form does not accept it. */
CDISASM_API const cdisasm_xtensa_register *CDISASM_CALL cdisasm_xtensa_find_register(uint32_t form_id, uint32_t number);
CDISASM_API const char *CDISASM_CALL cdisasm_xtensa_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_xtensa_name_count(void);
CDISASM_API int64_t CDISASM_CALL cdisasm_xtensa_field_value(const cdisasm_xtensa_field *field, uint32_t word);
/* The b4const / b4constu tables (16 entries). */
CDISASM_API const int32_t *CDISASM_CALL cdisasm_xtensa_b4const(int is_unsigned);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "l32i a2, a1, 8", "beqz a2, 0x1040", "rsr a2, ps", "ret.n".
 * PC-relative operands are absolute hexadecimal targets: branch, jump and
 * loop targets modulo 2^32, call and l32r targets as 64-bit sums (as
 * llvm-objdump prints them). */
#define CDISASM_XTENSA_FORMAT_RELATIVE 0x01u /* llvm-mc style ". +8" / ". -4" for PC-relative operands */
#define CDISASM_XTENSA_FORMAT_NUMERIC_SR 0x02u /* "rsr a2, 230" instead of "rsr a2, ps" */
/* Reproduce LLVM 21 disassembler defects, for the differential: addmi's
 * immediate printed as 0; the l32r offset sign-extended from 17 bits
 * ((imm16 << 2) as a signed 17-bit number) instead of (imm16 - 65536) * 4;
 * with FORMAT_RELATIVE, llvm-mc's call offset, which adds 2 * (address & 3). */
#define CDISASM_XTENSA_FORMAT_LLVM21 0x04u
CDISASM_API size_t CDISASM_CALL cdisasm_xtensa_format(const cdisasm_xtensa_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_xtensa_format_operand(const cdisasm_xtensa_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                             size_t capacity);
/* Register names: type AR/FR/BR/MR; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_xtensa_register_name(uint32_t type, uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
