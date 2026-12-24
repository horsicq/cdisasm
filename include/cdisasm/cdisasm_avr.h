/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_AVR_H
#define CDISASM_CDISASM_AVR_H

/* Microchip (Atmel) AVR: the 8-bit AVR instruction set as LLVM 21's AVR
 * back end decodes it, for each of LLVM's AVR families (avr1 ... avr6,
 * avrxmega1 ... avrxmega7, avrtiny) and the XMEGA devices with the
 * read-modify-write instructions (XCH, LAS, LAC, LAT).
 *
 * Instructions are one or two 16-bit little-endian words (JMP, CALL and
 * the 32-bit LDS/STS take a second word). The form table
 * (tools/data/avr/avr_opcodes.txt) holds the encodings of the AVR
 * Instruction Set Manual; which family decodes what, and the text, were
 * found by probing llvm-objdump as a black box, and
 * tools/validation/avr_llvm_diff.py checks every first word on every
 * family against it. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_avr_cpu_id;

#ifndef CDISASM_CPU_GROUP_AVR
#define CDISASM_CPU_GROUP_AVR UINT32_C(0x000F0000)
#endif

/* CPU ids: LLVM's AVR family CPUs ("-mcpu=avr5"). */
#define CDISASM_AVR_CPU_AVR6 (CDISASM_CPU_GROUP_AVR | UINT32_C(0))       /* "avr6" (also "avr"): avr51 + EIJMP/EICALL */
#define CDISASM_AVR_CPU_AVR1 (CDISASM_CPU_GROUP_AVR | UINT32_C(1))       /* "avr1": no SRAM, no ADIW, no IJMP, bare LPM only */
#define CDISASM_AVR_CPU_AVR2 (CDISASM_CPU_GROUP_AVR | UINT32_C(2))       /* "avr2": classic core, no MUL, no JMP/CALL, no MOVW */
#define CDISASM_AVR_CPU_AVR25 (CDISASM_CPU_GROUP_AVR | UINT32_C(3))      /* "avr25": avr2 + MOVW, LPM Rd, SPM, BREAK */
#define CDISASM_AVR_CPU_AVR3 (CDISASM_CPU_GROUP_AVR | UINT32_C(4))       /* "avr3": avr2 + JMP/CALL */
#define CDISASM_AVR_CPU_AVR31 (CDISASM_CPU_GROUP_AVR | UINT32_C(5))      /* "avr31": avr3 + bare ELPM */
#define CDISASM_AVR_CPU_AVR35 (CDISASM_CPU_GROUP_AVR | UINT32_C(6))      /* "avr35": avr3 + MOVW, LPM Rd, SPM, BREAK */
#define CDISASM_AVR_CPU_AVR4 (CDISASM_CPU_GROUP_AVR | UINT32_C(7))       /* "avr4": avr25 + MUL */
#define CDISASM_AVR_CPU_AVR5 (CDISASM_CPU_GROUP_AVR | UINT32_C(8))       /* "avr5": avr4 + JMP/CALL */
#define CDISASM_AVR_CPU_AVR51 (CDISASM_CPU_GROUP_AVR | UINT32_C(9))      /* "avr51": avr5 + ELPM, ELPM Rd */
#define CDISASM_AVR_CPU_XMEGA1 (CDISASM_CPU_GROUP_AVR | UINT32_C(10))    /* "avrxmega1": avr6 + DES, SPM Z+ */
#define CDISASM_AVR_CPU_XMEGA2 (CDISASM_CPU_GROUP_AVR | UINT32_C(11))    /* "avrxmega2" (same instructions as avrxmega1) */
#define CDISASM_AVR_CPU_XMEGA3 (CDISASM_CPU_GROUP_AVR | UINT32_C(12))    /* "avrxmega3": avr5 without SPM (tinyAVR 0/1/2, AVR Dx) */
#define CDISASM_AVR_CPU_XMEGA4 (CDISASM_CPU_GROUP_AVR | UINT32_C(13))    /* "avrxmega4" */
#define CDISASM_AVR_CPU_XMEGA5 (CDISASM_CPU_GROUP_AVR | UINT32_C(14))    /* "avrxmega5" */
#define CDISASM_AVR_CPU_XMEGA6 (CDISASM_CPU_GROUP_AVR | UINT32_C(15))    /* "avrxmega6" */
#define CDISASM_AVR_CPU_XMEGA7 (CDISASM_CPU_GROUP_AVR | UINT32_C(16))    /* "avrxmega7" */
#define CDISASM_AVR_CPU_TINY (CDISASM_CPU_GROUP_AVR | UINT32_C(17))      /* "avrtiny": reduced core, 16-bit LDS/STS, no LPM */
#define CDISASM_AVR_CPU_XMEGAU (CDISASM_CPU_GROUP_AVR | UINT32_C(18))    /* "avrxmegau": avrxmega + XCH/LAS/LAC/LAT (atxmega*u) */
/* Devices whose instructions differ from every family (LLVM device features). */
#define CDISASM_AVR_CPU_AT90S1200 (CDISASM_CPU_GROUP_AVR | UINT32_C(19))  /* "at90s1200": avr1 without LPM */
#define CDISASM_AVR_CPU_AT86RF401 (CDISASM_CPU_GROUP_AVR | UINT32_C(20))  /* "at86rf401": avr2 + MOVW, LPM Rd */
#define CDISASM_AVR_CPU_ATTINY26 (CDISASM_CPU_GROUP_AVR | UINT32_C(21))   /* "attiny26": avr2 + LPM Rd */
#define CDISASM_AVR_CPU_ATMEGA8 (CDISASM_CPU_GROUP_AVR | UINT32_C(22))    /* "atmega8" (also 8a, 8515, 8535): avr4 without BREAK */
#define CDISASM_AVR_CPU_ATMEGA161 (CDISASM_CPU_GROUP_AVR | UINT32_C(23))  /* "atmega161" (also 163): avr5 without BREAK */
#define CDISASM_AVR_CPU_AT94K (CDISASM_CPU_GROUP_AVR | UINT32_C(24))      /* "at94k": avr5 without BREAK and SPM */
#define CDISASM_AVR_CPU_AVR128DA (CDISASM_CPU_GROUP_AVR | UINT32_C(25))   /* "avr128da28" (AVR128Dx): avr51 + SPM Z+ */
#define CDISASM_AVR_CPU_AVR64DA (CDISASM_CPU_GROUP_AVR | UINT32_C(26))    /* "avr64da28" (AVR64Dx): avr5 + SPM Z+ */
#define CDISASM_AVR_CPU_COUNT 27u

/* Features (bit numbers of cdisasm_avr_cpu_features()); LLVM's feature
 * names where LLVM has one. */
#define CDISASM_AVR_FEATURE_BASE 0u       /* every family */
#define CDISASM_AVR_FEATURE_SRAM 1u       /* PUSH, POP */
#define CDISASM_AVR_FEATURE_DISP6 2u      /* LDD/STD Y+q, Z+q with q = 0..63 */
#define CDISASM_AVR_FEATURE_REDDISP 3u    /* avr1/avrtiny: LDD/STD decoded from 0x8000-0x8FFF with q = 0..7 */
#define CDISASM_AVR_FEATURE_LDS32 4u      /* 32-bit LDS/STS */
#define CDISASM_AVR_FEATURE_TINYENC 5u    /* "tinyencoding": 16-bit LDS/STS */
#define CDISASM_AVR_FEATURE_ADDSUBIW 6u   /* ADIW, SBIW */
#define CDISASM_AVR_FEATURE_IJMPCALL 7u   /* IJMP, ICALL */
#define CDISASM_AVR_FEATURE_JMPCALL 8u    /* JMP, CALL */
#define CDISASM_AVR_FEATURE_LPM 9u        /* LPM */
#define CDISASM_AVR_FEATURE_LPMX 10u      /* LPM Rd, Z[+] */
#define CDISASM_AVR_FEATURE_ELPM 11u      /* ELPM */
#define CDISASM_AVR_FEATURE_ELPMX 12u     /* ELPM Rd, Z[+] */
#define CDISASM_AVR_FEATURE_MOVW 13u      /* MOVW */
#define CDISASM_AVR_FEATURE_MUL 14u       /* MUL, MULS, MULSU, FMUL, FMULS, FMULSU */
#define CDISASM_AVR_FEATURE_BREAK 15u     /* BREAK */
#define CDISASM_AVR_FEATURE_SPM 16u       /* SPM */
#define CDISASM_AVR_FEATURE_SPMX 17u      /* SPM Z+ */
#define CDISASM_AVR_FEATURE_EIJMPCALL 18u /* EIJMP, EICALL */
#define CDISASM_AVR_FEATURE_DES 19u       /* DES */
#define CDISASM_AVR_FEATURE_RMW 20u       /* XCH, LAS, LAC, LAT */
#define CDISASM_AVR_FEATURE_COUNT 21u

/* Operand kinds. */
#define CDISASM_AVR_OP_NONE 0u
#define CDISASM_AVR_OP_REG 1u  /* r0-r31 */
#define CDISASM_AVR_OP_IMM 2u  /* immediate, I/O address, bit number, data address: printed in hexadecimal */
#define CDISASM_AVR_OP_REL 3u  /* value = byte offset (2 * k), target = address + 2 + value */
#define CDISASM_AVR_OP_ABS 4u  /* JMP/CALL: value = target = byte address (2 * k) */
#define CDISASM_AVR_OP_PTR 5u  /* pointer register: ptr = CDISASM_AVR_PTR_* */
#define CDISASM_AVR_OP_DISP 6u /* Y+q / Z+q: ptr = CDISASM_AVR_PTR_Y or _Z, value = q */

/* Pointer register forms. */
#define CDISASM_AVR_PTR_X 1u
#define CDISASM_AVR_PTR_X_INC 2u /* X+ */
#define CDISASM_AVR_PTR_X_DEC 3u /* -X */
#define CDISASM_AVR_PTR_Y 4u
#define CDISASM_AVR_PTR_Y_INC 5u
#define CDISASM_AVR_PTR_Y_DEC 6u
#define CDISASM_AVR_PTR_Z 7u
#define CDISASM_AVR_PTR_Z_INC 8u
#define CDISASM_AVR_PTR_Z_DEC 9u

/* Instruction flags. */
#define CDISASM_AVR_FLAG_BRANCH 0x01u      /* transfers control */
#define CDISASM_AVR_FLAG_CONDITIONAL 0x02u /* BRxx: may fall through */
#define CDISASM_AVR_FLAG_CALL 0x04u        /* RCALL, CALL, ICALL, EICALL */
#define CDISASM_AVR_FLAG_RETURN 0x08u      /* RET, RETI */
#define CDISASM_AVR_FLAG_INDIRECT 0x10u    /* IJMP, EIJMP, ICALL, EICALL */
#define CDISASM_AVR_FLAG_SKIP 0x20u        /* CPSE, SBRC, SBRS, SBIC, SBIS: may skip the next instruction */

#define CDISASM_AVR_MAX_OPERANDS 2u
#define CDISASM_AVR_MAX_SEGMENTS 3u

typedef struct cdisasm_avr_operand {
    uint8_t type; /* CDISASM_AVR_OP_* */
    uint8_t reg;  /* REG: register number */
    uint8_t ptr;  /* PTR, DISP: CDISASM_AVR_PTR_* */
    uint8_t reserved;
    int64_t value;   /* IMM, REL, ABS, DISP */
    uint64_t target; /* REL, ABS: byte address */
} cdisasm_avr_operand;

typedef struct cdisasm_avr_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL/ABS target of a direct branch */
    uint32_t code;          /* first word | second word << 16 */
    uint32_t flags;         /* CDISASM_AVR_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t alias_id; /* index + 1 into cdisasm_avr_aliases(); 0 = none applies */
    uint8_t length;    /* 2 or 4 bytes */
    uint8_t operand_count;
    uint8_t feature; /* CDISASM_AVR_FEATURE_* of the form */
    uint8_t reserved[3];
    cdisasm_avr_operand operand[CDISASM_AVR_MAX_OPERANDS];
} cdisasm_avr_instruction;

/* A field's value is the concatenation of its segments, most significant
 * first, each shifted left by its shift; signed fields are sign-extended
 * at the top segment's shift + width; then bias is added. Positions count
 * from bit 0 of the code (first word | second word << 16). */
typedef struct cdisasm_avr_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t shift;
} cdisasm_avr_segment;

typedef struct cdisasm_avr_field {
    uint8_t segment_count;
    uint8_t is_signed;
    int8_t bias;
    uint8_t reserved;
    cdisasm_avr_segment segment[CDISASM_AVR_MAX_SEGMENTS];
} cdisasm_avr_field;

typedef struct cdisasm_avr_form_operand {
    uint8_t kind; /* CDISASM_AVR_OP_* */
    uint8_t ptr;  /* PTR/DISP: CDISASM_AVR_PTR_* */
    uint8_t reserved[2];
    cdisasm_avr_field field;
} cdisasm_avr_form_operand;

typedef struct cdisasm_avr_form {
    uint16_t mask;  /* fixed bits of the first word */
    uint16_t match;
    uint16_t name_id;
    uint8_t length; /* 2 or 4 bytes */
    uint8_t feature;
    uint8_t flags; /* CDISASM_AVR_FLAG_* */
    uint8_t operand_count;
    uint16_t operand_id[CDISASM_AVR_MAX_OPERANDS]; /* into cdisasm_avr_form_operands() */
} cdisasm_avr_form;

/* An alias applies to a form when its operands equal_a and equal_b hold
 * the same register; it prints name_id with the listed operands. */
typedef struct cdisasm_avr_alias {
    uint16_t form_id;
    uint16_t name_id;
    uint8_t equal_a;
    uint8_t equal_b;
    uint8_t operand_count;
    uint8_t operand[CDISASM_AVR_MAX_OPERANDS];
    uint8_t reserved;
} cdisasm_avr_alias;

/* Family names ("avr5", "avrxmega3", "avrtiny", "avrxmegau", "avr" = avr6)
 * and, for cpu_from_name, every LLVM AVR device name ("atmega328p",
 * "attiny85", "atxmega128a1u", ...), mapped to its family. */
CDISASM_API const char *CDISASM_CALL cdisasm_avr_cpu_name(cdisasm_avr_cpu_id cpu_id);
CDISASM_API cdisasm_avr_cpu_id CDISASM_CALL cdisasm_avr_cpu_from_name(const char *name);
/* Feature bitmask of a CPU; 0 when the ID is not an AVR CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_cpu_features(cdisasm_avr_cpu_id cpu_id);
CDISASM_API const char *CDISASM_CALL cdisasm_avr_feature_name(uint32_t feature);
CDISASM_API int CDISASM_CALL cdisasm_avr_feature_from_name(const char *name);
/* Device names known to cpu_from_name: index 0 .. count-1; NULL past the end. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_device_count(void);
CDISASM_API const char *CDISASM_CALL cdisasm_avr_device_name(uint32_t index, cdisasm_avr_cpu_id *cpu_id);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_avr_cpu_decode_flag_mask(cdisasm_avr_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (2 or 4), or 0 when the
 * words are invalid, truncated or not available on the CPU. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_decode(cdisasm_avr_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                    const cdisasm_decode_flags *flags, cdisasm_avr_instruction *instruction);
/* Same, for a feature mask. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_decode_features(uint32_t features, const uint8_t *code, size_t code_size, uint64_t address,
                                                             cdisasm_avr_instruction *instruction);
/* Form of a first word for a feature mask (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_find_form(uint32_t first_word, uint32_t features);

CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_form_count(void);
CDISASM_API const cdisasm_avr_form *CDISASM_CALL cdisasm_avr_forms(void);
CDISASM_API const cdisasm_avr_form_operand *CDISASM_CALL cdisasm_avr_form_operands(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_alias_count(void);
CDISASM_API const cdisasm_avr_alias *CDISASM_CALL cdisasm_avr_aliases(void);
CDISASM_API const char *CDISASM_CALL cdisasm_avr_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_avr_name_count(void);
CDISASM_API int64_t CDISASM_CALL cdisasm_avr_field_value(const cdisasm_avr_field *field, uint32_t code);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "ldi r16, 0xff", "std Y+5, r24", "ld r0, -X", "rjmp .-2",
 * "call 0x2468", "clr r1". */
#define CDISASM_AVR_FORMAT_NO_ALIASES 0x02u /* "eor r1, r1", not "clr r1" */
#define CDISASM_AVR_FORMAT_TARGET 0x04u     /* REL operands as absolute hexadecimal targets */
CDISASM_API size_t CDISASM_CALL cdisasm_avr_format(const cdisasm_avr_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_avr_format_operand(const cdisasm_avr_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                          size_t capacity);
/* "X", "X+", "-X", ... for CDISASM_AVR_PTR_*; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_avr_pointer_name(uint32_t ptr);

#ifdef __cplusplus
}
#endif

#endif
