/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_VE_H
#define CDISASM_CDISASM_VE_H

/* NEC SX-Aurora VE (Vector Engine): every instruction LLVM 21's VE back end
 * decodes (scalar, control and the "vpu" vector instructions), printed as
 * llvm-objdump prints them. Instructions are 64-bit little-endian words;
 * the opcode is bits 63..56.
 *
 * The form table (tools/data/ve/ve_forms.txt) was derived by probing
 * llvm-objdump as a black box (tools/ve/); tools/validation/ve_llvm_diff.py
 * checks this decoder against it. LLVM has one VE CPU ("generic") and one
 * feature ("vpu", on by default for the VE target). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_ve_cpu_id;

#ifndef CDISASM_CPU_GROUP_VE
#define CDISASM_CPU_GROUP_VE UINT32_C(0x00150000)
#endif

#define CDISASM_VE_CPU_GENERIC (CDISASM_CPU_GROUP_VE | UINT32_C(0)) /* "generic" (also "ve", "sx-aurora") */
#define CDISASM_VE_CPU_COUNT 1u

/* Operand printers (CDISASM_VE_PK_*). Field names: sx bits 54..48, sy
 * 46..40 (cy bit 47), sz 38..32 (cz bit 39), imm32 31..0, vx 31..24, vy
 * 23..16, vz 15..8, vw 7..0, vm 51..48. */
#define CDISASM_VE_PK_NONE 0u
#define CDISASM_VE_PK_SX 1u   /* %sN from sx (N < 64) */
#define CDISASM_VE_PK_SY 2u
#define CDISASM_VE_PK_SZ 3u
#define CDISASM_VE_PK_IX 4u   /* signed 7-bit immediate */
#define CDISASM_VE_PK_IY 5u
#define CDISASM_VE_PK_IZ 6u
#define CDISASM_VE_PK_UX 7u   /* unsigned 7-bit immediate */
#define CDISASM_VE_PK_UY 8u
#define CDISASM_VE_PK_UZ 9u
#define CDISASM_VE_PK_MX 10u  /* M immediate "(m)0" / "(m)1" */
#define CDISASM_VE_PK_MY 11u
#define CDISASM_VE_PK_MZ 12u
#define CDISASM_VE_PK_VVX 13u /* %vN (N < 64) or %vix (255) from an 8-bit field */
#define CDISASM_VE_PK_VVY 14u
#define CDISASM_VE_PK_VVZ 15u
#define CDISASM_VE_PK_VVW 16u
#define CDISASM_VE_PK_KVX 17u /* %vmN (N < 16) from an 8-bit field */
#define CDISASM_VE_PK_KVY 18u
#define CDISASM_VE_PK_KVZ 19u
#define CDISASM_VE_PK_KVW 20u
#define CDISASM_VE_PK_UVX 21u /* unsigned 8-bit immediate */
#define CDISASM_VE_PK_UVY 22u
#define CDISASM_VE_PK_UVZ 23u
#define CDISASM_VE_PK_UVW 24u
#define CDISASM_VE_PK_SVX 25u /* %sN from an 8-bit field */
#define CDISASM_VE_PK_SVY 26u
#define CDISASM_VE_PK_SVZ 27u
#define CDISASM_VE_PK_SVW 28u
#define CDISASM_VE_PK_IVX 29u /* signed 7-bit immediate from an 8-bit field (bit 7 clear) */
#define CDISASM_VE_PK_IVY 30u
#define CDISASM_VE_PK_IVZ 31u
#define CDISASM_VE_PK_IVW 32u
#define CDISASM_VE_PK_MVX 33u /* M immediate from an 8-bit field (bit 7 clear) */
#define CDISASM_VE_PK_MVY 34u
#define CDISASM_VE_PK_MVZ 35u
#define CDISASM_VE_PK_MVW 36u
#define CDISASM_VE_PK_KVM 37u  /* %vmN from vm */
#define CDISASM_VE_PK_OVM 38u  /* %vmN from vm, omitted when N = 0 */
#define CDISASM_VE_PK_I32 39u  /* imm32, signed */
#define CDISASM_VE_PK_U32 40u  /* imm32, unsigned */
#define CDISASM_VE_PK_MASX 41u /* "disp(index, base)": cy/sy index, cz/sz base */
#define CDISASM_VE_PK_MAS 42u  /* "disp(, base)" */
#define CDISASM_VE_PK_MRRM 43u /* "disp(base)" */
#define CDISASM_VE_PK_MHM 44u  /* "disp(base)", "disp()" */
#define CDISASM_VE_PK_VIDX 45u /* "%vN(index)" (or "%vix(index)"): unsigned 7-bit or sy */
#define CDISASM_VE_PK_VIDXS 46u /* "%vN(index)": signed 7-bit or sy */
#define CDISASM_VE_PK_VPYZ 47u /* "(%vy, %vz)" (either may be %vix) */
#define CDISASM_VE_PK_RX 48u   /* miscellaneous register %usrcc, %psw, %sar, %pmmr, %pmcr0..3, %pmc0..14 */
#define CDISASM_VE_PK_RY 49u
#define CDISASM_VE_PK_RZ 50u
#define CDISASM_VE_PK_OIY 51u  /* signed 7-bit sy, omitted when 0 */
#define CDISASM_VE_PK_COUNT 52u

/* Decoded operand types. */
#define CDISASM_VE_OP_NONE 0u
#define CDISASM_VE_OP_SREG 1u  /* reg: %s0..%s63 */
#define CDISASM_VE_OP_VREG 2u  /* reg: %v0..%v63, 255 = %vix */
#define CDISASM_VE_OP_VMREG 3u /* reg: %vm0..%vm15 */
#define CDISASM_VE_OP_IMM 4u   /* value */
#define CDISASM_VE_OP_MIMM 5u  /* value = m (0..63), reg = the bit (0 or 1): "(m)b" */
#define CDISASM_VE_OP_MEM 6u   /* disp = value; index: index_kind (0 none, 1 sreg, 2 imm) index; base: base_kind (0 none, 1 sreg) reg */
#define CDISASM_VE_OP_VIDX 7u  /* reg = vector (255 = %vix); index_kind 1 sreg / 2 imm, index */
#define CDISASM_VE_OP_VPAIR 8u /* reg, index = the two vector registers (255 = %vix) */
#define CDISASM_VE_OP_MISC 9u  /* reg: miscellaneous register number (cdisasm_ve_misc_register_name) */

#define CDISASM_VE_FLAG_BRANCH 0x01u
#define CDISASM_VE_FLAG_CONDITIONAL 0x04u
#define CDISASM_VE_FLAG_RELATIVE 0x100u /* branch_target = address + imm32 (BCR) */

#define CDISASM_VE_MAX_OPERANDS 6u

typedef struct cdisasm_ve_operand {
    uint8_t type; /* CDISASM_VE_OP_* */
    uint8_t reg;
    uint8_t index_kind;
    uint8_t base_kind;
    uint8_t printer; /* CDISASM_VE_PK_* */
    uint8_t reserved[3];
    int64_t value;
    int64_t index;
} cdisasm_ve_operand;

typedef struct cdisasm_ve_instruction {
    uint64_t address;
    uint64_t branch_target;
    uint64_t word;
    uint32_t flags; /* CDISASM_VE_FLAG_* */
    uint32_t form_id;
    uint16_t name_id;
    uint8_t size; /* 8 */
    uint8_t operand_count;
    uint8_t reserved[4];
    cdisasm_ve_operand operand[CDISASM_VE_MAX_OPERANDS];
} cdisasm_ve_instruction;

typedef struct cdisasm_ve_form {
    uint64_t mask;
    uint64_t match;
    uint16_t name_id;
    uint8_t operand_count;
    uint8_t printer[CDISASM_VE_MAX_OPERANDS]; /* CDISASM_VE_PK_* */
    uint8_t reserved;
} cdisasm_ve_form;

/* "generic" ("ve", "sx-aurora"). */
CDISASM_API const char *CDISASM_CALL cdisasm_ve_cpu_name(cdisasm_ve_cpu_id cpu_id);
CDISASM_API cdisasm_ve_cpu_id CDISASM_CALL cdisasm_ve_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ve_cpu_decode_flag_mask(cdisasm_ve_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns 8, 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ve_decode(cdisasm_ve_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                   const cdisasm_decode_flags *flags, cdisasm_ve_instruction *instruction);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ve_decode_word(uint64_t word, uint64_t address, cdisasm_ve_instruction *instruction);
/* Decodes word as form form_id (whether or not an earlier form also takes
 * it): 8, or 0 when the word does not fit the form. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ve_decode_as(uint64_t word, uint32_t form_id, uint64_t address, cdisasm_ve_instruction *instruction);
/* Form of a word, 0xFFFFFFFF when none (the first form, in table order,
 * whose mask/match fit and whose operand fields are all valid). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ve_find_form(uint64_t word);

CDISASM_API uint32_t CDISASM_CALL cdisasm_ve_form_count(void);
CDISASM_API const cdisasm_ve_form *CDISASM_CALL cdisasm_ve_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_ve_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ve_name_count(void);
/* The forms named name_id, in table order: *count ids. */
CDISASM_API const uint32_t *CDISASM_CALL cdisasm_ve_name_forms(uint32_t name_id, uint32_t *count);
/* Bits a printer reads (CDISASM_VE_PK_*). */
CDISASM_API uint64_t CDISASM_CALL cdisasm_ve_printer_mask(uint32_t printer);

/* "usrcc", "psw", "sar", "pmmr", "pmcr0".."pmcr3" (8..11), "pmc0".."pmc14" (16..30); NULL otherwise. */
CDISASM_API const char *CDISASM_CALL cdisasm_ve_misc_register_name(uint32_t reg);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it:
 * "ld %s1, 8(%s2, %s3)", "vadds.l %v1, %s2, %v3, %vm4", "lea %s0, -8(, %s9)".
 * VE has no alternative styles in LLVM; options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_ve_format(const cdisasm_ve_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_ve_format_operand(const cdisasm_ve_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                         size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
