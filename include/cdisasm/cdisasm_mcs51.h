/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_MCS51_H
#define CDISASM_CDISASM_MCS51_H

/* Intel MCS-51 (8051, 8052): the 255 opcodes of the MCS-51 instruction set
 * (0xA5 is reserved), 1 to 3 bytes, printed in the common Intel/Keil style:
 * "mov a, #0x12", "mov 0x30, @r0", "ajmp 0x0123", "jb acc.7, 0x0010",
 * "anl c, /0x20.3", "movc a, @a+dptr".
 *
 * The form table (tools/data/mcs51/mcs51_opcodes.txt) holds the encodings of
 * Intel's MCS-51 Microcontroller Family User's Manual; the SFR and bit names
 * are those of its 8051/8052 SFR maps (tools/data/mcs51/mcs51_sfrs.txt).
 * There is no LLVM or GNU binutils 8051 disassembler: the decoder is checked
 * against an independent Python decoder written from the same manual
 * (tools/mcs51/mcs51_ref.py) over every 3-byte input.
 *
 * 16-bit operands (addr16, #data16) are stored high byte first. Code
 * addresses are 16-bit: branch targets wrap at 64 KB. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_mcs51_cpu_id;

#ifndef CDISASM_CPU_GROUP_MCS51
#define CDISASM_CPU_GROUP_MCS51 UINT32_C(0x00240000)
#endif

/* CPU ids. Both decode the same instructions; the 8052 adds the timer 2
 * SFR and bit names (T2CON, RCAP2L/H, TL2, TH2, T2MOD; ET2, PT2, ...). */
#define CDISASM_MCS51_CPU_8051 (CDISASM_CPU_GROUP_MCS51 | UINT32_C(0)) /* "8051" (also "mcs51", "i8051", "generic") */
#define CDISASM_MCS51_CPU_8052 (CDISASM_CPU_GROUP_MCS51 | UINT32_C(1)) /* "8052" (also "i8052") */
#define CDISASM_MCS51_CPU_COUNT 2u

/* Operand kinds (form kind[] and cdisasm_mcs51_operand.kind). */
#define CDISASM_MCS51_KIND_NONE 0u
#define CDISASM_MCS51_KIND_A 1u         /* a */
#define CDISASM_MCS51_KIND_C 2u         /* c (carry) */
#define CDISASM_MCS51_KIND_AB 3u        /* ab */
#define CDISASM_MCS51_KIND_DPTR 4u      /* dptr */
#define CDISASM_MCS51_KIND_RN 5u        /* rN: reg = opcode bits 2..0 */
#define CDISASM_MCS51_KIND_ATRI 6u      /* @rI: reg = opcode bit 0 */
#define CDISASM_MCS51_KIND_ATDPTR 7u    /* @dptr */
#define CDISASM_MCS51_KIND_ATADPTR 8u   /* @a+dptr */
#define CDISASM_MCS51_KIND_ATAPC 9u     /* @a+pc */
#define CDISASM_MCS51_KIND_DIRECT 10u   /* value = direct address 0x00-0xFF */
#define CDISASM_MCS51_KIND_BIT 11u      /* value = bit address 0x00-0xFF */
#define CDISASM_MCS51_KIND_NBIT 12u     /* /bit: value = bit address */
#define CDISASM_MCS51_KIND_IMM8 13u     /* #data: value */
#define CDISASM_MCS51_KIND_IMM16 14u    /* #data16: value */
#define CDISASM_MCS51_KIND_REL 15u      /* value = target, offset = target - instruction address */
#define CDISASM_MCS51_KIND_ADDR11 16u   /* value = target in the 2 KB page of the next instruction */
#define CDISASM_MCS51_KIND_ADDR16 17u   /* value = target */
#define CDISASM_MCS51_KIND_COUNT 18u

/* Instruction flags (the low byte of a form's flags). */
#define CDISASM_MCS51_FLAG_BRANCH 0x01u      /* transfers control: jumps, calls, returns */
#define CDISASM_MCS51_FLAG_CONDITIONAL 0x02u /* JZ, JNZ, JC, JNC, JB, JNB, JBC, CJNE, DJNZ */
#define CDISASM_MCS51_FLAG_CALL 0x04u        /* ACALL, LCALL */
#define CDISASM_MCS51_FLAG_RETURN 0x08u      /* RET, RETI */
#define CDISASM_MCS51_FLAG_INDIRECT 0x10u    /* JMP @A+DPTR */
/* Form-only flag: the operand bytes are stored in reverse operand order
 * (MOV direct, direct: 0x85 source destination). */
#define CDISASM_MCS51_FORM_SWAP 0x80u

#define CDISASM_MCS51_MAX_OPERANDS 3u

typedef struct cdisasm_mcs51_operand {
    uint8_t kind; /* CDISASM_MCS51_KIND_* */
    uint8_t reg;  /* RN: 0-7, ATRI: 0-1 */
    uint16_t value;
    int32_t offset; /* REL: target - instruction address (instruction length + displacement) */
} cdisasm_mcs51_operand;

typedef struct cdisasm_mcs51_instruction {
    uint64_t address;
    uint64_t branch_target; /* REL, ADDR11, ADDR16 target (0 when none) */
    cdisasm_mcs51_cpu_id cpu_id;
    uint32_t flags; /* CDISASM_MCS51_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t bytes[3];
    uint8_t length; /* 1, 2 or 3 */
    uint8_t operand_count;
    uint8_t reserved[3];
    cdisasm_mcs51_operand operand[CDISASM_MCS51_MAX_OPERANDS];
} cdisasm_mcs51_instruction;

typedef struct cdisasm_mcs51_form {
    uint8_t mask; /* fixed bits of the opcode */
    uint8_t match;
    uint16_t name_id;
    uint8_t length;
    uint8_t flags; /* CDISASM_MCS51_FLAG_* | CDISASM_MCS51_FORM_SWAP */
    uint8_t operand_count;
    uint8_t kind[CDISASM_MCS51_MAX_OPERANDS]; /* CDISASM_MCS51_KIND_* */
} cdisasm_mcs51_form;

/* "8051" (also "mcs51", "i8051", "generic"), "8052" (also "i8052"). */
CDISASM_API const char *CDISASM_CALL cdisasm_mcs51_cpu_name(cdisasm_mcs51_cpu_id cpu_id);
CDISASM_API cdisasm_mcs51_cpu_id CDISASM_CALL cdisasm_mcs51_cpu_from_name(const char *name);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_mcs51_cpu_decode_flag_mask(cdisasm_mcs51_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (1, 2 or 3), or 0 when the
 * opcode is 0xA5 (reserved), the bytes are truncated, or the CPU is not an
 * MCS-51 CPU. mode is reserved (0). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_mcs51_decode(cdisasm_mcs51_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                      uint64_t address, const cdisasm_decode_flags *flags, cdisasm_mcs51_instruction *instruction);
/* Form of an opcode byte (0xFFFFFFFF for 0xA5). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_mcs51_find_form(uint32_t opcode);

CDISASM_API uint32_t CDISASM_CALL cdisasm_mcs51_form_count(void);
CDISASM_API const cdisasm_mcs51_form *CDISASM_CALL cdisasm_mcs51_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_mcs51_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_mcs51_name_count(void);

/* SFR and bit names of a CPU (lower case); NULL when the address has none. */
CDISASM_API const char *CDISASM_CALL cdisasm_mcs51_sfr_name(cdisasm_mcs51_cpu_id cpu_id, uint32_t direct);
CDISASM_API const char *CDISASM_CALL cdisasm_mcs51_bit_name(cdisasm_mcs51_cpu_id cpu_id, uint32_t bit);
/* Address of a name (any case); -1 when the CPU has no such name. */
CDISASM_API int32_t CDISASM_CALL cdisasm_mcs51_sfr_from_name(cdisasm_mcs51_cpu_id cpu_id, const char *name);
CDISASM_API int32_t CDISASM_CALL cdisasm_mcs51_bit_from_name(cdisasm_mcs51_cpu_id cpu_id, const char *name);

/* Formatting (USE_DISASM_FORMAT). Default: lower case, numbers as 0x-prefixed
 * hexadecimal (#0x12, #0x1234), direct addresses 0x80-0xFF by SFR name when
 * the CPU has one ("mov a, psw"), bits as BYTE.N where BYTE is the
 * bit-addressable byte (0x20-0x2F, or the SFR, by name when it has one):
 * "setb 0x20.3", "jnb acc.7, 0x0123"; branch operands as the 16-bit target. */
#define CDISASM_MCS51_FORMAT_NUMERIC 0x01u  /* no SFR or bit names: "mov a, 0xd0", "setb 0xd0.7" */
#define CDISASM_MCS51_FORMAT_BITNAMES 0x02u /* named bits by name: "setb ea", "jnb ri, ..." (not with NUMERIC) */
#define CDISASM_MCS51_FORMAT_BITADDR 0x04u  /* bits as the bit address: "setb 0x03", "clr 0xd7" */
#define CDISASM_MCS51_FORMAT_RELATIVE 0x08u /* rel operands as "$+N" / "$-N" from the instruction address */
#define CDISASM_MCS51_FORMAT_UPPER 0x10u    /* upper-case mnemonics, registers and names ("MOV A, #0x12") */
CDISASM_API size_t CDISASM_CALL cdisasm_mcs51_format(const cdisasm_mcs51_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_mcs51_format_operand(const cdisasm_mcs51_instruction *instruction, uint32_t index, uint32_t options,
                                                            char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
