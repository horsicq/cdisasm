/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_TIC54X_H
#define CDISASM_CDISASM_TIC54X_H

/* Texas Instruments TMS320C54x fixed-point DSP: every instruction GNU
 * objdump 2.47 (-m tms320c54x) decodes, printed as objdump prints it.
 *
 * ADDRESS UNITS. The C54x is word-addressed: program and data addresses
 * count 16-bit words. cdisasm keeps the two units apart:
 *   - code, code_size and the value the decoder returns are in BYTES
 *     (octets): an instruction is 1, 2 or 3 words = 2, 4 or 6 bytes;
 *   - the address passed to the decoder, instruction.address and every
 *     address operand (pmad, dmad, far targets, branch_target) are WORD
 *     addresses, as TI tools and objdump print them. After an instruction
 *     of n bytes the next one is at address + n / 2 (instruction.word_count).
 * objdump -b binary does the same: 2 octets per address unit, and it reads
 * each word little-endian whatever -EB/-EL says. That is cdisasm's default;
 * CDISASM_TIC54X_MODE_BIG reads the words big-endian (the byte order of a
 * raw big-endian memory image or ROM dump).
 *
 * An instruction is one opcode word, an optional lk word of a long-offset
 * Smem operand (*ARx(lk), *+ARx(lk), *+ARx(lk)%, *(lk)) and an optional
 * 16-bit constant/address word, in this order. On the 6Fxx page (add, sub,
 * ld, sth, stl with a Smem and a 5-bit shift) the last word is a second
 * opcode word instead; when it is not a valid one the instruction is invalid. The parallel instructions
 * of TI's syntax ("st a,*ar4 || add *ar3,a", "ld *ar3,a || mac *ar4,b")
 * are single opcodes; they decode into one instruction with two mnemonics
 * (name_id, name2_id) and the operands of both (parallel_split).
 *
 * The form table (tools/data/tic54x/tic54x_forms.txt) was written from TI
 * SPRU172 and checked against objdump as a black box
 * (tools/validation/tic54x_objdump_diff.py). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_tic54x_cpu_id;

#ifndef CDISASM_CPU_GROUP_TIC54X
#define CDISASM_CPU_GROUP_TIC54X UINT32_C(0x002B0000)
#endif

#define CDISASM_TIC54X_CPU_C54X (CDISASM_CPU_GROUP_TIC54X | UINT32_C(0)) /* "tms320c54x", "c54x" */
#define CDISASM_TIC54X_CPU_COUNT 1u

/* mode bits */
#define CDISASM_TIC54X_MODE_BIG 0x1u /* words stored big-endian */

/* Operand kinds of the form table (see tic54x_forms.txt). */
#define CDISASM_TIC54X_OPK_NONE 0u
#define CDISASM_TIC54X_OPK_SMEM 1u
#define CDISASM_TIC54X_OPK_MMR 2u
#define CDISASM_TIC54X_OPK_XMEM 3u
#define CDISASM_TIC54X_OPK_YMEM 4u
#define CDISASM_TIC54X_OPK_A8 5u
#define CDISASM_TIC54X_OPK_A9 6u
#define CDISASM_TIC54X_OPK_A8N 7u
#define CDISASM_TIC54X_OPK_DOPT 8u
#define CDISASM_TIC54X_OPK_LA 9u
#define CDISASM_TIC54X_OPK_LB 10u
#define CDISASM_TIC54X_OPK_T 11u
#define CDISASM_TIC54X_OPK_TRN 12u
#define CDISASM_TIC54X_OPK_ASM 13u
#define CDISASM_TIC54X_OPK_TS 14u
#define CDISASM_TIC54X_OPK_DP 15u
#define CDISASM_TIC54X_OPK_ARP 16u
#define CDISASM_TIC54X_OPK_S16 17u
#define CDISASM_TIC54X_OPK_SHIFT 18u
#define CDISASM_TIC54X_OPK_SHIFTA 19u
#define CDISASM_TIC54X_OPK_SHFT 20u
#define CDISASM_TIC54X_OPK_SHFTA 21u
#define CDISASM_TIC54X_OPK_BITC 22u
#define CDISASM_TIC54X_OPK_K8 23u
#define CDISASM_TIC54X_OPK_K9 24u
#define CDISASM_TIC54X_OPK_K3 25u
#define CDISASM_TIC54X_OPK_K5S 26u
#define CDISASM_TIC54X_OPK_FRAME 27u
#define CDISASM_TIC54X_OPK_K5 28u
#define CDISASM_TIC54X_OPK_LKS 29u
#define CDISASM_TIC54X_OPK_LKU 30u
#define CDISASM_TIC54X_OPK_ADDR 31u
#define CDISASM_TIC54X_OPK_PA 32u
#define CDISASM_TIC54X_OPK_FAR 33u
#define CDISASM_TIC54X_OPK_COND 34u
#define CDISASM_TIC54X_OPK_CC4 35u
#define CDISASM_TIC54X_OPK_CMPCC 36u
#define CDISASM_TIC54X_OPK_AR 37u
#define CDISASM_TIC54X_OPK_SBIT 38u
#define CDISASM_TIC54X_OPK_IDLEK 39u
#define CDISASM_TIC54X_OPK_XCN 40u
#define CDISASM_TIC54X_OPK_MMRX 41u
#define CDISASM_TIC54X_OPK_MMRY 42u
#define CDISASM_TIC54X_OPK_PAR 43u
#define CDISASM_TIC54X_OPK_XSHIFT 44u
#define CDISASM_TIC54X_OPK_XA8 45u
#define CDISASM_TIC54X_OPK_XA9 46u
#define CDISASM_TIC54X_OPK_XDOPT 47u

/* Decoded operand types. */
#define CDISASM_TIC54X_OP_NONE 0u
#define CDISASM_TIC54X_OP_ACC 1u     /* reg: 0 a, 1 b */
#define CDISASM_TIC54X_OP_REG 2u     /* reg: CDISASM_TIC54X_REG_* (t, trn, asm, ts, dp, arp) */
#define CDISASM_TIC54X_OP_AR 3u      /* reg: auxiliary register 0..7 */
#define CDISASM_TIC54X_OP_MMR 4u     /* value: memory-mapped register address 0..127 */
#define CDISASM_TIC54X_OP_DIRECT 5u  /* value: dma 0..127, printed DP+0xNN */
#define CDISASM_TIC54X_OP_INDIRECT 6u /* reg: ARx, mode: CDISASM_TIC54X_MOD_*, value: lk (modes 12..14) */
#define CDISASM_TIC54X_OP_ABSOLUTE 7u /* value: lk of *(lk) */
#define CDISASM_TIC54X_OP_IMM 8u     /* value, printed #n */
#define CDISASM_TIC54X_OP_NUMBER 9u  /* value, printed n (shift, bit code, frame, trap, 16, idle/xc count) */
#define CDISASM_TIC54X_OP_ADDRESS 10u /* value: word address, printed 0x... */
#define CDISASM_TIC54X_OP_PORT 11u   /* value: port address, printed paN */
#define CDISASM_TIC54X_OP_COND 12u   /* value: 8-bit condition code of bc/cc/rc/xc */
#define CDISASM_TIC54X_OP_CC 13u     /* value: 4-bit accumulator condition of strcd/srccd/saccd */
#define CDISASM_TIC54X_OP_CMPCC 14u  /* value: 0 eq, 1 lt, 2 gt, 3 neq */
#define CDISASM_TIC54X_OP_SBIT 15u   /* reg: status register 0/1, value: bit 0..15 */

#define CDISASM_TIC54X_REG_T 0u
#define CDISASM_TIC54X_REG_TRN 1u
#define CDISASM_TIC54X_REG_ASM 2u
#define CDISASM_TIC54X_REG_TS 3u
#define CDISASM_TIC54X_REG_DP 4u
#define CDISASM_TIC54X_REG_ARP 5u
#define CDISASM_TIC54X_REG_COUNT 6u

/* Indirect modes (the MOD field of Smem; Xmem/Ymem use 0, 1, 2 and 11). */
#define CDISASM_TIC54X_MOD_PLAIN 0u       /* *ARx */
#define CDISASM_TIC54X_MOD_DEC 1u         /* *ARx- */
#define CDISASM_TIC54X_MOD_INC 2u         /* *ARx+ */
#define CDISASM_TIC54X_MOD_PREINC 3u      /* *+ARx */
#define CDISASM_TIC54X_MOD_SUB0B 4u       /* *ARx-0B */
#define CDISASM_TIC54X_MOD_SUB0 5u        /* *ARx-0 */
#define CDISASM_TIC54X_MOD_ADD0 6u        /* *ARx+0 */
#define CDISASM_TIC54X_MOD_ADD0B 7u       /* *ARx+0B */
#define CDISASM_TIC54X_MOD_DEC_CIRC 8u    /* *ARx-% */
#define CDISASM_TIC54X_MOD_SUB0_CIRC 9u   /* *ARx-0% */
#define CDISASM_TIC54X_MOD_INC_CIRC 10u   /* *ARx+% */
#define CDISASM_TIC54X_MOD_ADD0_CIRC 11u  /* *ARx+0% */
#define CDISASM_TIC54X_MOD_OFFSET 12u     /* *ARx(lk) */
#define CDISASM_TIC54X_MOD_PREOFFSET 13u  /* *+ARx(lk) */
#define CDISASM_TIC54X_MOD_PREOFFSET_CIRC 14u /* *+ARx(lk)% */
#define CDISASM_TIC54X_MOD_ABSOLUTE 15u   /* *(lk) (decoded as CDISASM_TIC54X_OP_ABSOLUTE) */

/* Form and instruction flags. */
#define CDISASM_TIC54X_FORM_BRANCH 0x01u
#define CDISASM_TIC54X_FORM_CONDITIONAL 0x02u
#define CDISASM_TIC54X_FORM_CALL 0x04u
#define CDISASM_TIC54X_FORM_RETURN 0x08u
#define CDISASM_TIC54X_FORM_DELAYED 0x10u /* the following two words still execute */
#define CDISASM_TIC54X_FORM_FAR 0x20u     /* extended (23-bit) program address */
#define CDISASM_TIC54X_FORM_INDIRECT 0x40u /* target in an accumulator */
#define CDISASM_TIC54X_FORM_TRAP 0x80u
#define CDISASM_TIC54X_FORM_REPEAT 0x100u

#define CDISASM_TIC54X_NO_NAME 0xFFFFu
#define CDISASM_TIC54X_MAX_OPERANDS 5u
#define CDISASM_TIC54X_MAX_KINDS 6u

typedef struct cdisasm_tic54x_operand {
    uint8_t type; /* CDISASM_TIC54X_OP_* */
    uint8_t reg;
    uint8_t mode; /* INDIRECT: CDISASM_TIC54X_MOD_* */
    uint8_t reserved;
    int32_t value;
} cdisasm_tic54x_operand;

typedef struct cdisasm_tic54x_instruction {
    uint64_t address;       /* word address */
    uint64_t branch_target; /* word address of a direct branch/call/rptb/banz target */
    uint16_t words[3];      /* opcode word, then the lk and/or constant words */
    uint8_t word_count;     /* 1..3 */
    uint8_t size;           /* bytes: 2 * word_count */
    uint16_t form_id;
    uint16_t name_id;
    uint16_t name2_id;      /* second mnemonic of a parallel form, else CDISASM_TIC54X_NO_NAME */
    uint16_t flags;         /* CDISASM_TIC54X_FORM_* */
    uint8_t operand_count;
    uint8_t parallel_split; /* operands [parallel_split, operand_count) belong to name2_id */
    uint8_t has_target;     /* branch_target is valid */
    uint8_t reserved[5];
    cdisasm_tic54x_operand operand[CDISASM_TIC54X_MAX_OPERANDS];
} cdisasm_tic54x_instruction;

typedef struct cdisasm_tic54x_form {
    uint16_t mask; /* of the opcode word */
    uint16_t match;
    uint16_t ignored; /* bits the decoder ignores (neither opcode nor operand) */
    uint16_t mask2;   /* of the second opcode word (the last word); 0 when the form has none */
    uint16_t match2;
    uint16_t ignored2;
    uint16_t name_id;
    uint16_t name2_id; /* CDISASM_TIC54X_NO_NAME unless parallel */
    uint16_t form_flags;
    uint8_t words; /* 1 or 2, without the lk word of a long-offset Smem */
    uint8_t kind_count;
    uint8_t kind[CDISASM_TIC54X_MAX_KINDS]; /* CDISASM_TIC54X_OPK_* */
} cdisasm_tic54x_form;

/* "tms320c54x"; cdisasm_tic54x_cpu_from_name also takes "c54x", "tic54x". */
CDISASM_API const char *CDISASM_CALL cdisasm_tic54x_cpu_name(cdisasm_tic54x_cpu_id cpu_id);
CDISASM_API cdisasm_tic54x_cpu_id CDISASM_CALL cdisasm_tic54x_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_tic54x_cpu_decode_flag_mask(cdisasm_tic54x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction from bytes (2 per word; little-endian words unless
 * CDISASM_TIC54X_MODE_BIG) at a WORD address. Returns its size in BYTES
 * (2, 4 or 6), or 0 when the opcode is invalid (objdump prints "???") or the
 * code is truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_decode(cdisasm_tic54x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                       const cdisasm_decode_flags *flags, cdisasm_tic54x_instruction *instruction);
/* The same from words; returns the number of WORDS (1..3), 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_decode_words(const uint16_t *words, size_t word_count, uint64_t address, cdisasm_tic54x_instruction *instruction);
/* Form of an opcode word; 0xFFFFFFFF when none. For the 6Fxx page (forms
 * with mask2, whose last word is a second opcode word) this is the first
 * form of the page; cdisasm_tic54x_find_form2 selects by that word. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_find_form(uint32_t opcode);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_find_form2(uint32_t opcode, uint32_t second);
/* Length in words (1..3) of the instruction that starts with opcode; 0 when invalid. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_length(uint32_t opcode);

CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_form_count(void);
CDISASM_API const cdisasm_tic54x_form *CDISASM_CALL cdisasm_tic54x_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tic54x_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic54x_name_count(void);

/* Names (also without USE_DISASM_FORMAT). */
/* Memory-mapped register at address 0..127 ("imr", "ar0", "sp", ...); NULL when objdump has no name (it prints "MMR(n)"). */
CDISASM_API const char *CDISASM_CALL cdisasm_tic54x_mmr_name(uint32_t address);
/* "t", "trn", "asm", "ts", "dp", "arp". */
CDISASM_API const char *CDISASM_CALL cdisasm_tic54x_register_name(uint32_t reg);
/* Bit name of ST0/ST1 ("ovb", "c16", ...); NULL when the bit prints as a number. */
CDISASM_API const char *CDISASM_CALL cdisasm_tic54x_status_bit_name(uint32_t status, uint32_t bit);
/* "ageq", "blt", ...; "??" for the codes that test nothing. */
CDISASM_API const char *CDISASM_CALL cdisasm_tic54x_cc_name(uint32_t cc);
/* Condition list of an 8-bit bc/cc/rc/xc code, as objdump prints it ("ntc, nbio", "unc", ""). */
CDISASM_API size_t CDISASM_CALL cdisasm_tic54x_condition_text(uint32_t cond, char *text, size_t capacity);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it: the mnemonic padded
 * to 6 columns, a space and the operands joined with ","; a parallel form
 * as "st     a,*ar4 || add    *ar3,a". No trailing blanks are written
 * (objdump pads "rc     " when the condition list is empty). Options are
 * reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_tic54x_format(const cdisasm_tic54x_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_tic54x_format_operand(const cdisasm_tic54x_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                               size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
