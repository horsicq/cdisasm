/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_TIC4X_H
#define CDISASM_CDISASM_TIC4X_H

/* Texas Instruments TMS320C3x / TMS320C4x floating-point DSPs: every
 * instruction GNU objdump 2.47 decodes, printed as objdump prints it.
 *
 *   CDISASM_TIC4X_CPU_C3X  objdump -m tms320c3x  (C30/C31/C32/C33 set)
 *   CDISASM_TIC4X_CPU_C4X  objdump -m tms320c4x  (C40/C44 set: C3x plus
 *                          lda, ldhi, ldpk, lb/lbu/lh/lhu/lwl/lwr/mb/mh,
 *                          mpyshi, mpyuhi, rcpf, rsqrf, toieee, frieee,
 *                          laj, lat, rptbd, bCONDat/af, retiCONDd, ldep,
 *                          ldpe, r8..r11, the 5-bit-displacement and
 *                          8-bit-immediate three-operand forms)
 *   CDISASM_TIC4X_CPU_C30  objdump -m tms320c30: binutils' older "tic30"
 *                          disassembler, which has its own syntax (see
 *                          the C30 section below)
 *
 * ADDRESS UNITS. These DSPs are word-addressed: an address counts 32-bit
 * words and every instruction is one word. cdisasm keeps the units apart:
 *   - code, code_size and the value the decoder returns are in BYTES
 *     (octets): 4 per instruction;
 *   - the address passed to the decoder, instruction.address and every
 *     branch target are WORD addresses, as TI tools and objdump
 *     (-m tms320c3x / tms320c4x) print them. The next instruction is at
 *     address + 1.
 * objdump -b binary -m tms320c3x/tms320c4x does the same: 4 octets per
 * address unit, and it reads each word little-endian whatever -EB/-EL
 * says. That is cdisasm's default for C3X and C4X; CDISASM_TIC4X_MODE_BIG
 * reads the words big-endian (the byte order of a COFF section or a ROM
 * image stored most significant byte first).
 *
 * BRANCH TARGETS. Conditional branches, dbCOND, callCOND, lajCOND are
 * PC-relative: target = address + 1 + disp16, or address + 3 + disp16 for
 * the delayed forms (bCONDd, bCONDat, bCONDaf, dbCONDd, lajCOND). On the
 * C3x br, brd, call and rptb hold an absolute 24-bit address; on the C4x
 * they (and laj, rptbd) are PC-relative with a 24-bit displacement
 * (+1, delayed +3). Targets are truncated to 32 bits, as objdump prints.
 *
 * DATA PAGE. A direct operand "@0x1234" holds the low 16 bits of a data
 * address; the upper bits come from the DP register at run time. objdump
 * keeps a data page while it disassembles a section: a word
 * (w & 0xFFFF0000) == 0x50700000 ("ldiu k,dp", TI's ldp on the C3x) or
 * 0x1F700000 ("ldpk k" on the C4x; tracked on the C3x too, where the word
 * itself is invalid) sets it to the low 16 bits, and every later direct
 * operand prints as "@0x" + hex(page << 16 | address). The decoder is
 * stateless: it sets instruction.data_page to 0, which gives objdump's
 * text before any page load. A caller that walks code can keep the page
 * with cdisasm_tic4x_data_page_update and store it in
 * instruction.data_page before formatting to get objdump's text exactly.
 *
 * PARALLEL INSTRUCTIONS ("mpyf3 || addf3", "ldi || sti", ...) are single
 * words; they decode into one instruction with two mnemonics (name_id,
 * name2_id) and the operands of both (parallel_split).
 *
 * objdump's decoder is lenient and so is this one: any register number
 * the CPU has is accepted in any register field (float operations on
 * ar0, "stf r7,r4" in a parallel store, and so on), the unused bits of a
 * form are ignored (form.ignored), and a word is invalid only when no
 * form matches or an operand field holds a value without a meaning
 * (register number out of range, indirect mode 26..31, a displacement
 * with an index-register mode, condition 11 or 21..31).
 *
 * The form table (tools/data/tic4x/tic4x_forms.txt) was written from the
 * TI TMS320C3x User's Guide (SPRU031) and TMS320C4x User's Guide
 * (SPRU063) and checked against objdump as a black box
 * (tools/validation/tic4x_objdump_diff.py).
 *
 * C30 (CDISASM_TIC4X_CPU_C30, objdump -m tms320c30). binutils has a second,
 * older disassembler for the TMS320C30 ("tic30") with another syntax and
 * another idea of validity; this CPU id reproduces it. Its table is
 * tools/data/tic4x/tic30_forms.txt (cdisasm_tic4x_c30_forms()).
 *   - Byte order: that objdump reads the 4 bytes of a word BIG-endian;
 *     that is the default of this id, CDISASM_TIC4X_MODE_C30_LITTLE reads
 *     little-endian words.
 *   - Addresses: that objdump counts bytes (the instruction after byte
 *     address A is at A + 4). cdisasm keeps WORD addresses for this id
 *     too: word address = objdump's byte address / 4. No text depends on
 *     the address.
 *   - Syntax: three-operand and parallel mnemonics carry TI's "3"
 *     ("addi3 r4,*+ar1,r0", "mpyf3 ... || addf3 ..."); "b"/"bd", "db",
 *     "trap", "reti", "rets" for the unconditional forms; a conditional
 *     branch, dbCOND and callCOND print their signed DISPLACEMENT as a
 *     decimal number ("b 16"; instruction.branch_target still holds the
 *     TI target address + 1 + disp, delayed + 3); br/brd/call/rptb print
 *     the 24-bit field as "0x1FFFFF", traps "0x7", direct operands
 *     "@0xAD96" (upper case, no data page; data_page is not used);
 *     immediates in decimal; float immediates with %.2f and a value model
 *     of their own (cdisasm_tic4x_short_float does not apply: the 4-bit
 *     exponent is read unsigned, see KFI in tic30_forms.txt); an indirect
 *     operand of a three-operand or parallel instruction has no "(1)";
 *     "ldp 0x120000" for "ldi 0x12,dp" with a value 0..255.
 *   - objdump prints the second half of a parallel instruction on a line
 *     of its own ("|| addf3 r5,r6,r2"); cdisasm prints one line, the
 *     halves joined by " || ". objdump's column padding (three blanks in
 *     front, blanks behind) is not reproduced.
 *   - Validity: a word is invalid only when no form matches (opcode,
 *     condition 11 or 21..31, the fixed bits of idle/sigi/swi and the
 *     like). An operand field never makes a word invalid: a register
 *     number 28..31 or an indirect mode 26..31 is printed as NOTHING
 *     ("absf ,r3", "addc3 r4,,r2", "stf r3, || stf r6,"), a blank last
 *     operand of a non-parallel instruction goes together with its comma
 *     ("absf ar1", "absf", "db ar0"). Such an operand has the type
 *     CDISASM_TIC4X_OP_EMPTY. Register fields are read with 5 bits only
 *     (0x08000022 is "ldi r2,r0"). C4x instructions do not exist.
 *   - objdump ends the disassembly of a section at the first word it
 *     rejects; cdisasm reports that word as invalid and goes on. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_tic4x_cpu_id;

#ifndef CDISASM_CPU_GROUP_TIC4X
#define CDISASM_CPU_GROUP_TIC4X UINT32_C(0x002C0000)
#endif

#define CDISASM_TIC4X_CPU_C3X (CDISASM_CPU_GROUP_TIC4X | UINT32_C(0)) /* "tms320c3x", "c3x" */
#define CDISASM_TIC4X_CPU_C4X (CDISASM_CPU_GROUP_TIC4X | UINT32_C(1)) /* "tms320c4x", "c4x", "tic4x" */
#define CDISASM_TIC4X_CPU_C30 (CDISASM_CPU_GROUP_TIC4X | UINT32_C(2)) /* "tms320c30", "c30", "tic30" */
#define CDISASM_TIC4X_CPU_COUNT 3u

/* mode bits */
#define CDISASM_TIC4X_MODE_BIG 0x1u        /* C3X, C4X: words stored big-endian */
#define CDISASM_TIC4X_MODE_C30_LITTLE 0x1u /* C30: words stored little-endian (the same bit: the byte order that is not the id's default) */

/* Operand kinds of the form tables (see tic4x_forms.txt, tic30_forms.txt). */
#define CDISASM_TIC4X_OPK_NONE 0u
#define CDISASM_TIC4X_OPK_RD 1u
#define CDISASM_TIC4X_OPK_RDA 2u
#define CDISASM_TIC4X_OPK_RS 3u
#define CDISASM_TIC4X_OPK_DIR 4u
#define CDISASM_TIC4X_OPK_IND 5u
#define CDISASM_TIC4X_OPK_SI 6u
#define CDISASM_TIC4X_OPK_UI 7u
#define CDISASM_TIC4X_OPK_FI 8u
#define CDISASM_TIC4X_OPK_R8H 9u
#define CDISASM_TIC4X_OPK_R8L 10u
#define CDISASM_TIC4X_OPK_I8H 11u
#define CDISASM_TIC4X_OPK_I8L 12u
#define CDISASM_TIC4X_OPK_J8H 13u
#define CDISASM_TIC4X_OPK_J8L 14u
#define CDISASM_TIC4X_OPK_S8 15u
#define CDISASM_TIC4X_OPK_U5 16u
#define CDISASM_TIC4X_OPK_AR22 17u
#define CDISASM_TIC4X_OPK_A24 18u
#define CDISASM_TIC4X_OPK_P24 19u
#define CDISASM_TIC4X_OPK_P24D 20u
#define CDISASM_TIC4X_OPK_P16 21u
#define CDISASM_TIC4X_OPK_P16D 22u
#define CDISASM_TIC4X_OPK_TN5 23u
#define CDISASM_TIC4X_OPK_TN9 24u
#define CDISASM_TIC4X_OPK_Q22 25u
#define CDISASM_TIC4X_OPK_Q19 26u
#define CDISASM_TIC4X_OPK_Q16 27u
#define CDISASM_TIC4X_OPK_D23 28u
#define CDISASM_TIC4X_OPK_D22 29u
#define CDISASM_TIC4X_OPK_E8H 30u
#define CDISASM_TIC4X_OPK_E8L 31u
#define CDISASM_TIC4X_OPK_EXP 32u
#define CDISASM_TIC4X_OPK_EXPD 33u
#define CDISASM_TIC4X_OPK_PAR 34u
/* tic30_forms.txt only (C30); it also uses AR22, Q22, Q19, Q16, D23, D22, PAR */
#define CDISASM_TIC4X_OPK_KRD 35u   /* register, bits 20..16 */
#define CDISASM_TIC4X_OPK_KRS 36u   /* register, bits 4..0 (bits 15..5 not looked at) */
#define CDISASM_TIC4X_OPK_KDIR 37u  /* @0x%X, bits 15..0 */
#define CDISASM_TIC4X_OPK_KIND 38u  /* indirect, modn 15..11, ARn 10..8, displacement 7..0 */
#define CDISASM_TIC4X_OPK_KSI 39u   /* signed 16-bit immediate */
#define CDISASM_TIC4X_OPK_KUI 40u   /* unsigned 16-bit immediate */
#define CDISASM_TIC4X_OPK_KFI 41u   /* short float as objdump -m tms320c30 reads it, %.2f */
#define CDISASM_TIC4X_OPK_KR8H 42u  /* register, bits 12..8 */
#define CDISASM_TIC4X_OPK_KR8L 43u  /* register, bits 4..0 (bits 7..5 not looked at) */
#define CDISASM_TIC4X_OPK_KI8H 44u  /* indirect without displacement, bits 15..8 */
#define CDISASM_TIC4X_OPK_KI8L 45u  /* the same, bits 7..0 */
#define CDISASM_TIC4X_OPK_KNONE 46u /* the destination slot cmpf3/cmpi3/tstb3 leave blank */
#define CDISASM_TIC4X_OPK_KA24 47u  /* 0x%X, bits 23..0 (br, brd, call, rptb) */
#define CDISASM_TIC4X_OPK_KP16 48u  /* signed 16-bit branch displacement, printed as the number */
#define CDISASM_TIC4X_OPK_KP16D 49u /* the same of a delayed branch */
#define CDISASM_TIC4X_OPK_KTN 50u   /* trap number, bits 4..0, 0x%X */
#define CDISASM_TIC4X_OPK_KDP 51u   /* data page of ldp, bits 7..0, printed 0x%06X of (page << 16) */

/* Decoded operand types. */
#define CDISASM_TIC4X_OP_NONE 0u
#define CDISASM_TIC4X_OP_REG 1u      /* reg: CDISASM_TIC4X_REG_* */
#define CDISASM_TIC4X_OP_DIRECT 2u   /* value: 16-bit direct address, printed @0x... (with instruction.data_page) */
#define CDISASM_TIC4X_OP_INDIRECT 3u /* reg: ARn 0..7, mode: CDISASM_TIC4X_MOD_*, value: displacement (modes 0..7) */
#define CDISASM_TIC4X_OP_IMM 4u      /* value: integer immediate, printed in decimal */
#define CDISASM_TIC4X_OP_FLOAT 5u    /* value: the 16-bit short float (cdisasm_tic4x_short_float), printed with %f */
#define CDISASM_TIC4X_OP_ADDRESS 6u  /* value: word address (32 bits, read it as uint32_t), printed 0x... */
#define CDISASM_TIC4X_OP_EMPTY 7u    /* C30 only: a field objdump -m tms320c30 prints as nothing (see the C30 notes) */

/* Register numbers (the 5-bit register field; 32 and 33 are the C4x
 * expansion registers as objdump numbers them). */
#define CDISASM_TIC4X_REG_R0 0u
#define CDISASM_TIC4X_REG_R7 7u
#define CDISASM_TIC4X_REG_AR0 8u
#define CDISASM_TIC4X_REG_AR7 15u
#define CDISASM_TIC4X_REG_DP 16u
#define CDISASM_TIC4X_REG_IR0 17u
#define CDISASM_TIC4X_REG_IR1 18u
#define CDISASM_TIC4X_REG_BK 19u
#define CDISASM_TIC4X_REG_SP 20u
#define CDISASM_TIC4X_REG_ST 21u
#define CDISASM_TIC4X_REG_IE 22u  /* C3x "ie", C4x "die" */
#define CDISASM_TIC4X_REG_IF 23u  /* C3x "if", C4x "iie" */
#define CDISASM_TIC4X_REG_IOF 24u /* C3x "iof", C4x "iif" */
#define CDISASM_TIC4X_REG_RS 25u
#define CDISASM_TIC4X_REG_RE 26u
#define CDISASM_TIC4X_REG_RC 27u
#define CDISASM_TIC4X_REG_R8 28u /* C4x */
#define CDISASM_TIC4X_REG_R11 31u
#define CDISASM_TIC4X_REG_IVTP 32u /* C4x expansion registers */
#define CDISASM_TIC4X_REG_TVTP 33u
#define CDISASM_TIC4X_REG_COUNT_C3X 28u
#define CDISASM_TIC4X_REG_COUNT_C4X 34u

/* Indirect modes: the 5-bit mod field. In modes 0..7 the displacement is
 * the 8-bit disp field of a two-operand form, the 5-bit field of the C4x
 * "*+arN(disp)" three-operand forms, and an implied 1 in the one-byte
 * fields of three-operand and parallel forms. */
#define CDISASM_TIC4X_MOD_PRE_ADD 0u       /* *+ARn(disp) */
#define CDISASM_TIC4X_MOD_PRE_SUB 1u       /* *-ARn(disp) */
#define CDISASM_TIC4X_MOD_PREINC 2u        /* *++ARn(disp) */
#define CDISASM_TIC4X_MOD_PREDEC 3u        /* *--ARn(disp) */
#define CDISASM_TIC4X_MOD_POSTINC 4u       /* *ARn++(disp) */
#define CDISASM_TIC4X_MOD_POSTDEC 5u       /* *ARn--(disp) */
#define CDISASM_TIC4X_MOD_POSTINC_CIRC 6u  /* *ARn++(disp)% */
#define CDISASM_TIC4X_MOD_POSTDEC_CIRC 7u  /* *ARn--(disp)% */
/* 8..15: the same eight with (ir0), 16..23: with (ir1) */
#define CDISASM_TIC4X_MOD_IR0 8u
#define CDISASM_TIC4X_MOD_IR1 16u
#define CDISASM_TIC4X_MOD_PLAIN 24u        /* *ARn */
#define CDISASM_TIC4X_MOD_BITREV 25u       /* *ARn++(ir0)b */
#define CDISASM_TIC4X_MOD_COUNT 26u

/* Form and instruction flags. */
#define CDISASM_TIC4X_FORM_BRANCH 0x01u
#define CDISASM_TIC4X_FORM_CONDITIONAL 0x02u
#define CDISASM_TIC4X_FORM_CALL 0x04u
#define CDISASM_TIC4X_FORM_RETURN 0x08u
#define CDISASM_TIC4X_FORM_DELAYED 0x10u  /* the following three words still execute */
#define CDISASM_TIC4X_FORM_INDIRECT 0x20u /* target in a register */
#define CDISASM_TIC4X_FORM_TRAP 0x40u
#define CDISASM_TIC4X_FORM_REPEAT 0x80u   /* rptb/rptbd: the operand is the block end address */
#define CDISASM_TIC4X_FORM_ANNUL 0x100u   /* bCONDat / bCONDaf */

#define CDISASM_TIC4X_NO_NAME 0xFFFFu
#define CDISASM_TIC4X_MAX_OPERANDS 6u
#define CDISASM_TIC4X_MAX_KINDS 7u

typedef struct cdisasm_tic4x_operand {
    uint8_t type; /* CDISASM_TIC4X_OP_* */
    uint8_t reg;
    uint8_t mode; /* INDIRECT: CDISASM_TIC4X_MOD_* */
    uint8_t kind; /* CDISASM_TIC4X_OPK_* the operand was decoded from */
    int32_t value;
} cdisasm_tic4x_operand;

typedef struct cdisasm_tic4x_instruction {
    uint64_t address;       /* word address */
    uint64_t branch_target; /* word address of a direct branch/call/rptb target */
    uint32_t word;          /* the instruction word */
    uint8_t size;           /* bytes: 4 */
    uint8_t cpu;            /* low bits of the CPU id: 0 C3x, 1 C4x, 2 C30 */
    uint16_t form_id;       /* index into cdisasm_tic4x_forms (C3X, C4X) or cdisasm_tic4x_c30_forms (C30) */
    uint16_t name_id;
    uint16_t name2_id;      /* second mnemonic of a parallel form, else CDISASM_TIC4X_NO_NAME */
    uint16_t flags;         /* CDISASM_TIC4X_FORM_* */
    uint16_t data_page;     /* 0 after decoding; see DATA PAGE above */
    uint8_t operand_count;
    uint8_t parallel_split; /* operands [parallel_split, operand_count) belong to name2_id */
    uint8_t has_target;     /* branch_target is valid */
    uint8_t reserved[3];
    cdisasm_tic4x_operand operand[CDISASM_TIC4X_MAX_OPERANDS];
} cdisasm_tic4x_instruction;

typedef struct cdisasm_tic4x_form {
    uint32_t mask;
    uint32_t match;
    uint32_t ignored; /* bits that are neither opcode nor operand */
    uint16_t name_id;
    uint16_t name2_id; /* CDISASM_TIC4X_NO_NAME unless parallel */
    uint16_t form_flags;
    uint8_t cpus; /* bit 0: C3x, bit 1: C4x, bit 2: C30 */
    uint8_t kind_count;
    uint8_t kind[CDISASM_TIC4X_MAX_KINDS]; /* CDISASM_TIC4X_OPK_* */
} cdisasm_tic4x_form;

/* "tms320c3x", "tms320c4x", "tms320c30"; cdisasm_tic4x_cpu_from_name also
 * takes "c3x", "tic3x", "c4x", "tic4x", "c30", "tic30". */
CDISASM_API const char *CDISASM_CALL cdisasm_tic4x_cpu_name(cdisasm_tic4x_cpu_id cpu_id);
CDISASM_API cdisasm_tic4x_cpu_id CDISASM_CALL cdisasm_tic4x_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_tic4x_cpu_decode_flag_mask(cdisasm_tic4x_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction from 4 bytes (C3X, C4X: a little-endian word
 * unless CDISASM_TIC4X_MODE_BIG; C30: a big-endian word unless
 * CDISASM_TIC4X_MODE_C30_LITTLE) at a WORD address. Returns 4 (bytes), or 0 when
 * the word is invalid (objdump prints it as 8 hex digits) or the code is
 * shorter than 4 bytes. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_decode(cdisasm_tic4x_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                      const cdisasm_decode_flags *flags, cdisasm_tic4x_instruction *instruction);
/* The same from the word; returns 1, or 0 when invalid. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_decode_word(cdisasm_tic4x_cpu_id cpu_id, uint32_t word, uint64_t address, cdisasm_tic4x_instruction *instruction);
/* The form whose opcode bits match the word for this CPU (operand fields
 * not checked); 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_find_form(cdisasm_tic4x_cpu_id cpu_id, uint32_t word);

/* The C3x/C4x table (form.cpus bits 0 and 1). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_form_count(void);
CDISASM_API const cdisasm_tic4x_form *CDISASM_CALL cdisasm_tic4x_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tic4x_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_name_count(void);
/* The C30 table (form.cpus bit 2); its name ids index cdisasm_tic4x_c30_name. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_c30_form_count(void);
CDISASM_API const cdisasm_tic4x_form *CDISASM_CALL cdisasm_tic4x_c30_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_tic4x_c30_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_tic4x_c30_name_count(void);
/* Mnemonic of an instruction (picks the table by instruction.cpu); second = 1 for name2_id. */
CDISASM_API const char *CDISASM_CALL cdisasm_tic4x_instruction_name(const cdisasm_tic4x_instruction *instruction, int second);

/* Names (also without USE_DISASM_FORMAT). */
/* Register name for the CPU ("r0".."r7", "ar0".."ar7", "dp", "ir0", "ir1",
 * "bk", "sp", "st", "ie"/"die", "if"/"iie", "iof"/"iif", "rs", "re", "rc",
 * C4x "r8".."r11", "ivtp", "tvtp"); NULL when the CPU has no such register. */
CDISASM_API const char *CDISASM_CALL cdisasm_tic4x_register_name(cdisasm_tic4x_cpu_id cpu_id, uint32_t reg);
/* Value of a 16-bit short float immediate: 4-bit two's complement exponent
 * (bits 15..12), sign (bit 11) and 11 fraction bits: (1 + f/2048) * 2^e, or
 * (-2 + f/2048) * 2^e when the sign is set; exponent -8 is 0.0 whatever the
 * mantissa. */
CDISASM_API double CDISASM_CALL cdisasm_tic4x_short_float(uint32_t raw);
/* objdump's data page tracking: when the word loads DP with a constant
 * (see DATA PAGE above) stores the page in *data_page and returns 1. */
CDISASM_API int CDISASM_CALL cdisasm_tic4x_data_page_update(uint32_t word, uint16_t *data_page);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it: mnemonic, a space
 * and the operands joined with ","; a parallel form as
 * "mpyf *+ar0(1),*+ar0(1),r0 || addf r0,r0,r2". Options are reserved
 * (pass 0). Float immediates are printed like "%f" (tms320c30: "%.2f")
 * in the "C" locale: always a '.', whatever LC_NUMERIC of the process is. */
CDISASM_API size_t CDISASM_CALL cdisasm_tic4x_format(const cdisasm_tic4x_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_tic4x_format_operand(const cdisasm_tic4x_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                              size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
