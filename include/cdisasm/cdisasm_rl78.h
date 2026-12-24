/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_RL78_H
#define CDISASM_CDISASM_RL78_H

/* Renesas RL78 (RL78-S1 / S2 / S3 cores: the G10, G13 and G14 variants):
 * every instruction GNU objdump 2.47 decodes, printed as objdump prints it.
 *
 * Instructions are 1 to 5 bytes, after any number of ES: prefix bytes
 * (0x11; objdump takes repeated prefixes as one). The opcode is one byte,
 * or an escape byte (0x61, 0x71, 0x31) and an opcode byte; on the G14,
 * CE FB nn are the multiply/divide/MAC instructions (mulhu, mulh, divhu,
 * divwu, machu, mach), which the other cores decode as "mov sfr, #imm".
 *
 * The form table (tools/data/rl78/rl78_forms.txt) was derived by probing
 * objdump as a black box (tools/rl78/); no binutils source or table was
 * used. tools/validation/rl78_objdump_diff.py compares this decoder with
 * objdump over every first two bytes after every prefix.
 *
 * CPU ids: objdump decodes the G10 and the G13 (ELF e_flags 0x4 / 0x8) like
 * an object without core flags ("rl78", also -b binary -m rl78); the G14
 * (e_flags 0xc) adds the CE FB map. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_rl78_cpu_id;

#ifndef CDISASM_CPU_GROUP_RL78
#define CDISASM_CPU_GROUP_RL78 UINT32_C(0x001B0000)
#endif

#define CDISASM_RL78_CPU_RL78 (CDISASM_CPU_GROUP_RL78 | UINT32_C(0)) /* "rl78": no core flags (objdump -b binary -m rl78) */
#define CDISASM_RL78_CPU_G10 (CDISASM_CPU_GROUP_RL78 | UINT32_C(1))  /* "g10": RL78-S1 core */
#define CDISASM_RL78_CPU_G13 (CDISASM_CPU_GROUP_RL78 | UINT32_C(2))  /* "g13": RL78-S2 core */
#define CDISASM_RL78_CPU_G14 (CDISASM_CPU_GROUP_RL78 | UINT32_C(3))  /* "g14": RL78-S3 core */
#define CDISASM_RL78_CPU_COUNT 4u

/* cdisasm_rl78_form.cpus bits: 1 << (cpu_id & 0xFFFF) */
#define CDISASM_RL78_CPUBIT_RL78 0x1u
#define CDISASM_RL78_CPUBIT_G10 0x2u
#define CDISASM_RL78_CPUBIT_G13 0x4u
#define CDISASM_RL78_CPUBIT_G14 0x8u

/* mode bits */
#define CDISASM_RL78_MODE_STRICT 0x1u /* only the forms of the CPU's assembler (cdisasm_rl78_form.strict) */

/* Operand kinds (form table, see rl78_forms.txt); FIELD kinds read bytes at `offset` after the opcode. */
#define CDISASM_RL78_OPK_NONE 0u
#define CDISASM_RL78_OPK_IMM8 1u   /* #n */
#define CDISASM_RL78_OPK_IMM16 2u  /* #n (n < 1000) or #0xn */
#define CDISASM_RL78_OPK_SADDR 3u  /* 0xffe20-0xfff1f */
#define CDISASM_RL78_OPK_SFR 4u    /* sfr name or 0xfff00 + byte */
#define CDISASM_RL78_OPK_SFRX 5u   /* 0xfff00 + byte */
#define CDISASM_RL78_OPK_SFRP 6u   /* word sfr: "sp" or 0xfff00 + byte */
#define CDISASM_RL78_OPK_ABS16 7u  /* !0xf0000 + word; es:!0xword */
#define CDISASM_RL78_OPK_ABS16N 8u /* !0xf0000 + word (ES: not printed) */
#define CDISASM_RL78_OPK_ABS16C 9u /* !0xword (br / call) */
#define CDISASM_RL78_OPK_ABS16W 10u /* ABS16, 0xfff8 printed "sp" */
#define CDISASM_RL78_OPK_ABS20 11u /* !!0xaddr */
#define CDISASM_RL78_OPK_REL8 12u  /* $0xtarget */
#define CDISASM_RL78_OPK_REL16 13u /* $!0xtarget */
#define CDISASM_RL78_OPK_HLD 14u   /* [hl+n] */
#define CDISASM_RL78_OPK_DED 15u   /* [de+n] */
#define CDISASM_RL78_OPK_SPD 16u   /* [sp+n] */
#define CDISASM_RL78_OPK_SPDN 17u  /* [sp+n] (ES: not printed) */
#define CDISASM_RL78_OPK_WB 18u    /* n[b] */
#define CDISASM_RL78_OPK_WC 19u    /* n[c] */
#define CDISASM_RL78_OPK_WBC 20u   /* n[bc] */
#define CDISASM_RL78_OPK_REG 21u   /* fixed register (value: CDISASM_RL78_REG_*) */
#define CDISASM_RL78_OPK_SHIFT 22u /* fixed count, printed bare */
#define CDISASM_RL78_OPK_CALLT 23u /* fixed callt table address [0xNN] */
#define CDISASM_RL78_OPK_BANK 24u  /* rb0-rb3 */
#define CDISASM_RL78_OPK_MEM 25u   /* fixed [hl], [de], [hl+b], [hl+c] (value: CDISASM_RL78_MEM_*) */

/* Registers (CDISASM_RL78_OPK_REG). */
#define CDISASM_RL78_REG_X 0u
#define CDISASM_RL78_REG_A 1u
#define CDISASM_RL78_REG_C 2u
#define CDISASM_RL78_REG_B 3u
#define CDISASM_RL78_REG_E 4u
#define CDISASM_RL78_REG_D 5u
#define CDISASM_RL78_REG_L 6u
#define CDISASM_RL78_REG_H 7u
#define CDISASM_RL78_REG_AX 8u
#define CDISASM_RL78_REG_BC 9u
#define CDISASM_RL78_REG_DE 10u
#define CDISASM_RL78_REG_HL 11u
#define CDISASM_RL78_REG_SP 12u
#define CDISASM_RL78_REG_PSW 13u
#define CDISASM_RL78_REG_CY 14u
#define CDISASM_RL78_REG_ES 15u
#define CDISASM_RL78_REG_COUNT 16u

#define CDISASM_RL78_MEM_HL 0u
#define CDISASM_RL78_MEM_DE 1u
#define CDISASM_RL78_MEM_HL_B 2u
#define CDISASM_RL78_MEM_HL_C 3u

/* Flags. */
#define CDISASM_RL78_FLAG_BRANCH 0x01u
#define CDISASM_RL78_FLAG_CONDITIONAL 0x02u
#define CDISASM_RL78_FLAG_CALL 0x04u
#define CDISASM_RL78_FLAG_RETURN 0x08u
#define CDISASM_RL78_FLAG_INDIRECT 0x10u
#define CDISASM_RL78_FLAG_SKIP 0x20u /* sk*: skips the next instruction */

#define CDISASM_RL78_MAX_OPERANDS 3u
#define CDISASM_RL78_NO_BIT 0xFFu

typedef struct cdisasm_rl78_form_operand {
    uint8_t kind;   /* CDISASM_RL78_OPK_* */
    uint8_t offset; /* field: byte after the opcode */
    uint8_t bit;    /* ".N" suffix, CDISASM_RL78_NO_BIT none */
    uint8_t es;     /* fixed memory operand printed with "es:" */
    uint8_t value;  /* REG / MEM id, SHIFT count, CALLT address, BANK */
} cdisasm_rl78_form_operand;

typedef struct cdisasm_rl78_form {
    uint8_t name_id;
    uint8_t es;     /* the form after an ES: prefix */
    uint8_t map;    /* 0 one-byte, 1 = 61, 2 = 71, 3 = 31, 4 = CE FB (G14) */
    uint8_t opcode;
    uint16_t cond;  /* < 0x100: first operand byte must be this */
    uint8_t length; /* without ES: prefixes */
    uint8_t head;   /* opcode bytes (1, 2 or 3) */
    uint8_t operand_count;
    uint8_t cpus;   /* CDISASM_RL78_CPUBIT_* objdump decodes it for */
    uint8_t strict; /* CDISASM_RL78_CPUBIT_* whose assembler (rl78-elf-as -mg10 / -mg13 / -mg14) accepts it */
    uint8_t gas_alt; /* 1: rl78-elf-as assembles this form's text as another form of the same length */
    uint8_t flags;  /* CDISASM_RL78_FLAG_* */
    cdisasm_rl78_form_operand operand[CDISASM_RL78_MAX_OPERANDS];
} cdisasm_rl78_form;

typedef struct cdisasm_rl78_operand {
    uint8_t kind;   /* CDISASM_RL78_OPK_* of the form */
    uint8_t bit;    /* CDISASM_RL78_NO_BIT or 0-7 */
    uint8_t es;     /* printed with "es:" */
    uint8_t reg;    /* REG / MEM / BANK id */
    uint32_t raw;   /* the field as encoded (byte, word, 20-bit address, displacement) */
    int64_t value;  /* immediate, address (SADDR, SFR, ABS: 20-bit; ES: ABS16 the word), displacement, target */
} cdisasm_rl78_operand;

typedef struct cdisasm_rl78_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches and calls */
    uint32_t flags;         /* CDISASM_RL78_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t length;         /* with the prefixes */
    uint8_t prefixes;       /* ES: prefix bytes */
    uint8_t operand_count;
    uint8_t reserved;
    uint8_t bytes[16];      /* the first bytes (all of them unless more than 11 prefixes) */
    cdisasm_rl78_operand operand[CDISASM_RL78_MAX_OPERANDS];
} cdisasm_rl78_instruction;

/* "rl78", "g10", "g13", "g14" (also "rl78-g10", "rl78-g13", "rl78-g14", "s1", "s2", "s3"). */
CDISASM_API const char *CDISASM_CALL cdisasm_rl78_cpu_name(cdisasm_rl78_cpu_id cpu_id);
CDISASM_API cdisasm_rl78_cpu_id CDISASM_CALL cdisasm_rl78_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL cdisasm_rl78_cpu_bit(cdisasm_rl78_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_rl78_cpu_decode_flag_mask(cdisasm_rl78_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length with the prefixes (1-255), or
 * 0 when invalid (objdump prints "*unknown*") or truncated. Up to 250 ES:
 * prefix bytes are taken (objdump takes any number). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rl78_decode(cdisasm_rl78_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_rl78_instruction *instruction);
/* Form for the bytes after the prefixes (es: an ES: prefix was seen); 0xFFFFFFFF when none. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rl78_find_form(cdisasm_rl78_cpu_id cpu_id, uint32_t es, const uint8_t *code, size_t code_size);

CDISASM_API uint32_t CDISASM_CALL cdisasm_rl78_form_count(void);
CDISASM_API const cdisasm_rl78_form *CDISASM_CALL cdisasm_rl78_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_rl78_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_rl78_name_count(void);
/* "x", "a", ... "es" (CDISASM_RL78_REG_*). */
CDISASM_API const char *CDISASM_CALL cdisasm_rl78_register_name(uint32_t reg);
/* "spl", "sph", "psw", "cs", "es", "pmc", "mem" for sfr bytes 0xF8-0xFF; NULL otherwise. */
CDISASM_API const char *CDISASM_CALL cdisasm_rl78_sfr_name(uint32_t sfr_byte);
/* Word sfr names: "sp" for 0xF8; NULL otherwise. */
CDISASM_API const char *CDISASM_CALL cdisasm_rl78_sfrp_name(uint32_t sfr_byte);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it: "mov a, [hl+4]",
 * "movw ax, es:!0x1234", "btclr 0xffe20.3, $0x1f", "call !!0x12345".
 * Options are reserved (pass 0). */
CDISASM_API size_t CDISASM_CALL cdisasm_rl78_format(const cdisasm_rl78_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_rl78_format_operand(const cdisasm_rl78_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
