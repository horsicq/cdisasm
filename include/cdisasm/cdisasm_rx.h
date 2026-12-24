/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_RX_H
#define CDISASM_CDISASM_RX_H

/* Renesas RX (RXv1, RXv2, RXv3): every instruction GNU objdump 2.47
 * decodes for -m rx / rx:v2 / rx:v3, printed the way it prints them
 * ("mov.l #0x12345678, r1", "add 16[r2].l, r3", "bra.a 0x8070c").
 *
 * Instructions are a byte stream (1 to 8 bytes); immediates and
 * displacements are little-endian in the stream in both data byte orders
 * (the big-endian data mode only changes data, so decoding is the same).
 *
 * The form table (tools/data/rx/rx_forms.txt) holds the encodings of the
 * Renesas RX software manuals; tools/validation/rx_objdump_diff.py checks
 * this decoder against objdump as a black box. objdump decodes every RXv3
 * instruction for every machine; so does cdisasm, and reports in
 * instruction.level / instruction.features which CPUs have it
 * (CDISASM_RX_MODE_STRICT rejects the others). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_rx_cpu_id;

#ifndef CDISASM_CPU_GROUP_RX
#define CDISASM_CPU_GROUP_RX UINT32_C(0x001C0000)
#endif

/* CPU ids: objdump's machines (rx, rx:v2, rx:v3) and gas's -mcpu values. */
#define CDISASM_RX_CPU_RXV1 (CDISASM_CPU_GROUP_RX | UINT32_C(0))      /* "rx" / "rxv1": RXv1 with the FPU (objdump -m rx, gas default) */
#define CDISASM_RX_CPU_RXV2 (CDISASM_CPU_GROUP_RX | UINT32_C(1))      /* "rxv2" (objdump -m rx:v2, gas -mcpu=rxv2) */
#define CDISASM_RX_CPU_RXV3 (CDISASM_CPU_GROUP_RX | UINT32_C(2))      /* "rxv3" (objdump -m rx:v3, gas -mcpu=rxv3) */
#define CDISASM_RX_CPU_RXV3_DFPU (CDISASM_CPU_GROUP_RX | UINT32_C(3)) /* "rxv3-dfpu": RXv3 with the double-precision FPU */
#define CDISASM_RX_CPU_RX100 (CDISASM_CPU_GROUP_RX | UINT32_C(4))     /* "rx100": RXv1, no FPU */
#define CDISASM_RX_CPU_RX200 (CDISASM_CPU_GROUP_RX | UINT32_C(5))     /* "rx200": RXv1, no FPU */
#define CDISASM_RX_CPU_RX600 (CDISASM_CPU_GROUP_RX | UINT32_C(6))     /* "rx600": RXv1 with the FPU */
#define CDISASM_RX_CPU_RX610 (CDISASM_CPU_GROUP_RX | UINT32_C(7))     /* "rx610": RXv1 with the FPU, no MVTIPL */
#define CDISASM_RX_CPU_COUNT 8u

/* Decode modes. */
#define CDISASM_RX_MODE_BIG_ENDIAN_DATA 0x01u /* informational: decoding does not change */
#define CDISASM_RX_MODE_STRICT 0x02u          /* reject instructions the CPU does not have (objdump never does) */

/* Features (cdisasm_rx_form.features, cdisasm_rx_cpu_features()). */
#define CDISASM_RX_FEATURE_FPU 0x01u    /* single-precision FPU instructions */
#define CDISASM_RX_FEATURE_MVTIPL 0x02u /* MVTIPL */
#define CDISASM_RX_FEATURE_V2 0x04u     /* RXv2 additions */
#define CDISASM_RX_FEATURE_V3 0x08u     /* RXv3 additions */
#define CDISASM_RX_FEATURE_DFPU 0x10u   /* RXv3 double-precision FPU */

/* Operand kinds of the form table (CDISASM_RX_OPK_*). */
#define CDISASM_RX_OPK_NONE 0u
#define CDISASM_RX_OPK_REG 1u       /* rN */
#define CDISASM_RX_OPK_MEMI 2u      /* [rN] (param: scale | suffix << 4) */
#define CDISASM_RX_OPK_MEMD 3u      /* dsp[rN]: field_b * scale */
#define CDISASM_RX_OPK_IMM 4u       /* #value (param: scale) */
#define CDISASM_RX_OPK_PCREL 5u     /* address + signed displacement */
#define CDISASM_RX_OPK_PCREL3 6u    /* bra.s / beq.s / bne.s: 3..10 */
#define CDISASM_RX_OPK_RANGE 7u     /* rA-rB */
#define CDISASM_RX_OPK_CREG 8u      /* control register */
#define CDISASM_RX_OPK_PSW 9u       /* PSW flag c z s o i u */
#define CDISASM_RX_OPK_ACC 10u      /* a0 / a1 */
#define CDISASM_RX_OPK_INDEX 11u    /* [ri, rb] */
#define CDISASM_RX_OPK_POSTINC 12u  /* [rN+] */
#define CDISASM_RX_OPK_PREDEC 13u   /* [-rN] */
#define CDISASM_RX_OPK_IND 14u      /* [rN] (movco/movli) */
#define CDISASM_RX_OPK_DREG 15u     /* drN */
#define CDISASM_RX_OPK_DREGH 16u    /* drhN */
#define CDISASM_RX_OPK_DREGL 17u    /* drlN */
#define CDISASM_RX_OPK_DCREG 18u    /* dpsw dcmr decnt depc */
#define CDISASM_RX_OPK_MVFACIMM 19u /* mvfac* #imm (0, 1, 2) */
#define CDISASM_RX_OPK_RACIMM 20u   /* racw/racl #1 / #2 */
#define CDISASM_RX_OPK_DRANGE 21u   /* drA-drB */
#define CDISASM_RX_OPK_DCRANGE 22u  /* dcrA-dcrB */
#define CDISASM_RX_OPK_CREGD 23u    /* control register (mvtc destination) */
#define CDISASM_RX_OPK_BFSUM 24u    /* bfmov/bfmovz first immediate as objdump prints it: |b - |sext5(a)|| */
#define CDISASM_RX_OPK_BFDIFF 25u   /* bfmov/bfmovz width: field_a - field_b */
#define CDISASM_RX_OPK_COUNT 26u

/* Decoded operand types. */
#define CDISASM_RX_OP_NONE 0u
#define CDISASM_RX_OP_REG 1u     /* reg */
#define CDISASM_RX_OP_MEM 2u     /* reg (base), value (displacement in bytes), size, suffix; has_disp */
#define CDISASM_RX_OP_IMM 3u     /* value */
#define CDISASM_RX_OP_TARGET 4u  /* value: branch target */
#define CDISASM_RX_OP_RANGE 5u   /* reg - reg2 */
#define CDISASM_RX_OP_CREG 6u    /* reg: control register number */
#define CDISASM_RX_OP_PSW 7u     /* reg: flag number */
#define CDISASM_RX_OP_ACC 8u     /* reg: 0 a0, 1 a1 */
#define CDISASM_RX_OP_INDEX 9u   /* [reg2 (index), reg (base)] */
#define CDISASM_RX_OP_POSTINC 10u /* reg */
#define CDISASM_RX_OP_PREDEC 11u  /* reg */
#define CDISASM_RX_OP_IND 12u     /* reg */
#define CDISASM_RX_OP_DREG 13u    /* reg */
#define CDISASM_RX_OP_DREGH 14u   /* reg */
#define CDISASM_RX_OP_DREGL 15u   /* reg */
#define CDISASM_RX_OP_DCREG 16u   /* reg */
#define CDISASM_RX_OP_DRANGE 17u  /* reg - reg2 */
#define CDISASM_RX_OP_DCRANGE 18u /* reg - reg2 */

/* Memory size suffix printed after ']' (cdisasm_rx_operand.suffix). */
#define CDISASM_RX_SUFFIX_NONE 0u
#define CDISASM_RX_SUFFIX_B 1u
#define CDISASM_RX_SUFFIX_W 2u
#define CDISASM_RX_SUFFIX_L 3u
#define CDISASM_RX_SUFFIX_UB 4u
#define CDISASM_RX_SUFFIX_UW 5u
#define CDISASM_RX_SUFFIX_D 6u

/* Form flags. */
#define CDISASM_RX_FORM_BRANCH 0x01u
#define CDISASM_RX_FORM_CONDITIONAL 0x02u
#define CDISASM_RX_FORM_CALL 0x04u
#define CDISASM_RX_FORM_RETURN 0x08u
#define CDISASM_RX_FORM_NOP_ALIAS 0x10u /* objdump prints "nop ; <instruction>" */
#define CDISASM_RX_FORM_JUMP 0x20u
#define CDISASM_RX_FORM_DOUBLE 0x40u
#define CDISASM_RX_FORM_ALTERNATIVE 0x80u /* a memory-operand form used with a register (ld 3) or an li-sized immediate form:
                                         * rx-elf-as prefers a dedicated form of the same length */

/* Instruction flags. */
#define CDISASM_RX_FLAG_BRANCH 0x01u      /* any control transfer */
#define CDISASM_RX_FLAG_CONDITIONAL 0x02u
#define CDISASM_RX_FLAG_CALL 0x04u
#define CDISASM_RX_FLAG_RETURN 0x08u
#define CDISASM_RX_FLAG_INDIRECT 0x10u    /* target in a register */
#define CDISASM_RX_FLAG_RELATIVE 0x20u    /* bra.l / bsr.l: pc + register */
#define CDISASM_RX_FLAG_NOP_ALIAS 0x40u

#define CDISASM_RX_MAX_OPERANDS 5u
#define CDISASM_RX_MAX_LENGTH 8u

#define CDISASM_RX_FIELD_LE 0x01u     /* little-endian bytes at pos[0] (a bit offset), width[0] bits;
                                       * width[1] != 0: only bits pos[1] .. pos[1] + width[1] - 1 of that value */
#define CDISASM_RX_FIELD_SIGNED 0x02u /* sign-extended */
#define CDISASM_RX_FIELD_CONST 0x04u  /* value */

typedef struct cdisasm_rx_field {
    uint8_t flags;    /* CDISASM_RX_FIELD_* */
    uint8_t segments; /* bit segments (bit offsets from the most significant bit of byte 0), most significant first */
    uint16_t value;   /* CONST */
    uint8_t pos[3];
    uint8_t width[3];
} cdisasm_rx_field;

typedef struct cdisasm_rx_form {
    uint8_t mask[8];  /* opcode bytes: (byte & mask) == match */
    uint8_t match[8];
    uint8_t length;   /* bytes */
    uint8_t features; /* CDISASM_RX_FEATURE_* */
    uint8_t form_flags; /* CDISASM_RX_FORM_* */
    uint8_t operand_count;
    uint16_t name_id;
    uint8_t kind[CDISASM_RX_MAX_OPERANDS];  /* CDISASM_RX_OPK_* */
    uint8_t param[CDISASM_RX_MAX_OPERANDS]; /* MEM: scale | suffix << 4; IMM: scale */
    uint16_t field_a[CDISASM_RX_MAX_OPERANDS]; /* cdisasm_rx_fields() index; 0 none */
    uint16_t field_b[CDISASM_RX_MAX_OPERANDS];
} cdisasm_rx_form;

typedef struct cdisasm_rx_operand {
    uint8_t type;   /* CDISASM_RX_OP_* */
    uint8_t reg;    /* register / base / number */
    uint8_t reg2;   /* RANGE end, INDEX index */
    uint8_t size;   /* MEM: access scale in bytes (1, 2, 4, 8) */
    uint8_t suffix; /* MEM: CDISASM_RX_SUFFIX_* */
    uint8_t has_disp;
    uint8_t reserved[2];
    int64_t value;  /* immediate, displacement (bytes) or target */
} cdisasm_rx_operand;

typedef struct cdisasm_rx_instruction {
    uint64_t address;
    uint64_t branch_target; /* direct branches and calls */
    uint8_t bytes[CDISASM_RX_MAX_LENGTH];
    uint8_t length;
    uint8_t level;          /* 1, 2, 3: the first RX ISA with the instruction */
    uint8_t operand_count;
    uint8_t features;       /* CDISASM_RX_FEATURE_* the instruction needs */
    uint32_t flags;         /* CDISASM_RX_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    cdisasm_rx_operand operand[CDISASM_RX_MAX_OPERANDS];
} cdisasm_rx_instruction;

/* "rx" ("rxv1"), "rxv2", "rxv3", "rxv3-dfpu", "rx100", "rx200", "rx600", "rx610";
 * objdump's "rx:v2" / "rx:v3" are accepted by cdisasm_rx_cpu_from_name. */
CDISASM_API const char *CDISASM_CALL cdisasm_rx_cpu_name(cdisasm_rx_cpu_id cpu_id);
CDISASM_API cdisasm_rx_cpu_id CDISASM_CALL cdisasm_rx_cpu_from_name(const char *name);
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_cpu_features(cdisasm_rx_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_rx_cpu_decode_flag_mask(cdisasm_rx_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (1..8), or 0 when invalid or truncated. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_decode(cdisasm_rx_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                   const cdisasm_decode_flags *flags, cdisasm_rx_instruction *instruction);
/* Form of the bytes (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_find_form(const uint8_t *code, size_t code_size);
/* Decodes the bytes as an instance of form_id (0 when they do not match it). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_decode_form(uint32_t form_id, const uint8_t *code, size_t code_size, uint64_t address,
                                                        cdisasm_rx_instruction *instruction);

CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_form_count(void);
CDISASM_API const cdisasm_rx_form *CDISASM_CALL cdisasm_rx_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_field_count(void);
CDISASM_API const cdisasm_rx_field *CDISASM_CALL cdisasm_rx_fields(void);
CDISASM_API const char *CDISASM_CALL cdisasm_rx_name(uint32_t name_id);
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_name_count(void);
/* Reads / writes a field of an instruction byte string (bytes holds at least the form's length). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_field_get(const cdisasm_rx_field *field, const uint8_t *bytes);
CDISASM_API void CDISASM_CALL cdisasm_rx_field_put(const cdisasm_rx_field *field, uint8_t *bytes, uint32_t value);
/* Width of a field in bits (0 for CONST). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_rx_field_width(const cdisasm_rx_field *field);

/* Names: control registers ("psw", "pc", "usp", "fpsw", "bpsw", "bpc", "isp", "fintv", "intb", "extb"),
 * PSW flags ("c", "z", "s", "o", "i", "u"), double control registers ("dpsw", "dcmr", "decnt", "depc");
 * NULL for reserved numbers. */
CDISASM_API const char *CDISASM_CALL cdisasm_rx_creg_name(uint32_t reg);
CDISASM_API const char *CDISASM_CALL cdisasm_rx_psw_name(uint32_t flag);
CDISASM_API const char *CDISASM_CALL cdisasm_rx_dcreg_name(uint32_t reg);

/* Formatting (USE_DISASM_FORMAT), as objdump prints it, operands separated by ", ".
 * Immediates between -999 and 999 print in decimal, others as 0x%x (32 bits). */
CDISASM_API size_t CDISASM_CALL cdisasm_rx_format(const cdisasm_rx_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_rx_format_operand(const cdisasm_rx_instruction *instruction, uint32_t index, uint32_t options, char *text,
                                                         size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
