/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_RISCV_H
#define CDISASM_CDISASM_RISCV_H

/* RISC-V: RV32/RV64 base integer ISA (I, E), the ratified unprivileged
 * extensions (M, A, F, D, Q, Zfh, C/Zca/Zcb, B, scalar crypto, Zfa, Zicond,
 * Zacas, Zabha, Zawrs, Zimop/Zcmop, Zicfiss, Zicfilp, Zicbo*, ...), the
 * vector extension 1.0 with its crypto/bitmanip additions, and the
 * privileged instructions (machine/supervisor, H, Svinval, Smrnmi, Sdext).
 * Instructions are little-endian 16- or 32-bit parcels.
 *
 * Decoding is driven by a feature set (two 64-bit words, bit i =
 * CDISASM_RISCV_EXT_* i). Each CPU ID maps to a profile; the explicit
 * decoder takes any feature set. */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_riscv_cpu_id;

#ifndef CDISASM_CPU_GROUP_RISCV
#define CDISASM_CPU_GROUP_RISCV UINT32_C(0x000B0000)
#endif
#define CDISASM_RISCV_CPU_RISCV32 (CDISASM_CPU_GROUP_RISCV | UINT32_C(0))  /* "riscv32": every RV32 extension */
#define CDISASM_RISCV_CPU_RISCV64 (CDISASM_CPU_GROUP_RISCV | UINT32_C(1))  /* "riscv64": every RV64 extension */
#define CDISASM_RISCV_CPU_RV32I (CDISASM_CPU_GROUP_RISCV | UINT32_C(2))
#define CDISASM_RISCV_CPU_RV32E (CDISASM_CPU_GROUP_RISCV | UINT32_C(3))
#define CDISASM_RISCV_CPU_RV32IMAC (CDISASM_CPU_GROUP_RISCV | UINT32_C(4))
#define CDISASM_RISCV_CPU_RV32IMAFC (CDISASM_CPU_GROUP_RISCV | UINT32_C(5))
#define CDISASM_RISCV_CPU_RV32GC (CDISASM_CPU_GROUP_RISCV | UINT32_C(6))
#define CDISASM_RISCV_CPU_RV64I (CDISASM_CPU_GROUP_RISCV | UINT32_C(7))
#define CDISASM_RISCV_CPU_RV64IMAC (CDISASM_CPU_GROUP_RISCV | UINT32_C(8))
#define CDISASM_RISCV_CPU_RV64GC (CDISASM_CPU_GROUP_RISCV | UINT32_C(9))
#define CDISASM_RISCV_CPU_RV64GCV (CDISASM_CPU_GROUP_RISCV | UINT32_C(10))
#define CDISASM_RISCV_CPU_RVA20U64 (CDISASM_CPU_GROUP_RISCV | UINT32_C(11))
#define CDISASM_RISCV_CPU_RVA22U64 (CDISASM_CPU_GROUP_RISCV | UINT32_C(12))
#define CDISASM_RISCV_CPU_RVA23U64 (CDISASM_CPU_GROUP_RISCV | UINT32_C(13))
#define CDISASM_RISCV_CPU_RV32_ZFINX (CDISASM_CPU_GROUP_RISCV | UINT32_C(14)) /* "rv32-zinx": RV32 with Zfinx/Zdinx/Zhinx */
#define CDISASM_RISCV_CPU_RV64_ZFINX (CDISASM_CPU_GROUP_RISCV | UINT32_C(15)) /* "rv64-zinx" */
#define CDISASM_RISCV_CPU_COUNT 16u

/* Feature bits (order matches tools/isa_codegen/generate_riscv.py). */
#define CDISASM_RISCV_EXT_RV64 0u
#define CDISASM_RISCV_EXT_I 1u
#define CDISASM_RISCV_EXT_E 2u        /* registers x0-x15 only */
#define CDISASM_RISCV_EXT_COUNT 69u
#define CDISASM_RISCV_FEATURE_WORDS 2u

typedef struct cdisasm_riscv_features {
    uint64_t bits[CDISASM_RISCV_FEATURE_WORDS];
} cdisasm_riscv_features;

/* Operand kinds (also the kinds of cdisasm_riscv_form_operand). */
#define CDISASM_RISCV_OP_NONE 0u
#define CDISASM_RISCV_OP_X 1u        /* GPR: reg */
#define CDISASM_RISCV_OP_XC 2u       /* GPR x8-x15 (compressed field) */
#define CDISASM_RISCV_OP_F 3u        /* FPR */
#define CDISASM_RISCV_OP_FC 4u
#define CDISASM_RISCV_OP_V 5u        /* vector register */
#define CDISASM_RISCV_OP_XP 6u       /* even GPR of a register pair */
#define CDISASM_RISCV_OP_SIMM 7u     /* imm (signed) */
#define CDISASM_RISCV_OP_UIMM 8u
#define CDISASM_RISCV_OP_NZSIMM 9u
#define CDISASM_RISCV_OP_NZUIMM 10u
#define CDISASM_RISCV_OP_TARGET 11u  /* PC-relative: imm = target, value = offset */
#define CDISASM_RISCV_OP_HI 12u      /* lui/auipc 20-bit immediate */
#define CDISASM_RISCV_OP_CHI 13u     /* c.lui: 20-bit value of the sign-extended 6-bit field */
#define CDISASM_RISCV_OP_CSR 14u     /* value = CSR number */
#define CDISASM_RISCV_OP_ZIMM 15u
#define CDISASM_RISCV_OP_RM 16u      /* rounding mode: value 0-4 or 7 (dyn) */
#define CDISASM_RISCV_OP_FENCE 17u   /* value: bit 3 i, 2 o, 1 r, 0 w */
#define CDISASM_RISCV_OP_MEM 18u     /* offset; followed by a BASE operand */
#define CDISASM_RISCV_OP_BASE 19u
#define CDISASM_RISCV_OP_BASEC 20u
#define CDISASM_RISCV_OP_BASESP 21u
#define CDISASM_RISCV_OP_LIT 22u     /* fixed operand: value = CDISASM_RISCV_LIT_* */
#define CDISASM_RISCV_OP_FLI 23u     /* Zfa fli immediate index */
#define CDISASM_RISCV_OP_VM 24u      /* vector mask: value 0 = v0.t */
#define CDISASM_RISCV_OP_VTYPEI 25u  /* vtype immediate */
#define CDISASM_RISCV_OP_SIMM5 26u
#define CDISASM_RISCV_OP_UIMM5 27u
#define CDISASM_RISCV_OP_V0 28u      /* implicit v0 operand */
#define CDISASM_RISCV_OP_RMFIXED 29u

#define CDISASM_RISCV_LIT_SP 0u
#define CDISASM_RISCV_LIT_RTZ 1u
#define CDISASM_RISCV_LIT_V0 2u
#define CDISASM_RISCV_LIT_ZERO 3u
#define CDISASM_RISCV_LIT_RA 4u
#define CDISASM_RISCV_LIT_T0 5u

#define CDISASM_RISCV_FLAG_JUMP 0x01u
#define CDISASM_RISCV_FLAG_BRANCH 0x02u
#define CDISASM_RISCV_FLAG_CALL 0x04u
#define CDISASM_RISCV_FLAG_RETURN 0x08u
#define CDISASM_RISCV_FLAG_TRAP 0x10u
#define CDISASM_RISCV_FLAG_PRIVILEGED 0x20u
#define CDISASM_RISCV_FLAG_HINT 0x40u

#define CDISASM_RISCV_ACCESS_READ 1u
#define CDISASM_RISCV_ACCESS_WRITE 2u

#define CDISASM_RISCV_MAX_OPERANDS 6u
#define CDISASM_RISCV_MAX_LENGTH 4u
#define CDISASM_RISCV_MAX_SEGMENTS 8u

typedef struct cdisasm_riscv_operand {
    uint8_t type;    /* CDISASM_RISCV_OP_* */
    uint8_t access;  /* CDISASM_RISCV_ACCESS_* */
    uint8_t reg;     /* register number (x/f/v), base register */
    uint8_t reserved;
    uint32_t value;  /* CSR number, rounding mode, fence set, vtype, literal id, fli index */
    int64_t imm;     /* immediates, offsets; TARGET: PC-relative offset */
    uint64_t target; /* TARGET: branch target */
} cdisasm_riscv_operand;

typedef struct cdisasm_riscv_instruction {
    uint64_t address;
    uint64_t branch_target;
    uint32_t raw;        /* instruction bits */
    uint32_t length;     /* 2 or 4 */
    uint32_t flags;      /* CDISASM_RISCV_FLAG_* */
    uint16_t form_id;
    uint16_t name_id;
    uint8_t operand_count;
    uint8_t xlen;        /* 32 or 64 */
    uint8_t reserved[2];
    cdisasm_riscv_operand operand[CDISASM_RISCV_MAX_OPERANDS];
    uint8_t bytes[CDISASM_RISCV_MAX_LENGTH];
} cdisasm_riscv_instruction;

/* Form table (generated from tools/data/riscv/). An operand's value is the
 * concatenation of its segments (instruction bit lsb..lsb+width-1, first
 * segment most significant), shifted left by `shift`. */
typedef struct cdisasm_riscv_segment {
    uint8_t lsb;
    uint8_t width;
} cdisasm_riscv_segment;

typedef struct cdisasm_riscv_form_operand {
    uint8_t kind;          /* CDISASM_RISCV_OP_* */
    uint8_t access;
    uint8_t segment_count;
    uint8_t shift;
    uint8_t aux;           /* LIT: literal id; X: 1 = Zdinx double (even pair on RV32); ACC variants */
    cdisasm_riscv_segment segment[CDISASM_RISCV_MAX_SEGMENTS];
} cdisasm_riscv_form_operand;

typedef struct cdisasm_riscv_constraint {
    uint8_t lsb;
    uint8_t width;
    uint8_t not_equal;
    uint32_t value;
} cdisasm_riscv_constraint;

typedef struct cdisasm_riscv_form {
    uint32_t mask;
    uint32_t match;
    uint64_t features[CDISASM_RISCV_FEATURE_WORDS]; /* all required */
    uint64_t excluded[CDISASM_RISCV_FEATURE_WORDS]; /* none may be present */
    uint64_t any[CDISASM_RISCV_FEATURE_WORDS];      /* at least one, when nonzero */
    uint16_t name_id;
    uint8_t length;
    uint8_t flags;
    uint8_t operand_count;
    uint8_t constraint_count;
    cdisasm_riscv_form_operand operand[CDISASM_RISCV_MAX_OPERANDS];
    cdisasm_riscv_constraint constraint[4];
} cdisasm_riscv_form;

CDISASM_API const char *CDISASM_CALL cdisasm_riscv_cpu_name(cdisasm_riscv_cpu_id cpu_id);
/* Accepts the profile names ("riscv64", "rv64gc", "rva23u64", ...). 0 when unknown. */
CDISASM_API cdisasm_riscv_cpu_id CDISASM_CALL cdisasm_riscv_cpu_from_name(const char *name);
/* Feature set of a CPU; 0 when the ID is not a RISC-V CPU. */
CDISASM_API int CDISASM_CALL cdisasm_riscv_cpu_features(cdisasm_riscv_cpu_id cpu_id, cdisasm_riscv_features *features);
/* Feature bit by name ("zba", "rv64", ...); -1 when unknown. */
CDISASM_API int CDISASM_CALL cdisasm_riscv_feature_from_name(const char *name);
CDISASM_API const char *CDISASM_CALL cdisasm_riscv_feature_name(uint32_t feature);
/* Parses "rv64gc_zba_zbb_v"-style ISA strings (G = IMAFD Zicsr Zifencei). 0 on failure. */
CDISASM_API int CDISASM_CALL cdisasm_riscv_features_from_string(const char *isa, cdisasm_riscv_features *features);

CDISASM_API cdisasm_status CDISASM_CALL cdisasm_riscv_cpu_decode_flag_mask(cdisasm_riscv_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decodes one instruction; returns its length (0 when invalid or truncated). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_riscv_decode(cdisasm_riscv_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
                                                     const cdisasm_decode_flags *flags, cdisasm_riscv_instruction *instruction);
CDISASM_API uint32_t CDISASM_CALL cdisasm_riscv_decode_features(const cdisasm_riscv_features *features, const uint8_t *code, size_t code_size,
                                                              uint64_t address, cdisasm_riscv_instruction *instruction);

CDISASM_API uint32_t CDISASM_CALL cdisasm_riscv_form_count(void);
CDISASM_API const cdisasm_riscv_form *CDISASM_CALL cdisasm_riscv_forms(void);
CDISASM_API const char *CDISASM_CALL cdisasm_riscv_name(uint32_t name_id);
/* CSR name (privileged spec CSR listing); NULL when unassigned. xlen 32
 * includes the RV32-only *h registers. */
CDISASM_API const char *CDISASM_CALL cdisasm_riscv_csr_name(uint32_t csr, uint32_t xlen);
/* CSR number of a name (the reverse of cdisasm_riscv_csr_name); -1 when unknown. */
CDISASM_API int CDISASM_CALL cdisasm_riscv_csr_from_name(const char *name, uint32_t xlen);
CDISASM_API const char *CDISASM_CALL cdisasm_riscv_register_name(uint32_t type, uint32_t reg, uint32_t options);

/* Formatting (USE_DISASM_FORMAT): "addi a0,a1,-1", "lw a0,8(sp)".
 * NUMERIC_REGISTERS prints x10/f10; ALIASES prints the standard pseudo-
 * instructions (li, mv, ret, beqz, csrr, ...) as GNU objdump does. */
#define CDISASM_RISCV_FORMAT_NUMERIC_REGISTERS 1u
#define CDISASM_RISCV_FORMAT_ALIASES 2u
CDISASM_API size_t CDISASM_CALL cdisasm_riscv_format(const cdisasm_riscv_instruction *instruction, uint32_t options, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_riscv_format_operand(const cdisasm_riscv_instruction *instruction, uint32_t index, uint32_t options,
                                                           char *text, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
