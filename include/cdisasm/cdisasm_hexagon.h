/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_HEXAGON_H
#define CDISASM_CDISASM_HEXAGON_H

/* Qualcomm Hexagon (QDSP6), V5 to V79, with HVX (V60 to V79), the audio
 * extension and the system/guest instructions, as LLVM 21's Hexagon back
 * end decodes them.
 *
 * The unit of decoding is the packet: one to four 32-bit words; the parse
 * field (bits 15:14) of each word says whether the packet continues (01,
 * 10) or ends (11, or 00 for a duplex word holding two 13-bit
 * sub-instructions). Parse bits 10 in the first and second words mark the
 * end of hardware loop 0 and 1 (":endloop0", ":endloop1", ":endloop01").
 * A constant extender (immext, ICLASS 0) completes the extendable
 * immediate of the next instruction (in a duplex: of the high, slot-1
 * sub-instruction); new-value operands (Nt.new, Ns.new, Os.new) name the
 * register produced by an earlier instruction of the packet.
 *
 * The form tables (tools/data/hexagon/hexagon_forms.txt) were derived by
 * probing llvm-objdump-21 as a black box (the tools/hexagon probes); every
 * form carries the set of CPU ids on which LLVM decodes it.
 * tools/validation/hexagon_llvm_diff.py checks this decoder against it.
 * LLVM also checks packet-level rules (double register writes, slot and
 * resource limits, solo instructions) after decoding; cdisasm implements
 * the register-write rules (see CDISASM_HEXAGON_DECODE_* below and
 * docs in tools/hexagon/README.md). */

#include "cdisasm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef cdisasm_cpu_id cdisasm_hexagon_cpu_id;

#ifndef CDISASM_CPU_GROUP_HEXAGON
#define CDISASM_CPU_GROUP_HEXAGON UINT32_C(0x00120000)
#endif

/* CPU ids: "hexagon" decodes what llvm-objdump decodes with
 * -mcpu=hexagonv79 -mattr=+hvxv79,+hvx-length128b,+audio,+hvx-ieee-fp,
 * +hvx-qfloat,+zreg,+cabac; "hexagonvNN" is -mcpu=hexagonvNN (scalar ISA,
 * LLVM's default features of the CPU); "hexagonvNN-hvx" adds
 * -mattr=+hvxvNN,+hvx-length128b. */
#define CDISASM_HEXAGON_CPU_ALL (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(0))
#define CDISASM_HEXAGON_CPU_V5 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(1))
#define CDISASM_HEXAGON_CPU_V55 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(2))
#define CDISASM_HEXAGON_CPU_V60 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(3))
#define CDISASM_HEXAGON_CPU_V62 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(4))
#define CDISASM_HEXAGON_CPU_V65 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(5))
#define CDISASM_HEXAGON_CPU_V66 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(6))
#define CDISASM_HEXAGON_CPU_V67 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(7))
#define CDISASM_HEXAGON_CPU_V67T (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(8))
#define CDISASM_HEXAGON_CPU_V68 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(9))
#define CDISASM_HEXAGON_CPU_V69 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(10))
#define CDISASM_HEXAGON_CPU_V71 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(11))
#define CDISASM_HEXAGON_CPU_V71T (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(12))
#define CDISASM_HEXAGON_CPU_V73 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(13))
#define CDISASM_HEXAGON_CPU_V75 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(14))
#define CDISASM_HEXAGON_CPU_V79 (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(15))
#define CDISASM_HEXAGON_CPU_V60_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(16))
#define CDISASM_HEXAGON_CPU_V62_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(17))
#define CDISASM_HEXAGON_CPU_V65_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(18))
#define CDISASM_HEXAGON_CPU_V66_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(19))
#define CDISASM_HEXAGON_CPU_V67_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(20))
#define CDISASM_HEXAGON_CPU_V67T_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(21))
#define CDISASM_HEXAGON_CPU_V68_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(22))
#define CDISASM_HEXAGON_CPU_V69_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(23))
#define CDISASM_HEXAGON_CPU_V71_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(24))
#define CDISASM_HEXAGON_CPU_V71T_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(25))
#define CDISASM_HEXAGON_CPU_V73_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(26))
#define CDISASM_HEXAGON_CPU_V75_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(27))
#define CDISASM_HEXAGON_CPU_V79_HVX (CDISASM_CPU_GROUP_HEXAGON | UINT32_C(28))
#define CDISASM_HEXAGON_CPU_COUNT 29u

/* Operand kinds. */
#define CDISASM_HEXAGON_OP_NONE 0u
#define CDISASM_HEXAGON_OP_R 1u    /* r0-r31 */
#define CDISASM_HEXAGON_OP_RR 2u   /* r1:0 ... (reg = high, reg2 = low) */
#define CDISASM_HEXAGON_OP_P 3u    /* p0-p3 */
#define CDISASM_HEXAGON_OP_C 4u    /* control register c0-c31 (sa0, lc0, ..., m0, m1, usr, pc, ...) */
#define CDISASM_HEXAGON_OP_CC 5u   /* control register pair */
#define CDISASM_HEXAGON_OP_S 6u    /* system register s0-s127 */
#define CDISASM_HEXAGON_OP_SS 7u
#define CDISASM_HEXAGON_OP_G 8u    /* guest register g0-g31 */
#define CDISASM_HEXAGON_OP_GG 9u
#define CDISASM_HEXAGON_OP_V 10u   /* HVX v0-v31 */
#define CDISASM_HEXAGON_OP_VV 11u  /* HVX pair v1:0 (or reversed v0:1) */
#define CDISASM_HEXAGON_OP_Q 12u   /* HVX q0-q3 */
#define CDISASM_HEXAGON_OP_IMM 13u /* "#0x10" (hexadecimal unless CDISASM_HEXAGON_FORMAT_DECIMAL) */
#define CDISASM_HEXAGON_OP_IMMD 14u /* "#1": printed in decimal by LLVM */
#define CDISASM_HEXAGON_OP_ADDR 15u /* PC-relative: value = offset from the packet, target = address */
#define CDISASM_HEXAGON_OP_NEW 16u  /* table only: new-value operand (Nt.new), any producer */
#define CDISASM_HEXAGON_OP_NEW_V 17u /* table only: new-value operand that needs an HVX producer (vmem stores) */
#define CDISASM_HEXAGON_OP_VTMP 18u /* decoded only: the producer was "vtmp" (vgather) */
#define CDISASM_HEXAGON_OP_PNEW 19u /* table only: pN.new predicate, the packet must write pN (decoded as P) */
#define CDISASM_HEXAGON_OP_COUNT 20u

/* Operand flags. */
#define CDISASM_HEXAGON_OPERAND_EXTENDED 0x01u /* completed by the preceding immext ("##") */
#define CDISASM_HEXAGON_OPERAND_PNEW 0x04u     /* pN.new predicate */
#define CDISASM_HEXAGON_OPERAND_NEW 0x02u      /* new-value operand: kind/reg are the producer's (R, V, VV or VTMP),
                                                  value = the 3-bit field, target = index of the producing instruction */

/* Instruction kinds. */
#define CDISASM_HEXAGON_INSN_WORD 0u     /* one 32-bit instruction */
#define CDISASM_HEXAGON_INSN_IMMEXT 1u   /* constant extender: value = the 26-bit payload << 6 */
#define CDISASM_HEXAGON_INSN_DUPLEX_HI 2u /* bits 28:16 of a duplex word (slot 1) */
#define CDISASM_HEXAGON_INSN_DUPLEX_LO 3u /* bits 12:0 of a duplex word (slot 0) */

/* Instruction flags. */
#define CDISASM_HEXAGON_FLAG_BRANCH 0x01u      /* jump, jumpr, compound and new-value jumps */
#define CDISASM_HEXAGON_FLAG_CALL 0x02u        /* call, callr */
#define CDISASM_HEXAGON_FLAG_INDIRECT 0x04u    /* jumpr, callr */
#define CDISASM_HEXAGON_FLAG_RETURN 0x08u      /* jumpr r31, dealloc_return */
#define CDISASM_HEXAGON_FLAG_CONDITIONAL 0x10u /* predicated or compare-and-jump */
#define CDISASM_HEXAGON_FLAG_LOOP 0x20u        /* loop0/loop1/spNloop0 setup */
#define CDISASM_HEXAGON_FLAG_EXTENDED 0x40u    /* preceded by immext */
#define CDISASM_HEXAGON_FLAG_REJECTED 0x100u   /* form rows only: llvm-objdump decodes the word on the row's CPUs but rejects its packet */

/* Packet flags. */
#define CDISASM_HEXAGON_PACKET_ENDLOOP0 0x01u
#define CDISASM_HEXAGON_PACKET_ENDLOOP1 0x02u

#define CDISASM_HEXAGON_MAX_OPERANDS 8u
#define CDISASM_HEXAGON_MAX_WORDS 4u
#define CDISASM_HEXAGON_MAX_INSNS 8u

typedef struct cdisasm_hexagon_operand {
    uint8_t kind;  /* CDISASM_HEXAGON_OP_* */
    uint8_t reg;   /* register number; pairs: the first printed register */
    uint8_t reg2;  /* pairs: the second printed register */
    uint8_t flags; /* CDISASM_HEXAGON_OPERAND_* */
    int64_t value; /* IMM/IMMD value; ADDR: offset from the packet address; NEW: raw field */
    uint64_t target; /* ADDR: the address */
} cdisasm_hexagon_operand;

typedef struct cdisasm_hexagon_insn {
    uint32_t word;   /* the 32-bit word (both halves of a duplex) */
    uint16_t form_id; /* index into cdisasm_hexagon_forms(); 0xFFFF for immext */
    uint8_t kind;    /* CDISASM_HEXAGON_INSN_* */
    uint8_t word_index;
    uint32_t flags;  /* CDISASM_HEXAGON_FLAG_* */
    uint8_t operand_count;
    uint8_t reserved[3];
    uint64_t value;  /* IMMEXT: payload << 6 */
    cdisasm_hexagon_operand operand[CDISASM_HEXAGON_MAX_OPERANDS];
} cdisasm_hexagon_insn;

typedef struct cdisasm_hexagon_packet {
    uint64_t address;
    uint32_t length;      /* bytes; 0 when invalid */
    uint32_t fail_length; /* invalid: bytes llvm-objdump skips before it decodes again */
    uint8_t word_count;
    uint8_t insn_count;
    uint8_t packet_flags; /* CDISASM_HEXAGON_PACKET_* */
    uint8_t reserved;
    uint32_t words[CDISASM_HEXAGON_MAX_WORDS];
    cdisasm_hexagon_insn insn[CDISASM_HEXAGON_MAX_INSNS];
} cdisasm_hexagon_packet;

/* Form tables (shared with xxasm). An operand component's value is
 * bias + the sum over its segments of ((word >> pos) & (2^width - 1)) *
 * weight; register pairs have two components (high, low). */
typedef struct cdisasm_hexagon_segment {
    uint8_t pos;
    uint8_t width;
    uint8_t reserved[2];
    int32_t weight;
} cdisasm_hexagon_segment;

typedef struct cdisasm_hexagon_component {
    int32_t bias;
    uint16_t first_segment;
    uint8_t segment_count;
    uint8_t reserved;
} cdisasm_hexagon_component;

typedef struct cdisasm_hexagon_form_operand {
    uint8_t kind;            /* CDISASM_HEXAGON_OP_* */
    uint8_t component_count; /* 1, or 2 for pairs */
    uint16_t first_component;
    uint16_t first_invalid;  /* first-component values LLVM rejects */
    uint8_t invalid_count;
    uint8_t checker_count;   /* the last checker_count of them decode, but llvm-objdump rejects the packet */
} cdisasm_hexagon_form_operand;

/* Form classes. */
#define CDISASM_HEXAGON_FORM_WORD 0u   /* 32-bit instruction */
#define CDISASM_HEXAGON_FORM_NEW 1u    /* 32-bit new-value consumer */
#define CDISASM_HEXAGON_FORM_SUB 2u    /* duplex sub-instruction (13 bits) */
#define CDISASM_HEXAGON_FORM_PNEW 3u   /* 32-bit, uses a pN.new predicate */
#define CDISASM_HEXAGON_FORM_EXT 4u    /* 32-bit, valid only after an immext (absolute-set, Rt<<#u2+##U32, ##U32 addressing) */
/* Duplex sub-instruction groups. */
#define CDISASM_HEXAGON_GROUP_L1 0u
#define CDISASM_HEXAGON_GROUP_L2 1u
#define CDISASM_HEXAGON_GROUP_S1 2u
#define CDISASM_HEXAGON_GROUP_S2 3u
#define CDISASM_HEXAGON_GROUP_A 4u

/* Extender use of a form (cdisasm_hexagon_form.ext). */
#define CDISASM_HEXAGON_EXT_NONE 0xFFu   /* an immext before it is invalid */
#define CDISASM_HEXAGON_EXT_SILENT 0xFEu /* accepted, the text does not change */
#define CDISASM_HEXAGON_EXT_PAYLOAD 0xFDu /* the extended value is the payload alone */

typedef struct cdisasm_hexagon_form {
    uint32_t mask;
    uint32_t match;
    uint32_t cpus;         /* bit i: decoded on CPU id i */
    uint16_t text;         /* template: offset into cdisasm_hexagon_text() */
    uint16_t ext_text;     /* template with the extended operand; 0xFFFF when none */
    uint8_t form_class;    /* CDISASM_HEXAGON_FORM_* */
    uint8_t group;         /* SUB: CDISASM_HEXAGON_GROUP_* */
    uint8_t ext;           /* operand completed by immext, or CDISASM_HEXAGON_EXT_* */
    uint8_t operand_count;
    uint16_t first_operand; /* into cdisasm_hexagon_form_operand_ids() */
    uint16_t first_conflict; /* pairs of operand indices that may not share a register */
    uint8_t conflict_count;
    uint8_t new_producer;  /* operand that a later .new operand names, 0xFE: "vtmp", 0xFF: none */
    uint16_t flags;        /* CDISASM_HEXAGON_FLAG_* */
    uint8_t pwrite;        /* predicates written: operand index, 0x80 | mask for fixed ones, 0xFF none */
    uint8_t pnew_fixed;    /* mask of predicates the template reads as a literal "pN.new" (the packet must write them) */
    uint8_t reserved[2];
} cdisasm_hexagon_form;

/* "hexagon", "hexagonv5" ... "hexagonv79", "hexagonv60-hvx" ... "hexagonv79-hvx"; also "generic" (= hexagonv68). */
CDISASM_API const char *CDISASM_CALL cdisasm_hexagon_cpu_name(cdisasm_hexagon_cpu_id cpu_id);
CDISASM_API cdisasm_hexagon_cpu_id CDISASM_CALL cdisasm_hexagon_cpu_from_name(const char *name);
/* LLVM -mcpu/-mattr equivalent of a CPU id ("hexagonv68", "+hvxv68,+hvx-length128b"); NULL when unknown. */
CDISASM_API const char *CDISASM_CALL cdisasm_hexagon_cpu_llvm_cpu(cdisasm_hexagon_cpu_id cpu_id);
CDISASM_API const char *CDISASM_CALL cdisasm_hexagon_cpu_llvm_features(cdisasm_hexagon_cpu_id cpu_id);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_hexagon_cpu_decode_flag_mask(cdisasm_hexagon_cpu_id cpu_id, uint32_t mode, cdisasm_decode_flags *flags);

/* Decode options (mode argument of cdisasm_hexagon_decode). */
#define CDISASM_HEXAGON_DECODE_NO_PACKET_CHECK 0x01u /* skip the register-write rules */

/* Decodes one packet; returns its length in bytes (4-16), or 0 when it is
 * invalid or truncated (packet->fail_length then says how many bytes
 * llvm-objdump consumes). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hexagon_decode(cdisasm_hexagon_cpu_id cpu_id, uint32_t mode, const uint8_t *code, size_t code_size,
                                                        uint64_t address, const cdisasm_decode_flags *flags, cdisasm_hexagon_packet *packet);
/* 32-bit form of a word on a CPU (0xFFFFFFFF when none); new = 1 to look for new-value consumers too. */
/* context: bit 0 = allow new-value consumer forms, bit 1 = allow extender-only forms */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hexagon_find_form(cdisasm_hexagon_cpu_id cpu_id, uint32_t word, int context);
/* Sub-instruction form of a 13-bit value in a group (0xFFFFFFFF when none). */
CDISASM_API uint32_t CDISASM_CALL cdisasm_hexagon_find_subform(uint32_t group, uint32_t value);
/* Groups (high, low) of a duplex class 0-14; 0 for class 15 (reserved). */
CDISASM_API int CDISASM_CALL cdisasm_hexagon_duplex_groups(uint32_t duplex_class, uint32_t *high, uint32_t *low);

CDISASM_API uint32_t CDISASM_CALL cdisasm_hexagon_form_count(void);
CDISASM_API const cdisasm_hexagon_form *CDISASM_CALL cdisasm_hexagon_forms(void);
CDISASM_API const uint16_t *CDISASM_CALL cdisasm_hexagon_form_operand_ids(void);
CDISASM_API const cdisasm_hexagon_form_operand *CDISASM_CALL cdisasm_hexagon_form_operands(void);
CDISASM_API const cdisasm_hexagon_component *CDISASM_CALL cdisasm_hexagon_components(void);
CDISASM_API const cdisasm_hexagon_segment *CDISASM_CALL cdisasm_hexagon_segments(void);
CDISASM_API const int16_t *CDISASM_CALL cdisasm_hexagon_invalid_values(void);
CDISASM_API const uint8_t *CDISASM_CALL cdisasm_hexagon_conflicts(void);
CDISASM_API const char *CDISASM_CALL cdisasm_hexagon_text(uint32_t offset);
CDISASM_API int64_t CDISASM_CALL cdisasm_hexagon_component_value(const cdisasm_hexagon_component *component, uint32_t word);

/* Formatting (USE_DISASM_FORMAT), as llvm-objdump prints it: one packet
 * on one line, "{ r0 = add(r1,r2); r3 = memw(r4+#0x8) }  :endloop0". */
#define CDISASM_HEXAGON_FORMAT_DECIMAL 0x01u /* immediates in decimal (llvm-objdump --no-print-imm-hex) */
CDISASM_API size_t CDISASM_CALL cdisasm_hexagon_format(const cdisasm_hexagon_packet *packet, uint32_t options, char *text, size_t capacity);
/* One instruction of the packet, "r0 = add(r1,r2)". */
CDISASM_API size_t CDISASM_CALL cdisasm_hexagon_format_insn(const cdisasm_hexagon_packet *packet, uint32_t index, uint32_t options, char *text,
                                                           size_t capacity);
/* Register names: kind CDISASM_HEXAGON_OP_R/P/C/S/G/V/Q; NULL when out of range. */
CDISASM_API const char *CDISASM_CALL cdisasm_hexagon_register_name(uint32_t kind, uint32_t reg);

#ifdef __cplusplus
}
#endif

#endif
