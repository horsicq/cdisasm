/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#ifndef CDISASM_CDISASM_IA64_H
#define CDISASM_CDISASM_IA64_H
#include "cdisasm_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Experimental, partial SDM Rev2.3 catalog. Unsupported encodings fail closed.
 * Instruction bytes are always little endian, independently of data endianness.
 * The generic decoder returns a complete bundle, not a single slot. */
#define CDISASM_IA64_CPU_SDM23 (CDISASM_CPU_GROUP_IA64 | 0u)
#define CDISASM_IA64_CPU_ITANIUM (CDISASM_CPU_GROUP_IA64 | 1u)
#define CDISASM_IA64_CPU_ITANIUM2 (CDISASM_CPU_GROUP_IA64 | 2u)
#define CDISASM_IA64_CPU_ITANIUM9300 (CDISASM_CPU_GROUP_IA64 | 3u)
#define CDISASM_IA64_CPU_ITANIUM9500 (CDISASM_CPU_GROUP_IA64 | 4u)
#define CDISASM_IA64_CPU_COUNT 5u
#define CDISASM_IA64_MODE_64 64u
#define CDISASM_IA64_FORMAT_EXACT 1u
#define CDISASM_IA64_MAX_OPERANDS 6u
#define CDISASM_IA64_MAX_FIELDS 6u
#define CDISASM_IA64_UNIT_M 1u
#define CDISASM_IA64_UNIT_I 2u
#define CDISASM_IA64_UNIT_F 4u
#define CDISASM_IA64_UNIT_B 8u
#define CDISASM_IA64_UNIT_L 16u
#define CDISASM_IA64_UNIT_X 32u
#define CDISASM_IA64_OP_GR 1u
#define CDISASM_IA64_OP_FR 2u
#define CDISASM_IA64_OP_PR 3u
#define CDISASM_IA64_OP_BR 4u
#define CDISASM_IA64_OP_IMMEDIATE 5u
#define CDISASM_IA64_OP_TARGET 6u
#define CDISASM_IA64_OP_DAHR 7u
#define CDISASM_IA64_OP_AR 8u
#define CDISASM_IA64_OP_PR_FILE 9u
#define CDISASM_IA64_OP_PR_ROT 10u
#define CDISASM_IA64_OP_IP 11u
#define CDISASM_IA64_OP_MUX_TYPE 12u
#define CDISASM_IA64_OP_MEMORY 13u
#define CDISASM_IA64_OP_ALLOC_OUT 14u
#define CDISASM_IA64_OP_CR 15u
#define CDISASM_IA64_OP_PSR 16u
#define CDISASM_IA64_OP_PSR_L 17u
#define CDISASM_IA64_OP_PSR_UM 18u
#define CDISASM_IA64_OP_RR 19u
#define CDISASM_IA64_OP_DBR 20u
#define CDISASM_IA64_OP_IBR 21u
#define CDISASM_IA64_OP_PKR 22u
#define CDISASM_IA64_OP_PMC 23u
#define CDISASM_IA64_OP_PMD 24u
#define CDISASM_IA64_OP_DTR 25u
#define CDISASM_IA64_OP_ITR 26u
#define CDISASM_IA64_OP_CPUID 27u
#define CDISASM_IA64_OP_DAHR_INDIRECT 28u
/* Prediction tags name a containing bundle; their source labels may denote
 * physical slot1/2. Actual control-flow TARGET operands require bundle starts. */
#define CDISASM_IA64_OP_TAG 29u
#define CDISASM_IA64_STATUS_CONTINUATION 7u
/* Static assembly placement requirements, independent of instruction decoding.
 * GROUP_FIRST permits slot0 with a preceding group boundary, or slot1 of an
 * MMI template with a stop after slot0. It excludes slot2. These flags do not
 * replace dependency analysis or execution-state/operand legality checks. */
#define CDISASM_IA64_REQUIRE_GROUP_FIRST 1u
#define CDISASM_IA64_REQUIRE_SLOT2 2u
#define CDISASM_IA64_REQUIRE_STOP_AFTER 4u
#define CDISASM_IA64_REQUIRE_QP0 8u
/* Reviewed operand-rule subsets; these do not certify full legality. */
#define CDISASM_IA64_OPERANDS_ALLOC 1u
#define CDISASM_IA64_OPERANDS_LOAD_UPDATE 2u
#define CDISASM_IA64_OPERANDS_FP_PAIR 4u
#define CDISASM_IA64_OPERANDS_PREDICATE_PAIR 8u
#define CDISASM_IA64_OPERANDS_REGISTER_DESTINATION 16u
#define CDISASM_IA64_OPERANDS_REGISTER_NAMESPACE 32u
#define CDISASM_IA64_OPERANDS_BASE_UPDATE 64u
#define CDISASM_IA64_OPERANDS_PSR_MASK 128u
#define CDISASM_IA64_OPERAND_BAD_VALUE 1u
#define CDISASM_IA64_OPERAND_BAD_RELATION 2u
#define CDISASM_IA64_OPERAND_NEEDS_STATE 4u

typedef struct cdisasm_ia64_profile {
    uint32_t cpu_id, profile_mask;
    const char *name;
} cdisasm_ia64_profile;
/* Stops: bit n denotes a stop after physical slot n. Reserved templates have
 * valid=0, no units, and no inferred instruction count. */
typedef struct cdisasm_ia64_template {
    const char *name;
    uint8_t valid, stop_mask, logical_count, unit[3];
} cdisasm_ia64_template;
/* word=0 selects the operation slot (X for MLX); word=1 selects L.
 * Raw field = OR(((word >> lsb) & mask(width)) << value_lsb). */
typedef struct cdisasm_ia64_field {
    uint8_t word, lsb, width, value_lsb;
} cdisasm_ia64_field;
typedef struct cdisasm_ia64_form_operand {
    uint8_t kind, bits, is_signed, shift, field_count;
    int8_t bias;
    cdisasm_ia64_field field[CDISASM_IA64_MAX_FIELDS];
    uint8_t value_xor; /* XOR raw before sign extension, shift and bias. */
} cdisasm_ia64_form_operand;
typedef struct cdisasm_ia64_form {
    uint64_t mask, match, extension_mask, extension_match;
    uint32_t id, semantic_id, profile_mask, native_profile_mask;
    const char *name, *format, *source;
    uint8_t units, predicated, operand_count, destinations;
    cdisasm_ia64_form_operand operand[CDISASM_IA64_MAX_OPERANDS];
    uint32_t requirements;
} cdisasm_ia64_form;
/* Each target operand value is input[index]*scale+offset, modulo 2^64.
 * input=-1 denotes a constant (scale=0). Apply the target form's checked
 * range/field constraints AFTER expansion; never truncate an alias operand. */
typedef struct cdisasm_ia64_alias_operand {
    int8_t input, scale;
    int16_t offset;
} cdisasm_ia64_alias_operand;
typedef struct cdisasm_ia64_alias {
    uint32_t id, form_id;
    const char *name, *source;
    uint8_t input_count, destinations, input_kind[CDISASM_IA64_MAX_OPERANDS];
    cdisasm_ia64_alias_operand operand[CDISASM_IA64_MAX_OPERANDS];
    uint64_t input_max[CDISASM_IA64_MAX_OPERANDS]; /* unsigned cap, UINT64_MAX if unrestricted */
} cdisasm_ia64_alias;
/* Scoped symbolic operand values. scope is the mnemonic root; an assembler
 * must not accept a symbol in an unrelated instruction. fclass masks may be
 * OR-combined. These are numeric facts, not host/runtime register values. */
typedef struct cdisasm_ia64_symbol {
    uint32_t id, value;
    uint8_t kind;
    const char *scope, *name, *source;
} cdisasm_ia64_symbol;
typedef struct cdisasm_ia64_operand {
    uint64_t raw, value, target; /* value is a modulo-2^64 bit pattern */
    uint8_t kind, bits, is_signed, shift;
} cdisasm_ia64_operand;
typedef struct cdisasm_ia64_instruction {
    uint64_t bundle_address, address, word, extension;
    uint32_t cpu_id, form_id, semantic_id, status, profile_mask, native_profile_mask;
    uint8_t unit, qp, slot_index, slot_span, stop_after, operand_count;
    cdisasm_ia64_operand operand[CDISASM_IA64_MAX_OPERANDS];
} cdisasm_ia64_instruction;
typedef struct cdisasm_ia64_bundle {
    uint64_t address;
    uint32_t cpu_id, status;
    uint8_t bytes[16], template_value, stop_mask, logical_count;
    cdisasm_ia64_instruction instruction[3];
} cdisasm_ia64_bundle;
typedef struct cdisasm_ia64_cursor {
    size_t bundle_offset;
    uint8_t slot;
} cdisasm_ia64_cursor;

/* Optional caller-supplied CFM. sor is a REGISTER COUNT (8 * the encoded
 * CFM.sor field), not the four-bit field. This layer never changes decoding.
 * A usable context has sof<=96, sol<=sof, sor<=sof and sor divisible by eight.
 * Active rename bases must be normalized: rrb_gr<sor when sor!=0, rrb_fr<96,
 * rrb_pr<48. With sor==0, any seven-bit rrb_gr is retained but not used to map
 * or rotate GRs. BAD_FRAME is an API context error, not a hardware-fault claim
 * about non-normalized RRB values. SDM1 Rev2.3 3.1.7, 4.1 and 4.5.1. */
typedef struct cdisasm_ia64_frame {
    uint32_t sof, sol, sor, rrb_gr, rrb_fr, rrb_pr;
} cdisasm_ia64_frame;
#define CDISASM_IA64_STATE_BAD_ARGUMENT 1u
#define CDISASM_IA64_STATE_BAD_FRAME 2u
#define CDISASM_IA64_STATE_BAD_INSTRUCTION 4u
#define CDISASM_IA64_STATE_OUT_OF_FRAME 8u
#define CDISASM_IA64_STATE_ALLOC_ROTATION 16u
#define CDISASM_IA64_STATE_ALLOC_GROUP 32u
#define CDISASM_IA64_STATE_FP_BANK 64u
#define CDISASM_IA64_STATE_NEEDS_GROUP 128u
#define CDISASM_IA64_STATE_NEEDS_EFFECT 256u
#define CDISASM_IA64_STATE_STATIC_OPERANDS 512u
#define CDISASM_IA64_REGISTER_PRESENT 1u
#define CDISASM_IA64_REGISTER_ROTATING 2u
#define CDISASM_IA64_REGISTER_OUT_OF_FRAME 4u
typedef struct cdisasm_ia64_register_state {
    uint32_t flags, logical_register, physical_register;
} cdisasm_ia64_register_state;
/* The caller carries alloc_seen across bundle boundaries until a stop. A
 * group containing alloc uses the new frame for alloc and following operands.
 * template_value/previous_stop describe the containing bundle and its incoming
 * boundary; previous_stop is also true at a known procedure/stream start. */
typedef struct cdisasm_ia64_group_context {
    uint8_t template_value, previous_stop, alloc_seen;
} cdisasm_ia64_group_context;
typedef struct cdisasm_ia64_frame_report {
    uint32_t issues, static_issues;
    uint8_t operand_count;
    cdisasm_ia64_register_state operand[CDISASM_IA64_MAX_OPERANDS], qp;
} cdisasm_ia64_frame_report;
/* Effect decisions are explicit: FALSE/TRUE/UNKNOWN. loop_rotate is the
 * decision to rotate, NOT the branch-taken decision (EC==1 still rotates).
 * saved_frame supplies PFS.pfm for a normal br.ret. No LC/EC/PR, RSE spill/fill,
 * NaT, privilege or PSR/RSC execution semantics are evaluated here. */
#define CDISASM_IA64_EFFECT_FALSE 0u
#define CDISASM_IA64_EFFECT_TRUE 1u
#define CDISASM_IA64_EFFECT_UNKNOWN 2u
typedef struct cdisasm_ia64_frame_effect {
    uint8_t predicate, loop_rotate;
    const cdisasm_ia64_frame *saved_frame;
    const cdisasm_ia64_group_context *group;
} cdisasm_ia64_frame_effect;

CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_frame_validate(const cdisasm_ia64_frame *frame);
/* GR results are de-rotated indices within the current frame, not absolute RSE
 * physical-register indices: the latter need implementation-specific RSE state.
 * FR/PR results are physical register numbers. MEMORY and indirect-register
 * operands map their GR address/index register. Other operand kinds have no
 * register and produce a zero result. Bounds use the logical GR number.
 * Out-of-frame reads are undefined; writes raise Illegal Operation (SDM1
 * 4.1.1 p1:48, SDM2 p2:192). Both are reported without evaluating predicates.
 * Returns issue bits; output changes only on success or OUT_OF_FRAME. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_frame_map_register(const cdisasm_ia64_frame *frame, uint8_t kind,
                                                               uint64_t number, cdisasm_ia64_register_state *result);
/* Checks represented operands assuming access occurs. Reports qualifying PR
 * rotation as well. alloc is checked against the old frame but its destination
 * maps in the NEW frame. Optional group metadata checks alloc placement and
 * the restricted followers in SDM1 3.4.1 p1:42. NULL group reports NEEDS_GROUP
 * for alloc; no general dependency analysis is performed. Mixed FP load pairs
 * use physical parity (SDM3 pp3:161-162). Structural argument failures leave
 * report unchanged; otherwise return equals report->issues. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_check_frame(const cdisasm_ia64_instruction *instruction,
                                                        const cdisasm_ia64_frame *frame,
                                                        const cdisasm_ia64_group_context *group,
                                                        cdisasm_ia64_frame_report *report);
/* Apply alloc, br.call/brl.call, normal br.ret, clrrrb[.pr], cover or software-
 * pipelined branch CFM effects. Callers must supply predicate/rotation/return
 * state when relevant; NULL effect means UNKNOWN decisions and no group.
 * Missing group information for alloc is NEEDS_GROUP and does not apply it.
 * check_frame's access reports are conservative and separate: predicated-off
 * operations can have no effect. Any returned issue leaves frame and saved_out
 * unchanged. On an executed call only, optional saved_out receives the old CFM;
 * it must not alias frame. Other successful instructions leave saved_out alone.
 * Unsupported frame-changing instructions (rfi, br.ia) return NEEDS_EFFECT.
 * This layer checks alloc group restrictions only; use check_placement for
 * other slot/stop requirements. Success is not complete execution legality. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_apply_frame(const cdisasm_ia64_instruction *instruction,
                                                        cdisasm_ia64_frame *frame,
                                                        const cdisasm_ia64_frame_effect *effect,
                                                        cdisasm_ia64_frame *saved_out);

/* Additive instruction-group dependency analysis. This does not execute code,
 * change decoded bundles, infer branch outcomes, or certify full legality.
 * Current evaluator: explicit GR/FR/PR/BR/AR accesses, load/store address
 * updates, check-load bypasses, predicate masks and AND/OR compare exceptions,
 * selected frame effects and all 32 AR resource rows using compiled manual
 * classes: implicit BSP/BSPSTORE/RNAT/RSC accesses, indexed K/ignored ranges,
 * UNAT-bit overlap, and ten FPSR controls/flags/traps/rv resources. Unknown
 * spill/fill address-bit equality remains possible; whole-UNAT overlap is known.
 * FPSR flag accumulation, symmetric clear/write conflicts, sf0 cross-field
 * readers and qualifying predicates follow SDM3 Tables5-2/5-3 pp3:375,383.
 * Compiling the complete class inventory does not implement every resource or
 * numbered rule. PSR/CR group-boundary rows now use these tables, including
 * PSR immediate masks, low/high FR selection, banked GR accesses, independent
 * IIB/LRR instances and implicit IRR writes. DATA/INSTR rows are evaluated as
 * serialization requirements (see below), never as stop requirements; of the
 * SC rows InService WAW, CR[TPR] Rule17, CR[EOI] WAW, CR[LID] RAW and PMC#
 * RAW are resolved. CR[GPTA] cannot be resolved: no primary document assigns
 * its register number (SDM2 Table3-3 pp2:29-30 lists CR9-15 as reserved), so
 * its two rows never match. DBR/IBR/PKR/
 * PMC/PMD/RR group rows use Rules3/6: r0 selects entry zero, identical unchanged
 * index GRs prove overlap, known index values (see
 * cdisasm_ia64_dependency_state) prove overlap or its absence, and other
 * index equality remains possible. GR writes
 * and frame/bank remapping invalidate identity proofs. Translation group rows
 * (DTC/DTR/ITC/ITR and their LIMIT resources) and InService RAW are evaluated.
 * CFM uses all six compiled rows with Rule2 rotation restrictions and separate
 * unconditional-PR/source guards. GR rotation remains possible without sor;
 * a known CFM.sor (supplied, or set by an alloc on the path) decides it.
 * DAHR RAW uses selected indices (r0 proves zero, a known index value selects
 * one register, other values are unknown);
 * its literal WAW row has no Rule1 and applies to all eight indices, even
 * for differing M50 targets (SDM-U pp265,269,277). Per-index dynamic RAW
 * overlap remains possible. RSE Rule14 uses positively identified hidden
 * RNATBitIndex/ndirty/BspLoad/BOF/CFLE/StoreReg/LoadReg components for every
 * member of the rse-readers and rse-writers classes: mov-to-BSPSTORE, loadrs,
 * flushrs, calls, returns, cover, rfi (SDM2 section6.5-6.9 pp2:142-146),
 * mov-from-BSP/BSPSTORE and RNAT moves (SDM2 Table6-1 pp2:135-136, section6.5.3
 * pp2:140-141), br.ia (SDM3 p3:26) and an alloc with a nonzero frame size
 * (SDM3 pp3:16-17,287). Component witnesses are merged into one RSE report
 * per pair/kind. Two members that share no component are not reported.
 * What an implementation does beyond these descriptions is implementation
 * specific by Rule14 itself (SDM3 p3:388) and is not modeled.
 * A predicated short br.cond/br.call/br.ret is taken exactly when its
 * qualifier is one, and a taken short branch ends its group: its predicated
 * writes never pair with later members of the same group, whatever branch
 * outcome is supplied (SDM1 section3.4 p1:40; SDM3 section5.3.1 p3:374).
 * With qualifier p0 (PR0 is always one, SDM1 section3.1.4 p1:26) such a
 * branch is always taken: it ends its group and the remaining slots of its
 * bundle are not on the path, without a supplied outcome; supplying
 * EFFECT_FALSE for it is a bad argument. br.ia is taken unconditionally
 * (SDM3 br p3:21) and is treated the same way. brl, rfi and the loop
 * branches keep their accesses and end a group only through a stop or a
 * supplied outcome.
 * Serialization (SDM2 section3.2 pp2:17-19; SDM3 Table5-1 pp3:373-374): every
 * DATA and INSTR row of Tables5-2/5-3 is tracked along the supplied path,
 * across stops and taken branches. A writer stays in flight until an executed
 * srlz.d (data only), srlz.i or rfi in a later group; a reader after srlz.d
 * may share its group, a reader after srlz.i/rfi must be in a later group.
 * A predicated srlz counts only when its qualifier is known one or is the
 * unchanged qualifier of the writer or reader; a correctly placed srlz with
 * any other unresolved qualifier makes the report possible. Unmet requirements are
 * reported with semantics DATA, INSTR or SPECIAL and are included in the
 * definite/possible totals. SPECIAL reports are the resolved special cases,
 * all needing data serialization: IVR read -> IVR read/EOI write and
 * EOI write -> IVR read (SDM2 sections5.8.3.2/5.8.3.4 pp2:123-124); a TPR
 * write before ssm sets PSR.i/pp/up (definite) or before mov psr.l (possible)
 * (Rule17; SDM2 section5.8.3.3); a CR[LID] write before a CR[LID] read
 * (definite; SDM2 section3.3.3 p2:29); a PMC write before a PMD read
 * (possible: which PMD an update affects is not known statically; SDM2
 * section7.2.1 p2:158); and an EOI write before another EOI write (possible,
 * as InService WAW and as CR[EOI] WAW: section5.8.3.4 requires serialization
 * before "a given point" and does not name a second EOI as one). PKR Rule4
 * reads at a possibly different index and RR Rule6 region matches are
 * possible; with known index values they are definite or absent. Not
 * evaluated: CPUID (implementation specific),
 * CR[GPTA] (no register number), CR[LID] WAW (several in-flight writers are allowed, SDM2
 * section3.2.3 p2:19), the CR[EOI] RAW, CR[IVR] RAW and CR[IVR] WAW rows
 * (the tables give them no second instruction class), interruptions as
 * serializing events and memory-ordering rules. At most 256 in-flight
 * writers are remembered; the oldest is forgotten first. For one pair, at
 * most the 256 newest srlz.d and the 256 newest srlz.i/rfi are examined;
 * when older ones exist and none of those examined discharges the
 * requirement, the report is possible.
 * EVERY nonempty report carries INCOMPLETE and counts
 * each analyzed instruction in unsupported. No report certifies DV freedom.
 * Resource IDs identify rows of the independently transcribed SDM3 Chapter5
 * tables. Use dependency_resource_name rather than persisting the numeric ID.
 * A report with INCOMPLETE is expressly not a dependency-free certificate. */
#define CDISASM_IA64_DEP_RAW 1u
#define CDISASM_IA64_DEP_WAW 2u
#define CDISASM_IA64_DEP_WAR 3u
/* Advice kind, reported only with OPTION_SERIALIZER_ADVICE: second is a
 * srlz.d/srlz.i in the same group as the in-flight writer first, which it
 * therefore cannot serialize. Not a violation and not counted in the report. */
#define CDISASM_IA64_DEP_SERIALIZER 4u
#define CDISASM_IA64_DEP_DEFINITE 1u
#define CDISASM_IA64_DEP_POSSIBLE 2u
#define CDISASM_IA64_DEP_NONE 0u
#define CDISASM_IA64_DEP_IMPLIED 1u
#define CDISASM_IA64_DEP_IMPLIED_F 2u
#define CDISASM_IA64_DEP_STOP 3u
#define CDISASM_IA64_DEP_DATA 4u
#define CDISASM_IA64_DEP_INSTR 5u
#define CDISASM_IA64_DEP_SPECIFIC 6u
#define CDISASM_IA64_DEP_SPECIAL 7u
/* What resolves a report: a group boundary (an actual stop for STOP
 * semantics) before the second instruction, or an added serializing
 * instruction, which no stop can replace. */
#define CDISASM_IA64_DEP_REMEDY_GROUP 1u
#define CDISASM_IA64_DEP_REMEDY_SERIALIZE 2u
#define CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE 1u
/* How a bundle is entered (options.bundle_entry values, session_append flags)
 * and the probe flag of cdisasm_ia64_dependency_session_append. */
#define CDISASM_IA64_DEP_APPEND_JOIN 1u
#define CDISASM_IA64_DEP_APPEND_START 2u
#define CDISASM_IA64_DEP_APPEND_PROBE 4u
#define CDISASM_IA64_DEP_BAD_ARGUMENT 1u
#define CDISASM_IA64_DEP_BAD_INSTRUCTION 2u
#define CDISASM_IA64_DEP_NO_MEMORY 4u
#define CDISASM_IA64_DEP_INCOMPLETE 8u
typedef struct cdisasm_ia64_dependency_location {
    size_t bundle_index;
    uint8_t slot;
} cdisasm_ia64_dependency_location;
typedef struct cdisasm_ia64_dependency {
    cdisasm_ia64_dependency_location first, second;
    uint32_t resource_id, resource_index;
    uint16_t manual_page; /* SDM3 printed 3:page, or SDM-U when source_update=1 */
    uint8_t kind, confidence, semantics, source_update, remedy;
} cdisasm_ia64_dependency;
typedef void (CDISASM_CALL *cdisasm_ia64_dependency_callback)(const cdisasm_ia64_dependency *dependency, void *user);
/* Facts about the machine state that the caller knows to hold at one point
 * of the path: at entry (options.state) or before the next appended bundle
 * (cdisasm_ia64_dependency_session_supply). They only sharpen reports that
 * would otherwise be "possible"; nothing is required.
 * - gr_known/gr_value: bit r of gr_known[r / 64] says gr_value[r] is the
 *   value of GR r. gr_value has 128 entries and may be NULL when no bit is
 *   set; an entry for r0 must be zero. A value selects the indirect register
 *   (DBR/IBR/PKR/PMC/PMD bits7:0, RR bits63:61, DAHR bits7:0), the region of
 *   a memory operand for RR, and the UNAT bit (address bits8:3) of
 *   st8.spill/ld8.fill. Two accesses with known, different selections do not
 *   depend on each other; with equal selections the overlap is proved.
 * - sor_known/sor: CFM.sor as a register count (0, 8, ..., 96). With it,
 *   Rule2 is exact for a stacked GR: r32..r(31+sor) rotate, the others do not.
 * A fact stops being used when the path invalidates it: a GR value when the
 * register may be written or renamed (frame change for r32-r127, bank switch
 * for r16-r31), CFM.sor at any CFM writer other than alloc (which sets it
 * from its own encoding), clrrrb and the modulo-scheduled branches;
 * everything at a JOIN or START. The analyzer also derives GR values itself
 * from an executed movl and from adds/addl whose source is r0 or known. */
typedef struct cdisasm_ia64_dependency_state {
    uint64_t gr_known[2];
    const uint64_t *gr_value;
    uint8_t sor_known, sor;
} cdisasm_ia64_dependency_state;
typedef struct cdisasm_ia64_dependency_options {
    /* Optional bundle_count*3 array: EFFECT_FALSE/TRUE/UNKNOWN. Entries for
     * non-branches, brl and MLX continuation slots must be UNKNOWN. A taken short branch
     * ends a group. STOP dependencies still require an actual stop. NULL
     * conservatively follows the supplied sequence without branch boundaries.
     * A taken branch skips remaining records in its containing bundle. brl is
     * explicitly not a group boundary without a stop (SDM1 section3.4 p1:40).
     * The supplied bundles are a path; after a known taken branch, subsequent
     * bundles describe its destination, not unreachable fall-through code. */
    const uint8_t *branch_taken;
    /* Known PR values at entry, and optional 64-entry symmetric disjoint masks.
     * Bit q in disjoint[p] says p and q cannot both be true. Relationships are
     * invalidated when either predicate is written. Ordinary compares can
     * establish new disjoint pairs; no GR values or CFG inference is supplied. */
    uint64_t predicate_known, predicate_value;
    const uint64_t *predicate_disjoint;
    /* CDISASM_IA64_DEP_OPTION_* bits; any other bit is a bad argument. */
    uint32_t flags;
    /* Optional bundle_count array saying how each bundle is entered: 0 when
     * it simply follows the previous bundle, CDISASM_IA64_DEP_APPEND_JOIN
     * when it is also reached from elsewhere (a branch target, a label), or
     * CDISASM_IA64_DEP_APPEND_START when it is not reached from the previous
     * bundle at all (listing order after an unconditional transfer). See
     * cdisasm_ia64_dependency_session_append. NULL means all zero. */
    const uint8_t *bundle_entry;
    /* Optional machine-state facts at entry; NULL means none. A malformed
     * state is a bad argument. */
    const cdisasm_ia64_dependency_state *state;
} cdisasm_ia64_dependency_options;
typedef struct cdisasm_ia64_dependency_report {
    uint32_t issues;
    size_t instructions, groups, definite, possible, unsupported;
} cdisasm_ia64_dependency_report;
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_dependency_resource_count(void);
CDISASM_API const char *CDISASM_CALL cdisasm_ia64_dependency_resource_name(uint32_t resource_id);
/* Reports each violating instruction-pair/resource/index/kind once, retaining
 * the strongest applicable table semantics. Definite means both accesses are
 * known enabled and resource overlap is proved; possible means a predicate or
 * resource overlap is unresolved. An unknown numeric index can still overlap
 * definitely when both accesses use the same unchanged index GR.
 * Ordinary hazards are checked within groups; the PR63 WAR rule requires an
 * actual stop even across taken branches. DATA/INSTR serialization and the
 * resolved special cases are checked along the whole path, within and
 * across groups (the resolved special cases are listed above); a pair can be
 * reported once per semantics. Empty input is
 * valid. Ordered projections (logical_count 1..3) of decoded bundle records
 * are accepted; instruction stop_after is authoritative and bytes/template are
 * not re-decoded. resource_index is the architectural register number for GR,
 * FR, PR and BR, the architectural index for AR[K]/ignored ARs and CR[IIB]/
 * CR[IRR]/CR[LRR] instances, zero for singleton resources (including RSE;
 * its private component indices are not exposed),
 * and UINT32_MAX for UNAT when its dynamic bit index is unavailable (the bit
 * number when a st8.spill/ld8.fill address is known). For
 * DBR/IBR/PKR/PMC/PMD/RR, resource_index is the selected register (for RR the
 * region) when either access selects through r0 or through a GR of known
 * value, and otherwise UINT32_MAX. It is never the encoded index GR number.
 * GR values are known only as described at cdisasm_ia64_dependency_state.
 * Structural argument failures leave report unchanged. Callback/user
 * may be NULL; callback cannot cancel the scan. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_analyze_dependencies(const cdisasm_ia64_bundle *bundles, size_t bundle_count,
                                                                 const cdisasm_ia64_dependency_options *options,
                                                                 cdisasm_ia64_dependency_callback callback, void *user,
                                                                 cdisasm_ia64_dependency_report *report);

/* Incremental form of cdisasm_ia64_analyze_dependencies: the same analysis,
 * one bundle per call, at a cost that does not grow with the length of the
 * path already supplied. create accepts the entry predicates and flags of
 * options (branch_taken and bundle_entry must be NULL) and returns zero,
 * BAD_ARGUMENT or NO_MEMORY; *session is NULL on failure.
 * append analyzes one more bundle of the path. branch_taken is NULL or three
 * EFFECT_* values for its slots, as in options.branch_taken. Reported
 * locations use the running bundle index, starting at zero. report, when not
 * NULL, receives the totals of the whole session so far. flags:
 * - APPEND_JOIN: the bundle is also reached from elsewhere. Predicate values,
 *   predicate relations and index-register identities learned so far are
 *   forgotten, so every proof resting on them becomes "possible". The group
 *   is not ended (groups are dynamic, SDM1 section3.4 p1:39) and writers that
 *   still need serialization stay in flight for the fall-through path.
 * - APPEND_START: the bundle is not reached from the previous one. As JOIN,
 *   and in addition the group ends and no earlier writer remains in flight.
 * - APPEND_PROBE: analyze and report, then leave the session exactly as it
 *   was; a later append sees no trace of the probed bundle.
 * JOIN and START together, an unknown flag or an invalid bundle change
 * nothing and return BAD_ARGUMENT/BAD_INSTRUCTION. After NO_MEMORY the
 * session can only be rolled back or destroyed. The bundle is copied; it
 * need not outlive the call. destroy accepts NULL.
 * mark remembers the current position (a later mark replaces it); rollback
 * returns to it, as if the bundles appended since had never been supplied,
 * and keeps the mark. rollback without a mark is a bad argument. This lets a
 * caller replace its most recent bundles, for example after adding a stop.
 * supply adds facts (see cdisasm_ia64_dependency_state) that hold before the
 * next appended bundle, for example after a join; it is part of the state
 * that mark, rollback and a probe save and restore. A malformed state
 * changes nothing and is a bad argument. */
typedef struct cdisasm_ia64_dependency_session cdisasm_ia64_dependency_session;
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_create(const cdisasm_ia64_dependency_options *options,
                                                                      cdisasm_ia64_dependency_session **session);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_append(cdisasm_ia64_dependency_session *session,
                                                                      const cdisasm_ia64_bundle *bundle, const uint8_t *branch_taken,
                                                                      uint32_t flags, cdisasm_ia64_dependency_callback callback, void *user,
                                                                      cdisasm_ia64_dependency_report *report);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_supply(cdisasm_ia64_dependency_session *session,
                                                                      const cdisasm_ia64_dependency_state *state);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_mark(cdisasm_ia64_dependency_session *session);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_rollback(cdisasm_ia64_dependency_session *session);
CDISASM_API void CDISASM_CALL cdisasm_ia64_dependency_session_destroy(cdisasm_ia64_dependency_session *session);

CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_profile_count(void);
CDISASM_API const cdisasm_ia64_profile *CDISASM_CALL cdisasm_ia64_profiles(void);
CDISASM_API const char *CDISASM_CALL cdisasm_ia64_cpu_name(cdisasm_cpu_id cpu);
CDISASM_API cdisasm_cpu_id CDISASM_CALL cdisasm_ia64_cpu_from_name(const char *name);
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ia64_cpu_decode_flag_mask(cdisasm_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags);
CDISASM_API const cdisasm_ia64_template *CDISASM_CALL cdisasm_ia64_templates(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_form_count(void);
CDISASM_API const cdisasm_ia64_form *CDISASM_CALL cdisasm_ia64_forms(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_alias_count(void);
CDISASM_API const cdisasm_ia64_alias *CDISASM_CALL cdisasm_ia64_aliases(void);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_symbol_count(void);
CDISASM_API const cdisasm_ia64_symbol *CDISASM_CALL cdisasm_ia64_symbols(void);
/* Encode semantic values using the selected public recipe, with exact checked
 * range/alignment/fixed-field conversions. TARGET/TAG are bundle-relative byte
 * displacements, modulo 2^64. Uses the decoder's canonical alloc partition
 * (i=0, l=sol, o=sof-sol). Does not check operand relationships, execution
 * state, placement or native availability. Outputs are unchanged on failure,
 * and may not alias each other. No ignored bits are inserted. */
CDISASM_API int CDISASM_CALL cdisasm_ia64_form_encode(uint32_t form_id, const uint64_t *values, size_t count, uint8_t qp,
                                                   uint64_t *word, uint64_t *extension);
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_form_operand_rules(uint32_t form_id);
/* Native profile applicability for represented operand values. Refines form
 * metadata for operand-selected facilities (CR.IIB0/1 and AR.RUC require 9300
 * or later).
 * Optional facilities remain conditional on required_cpuid4 and documented
 * implementation-specific facilities (for example ITO/IIB); this mask
 * does not assert their presence on every processor in a profile and does not
 * check execution state. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_native_profiles(uint32_t form_id, const uint64_t *values, size_t count);
/* Reviewed optional CPUID[4] bits required by this form: bit0 (lb) for brl,
 * bit2 (ao) for ld16/st16/cmp8xchg16. Zero for invalid IDs or no recorded
 * form-wide CPUID requirement; operand-selected and PAL-reported facilities are separate.
 * This query never inspects the host CPU. SDM1 Table3-8; SDM3 brl/ld/st/cmpxchg; I2 Table12-3. */
CDISASM_API uint64_t CDISASM_CALL cdisasm_ia64_form_required_cpuid4(uint32_t form_id);
/* Operand-aware optional CPUID[4] requirements: includes form requirements and
 * bit3 (ru) for M-unit AR.RUC (AR45). Zero for an unrepresentable operand list
 * or no recorded CPUID requirement; not a validity/completeness certificate.
 * No host query is performed. SDM1 Table3-8 p1:35; I9300 section2.2.3 p24. */
CDISASM_API uint64_t CDISASM_CALL cdisasm_ia64_required_cpuid4(uint32_t form_id, const uint64_t *values, size_t count);

/* Returns issue bits for representability and the explicitly exposed reviewed
 * rules only. Zero is NOT a complete legality certificate. Faulting operand
 * relationships are checked assuming the instruction executes. NEEDS_STATE
 * marks a mixed static/rotating FP pair whose bank test needs CFM.rrb.fr;
 * neither parity is rejected without that state. Statically illegal reviewed operand
 * relationships decode as INVALID_INSTRUCTION, retaining the form and
 * operands for inspection. Runtime predicate/state values are not evaluated.
 * Invalid form/count/pointer/qp/range returns BAD_VALUE. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_check_operands(uint32_t form_id, const uint64_t *values, size_t count, uint8_t qp);
/* Expand a catalog alias into raw operation/extension words. Inputs are semantic
 * operand values (TARGET/TAG are bundle-relative byte displacements). Checks
 * register ranges, fixed operands, immediate ranges and alignment without
 * truncation. qp must be zero for unpredicated forms. Outputs are unchanged on
 * failure. This does not check execution-state faults, dependencies, or bundle
 * placement; successful expansion is not a native-processor availability claim. */
CDISASM_API int CDISASM_CALL cdisasm_ia64_alias_expand(uint32_t alias_id, const uint64_t *values, size_t count, uint8_t qp,
                                                    uint64_t *word, uint64_t *extension);
/* Expand an alias to the canonical form's semantic operand values, with the
 * same range checks as alias_expand. expanded_count must equal that form's
 * operand_count; inputs/output may overlap and output is unchanged on failure.
 * Unsigned cmp4 immediates additionally accept the upper uint32 notation from
 * SDM3 Table2-18; canonical values remain sign-extended imm8. Decremented
 * unsigned compare aliases reject source zero (Tables2-16/18). The distinct
 * mathematical 2^64 endpoint cannot be represented by this uint64_t API. */
CDISASM_API int CDISASM_CALL cdisasm_ia64_alias_expand_values(uint32_t alias_id, const uint64_t *values, size_t count, uint8_t qp,
                                                           uint64_t *expanded, size_t expanded_count);
/* Check static unit/slot/group/qp requirements only. slot is the logical start
 * (1 for an MLX operation, never its continuation at 2). previous_stop is 0/1
 * and describes the boundary before this bundle, including a stream-start
 * boundary. Does not insert stops or perform dependency analysis. */
CDISASM_API int CDISASM_CALL cdisasm_ia64_check_placement(uint32_t form_id, uint8_t template_value, uint8_t slot,
                                                       uint8_t previous_stop, uint8_t qp);
/* Bits not fixed or represented by operand/qualifying-predicate fields.
 * Exact formatting prints only these retained bits, never raw opcode escapes. */
CDISASM_API uint64_t CDISASM_CALL cdisasm_ia64_form_ignored_mask(const cdisasm_ia64_form *form, unsigned word);
/* Full containing bundle required. Mode0/64 only, no flags, address aligned16.
 * Truncation/bad arguments clear a non-NULL result. Invalid/unsupported bundles
 * retain raw bytes and individual diagnostic records, but return zero.
 * The return value on complete success is16 physical bytes. */
CDISASM_API uint32_t CDISASM_CALL cdisasm_ia64_decode_bundle(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address,
                                                             const cdisasm_decode_flags *flags, cdisasm_ia64_bundle *result);
/* cursor indexes the provided buffer, never a pointer before it. The buffer's
 * base address must be aligned. Advances only on success; overflow is rejected.
 * MLX slot2 returns CONTINUATION; logical instruction starts at slot1. */
CDISASM_API cdisasm_status CDISASM_CALL cdisasm_ia64_decode_slot(cdisasm_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t size, uint64_t address,
                                                                 const cdisasm_decode_flags *flags, cdisasm_ia64_cursor *cursor, cdisasm_ia64_instruction *result);
CDISASM_API uint64_t CDISASM_CALL cdisasm_ia64_field_get(uint64_t word, uint64_t extension, const cdisasm_ia64_form_operand *operand);
/* Checked raw field insertion; leaves both words unchanged on failure. */
CDISASM_API int CDISASM_CALL cdisasm_ia64_field_set(uint64_t *word, uint64_t *extension, const cdisasm_ia64_form_operand *operand, uint64_t raw);
#if USE_DISASM_FORMAT
/* Returns required length excluding NUL; always terminates when capacity>0.
 * Canonical text may omit ignored bits. EXACT adds .enc<ID>.w<HEX>.l<HEX>
 * after the mnemonic: stable form identity and ignored operation/L bits only.
 * Operand fields (including transformed counts) remain ordinary typed text.
 * A future assembler must reject selector/name/operand disagreement and any
 * retained bits outside form_ignored_mask; this is not raw instruction syntax. */
CDISASM_API size_t CDISASM_CALL cdisasm_ia64_format_instruction_ex(const cdisasm_ia64_instruction *instruction, uint32_t flags, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_ia64_format_bundle_ex(const cdisasm_ia64_bundle *bundle, uint32_t flags, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_ia64_format_instruction(const cdisasm_ia64_instruction *instruction, char *text, size_t capacity);
CDISASM_API size_t CDISASM_CALL cdisasm_ia64_format_bundle(const cdisasm_ia64_bundle *bundle, char *text, size_t capacity);
#endif
#ifdef __cplusplus
}
#endif
#endif
