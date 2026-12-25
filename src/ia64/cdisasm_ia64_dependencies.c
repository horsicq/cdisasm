/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Independent implementation of Intel SDM Rev2.3 Vol1 sections3.4,4.3.3 and
 * Vol3 Chapter5, with specification update 248699-014 Chapter5. The generated
 * inventory is complete; this partial evaluator covers the register subset
 * described in the public header. It deliberately reports INCOMPLETE.
 */
#include "cdisasm/cdisasm_ia64.h"
#include <stdlib.h>
#include <string.h>
#include "generated/cdisasm_ia64_dependencies.inc"
#include "cdisasm_ia64_dependency_match.h"

#define DEP_READ 1u
#define DEP_WRITE 2u
#define DEP_AND 1u
#define DEP_OR 2u
#define DEP_CHECKLOAD 4u
#define DEP_UNAT_PART 8u
#define DEP_CFM_ROTATING 16u
#define DEP_CFM_MAY_ROTATE 32u
#define DEP_MAX_ACCESS 160u
/* Serialization bookkeeping: row sides held by one instruction, unserialized
 * (in-flight) writers and serializing operations remembered along the path. */
#define DEP_MAX_SERIAL 96u
#define DEP_MAX_PENDING 256u
#define DEP_SIDE_FIRST 1u
#define DEP_SIDE_SECOND 2u
#define DEP_SERIALIZE_DATA 1u
#define DEP_SERIALIZE_INSTR 2u

typedef struct dep_predicates {
    uint64_t known, value, disjoint[64];
    size_t version[64];
    size_t epoch;
} dep_predicates;

typedef struct dep_guard {
    uint64_t disjoint;
    size_t epoch;
    uint8_t predicate, enabled;
} dep_guard;

typedef struct dep_access {
    dep_guard guard;
    uint32_t resource, index;
    uint8_t mode, flags;
} dep_access;

typedef struct dep_node {
    /* Points at copy: a session outlives the caller's bundle records. */
    const cdisasm_ia64_instruction *instruction;
    cdisasm_ia64_instruction copy;
    const cdisasm_ia64_form *form;
    cdisasm_ia64_dependency_location location;
    dep_access *access;
    /* Sides of DATA/INSTR/resolved-SC rows: resource holds the row number,
     * mode the row side. */
    dep_access *serial;
    dep_guard guard;
    size_t predicate_version[64];
    size_t count, serial_count, group, stop, index_version;
    /* Values, when known, of the index GR and of the base GR of the only
     * memory operand, both as they were before this instruction executed. */
    uint64_t index_value, memory_value;
    uint8_t index_register, index_known, memory_known;
    uint8_t serializer, serial_first, serial_instr;
    uint8_t branch_reader, call, loop, counted, ret, alloc, move_br, unpredicatable, taken_only;
} dep_node;

/* Possibly executed serializers in path order: [0] srlz.d, [1] srlz.i/rfi. */
typedef struct dep_events {
    size_t *list[2];
    size_t count[2];
} dep_events;

static int dep_name(const char *name, const char *prefix)
{
    size_t n = strlen(prefix);
    return !strncmp(name, prefix, n) && (!name[n] || name[n] == '.');
}

static int dep_has(const char *name, const char *part)
{
    const char *p = strstr(name, part);
    size_t n = strlen(part);
    return p && (!p[n] || p[n] == '.');
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_resource_count(void)
{
    return IA64_DEPENDENCY_RESOURCE_COUNT;
}

const char *CDISASM_CALL cdisasm_ia64_dependency_resource_name(uint32_t resource_id)
{
    if (!resource_id || resource_id > IA64_DEPENDENCY_RESOURCE_COUNT) return NULL;
    return ia64_dependency_resources[resource_id - 1].name;
}

static uint32_t dep_pr(unsigned p)
{
    return p == 63 ? IA64_DEP_RESOURCE_PR63 : p >= 16 ? IA64_DEP_RESOURCE_PR_ROTATING : IA64_DEP_RESOURCE_PR_STATIC;
}

static int dep_is_pr(uint32_t resource)
{
    return resource == IA64_DEP_RESOURCE_PR_STATIC || resource == IA64_DEP_RESOURCE_PR_ROTATING || resource == IA64_DEP_RESOURCE_PR63;
}

static dep_guard dep_condition(const dep_predicates *predicates, unsigned p)
{
    dep_guard guard;
    uint64_t bit = UINT64_C(1) << p;
    guard.predicate = (uint8_t)p;
    guard.enabled = !(predicates->known & bit) ? CDISASM_IA64_EFFECT_UNKNOWN :
                    (predicates->value & bit) ? CDISASM_IA64_EFFECT_TRUE : CDISASM_IA64_EFFECT_FALSE;
    guard.disjoint = predicates->disjoint[p];
    guard.epoch = predicates->epoch;
    return guard;
}

static dep_guard dep_always(void)
{
    dep_guard guard = {0, 0, 0, CDISASM_IA64_EFFECT_TRUE};
    return guard;
}

static void dep_add(dep_access *access, size_t *count, unsigned resource, uint32_t index,
                    unsigned mode, unsigned flags, dep_guard guard)
{
    size_t n;
    if (!resource || guard.enabled == CDISASM_IA64_EFFECT_FALSE) return;
    /* A repeated operand still represents one access, hence one diagnostic. */
    for (n = 0; n < *count; ++n)
        if (access[n].resource == resource && access[n].index == index && access[n].mode == mode &&
            access[n].flags == flags && access[n].guard.predicate == guard.predicate &&
            access[n].guard.enabled == guard.enabled && access[n].guard.epoch == guard.epoch) return;
    /* The largest represented operation is a masked PR-file transfer (64
     * entries plus GR/CFM). UNAT transfers use one whole-resource entry. */
    if (*count >= DEP_MAX_ACCESS) return;
    access[*count].resource = resource;
    access[*count].index = index;
    access[*count].mode = (uint8_t)mode;
    access[*count].flags = (uint8_t)flags;
    access[*count].guard = guard;
    ++*count;
}

static unsigned dep_pr_style(const char *name, unsigned operand)
{
    /* SDM3 p3:374: mixed completers classify each target independently. */
    if (dep_has(name, ".or.andcm")) return operand ? DEP_AND : DEP_OR;
    if (dep_has(name, ".and.orcm")) return operand ? DEP_OR : DEP_AND;
    if (dep_has(name, ".and") || dep_has(name, ".andcm")) return DEP_AND;
    if (dep_has(name, ".or") || dep_has(name, ".orcm")) return DEP_OR;
    return 0;
}

/* A short br.cond/br.call/br.ret is taken exactly when its qualifying
 * predicate is one (SDM3 br pp3:22-26), and PR0 always reads as one (SDM1
 * section3.1.4 p1:26). With qp zero it transfers on every execution, so its
 * instruction group always ends there (SDM1 section3.4 p1:40). br.ia is
 * taken unconditionally and has no qualifying predicate (SDM3 br p3:21). */
static int dep_always_taken(const cdisasm_ia64_instruction *ins, const cdisasm_ia64_form *form)
{
    if (dep_name(form->name, "br.ia")) return 1;
    return form->predicated && !ins->qp &&
           (dep_name(form->name, "br.cond") || dep_name(form->name, "br.call") || dep_name(form->name, "br.ret"));
}

static void dep_classify(dep_node *node)
{
    const char *name = node->form->name;
    /* An encoded qp field is not semantic predication. The explicit class
     * (Table5-5 p3:395 / SDM-U p286) controls section5.3.1 p3:374, including
     * alloc and br.ia. Static operand legality is a separate analysis. */
    node->unpredicatable = (uint8_t)(ia64_dep_class_applies(ia64_dep_class_id("unpredicatable-instructions"),
        node->instruction, node->form) == IA64_DEP_MATCH_YES);
    node->call = (uint8_t)(dep_name(name, "br.call") || dep_name(name, "brl.call"));
    node->ret = (uint8_t)dep_name(name, "br.ret");
    node->loop = (uint8_t)(dep_name(name, "br.ctop") || dep_name(name, "br.cexit") ||
                           dep_name(name, "br.wtop") || dep_name(name, "br.wexit"));
    node->counted = (uint8_t)(dep_name(name, "br.cloop") || dep_name(name, "br.ctop") || dep_name(name, "br.cexit"));
    /* A short br.cond/br.call/br.ret is taken exactly when its qualifying
     * predicate is one (SDM3 br pp3:22-26), and a taken short branch ends its
     * instruction group (SDM1 section3.4 p1:40). Every qualifier-conditional
     * resource write of such a branch (section5.3.1 p3:374) therefore occurs
     * only on executions whose group ends at the branch. brl is excluded: it
     * is not a group boundary without its stop. Loop branches write LC/EC/
     * CFM/PR63 on fall-through as well and are excluded. */
    node->taken_only = (uint8_t)(node->form->predicated && node->instruction->qp &&
        (dep_name(name, "br.cond") || dep_name(name, "br.call") || dep_name(name, "br.ret")));
    node->alloc = (uint8_t)dep_name(name, "alloc");
    node->move_br = (uint8_t)!strcmp(node->form->format, "I21");
    /* This is the manual's pr-readers-br class, not simply all B-unit opcodes.
     * brp/ctop/cexit/cloop/br.ia do not read qp. nop.b/hint.b/break.b do. */
    node->branch_reader = (uint8_t)(node->call || node->ret || dep_name(name, "br.cond") ||
        dep_name(name, "brl.cond") || dep_name(name, "br.wtop") || dep_name(name, "br.wexit") ||
        dep_name(name, "nop.b") || dep_name(name, "hint.b") || dep_name(name, "break.b"));
}

/* AR, CR and PSR resources use compiled Table5-2/5-3 row sides, with
 * separately cited effective-class refinements. SDM3 pp3:375-387 and SDM-U
 * pp266-279. This evaluator admits only group-boundary semantics;
 * data/instruction/implementation-specific serialization must not be treated
 * as satisfied by a stop. In particular a CR transfer's RAW serialization is
 * not reduced to its independently listed WAW group-break requirement. */
static int dep_is_ar(uint32_t resource)
{
    return resource >= IA64_DEP_RESOURCE_AR_BSP && resource <= IA64_DEP_RESOURCE_AR_IGNORED;
}

static int dep_index_register(const cdisasm_ia64_instruction *ins, uint32_t resource)
{
    unsigned j, kind = ia64_dependency_indirect_selectors[resource].kind;
    if (!kind) return -1;
    for (j = 0; j < ins->operand_count; ++j)
        if (ins->operand[j].kind == kind) return (int)ins->operand[j].value;
    return -1;
}

static int dep_is_table_resource(uint32_t resource)
{
    return dep_is_ar(resource) || ia64_dependency_indirect_selectors[resource].kind ||
           (resource >= IA64_DEP_RESOURCE_DTC && resource <= IA64_DEP_RESOURCE_DTR) ||
           (resource >= IA64_DEP_RESOURCE_ITC && resource <= IA64_DEP_RESOURCE_ITR) ||
           resource == IA64_DEP_RESOURCE_INSERVICE || resource == IA64_DEP_RESOURCE_DAHR || resource == IA64_DEP_RESOURCE_RSE ||
           (resource >= IA64_DEP_RESOURCE_CR_CMCV && resource <= IA64_DEP_RESOURCE_CR_RESERVED) ||
           (resource >= IA64_DEP_RESOURCE_PSR_AC && resource <= IA64_DEP_RESOURCE_PSR_VM);
}

typedef struct dep_table_rule_context {
    uint32_t resource, index;
    unsigned mode;
    /* Serialization rows additionally use Rules4 and17. */
    int serial;
    /* Known dynamic value of the instruction's index GR, if any. */
    int selected_known;
    uint64_t selected;
} dep_table_rule_context;

static int dep_rse_component(const cdisasm_ia64_instruction *ins, const cdisasm_ia64_form *form,
                             uint32_t component, unsigned mode)
{
    size_t i;
    if (component >= IA64_DEPENDENCY_RSE_COMPONENT_COUNT) return IA64_DEP_MATCH_PENDING;
    for (i = 0; i < IA64_DEPENDENCY_RSE_MEMBERSHIP_COUNT; ++i) {
        const ia64_dependency_rse_membership *member = &ia64_dependency_rse_memberships[i];
        uint32_t mask = mode == DEP_READ ? member->reads : member->writes;
        if ((mask & (UINT32_C(1) << component)) &&
            ia64_dep_expression_applies(member->expression, ins, form) == IA64_DEP_MATCH_YES) {
            /* alloc reaches its mandatory RSE stores only when the frame
             * grows (rse_new_frame, SDM3 Table3-1 p3:287). An encoded size
             * i+l+o of zero cannot grow, which is visible in the instruction
             * itself (section5.1 p3:371). */
            if (dep_name(form->name, "alloc") && ins->operand_count >= 5 &&
                !(ins->operand[2].value + ins->operand[3].value + ins->operand[4].value)) continue;
            return IA64_DEP_MATCH_YES;
        }
    }
    /* A missing positive membership is unresolved, not proof of disjointness.
     * The public report remains INCOMPLETE for every analyzed instruction. */
    return IA64_DEP_MATCH_PENDING;
}

static int dep_table_rule(uint32_t rules, const cdisasm_ia64_instruction *ins,
                       const cdisasm_ia64_form *form, void *user)
{
    const dep_table_rule_context *context = (const dep_table_rule_context *)user;
    unsigned i;
    uint32_t supported = UINT32_C(1) | (UINT32_C(1) << 2) | (UINT32_C(1) << 5) | (UINT32_C(1) << 6) | (UINT32_C(1) << 7) |
                         (UINT32_C(1) << 8) | (UINT32_C(1) << 9) | (UINT32_C(1) << 10) | (UINT32_C(1) << 13);
    /* Rule4 (PKR readers at another index) and Rule17 (TPR before an
     * interrupt-enabling PSR write) occur only in serialization rows; the
     * pairwise index identity and enable uncertainty are resolved by
     * dep_serial_compare. SDM3 p3:388; SDM-U pp279-280. */
    if (context->serial) supported |= (UINT32_C(1) << 3) | (UINT32_C(1) << 16);
    if (rules & ~supported) return IA64_DEP_MATCH_PENDING;
    if (rules & (UINT32_C(1) << 3)) {
        if (context->resource != IA64_DEP_RESOURCE_PKR) return IA64_DEP_MATCH_PENDING;
        if (dep_index_register(ins, context->resource) < 0) return IA64_DEP_MATCH_NO;
    }
    if (rules & (UINT32_C(1) << 16)) {
        /* SDM2 section5.8.3.3 pp2:123-124: only setting PSR.i, PSR.pp or
         * PSR.up depends on an earlier TPR write. ssm selects them with its
         * immediate; mov psr.l has a dynamic source. */
        uint64_t enable = ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_I] |
                          ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_PP] |
                          ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_UP];
        if (context->resource != IA64_DEP_RESOURCE_CR_TPR) return IA64_DEP_MATCH_PENDING;
        if (dep_name(form->name, "ssm") && !(ins->operand[0].value & enable)) return IA64_DEP_MATCH_NO;
    }
    /* Rule14 requires the same individual hidden RSE component on both sides.
     * SDM3 p3:388 / SDM-U p280. Generated, cited memberships are a positive
     * subset; generic rse-reader/writer membership alone never proves overlap. */
    if (rules & (UINT32_C(1) << 13)) {
        if (context->resource != IA64_DEP_RESOURCE_RSE) return IA64_DEP_MATCH_PENDING;
        if (dep_rse_component(ins, form, context->index, context->mode) != IA64_DEP_MATCH_YES)
            return IA64_DEP_MATCH_PENDING;
    }
    /* Rules apply only along the matching expression path (section5.3.5).
     * Rule1 selects an actual explicit register, never a containing file. */
    if (rules & UINT32_C(1)) {
        unsigned kind = context->resource == IA64_DEP_RESOURCE_DAHR ? ia64_dependency_dahr.direct_kind :
                        context->resource == IA64_DEP_RESOURCE_AR_K ||
                        context->resource == IA64_DEP_RESOURCE_AR_IGNORED ? CDISASM_IA64_OP_AR :
                        context->resource == IA64_DEP_RESOURCE_CR_IIB ||
                        context->resource == IA64_DEP_RESOURCE_CR_LRR ||
                        /* Only the DATA row IVR-read -> IRR-read carries Rule1 for IRR. */
                        (context->serial && context->resource == IA64_DEP_RESOURCE_CR_IRR) ? CDISASM_IA64_OP_CR : 0;
        int found = 0;
        if (!kind) return IA64_DEP_MATCH_PENDING;
        for (i = 0; i < ins->operand_count; ++i)
            if (ins->operand[i].kind == kind && ins->operand[i].value == context->index &&
                (i < form->destinations ? DEP_WRITE : DEP_READ) == context->mode) found = 1;
        /* DAHR RAW Rule1 applies to the actual selected source. M50 has an
         * immediate target; M43 selects GR[r3]{7:0}, not the encoded GR name
         * (SDM-U pp145,163-164,269,279). r0 proves index0. An unknown source
         * may select each enumerated resource; confidence is refined below. */
        if (context->resource == IA64_DEP_RESOURCE_DAHR && context->mode == DEP_READ)
            for (i = 0; i < ins->operand_count; ++i)
                if (ins->operand[i].kind == ia64_dependency_dahr.indirect_kind) {
                    /* A known index value selects exactly one register, or
                     * none of the enumerated ones. */
                    if (!ins->operand[i].value) found |= context->index == 0;
                    else if (context->selected_known)
                        found |= context->index == ((context->selected >> ia64_dependency_dahr.bit) &
                                                    ((UINT64_C(1) << ia64_dependency_dahr.width) - 1u));
                    else found = 1;
                }
        if (!found) return IA64_DEP_MATCH_NO;
    }
    /* Rules3/6 select a dynamic register instance. The row-side program
     * establishes the access; pairwise identity below proves equality when
     * possible and otherwise reports possible overlap. A GR number is not
     * the selected resource number (SDM3 p3:388; SDM-U pp279-280). */
    if (rules & ((UINT32_C(1) << 2) | (UINT32_C(1) << 5))) {
        const ia64_dependency_indirect_selector *selector = &ia64_dependency_indirect_selectors[context->resource];
        uint32_t index_rule = rules & ((UINT32_C(1) << 2) | (UINT32_C(1) << 5));
        if (!selector->rule || index_rule != (UINT32_C(1) << (selector->rule - 1u)))
            return IA64_DEP_MATCH_PENDING;
        /* The PMC# special-case row names a PMD reader (Table5-2 p3:379). */
        if (dep_index_register(ins, context->resource) < 0 &&
            !(context->serial && context->resource == IA64_DEP_RESOURCE_PMC && context->mode == DEP_READ &&
              dep_index_register(ins, IA64_DEP_RESOURCE_PMD) >= 0)) return IA64_DEP_MATCH_NO;
    }
    /* Rule7 uses the immediate mask, not the dynamic GR value of mov psr.
     * PSR field positions are generated from SDM2 Table3-2 pp2:24-28. */
    if (rules & (UINT32_C(1) << 6)) {
        uint64_t mask = ia64_dependency_psr_masks[context->resource];
        int found = 0;
        if (!mask) return IA64_DEP_MATCH_PENDING;
        for (i = 0; i < ins->operand_count; ++i)
            if (ins->operand[i].kind == CDISASM_IA64_OP_IMMEDIATE && (ins->operand[i].value & mask)) found = 1;
        if (!found) return IA64_DEP_MATCH_NO;
    }
    /* Rules8/9 distinguish the low writable FP bank from the rotating high
     * bank. Rule8 includes sources and targets; Rule9 includes targets only.
     * FR0/FR1 never select either bit (SDM3 p3:388 / SDM-U p280). */
    if (rules & ((UINT32_C(1) << 7) | (UINT32_C(1) << 8))) {
        unsigned begin, end, limit;
        int found = 0;
        if (rules & (UINT32_C(1) << 7)) {
            if (context->resource != IA64_DEP_RESOURCE_PSR_DFL && context->resource != IA64_DEP_RESOURCE_PSR_DFH)
                return IA64_DEP_MATCH_PENDING;
            limit = ins->operand_count;
        } else {
            if (context->resource != IA64_DEP_RESOURCE_PSR_MFL && context->resource != IA64_DEP_RESOURCE_PSR_MFH)
                return IA64_DEP_MATCH_PENDING;
            limit = form->destinations;
        }
        begin = context->resource == IA64_DEP_RESOURCE_PSR_DFL || context->resource == IA64_DEP_RESOURCE_PSR_MFL ? 2u : 32u;
        end = begin == 2 ? 31u : 127u;
        for (i = 0; i < limit; ++i)
            if (ins->operand[i].kind == CDISASM_IA64_OP_FR && ins->operand[i].value >= begin &&
                ins->operand[i].value <= end) found = 1;
        if (!found) return IA64_DEP_MATCH_NO;
    }
    /* Rule11 inherited through fr-readers applies to .unc compares. Their
     * PR destinations are unconditional, but PSR.dfl/dfh are source resources
     * and retain the normal qualifying-predicate guard (SDM3 p3:388). */
    if ((rules & (UINT32_C(1) << 10)) &&
        (context->mode != DEP_READ || (context->resource != IA64_DEP_RESOURCE_PSR_DFL &&
                                      context->resource != IA64_DEP_RESOURCE_PSR_DFH)))
        return IA64_DEP_MATCH_PENDING;
    /* Rule10 includes encoded GR operands used as addresses and indices. */
    if (rules & (UINT32_C(1) << 9)) {
        int found = 0;
        if (context->resource != IA64_DEP_RESOURCE_PSR_BN) return IA64_DEP_MATCH_PENDING;
        for (i = 0; i < ins->operand_count; ++i) {
            unsigned kind = ins->operand[i].kind;
            if ((kind == CDISASM_IA64_OP_GR || kind == CDISASM_IA64_OP_MEMORY ||
                 (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT)) &&
                ins->operand[i].value >= 16 && ins->operand[i].value <= 31) found = 1;
        }
        if (!found) return IA64_DEP_MATCH_NO;
    }
    return IA64_DEP_MATCH_YES;
}

static int dep_table_expression(uint32_t expression, const dep_node *node,
                             uint32_t resource, uint32_t index, unsigned mode)
{
    dep_table_rule_context context = {resource, index, mode, 0, node->index_known, node->index_value};
    /* Section5.3.1 p3:374 / SDM-U p266: rum/sum read PSR.sp only
     * when their encoded user mask selects PSR.up (bit2). */
    if (resource == IA64_DEP_RESOURCE_PSR_SP && mode == DEP_READ &&
        (dep_name(node->form->name, "rum") || dep_name(node->form->name, "sum")) &&
        !(node->instruction->operand[0].value & ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_UP]))
        return 0;
    return ia64_dep_expression_evaluate(expression, node->instruction, node->form,
                                        dep_table_rule, &context) == IA64_DEP_MATCH_YES;
}

static void dep_table_accesses(const dep_node *node, dep_access *access, size_t *count, dep_guard guard)
{
    size_t i;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        uint32_t n, instances = row->resource == IA64_DEP_RESOURCE_RSE ? IA64_DEPENDENCY_RSE_COMPONENT_COUNT :
                                row->resource == IA64_DEP_RESOURCE_DAHR ? ia64_dependency_dahr.count :
                                row->resource == IA64_DEP_RESOURCE_AR_K ? 8u :
                                row->resource == IA64_DEP_RESOURCE_AR_IGNORED ? 32u :
                                row->resource == IA64_DEP_RESOURCE_CR_IIB || row->resource == IA64_DEP_RESOURCE_CR_LRR ? 2u :
                                row->resource == IA64_DEP_RESOURCE_CR_IRR ? 4u : 1u;
        unsigned second_mode = row->kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE;
        unsigned flags = row->resource == IA64_DEP_RESOURCE_AR_UNAT &&
                         (dep_name(node->form->name, "st8.spill") || dep_name(node->form->name, "ld8.fill")) ? DEP_UNAT_PART : 0;
        dep_guard condition = guard;
        if (!dep_is_table_resource(row->resource) || row->semantics > CDISASM_IA64_DEP_IMPLIED_F) continue;
        /* Section5.3.1 p3:374: modulo branches access EC even when qp is
         * false; counted branches always access LC. Other AR accesses,
         * including FPSR effects of .unc compares, remain predicated. */
        if ((row->resource == IA64_DEP_RESOURCE_AR_EC && node->loop) ||
            (row->resource == IA64_DEP_RESOURCE_AR_LC && node->counted)) condition = dep_always();
        for (n = 0; n < instances; ++n) {
            uint32_t index = row->resource == IA64_DEP_RESOURCE_RSE || row->resource == IA64_DEP_RESOURCE_DAHR ? n :
                             row->resource == IA64_DEP_RESOURCE_AR_K ? n :
                             row->resource == IA64_DEP_RESOURCE_AR_IGNORED ? n < 16 ? n + 48 : n + 96 :
                             row->resource == IA64_DEP_RESOURCE_AR_UNAT ? UINT32_MAX :
                             row->resource == IA64_DEP_RESOURCE_CR_IIB ? n + 26u :
                             row->resource == IA64_DEP_RESOURCE_CR_IRR ? n + 68u :
                             row->resource == IA64_DEP_RESOURCE_CR_LRR ? n + 80u :
                             ia64_dependency_indirect_selectors[row->resource].kind ? UINT32_MAX : 0;
            if (dep_table_expression(row->first_expression, node, row->resource, index, DEP_WRITE))
                dep_add(access, count, row->resource, index, DEP_WRITE, flags, condition);
            if (dep_table_expression(row->second_expression, node, row->resource, index, second_mode))
                dep_add(access, count, row->resource, index, second_mode, flags, condition);
        }
    }
}

static unsigned dep_table_semantics(const dep_node *first, const dep_node *second,
                                  uint32_t resource, uint32_t index, unsigned kind)
{
    size_t i;
    unsigned semantics = CDISASM_IA64_DEP_NONE;
    unsigned second_mode = kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        if (row->resource != resource || row->kind != kind || row->semantics > CDISASM_IA64_DEP_IMPLIED_F) continue;
        /* Split WAW subcolumns denote unordered pairs (section5.3.3 p3:383).
         * This preserves PFS call/move and FPSR accumulation exceptions. */
        if ((dep_table_expression(row->first_expression, first, resource, index, DEP_WRITE) &&
             dep_table_expression(row->second_expression, second, resource, index, second_mode)) ||
            (kind == CDISASM_IA64_DEP_WAW &&
             dep_table_expression(row->second_expression, first, resource, index, DEP_WRITE) &&
             dep_table_expression(row->first_expression, second, resource, index, DEP_WRITE))) {
            if (row->semantics > semantics) semantics = row->semantics;
        }
    }
    return semantics;
}

/* CFM keeps Rule2 local to the modulo-branch reader subrow. In particular,
 * mov-to/from-PR use only qp for this rule, even when their GR operand is
 * stacked. Rule11 effects are represented by separate captured guards below.
 * SDM3 Tables5-2/5-3 pp3:376,384; Rules2/11 p3:388; SDM-U pp268,276,279-280. */
static int dep_cfm_rule(uint32_t rules, const cdisasm_ia64_instruction *ins,
                        const cdisasm_ia64_form *form, void *user)
{
    const unsigned *flags = (const unsigned *)user;
    (void)ins;
    (void)form;
    if (rules & ~((UINT32_C(1) << 1) | (UINT32_C(1) << 10))) return IA64_DEP_MATCH_PENDING;
    if ((rules & (UINT32_C(1) << 1)) && !(*flags & (DEP_CFM_ROTATING | DEP_CFM_MAY_ROTATE)))
        return IA64_DEP_MATCH_NO;
    return IA64_DEP_MATCH_YES;
}

static int dep_cfm_expression(uint32_t expression, const dep_node *node, unsigned flags)
{
    return ia64_dep_expression_evaluate(expression, node->instruction, node->form,
                                        dep_cfm_rule, &flags) == IA64_DEP_MATCH_YES;
}

static void dep_cfm_accesses(const dep_node *node, dep_access *access, size_t *count,
                             dep_guard guard, unsigned flags)
{
    size_t i;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        if (row->resource != IA64_DEP_RESOURCE_CFM || !row->semantics ||
            row->semantics > CDISASM_IA64_DEP_IMPLIED_F) continue;
        if (dep_cfm_expression(row->first_expression, node, flags))
            dep_add(access, count, row->resource, 0, DEP_WRITE, 0, guard);
        if (dep_cfm_expression(row->second_expression, node, flags))
            dep_add(access, count, row->resource, 0,
                    row->kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE, flags, guard);
    }
}

static unsigned dep_cfm_semantics(const dep_node *first, const dep_access *a,
                                  const dep_node *second, const dep_access *b,
                                  unsigned kind, int *uncertain)
{
    size_t i;
    unsigned semantics = CDISASM_IA64_DEP_NONE;
    int definite = 0;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        if (row->resource != IA64_DEP_RESOURCE_CFM || row->kind != kind || !row->semantics) continue;
        if (!dep_cfm_expression(row->first_expression, first, a->flags) ||
            !dep_cfm_expression(row->second_expression, second, b->flags)) continue;
        semantics = row->semantics;
        /* Re-evaluate without MAY_ROTATE: another matching subrow (for
         * alloc/call/etc.) can prove the dependency without knowing GR sor. */
        if (dep_cfm_expression(row->second_expression, second, b->flags & ~DEP_CFM_MAY_ROTATE)) definite = 1;
    }
    if (semantics && !definite) *uncertain = 1;
    return semantics;
}

/* rotating_end is the first GR number above the rotating region when CFM.sor
 * is known on this path, else zero. */
static size_t dep_accesses(dep_node *node, const dep_predicates *entry, const dep_predicates *pending,
                           unsigned rotating_end, dep_access *access)
{
    const cdisasm_ia64_instruction *ins = node->instruction;
    const cdisasm_ia64_form *form = node->form;
    const char *name = form->name;
    dep_guard guard = dep_condition(node->branch_reader ? pending : entry, form->predicated && !node->unpredicatable ? ins->qp : 0);
    dep_guard always = dep_always();
    size_t count = 0;
    unsigned j, rotating = 0, may_rotate = 0, unconditional_rotation = 0, unconditional_pr = 0;
    int pr_transfer = 0;
    int from_pr = !strcmp(form->format, "I25") && form->operand_count == 2 && form->operand[1].kind == CDISASM_IA64_OP_PR_FILE;
    int unc = dep_has(name, ".unc") || dep_name(name, "frcpa") || dep_name(name, "frsqrta") ||
              dep_name(name, "fprcpa") || dep_name(name, "fprsqrta");
    int checkload = !strncmp(name, "ld", 2) && (dep_has(name, ".c.clr") || dep_has(name, ".c.nc"));
    /* These register names select an ALAT entry; they do not read register
     * payloads (Table5-5 gr/fr-readers pp3:389-390). CFM still maps the name. */
    int alat_selector = dep_name(name, "chk.a") || dep_name(name, "invala.e");
    /* The dependency class includes FP-pair M12 as well as M2/M3/M7/M8.
     * Its base write is not a loaded result, even for check loads (SDM3
     * Table5-5 p3:390, ldfp p3:161 and Rule13 p3:388). Encoder legality
     * flags alone do not describe every postincrement resource effect. */
    int load_postinc = ia64_dep_class_applies(ia64_dep_class_id("ld-all-postinc"), ins, form) == IA64_DEP_MATCH_YES;
    uint32_t rules = cdisasm_ia64_form_operand_rules(form->id);
    dep_classify(node);
    if (form->predicated && !node->unpredicatable && ins->qp) {
        dep_add(access, &count, dep_pr(ins->qp), ins->qp, DEP_READ, 0, from_pr ? always : guard);
        if (ins->qp >= 16) rotating = 1;
    }
    for (j = 0; j < ins->operand_count; ++j) {
        unsigned kind = ins->operand[j].kind, value = (unsigned)ins->operand[j].value;
        unsigned mode = j < form->destinations ? DEP_WRITE : DEP_READ;
        switch (kind) {
        case CDISASM_IA64_OP_GR:
            if (value && !alat_selector) dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, mode,
                               checkload && mode == DEP_WRITE ? DEP_CHECKLOAD : 0, guard);
            if (value >= 32) { if (!rotating_end) may_rotate = 1; else if (value < rotating_end) rotating = 1; }
            break;
        case CDISASM_IA64_OP_FR:
            if (value >= 2 && !alat_selector) dep_add(access, &count, IA64_DEP_RESOURCE_FR, value, mode,
                                    checkload && mode == DEP_WRITE ? DEP_CHECKLOAD : 0, guard);
            if (value >= 32) rotating = 1;
            break;
        case CDISASM_IA64_OP_PR:
            if (value) dep_add(access, &count, dep_pr(value), value, mode,
                               mode == DEP_WRITE ? dep_pr_style(name, j) : 0,
                               mode == DEP_WRITE && unc ? always : guard);
            if (mode == DEP_WRITE && unc && value) {
                unconditional_pr = 1;
                if (value >= 16) unconditional_rotation = 1;
            } else if (value >= 16) rotating = 1;
            break;
        case CDISASM_IA64_OP_BR:
            dep_add(access, &count, IA64_DEP_RESOURCE_BR, value, mode, 0, guard);
            break;
        case CDISASM_IA64_OP_MEMORY:
            if (value) {
                dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, DEP_READ, 0, guard);
                if (load_postinc || (rules & (CDISASM_IA64_OPERANDS_LOAD_UPDATE | CDISASM_IA64_OPERANDS_BASE_UPDATE)))
                    dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, DEP_WRITE, 0, guard);
            }
            if (value >= 32) { if (!rotating_end) may_rotate = 1; else if (value < rotating_end) rotating = 1; }
            break;
        case CDISASM_IA64_OP_PR_FILE:
        case CDISASM_IA64_OP_PR_ROT: {
            unsigned p;
            uint64_t mask = UINT64_MAX;
            pr_transfer = 1;
            if (mode == DEP_WRITE && kind == CDISASM_IA64_OP_PR_FILE) mask = ins->operand[2].value;
            if (kind == CDISASM_IA64_OP_PR_ROT) mask = UINT64_MAX << 16;
            for (p = 1; p < 64; ++p)
                if (mask & (UINT64_C(1) << p)) dep_add(access, &count, dep_pr(p), p, mode, 0, guard);
            break;
        }
        case CDISASM_IA64_OP_AR:
            /* Explicit and implicit AR accesses share the compiled table path. */
            break;
        default:
            /* Indirect-system-register operands still read their GR index.
             * Group requirements use compiled resource rows below. */
            if (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT && value) {
                dep_add(access, &count, IA64_DEP_RESOURCE_GR, value, DEP_READ, 0, guard);
                if (value >= 32) { if (!rotating_end) may_rotate = 1; else if (value < rotating_end) rotating = 1; }
            }
            break;
        }
    }
    dep_table_accesses(node, access, &count, guard);
    if (node->loop) dep_add(access, &count, IA64_DEP_RESOURCE_PR63, 63, DEP_WRITE, 0, always);
    /* Rule2 excludes the GR and whole-PR-file operands of PR transfers.
     * A false .unc qualifier suppresses rotating source reads but still
     * writes its destination predicates; do not merge their guards. */
    if (pr_transfer) {
        rotating = ins->qp >= 16;
        may_rotate = 0;
    }
    dep_cfm_accesses(node, access, &count, node->loop ? always : guard,
                     rotating ? DEP_CFM_ROTATING : may_rotate ? DEP_CFM_MAY_ROTATE : 0);
    if (unconditional_pr || (from_pr && ins->qp >= 16))
        dep_cfm_accesses(node, access, &count, always,
                         unconditional_rotation || (from_pr && ins->qp >= 16) ? DEP_CFM_ROTATING : 0);
    return count;
}

static void dep_forget(dep_predicates *predicates, unsigned p)
{
    unsigned q;
    uint64_t bit = UINT64_C(1) << p;
    predicates->known &= ~bit;
    predicates->value &= ~bit;
    predicates->disjoint[p] = 0;
    for (q = 0; q < 64; ++q) predicates->disjoint[q] &= ~bit;
}

static void dep_predicate_effect(const dep_node *node, const dep_predicates *entry,
                                 dep_predicates *pending, uint64_t contaminated)
{
    size_t n;
    const cdisasm_ia64_instruction *ins = node->instruction;
    const cdisasm_ia64_form *form = node->form;
    int changed = 0;
    dep_guard guard = dep_condition(node->branch_reader ? pending : entry, form->predicated && !node->unpredicatable ? ins->qp : 0);
    int unc = dep_has(form->name, ".unc");
    for (n = 0; n < node->count; ++n) {
        const dep_access *a = &node->access[n];
        if (a->mode == DEP_WRITE && dep_is_pr(a->resource)) {
            dep_forget(pending, a->index);
            changed = 1;
        }
    }
    if (!changed) return;
    ++pending->epoch;
    for (n = 0; n < node->count; ++n)
        if (node->access[n].mode == DEP_WRITE && dep_is_pr(node->access[n].resource))
            pending->version[node->access[n].index] = pending->epoch;
    if (!strcmp(form->format, "I24") && guard.enabled == CDISASM_IA64_EFFECT_TRUE) {
        uint64_t mask = (UINT64_MAX << 16) & ~contaminated;
        pending->known |= mask;
        pending->value = (pending->value & ~mask) | (ins->operand[1].value & mask);
    }
    /* Ordinary and .unc compare pairs are disjoint after execution, unlike
     * AND/OR parallel compares. A false normal compare preserves old PRs. */
    if (form->destinations >= 2 && ins->operand[0].kind == CDISASM_IA64_OP_PR &&
        ins->operand[1].kind == CDISASM_IA64_OP_PR && !dep_pr_style(form->name, 0) &&
        (unc || guard.enabled == CDISASM_IA64_EFFECT_TRUE)) {
        unsigned p = (unsigned)ins->operand[0].value, q = (unsigned)ins->operand[1].value;
        uint64_t bits = (UINT64_C(1) << p) | (UINT64_C(1) << q);
        if (p && q && !(bits & contaminated)) {
            pending->disjoint[p] |= UINT64_C(1) << q;
            pending->disjoint[q] |= UINT64_C(1) << p;
            if (unc && guard.enabled == CDISASM_IA64_EFFECT_FALSE) {
                pending->known |= bits;
                pending->value &= ~bits;
            }
        }
    }
}

/* The register instance an indirect access selects, when it is known: r0
 * always selects zero; otherwise the known value of the index GR, in the bits
 * the selector names (Rule3 bits7:0, Rule6 bits63:61; SDM3 p3:388). */
static int dep_selected(const dep_node *node, uint32_t resource, uint64_t *selected)
{
    const ia64_dependency_indirect_selector *selector = &ia64_dependency_indirect_selectors[resource];
    int index = dep_index_register(node->instruction, resource);
    if (index < 0) return 0;
    if (!index) { *selected = 0; return 1; }
    if (!node->index_known) return 0;
    *selected = (node->index_value >> selector->bit) & ((UINT64_C(1) << selector->width) - 1u);
    return 1;
}

/* st8.spill and ld8.fill access the UNAT bit numbered by bits8:3 of the
 * memory address (SDM3 section5.3.1 p3:374). */
static int dep_unat_bit(const dep_node *node, const dep_access *access, uint32_t *bit)
{
    if (!(access->flags & DEP_UNAT_PART) || !node->memory_known) return 0;
    *bit = (uint32_t)((node->memory_value >> 3) & 63u);
    return 1;
}

static unsigned dep_semantics(const dep_node *first, const dep_access *a, const dep_node *second,
                               const dep_access *b, unsigned kind, int *uncertain)
{
    uint32_t r = a->resource;
    if (kind == CDISASM_IA64_DEP_WAR)
        return r == IA64_DEP_RESOURCE_PR63 && first->branch_reader && second->loop ? CDISASM_IA64_DEP_STOP : 0;
    if (first->group != second->group) return 0;
    /* A later member of the same group executes only when this conditional
     * short branch falls through, that is, when its qualifying predicate was
     * zero and none of its predicated writes happened. This holds on every
     * path, whether or not the caller supplied the branch outcome. */
    if (first->taken_only && a->mode == DEP_WRITE && a->guard.predicate == first->instruction->qp) return 0;
    if (r == IA64_DEP_RESOURCE_CFM) return dep_cfm_semantics(first, a, second, b, kind, uncertain);
    if (dep_is_table_resource(r)) {
        /* Section5.3.1 p3:374 identifies UNAT bits through address[8:3].
         * Without runtime address values, two partial accesses may name
         * different bits; a whole-register transfer necessarily overlaps. */
        if (r == IA64_DEP_RESOURCE_AR_UNAT && (a->flags & DEP_UNAT_PART) && (b->flags & DEP_UNAT_PART)) {
            uint32_t x, y;
            if (dep_unat_bit(first, a, &x) && dep_unat_bit(second, b, &y)) {
                if (x != y) return 0;
            } else *uncertain = 1;
        }
        /* DAHR's % entries are independent (SDM-U p265). RAW uses Rule1
         * and its indirect M43 source may select any one of them. WAW row268
         * p277 deliberately lacks Rule1: even differing direct M50 targets
         * have a definite dependency on every listed instance. */
        if (r == IA64_DEP_RESOURCE_DAHR && kind == CDISASM_IA64_DEP_RAW) {
            unsigned j;
            for (j = 0; j < second->instruction->operand_count; ++j)
                if (second->instruction->operand[j].kind == ia64_dependency_dahr.indirect_kind &&
                    second->instruction->operand[j].value && !second->index_known) *uncertain = 1;
        }
        if (ia64_dependency_indirect_selectors[r].kind) {
            int left = dep_index_register(first->instruction, r);
            int right = dep_index_register(second->instruction, r);
            uint64_t x, y;
            /* r0 is always zero. Two known index values select the same
             * register or provably different ones. Otherwise the same
             * unmodified logical GR has the same selected bits, even when
             * their numeric value is unknown. A GR write or bank/frame
             * remapping invalidates that identity proof. Different GRs of
             * unknown value may hold equal values; never treat them as disjoint. */
            if (dep_selected(first, r, &x) && dep_selected(second, r, &y)) {
                if (x != y) return 0;
            } else if (left < 0 || right < 0 || left != right ||
                (left && first->index_version != second->index_version)) *uncertain = 1;
        }
        return dep_table_semantics(first, second, r, a->index, kind);
    }
    if (kind == CDISASM_IA64_DEP_RAW) {
        if ((r == IA64_DEP_RESOURCE_GR || r == IA64_DEP_RESOURCE_FR) && (a->flags & DEP_CHECKLOAD)) return 0;
        if (r == IA64_DEP_RESOURCE_BR && first->move_br && strcmp(second->form->format, "B7") &&
            (second->call || second->ret || dep_name(second->form->name, "br.cond") || dep_name(second->form->name, "br.ia"))) return 0;
        if (dep_is_pr(r) && second->branch_reader && first->form->units != CDISASM_IA64_UNIT_F && !first->loop) return 0;

    } else {
        if (r == IA64_DEP_RESOURCE_BR && first->call && second->call) return 0;
        if (dep_is_pr(r) && (a->flags & (DEP_AND | DEP_OR)) &&
            (a->flags & (DEP_AND | DEP_OR)) == (b->flags & (DEP_AND | DEP_OR))) return 0;
    }
    return CDISASM_IA64_DEP_IMPLIED_F;
}

static unsigned dep_confidence(const dep_node *first, const dep_access *a,
                                const dep_node *second, const dep_access *b, int uncertain)
{
    if (a->guard.enabled == CDISASM_IA64_EFFECT_FALSE || b->guard.enabled == CDISASM_IA64_EFFECT_FALSE) return 0;
    /* The first guard was captured when its access occurred. Overwriting that
     * predicate afterwards cannot retroactively enable it; only the second
     * guard's predicate must still denote the value used by the earlier proof. */
    if (a->guard.predicate && b->guard.predicate &&
        first->predicate_version[b->guard.predicate] == second->predicate_version[b->guard.predicate] &&
        (a->guard.disjoint & (UINT64_C(1) << b->guard.predicate))) return 0;
    return uncertain || a->guard.enabled != CDISASM_IA64_EFFECT_TRUE || b->guard.enabled != CDISASM_IA64_EFFECT_TRUE ?
           CDISASM_IA64_DEP_POSSIBLE : CDISASM_IA64_DEP_DEFINITE;
}

static void dep_source(cdisasm_ia64_dependency *dependency)
{
    size_t n;
    for (n = 0; n < IA64_DEPENDENCY_ROW_COUNT; ++n) {
        const ia64_dependency_row *row = &ia64_dependency_rows[n];
        if (row->resource == dependency->resource_id && row->kind == dependency->kind && row->semantics == dependency->semantics) {
            dependency->manual_page = row->manual_page;
            dependency->source_update = row->source_update;
            return;
        }
    }
}

static uint64_t dep_compare(const dep_node *first, const dep_node *second,
                            cdisasm_ia64_dependency_callback callback, void *user,
                            cdisasm_ia64_dependency_report *report)
{
    size_t i, j;
    uint64_t contaminated = 0;
    /* A resource may appear both as qp and as an explicit operand. Deduplicate
     * reports by the externally visible tuple, preserving definite over possible. */
    cdisasm_ia64_dependency found[DEP_MAX_ACCESS * 3];
    size_t found_count = 0;
    for (i = 0; i < first->count; ++i) for (j = 0; j < second->count; ++j) {
        const dep_access *a = &first->access[i], *b = &second->access[j];
        unsigned kind, semantics, confidence;
        size_t k;
        int uncertain = 0;
        cdisasm_ia64_dependency d;
        if (a->resource != b->resource || a->index != b->index) continue;
        if (a->mode == DEP_READ && b->mode == DEP_READ) continue;
        kind = a->mode == DEP_READ ? CDISASM_IA64_DEP_WAR : b->mode == DEP_READ ? CDISASM_IA64_DEP_RAW : CDISASM_IA64_DEP_WAW;
        semantics = dep_semantics(first, a, second, b, kind, &uncertain);
        if (!semantics || (semantics == CDISASM_IA64_DEP_STOP && first->stop != second->stop)) continue;
        confidence = dep_confidence(first, a, second, b, uncertain);
        if (!confidence) continue;
        if (kind == CDISASM_IA64_DEP_WAW && dep_is_pr(a->resource)) contaminated |= UINT64_C(1) << a->index;
        memset(&d, 0, sizeof(d));
        d.first = first->location;
        d.second = second->location;
        d.resource_id = a->resource;
        d.resource_index = a->index;
        /* RSE is one public resource row. Private component indices prove
         * overlap but are not architectural register numbers; merge witnesses
         * for the same pair/kind into the singleton public index. */
        if (a->resource == IA64_DEP_RESOURCE_RSE) d.resource_index = 0;
        if (ia64_dependency_indirect_selectors[a->resource].kind) {
            uint64_t x;
            if (dep_selected(first, a->resource, &x) || dep_selected(second, a->resource, &x)) d.resource_index = (uint32_t)x;
        }
        if (a->resource == IA64_DEP_RESOURCE_AR_UNAT) {
            uint32_t x;
            if (dep_unat_bit(first, a, &x) || dep_unat_bit(second, b, &x)) d.resource_index = x;
        }
        d.kind = (uint8_t)kind;
        d.semantics = (uint8_t)semantics;
        d.confidence = (uint8_t)confidence;
        d.remedy = CDISASM_IA64_DEP_REMEDY_GROUP;
        dep_source(&d);
        for (k = 0; k < found_count; ++k)
            if (found[k].resource_id == d.resource_id && found[k].resource_index == d.resource_index && found[k].kind == d.kind) break;
        if (k == found_count) found[found_count++] = d;
        else if (confidence == CDISASM_IA64_DEP_DEFINITE) found[k].confidence = CDISASM_IA64_DEP_DEFINITE;
    }
    for (i = 0; i < found_count; ++i) {
        if (found[i].confidence == CDISASM_IA64_DEP_DEFINITE) ++report->definite;
        else ++report->possible;
        if (callback) callback(&found[i], user);
    }
    return contaminated;
}

/* ---- DATA/INSTR serialization (SDM2 section3.2 pp2:17-19; SDM3 section5.2
 * and Table5-1 pp3:371-374). A stop or taken branch never serializes. The
 * rows are the literal compiled Table5-2/5-3 rows; only the special cases
 * individually resolved below are evaluated among the SC rows. ---- */

static int dep_cr_operand(const dep_node *node, unsigned cr, int destination)
{
    unsigned j;
    for (j = 0; j < node->instruction->operand_count; ++j)
        if (node->instruction->operand[j].kind == CDISASM_IA64_OP_CR && node->instruction->operand[j].value == cr &&
            (j < node->form->destinations) == (destination != 0)) return 1;
    return 0;
}

/* Returns the requirement a row places between its two sides, or zero when
 * this evaluator does not check the row. SC rows are resolved only where a
 * primary section states the serialization:
 * - InService WAW (Table5-3 p3:385): an IVR read needs data serialization
 *   before the next IVR read or EOI write, and an EOI write before the next
 *   IVR read (SDM2 sections5.8.3.2/5.8.3.4 pp2:123-124).
 * - CR[EOI] WAW and the EOI/EOI pair of InService WAW (p3:385): section
 *   5.8.3.4 p2:124 requires data serialization after an EOI write before
 *   "a given point" at which its in-service indication must be cleared. A
 *   following EOI write removes the highest priority vector then in service,
 *   but the text does not name it as such a point: reported as possible only.
 * - CR[TPR] with Rule17 (Table5-2 p3:378): data serialization before PSR.i,
 *   PSR.pp or PSR.up is set (SDM2 section5.8.3.3 pp2:123-124).
 * - CR[LID] RAW (p3:378): reads of a control register must be data serialized
 *   with prior writes to the same register (SDM2 section3.3.3 p2:29).
 * - PMC# -> PMD (p3:379): updates to generic PMC registers require data
 *   serialization before an affected PMD register is accessed (SDM2 section
 *   7.2.1 p2:158). Which PMD a PMC write affects depends on both dynamic
 *   indices and on the implementation: reported as possible only.
 * Not evaluated: CR[LID] WAW (in-flight values of several writers are
 * permitted, section3.2.3 p2:19, and section5.8.3.1 p2:122 states nothing
 * between two writes), CR[GPTA] (selector unresolved) and CPUID
 * (implementation specific). CR[EOI] RAW, CR[IVR] RAW and CR[IVR] WAW have an
 * empty side ("none") and can never pair. */
static unsigned dep_serial_requirement(const ia64_dependency_row *row)
{
    if (!dep_is_table_resource(row->resource)) return 0;
    if (row->semantics == CDISASM_IA64_DEP_DATA) return DEP_SERIALIZE_DATA;
    if (row->semantics == CDISASM_IA64_DEP_INSTR) return DEP_SERIALIZE_INSTR;
    if (row->semantics == CDISASM_IA64_DEP_SPECIAL &&
        ((row->resource == IA64_DEP_RESOURCE_INSERVICE && row->kind == CDISASM_IA64_DEP_WAW) ||
         (row->resource == IA64_DEP_RESOURCE_CR_EOI && row->kind == CDISASM_IA64_DEP_WAW) ||
         (row->resource == IA64_DEP_RESOURCE_CR_TPR && row->kind == CDISASM_IA64_DEP_RAW) ||
         (row->resource == IA64_DEP_RESOURCE_CR_LID && row->kind == CDISASM_IA64_DEP_RAW) ||
         (row->resource == IA64_DEP_RESOURCE_PMC && row->kind == CDISASM_IA64_DEP_RAW)))
        return DEP_SERIALIZE_DATA;
    return 0;
}

static int dep_serial_expression(uint32_t expression, const dep_node *node,
                                 uint32_t resource, uint32_t index, unsigned mode)
{
    dep_table_rule_context context = {resource, index, mode, 1, node->index_known, node->index_value};
    if (resource == IA64_DEP_RESOURCE_PSR_SP && mode == DEP_READ &&
        (dep_name(node->form->name, "rum") || dep_name(node->form->name, "sum")) &&
        !(node->instruction->operand[0].value & ia64_dependency_psr_masks[IA64_DEP_RESOURCE_PSR_UP]))
        return 0;
    return ia64_dep_expression_evaluate(expression, node->instruction, node->form,
                                        dep_table_rule, &context) == IA64_DEP_MATCH_YES;
}

static void dep_serial_add(dep_access *serial, size_t *count, size_t row, uint32_t index, unsigned side, dep_guard guard)
{
    if (guard.enabled == CDISASM_IA64_EFFECT_FALSE || *count >= DEP_MAX_SERIAL) return;
    serial[*count].resource = (uint32_t)row;
    serial[*count].index = index;
    serial[*count].mode = (uint8_t)side;
    serial[*count].flags = 0;
    serial[*count].guard = guard;
    ++*count;
}

static size_t dep_serial_accesses(dep_node *node, dep_access *serial)
{
    size_t i, count = 0;
    for (i = 0; i < IA64_DEPENDENCY_ROW_COUNT; ++i) {
        const ia64_dependency_row *row = &ia64_dependency_rows[i];
        unsigned requirement = dep_serial_requirement(row);
        unsigned second_mode = row->kind == CDISASM_IA64_DEP_RAW ? DEP_READ : DEP_WRITE;
        uint32_t n, instances = row->resource == IA64_DEP_RESOURCE_CR_IIB || row->resource == IA64_DEP_RESOURCE_CR_LRR ? 2u :
                                row->resource == IA64_DEP_RESOURCE_CR_IRR ? 4u : 1u;
        if (!requirement) continue;
        for (n = 0; n < instances; ++n) {
            uint32_t index = row->resource == IA64_DEP_RESOURCE_CR_IIB ? n + 26u :
                             row->resource == IA64_DEP_RESOURCE_CR_IRR ? n + 68u :
                             row->resource == IA64_DEP_RESOURCE_CR_LRR ? n + 80u :
                             ia64_dependency_indirect_selectors[row->resource].kind ? UINT32_MAX : 0;
            if (dep_serial_expression(row->first_expression, node, row->resource, index, DEP_WRITE)) {
                dep_serial_add(serial, &count, i, index, DEP_SIDE_FIRST, node->guard);
                if (node->guard.enabled != CDISASM_IA64_EFFECT_FALSE) {
                    node->serial_first = 1;
                    if (requirement == DEP_SERIALIZE_INSTR) node->serial_instr = 1;
                }
            }
            if (dep_serial_expression(row->second_expression, node, row->resource, index, second_mode))
                dep_serial_add(serial, &count, i, index, DEP_SIDE_SECOND, node->guard);
        }
    }
    return count;
}

/* A serializing operation discharges a requirement only on executions where
 * it runs: srlz.d/srlz.i are predicated (SDM3 p3:249). An unknown qualifier
 * suffices when it is the unchanged qualifier of the writer or of the reader. */
static int dep_serializer_runs(const dep_node *event, const dep_node *first, const dep_access *a,
                               const dep_node *second, const dep_access *b)
{
    unsigned p = event->guard.predicate;
    if (event->guard.enabled == CDISASM_IA64_EFFECT_TRUE) return 1;
    if (event->guard.enabled == CDISASM_IA64_EFFECT_FALSE || !p) return 0;
    if (a->guard.predicate == p && first->predicate_version[p] == event->predicate_version[p]) return 1;
    if (b->guard.predicate == p && second->predicate_version[p] == event->predicate_version[p]) return 1;
    return 0;
}

/* SDM2 section3.2.1 p2:18: the writer, srlz.i/rfi and the dependent
 * instruction occupy three separate groups. Section3.2.2 pp2:18-19: srlz.d
 * must be in a later group than the writer and precede the dependent
 * instruction, whose group it may share. Instruction serialization also
 * performs data serialization, under its own three-group contract.
 * Returns 1 when a serialization is proven, 2 when a correctly placed
 * serializer has an unresolved qualifying predicate, else 0. Data and
 * instruction serializers are kept in separate lists, so an INSTR requirement
 * never walks srlz.d. Of each list only the DEP_MAX_PENDING most recent
 * entries after the writer are examined, which bounds the cost per pair; an
 * older one leaves the requirement unresolved (2). */
static int dep_serialized(const dep_node *nodes, const dep_events *events,
                          const dep_node *first, const dep_access *a,
                          const dep_node *second, const dep_access *b, unsigned requirement)
{
    unsigned kind;
    int maybe = 0;
    for (kind = requirement == DEP_SERIALIZE_INSTR ? 1u : 0u; kind < 2u; ++kind) {
        size_t i, examined = 0;
        for (i = events->count[kind]; i-- > 0;) {
            const dep_node *event = &nodes[events->list[kind][i]];
            if (event <= first) break;
            if (examined++ == DEP_MAX_PENDING) {
                maybe = 2;
                break;
            }
            if (event->group <= first->group || (kind && second->group <= event->group)) continue;
            if (dep_serializer_runs(event, first, a, second, b)) return 1;
            /* Correctly placed, but its qualifying predicate is not known. */
            maybe = 2;
        }
    }
    return maybe;
}

static void dep_serial_compare(const dep_node *nodes, const dep_events *events,
                               const dep_node *first, const dep_node *second,
                               cdisasm_ia64_dependency_callback callback, void *user,
                               cdisasm_ia64_dependency_report *report)
{
    size_t i, j, k;
    cdisasm_ia64_dependency found[DEP_MAX_SERIAL];
    size_t found_count = 0;
    for (i = 0; i < first->serial_count; ++i) for (j = 0; j < second->serial_count; ++j) {
        const dep_access *a = &first->serial[i], *b = &second->serial[j];
        const ia64_dependency_row *row;
        unsigned requirement, confidence;
        int uncertain = 0;
        cdisasm_ia64_dependency d;
        if (a->mode != DEP_SIDE_FIRST || b->mode != DEP_SIDE_SECOND || a->resource != b->resource || a->index != b->index) continue;
        row = &ia64_dependency_rows[a->resource];
        requirement = dep_serial_requirement(row);
        /* EOI after EOI and PMC# before PMD: see dep_serial_requirement. */
        if (row->semantics == CDISASM_IA64_DEP_SPECIAL &&
            (row->resource == IA64_DEP_RESOURCE_PMC || row->resource == IA64_DEP_RESOURCE_CR_EOI ||
             (row->resource == IA64_DEP_RESOURCE_INSERVICE && dep_cr_operand(first, 67, 1) && dep_cr_operand(second, 67, 1))))
            uncertain = 1;
        /* Rule17 with a dynamic mov psr.l source: the enabling bits are unknown. */
        if (row->resource == IA64_DEP_RESOURCE_CR_TPR && row->semantics == CDISASM_IA64_DEP_SPECIAL &&
            !dep_name(second->form->name, "ssm")) uncertain = 1;
        if (ia64_dependency_indirect_selectors[row->resource].kind) {
            int left = dep_index_register(first->instruction, row->resource);
            int right = dep_index_register(second->instruction, row->resource);
            uint64_t x, y;
            if (right >= 0) {
                /* PKR Rule4: a read of the written index belongs to the
                 * same-index impliedF row instead. r0 selects entry zero and
                 * the same unmodified GR the same entry; two known values
                 * decide it either way; otherwise unknown. */
                if (dep_selected(first, row->resource, &x) && dep_selected(second, row->resource, &y)) {
                    if (x == y) continue;
                } else {
                    if (left >= 0 && left == right && (!left || first->index_version == second->index_version)) continue;
                    uncertain = 1;
                }
            } else if (ia64_dependency_indirect_selectors[row->resource].rule == 6u) {
                /* RR Rule6: only the region selected by address bits63:61.
                 * A reader whose only address is a memory operand with a
                 * known base names its region. */
                if (dep_selected(first, row->resource, &x) && second->memory_known) {
                    if (x != second->memory_value >> 61) continue;
                } else uncertain = 1;
            }
        }
        {
            int serialized = dep_serialized(nodes, events, first, a, second, b, requirement);
            if (serialized == 1) continue;
            if (serialized) uncertain = 1;
        }
        confidence = dep_confidence(first, a, second, b, uncertain);
        if (!confidence) continue;
        memset(&d, 0, sizeof(d));
        {
            /* srlz.i/rfi already present: only the reader's own group is wrong. */
            dep_node later = *second;
            later.group = second->group + 1u;
            d.remedy = dep_serialized(nodes, events, first, a, &later, b, requirement) == 1 ?
                       CDISASM_IA64_DEP_REMEDY_GROUP : CDISASM_IA64_DEP_REMEDY_SERIALIZE;
        }
        d.first = first->location;
        d.second = second->location;
        d.resource_id = row->resource;
        d.resource_index = a->index;
        if (ia64_dependency_indirect_selectors[row->resource].kind) {
            uint64_t x;
            if (dep_selected(first, row->resource, &x) || dep_selected(second, row->resource, &x)) d.resource_index = (uint32_t)x;
        }
        d.kind = row->kind;
        d.semantics = row->semantics;
        d.confidence = (uint8_t)confidence;
        d.manual_page = row->manual_page;
        d.source_update = row->source_update;
        for (k = 0; k < found_count; ++k)
            if (found[k].resource_id == d.resource_id && found[k].resource_index == d.resource_index &&
                found[k].kind == d.kind && found[k].semantics == d.semantics) break;
        if (k == found_count) found[found_count++] = d;
        else if (confidence == CDISASM_IA64_DEP_DEFINITE) found[k].confidence = CDISASM_IA64_DEP_DEFINITE;
    }
    for (i = 0; i < found_count; ++i) {
        if (found[i].confidence == CDISASM_IA64_DEP_DEFINITE) ++report->definite;
        else ++report->possible;
        if (callback) callback(&found[i], user);
    }
}

static const cdisasm_ia64_form *dep_validate_instruction(const cdisasm_ia64_instruction *ins)
{
    const cdisasm_ia64_form *form;
    unsigned j;
    if (ins->status != CDISASM_STATUS_OK || !ins->form_id || ins->form_id > cdisasm_ia64_form_count() ||
        ins->qp > 63 || ins->slot_index > 2 || !ins->slot_span || ins->slot_span > 2 ||
        ins->slot_index + ins->slot_span > 3 || ins->stop_after > 1) return NULL;
    form = &cdisasm_ia64_forms()[ins->form_id - 1];
    if (ins->operand_count != form->operand_count) return NULL;
    for (j = 0; j < ins->operand_count; ++j) {
        unsigned kind = ins->operand[j].kind;
        uint64_t v = ins->operand[j].value;
        if (kind != form->operand[j].kind) return NULL;
        if ((kind == CDISASM_IA64_OP_GR || kind == CDISASM_IA64_OP_FR || kind == CDISASM_IA64_OP_MEMORY ||
             kind == CDISASM_IA64_OP_AR || kind == CDISASM_IA64_OP_CR ||
             (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT)) && v > 127) return NULL;
        if ((kind == CDISASM_IA64_OP_PR && v > 63) || (kind == CDISASM_IA64_OP_BR && v > 7)) return NULL;
        if (kind == ia64_dependency_dahr.direct_kind && v >= ia64_dependency_dahr.count) return NULL;
    }
    return form;
}

/* Validates one bundle record and its three optional branch outcomes. */
static uint32_t dep_validate_bundle(const cdisasm_ia64_bundle *bundle, const uint8_t *taken)
{
    unsigned next_slot = 0, p;
    size_t i;
    if (bundle->status != CDISASM_STATUS_OK || !bundle->logical_count || bundle->logical_count > 3)
        return CDISASM_IA64_DEP_BAD_INSTRUCTION;
    for (i = 0; i < bundle->logical_count; ++i) {
        const cdisasm_ia64_instruction *ins = &bundle->instruction[i];
        const cdisasm_ia64_form *form = dep_validate_instruction(ins);
        if (!form || ins->slot_index < next_slot) return CDISASM_IA64_DEP_BAD_INSTRUCTION;
        next_slot = ins->slot_index + ins->slot_span;
    }
    if (taken) for (p = 0; p < 3; ++p) {
        const cdisasm_ia64_instruction *branch = NULL;
        const cdisasm_ia64_form *form = NULL;
        if (taken[p] > CDISASM_IA64_EFFECT_UNKNOWN) return CDISASM_IA64_DEP_BAD_ARGUMENT;
        for (i = 0; i < bundle->logical_count; ++i)
            if (bundle->instruction[i].slot_index == p) {
                branch = &bundle->instruction[i];
                form = &cdisasm_ia64_forms()[branch->form_id - 1];
            }
        if (taken[p] != CDISASM_IA64_EFFECT_UNKNOWN && (!form || !dep_name(form->name, "br")))
            return CDISASM_IA64_DEP_BAD_ARGUMENT;
        /* An always-taken branch cannot be supplied as not taken. */
        if (taken[p] == CDISASM_IA64_EFFECT_FALSE && dep_always_taken(branch, form)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    }
    return 0;
}

/* Predicate knowledge at the start of the path. */
static uint32_t dep_entry_state(const cdisasm_ia64_dependency_options *options, dep_predicates *entry)
{
    unsigned p, q;
    memset(entry, 0, sizeof(*entry));
    entry->known = options ? options->predicate_known : 0;
    entry->value = options ? options->predicate_value & options->predicate_known : 0;
    if ((entry->known & 1u) && !(entry->value & 1u)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    entry->known |= 1;
    entry->value |= 1;
    if (options && options->predicate_disjoint) {
        for (p = 0; p < 64; ++p) {
            uint64_t mask = options->predicate_disjoint[p];
            if (mask & ((UINT64_C(1) << p) | 1u)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            if (!p && mask) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            for (q = 1; q < 64; ++q)
                if (((mask >> q) & 1u) != ((options->predicate_disjoint[q] >> p) & 1u)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            if ((entry->value & (UINT64_C(1) << p)) && (mask & entry->value)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
            entry->disjoint[p] = mask;
        }
    }
    return 0;
}

/* Everything a probe may change, apart from the nodes it appends. */
typedef struct dep_state {
    dep_predicates entry, pending;
    size_t gr_version[128];
    /* GR values known at this point of the path (supplied, or produced by an
     * executed movl/adds/addl), and CFM.sor when known (supplied, or set by
     * alloc). gr_valid bit r covers gr_value[r]; r0 is always zero. */
    uint64_t gr_value[128], gr_valid[2];
    unsigned rotating_end;
    /* Facts supplied since the last appended bundle. They describe the entry
     * of the next one and therefore survive its JOIN/START reset. */
    uint64_t fresh_value[128], fresh_valid[2];
    unsigned fresh_rotating_end;
    size_t inflight[DEP_MAX_PENDING];
    size_t event_count[2];
    size_t n, inflight_count, instr_group, group, stop, stop_start, bundles;
    cdisasm_ia64_dependency_report out;
    int new_group;
} dep_state;

static int dep_gr_known(const dep_state *st, unsigned r, uint64_t *value)
{
    if (r > 127) return 0;
    if (!r) { *value = 0; return 1; }
    if (!((st->gr_valid[r >> 6] >> (r & 63u)) & 1u)) return 0;
    *value = st->gr_value[r];
    return 1;
}

/* Merges caller-supplied facts into the current state. */
static uint32_t dep_supply(dep_state *st, const cdisasm_ia64_dependency_state *state)
{
    unsigned r;
    if ((state->gr_known[0] | state->gr_known[1]) && !state->gr_value) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if ((state->gr_known[0] & 1u) && state->gr_value[0]) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (state->sor_known > 1 || (state->sor_known ? state->sor > 96 || (state->sor & 7u) : state->sor))
        return CDISASM_IA64_DEP_BAD_ARGUMENT;
    for (r = 1; r < 128; ++r)
        if ((state->gr_known[r >> 6] >> (r & 63u)) & 1u) {
            st->gr_value[r] = st->fresh_value[r] = state->gr_value[r];
            st->gr_valid[r >> 6] |= UINT64_C(1) << (r & 63u);
            st->fresh_valid[r >> 6] |= UINT64_C(1) << (r & 63u);
        }
    if (state->sor_known) st->rotating_end = st->fresh_rotating_end = 32u + state->sor;
    return 0;
}

struct cdisasm_ia64_dependency_session {
    dep_state state, saved, marked;
    dep_node *nodes;
    size_t *events[2];
    size_t capacity, event_capacity[2], released;
    int advice, has_mark;
};

/* Room for extra more instructions. Nothing observable changes on failure. */
static int dep_session_reserve(cdisasm_ia64_dependency_session *s, size_t extra)
{
    unsigned kind;
    if (extra > SIZE_MAX - s->state.n) return 0;
    if (s->state.n + extra > s->capacity) {
        size_t capacity = s->capacity ? s->capacity : 32, k;
        dep_node *nodes;
        while (capacity < s->state.n + extra) {
            if (capacity > SIZE_MAX / 2) return 0;
            capacity *= 2;
        }
        if (capacity > SIZE_MAX / sizeof(*nodes)) return 0;
        nodes = (dep_node *)realloc(s->nodes, capacity * sizeof(*nodes));
        if (!nodes) return 0;
        memset(nodes + s->capacity, 0, (capacity - s->capacity) * sizeof(*nodes));
        for (k = 0; k < s->state.n; ++k) nodes[k].instruction = &nodes[k].copy;
        s->nodes = nodes;
        s->capacity = capacity;
    }
    for (kind = 0; kind < 2u; ++kind)
        if (s->state.event_count[kind] + extra > s->event_capacity[kind]) {
            size_t capacity = s->event_capacity[kind] ? s->event_capacity[kind] : 32;
            size_t *events;
            while (capacity < s->state.event_count[kind] + extra) {
                if (capacity > SIZE_MAX / 2) return 0;
                capacity *= 2;
            }
            if (capacity > SIZE_MAX / sizeof(*events)) return 0;
            events = (size_t *)realloc(s->events[kind], capacity * sizeof(*events));
            if (!events) return 0;
            s->events[kind] = events;
            s->event_capacity[kind] = capacity;
        }
    return 1;
}

/* The next bundle is also, or only, reached from somewhere other than the
 * previous one. What the analysis learned about predicate values and index
 * registers on the supplied path does not hold on the other one: forget it.
 * For a path start nothing of the earlier code precedes the bundle at all, so
 * the group ends and no writer remains in flight. Instruction groups are
 * dynamic (SDM1 section3.4 p1:39): a join alone is not a boundary, and
 * requirements of the fall-through path stay open. */
static void dep_session_enter(cdisasm_ia64_dependency_session *s, uint32_t flags)
{
    dep_state *st = &s->state;
    unsigned p;
    if (!(flags & (CDISASM_IA64_DEP_APPEND_JOIN | CDISASM_IA64_DEP_APPEND_START))) return;
    ++st->pending.epoch;
    st->pending.known = st->pending.value = 1;
    for (p = 0; p < 64; ++p) {
        st->pending.disjoint[p] = 0;
        if (p) st->pending.version[p] = st->pending.epoch;
    }
    st->entry = st->pending;
    for (p = 0; p < 128; ++p) st->gr_version[p] = 2 * st->n + 1;
    st->gr_valid[0] = st->fresh_valid[0];
    st->gr_valid[1] = st->fresh_valid[1];
    for (p = 1; p < 128; ++p)
        if ((st->fresh_valid[p >> 6] >> (p & 63u)) & 1u) st->gr_value[p] = st->fresh_value[p];
    st->rotating_end = st->fresh_rotating_end;
    if (flags & CDISASM_IA64_DEP_APPEND_START) {
        if (!st->new_group) {
            ++st->group;
            st->new_group = 1;
        }
        ++st->stop;
        st->stop_start = st->n;
        st->instr_group = SIZE_MAX;
        st->inflight_count = 0;
    }
}

/* Analyzes the records of one validated bundle. Returns zero when memory ran
 * out; the report then carries NO_MEMORY. */
static int dep_session_step(cdisasm_ia64_dependency_session *s, const cdisasm_ia64_bundle *bundle,
                            const uint8_t *branch_taken, cdisasm_ia64_dependency_callback callback, void *user)
{
    dep_state *st = &s->state;
    dep_node *nodes = s->nodes;
    dep_events events;
    size_t i;
    unsigned p;
    events.list[0] = s->events[0];
    events.list[1] = s->events[1];
    st->fresh_valid[0] = st->fresh_valid[1] = 0;
    st->fresh_rotating_end = 0;
    for (i = 0; i < bundle->logical_count; ++i) {
        dep_access accesses[DEP_MAX_ACCESS], serial[DEP_MAX_SERIAL];
        dep_node *node = &nodes[st->n];
        const cdisasm_ia64_instruction *ins;
        size_t previous, n = st->n;
        uint64_t contaminated = 0;
        int taken;
        memset(node, 0, sizeof(*node));
        node->copy = bundle->instruction[i];
        node->instruction = ins = &node->copy;
        node->form = &cdisasm_ia64_forms()[ins->form_id - 1];
        taken = (branch_taken && branch_taken[ins->slot_index] == CDISASM_IA64_EFFECT_TRUE) || dep_always_taken(ins, node->form);
        if (st->new_group) {
            ++st->out.groups;
            st->new_group = 0;
        }
        node->location.bundle_index = st->bundles;
        node->location.slot = ins->slot_index;
        node->group = st->group;
        node->stop = st->stop;
        dep_classify(node);
        memcpy(node->predicate_version, node->branch_reader ? st->pending.version : st->entry.version,
               sizeof(node->predicate_version));
        {
            unsigned memory_operands = 0;
            for (p = 0; p < ins->operand_count; ++p) {
                unsigned resource, kind = ins->operand[p].kind;
                for (resource = 1; resource <= IA64_DEPENDENCY_RESOURCE_COUNT; ++resource)
                    if (ia64_dependency_indirect_selectors[resource].kind == kind) {
                        node->index_register = (uint8_t)ins->operand[p].value;
                        node->index_version = st->gr_version[node->index_register];
                    }
                if (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT)
                    node->index_known = (uint8_t)dep_gr_known(st, (unsigned)ins->operand[p].value, &node->index_value);
                if (kind == CDISASM_IA64_OP_MEMORY) {
                    node->memory_known = (uint8_t)(!memory_operands++ &&
                        dep_gr_known(st, (unsigned)ins->operand[p].value, &node->memory_value));
                }
            }
        }
        node->count = dep_accesses(node, &st->entry, &st->pending, st->rotating_end, accesses);
        if (node->count) {
            node->access = (dep_access *)malloc(node->count * sizeof(*node->access));
            if (!node->access) goto no_memory;
            memcpy(node->access, accesses, node->count * sizeof(*accesses));
        }
        events.count[0] = st->event_count[0];
        events.count[1] = st->event_count[1];
        for (previous = st->stop_start; previous < n; ++previous)
            contaminated |= dep_compare(&nodes[previous], node, callback, user, &st->out);
        /* In-flight system resources persist across stops and taken branches
         * until the required serialization has executed. */
        node->guard = dep_condition(node->branch_reader ? &st->pending : &st->entry,
                                    node->form->predicated && !node->unpredicatable ? ins->qp : 0);
        node->serial_count = dep_serial_accesses(node, serial);
        if (node->serial_count) {
            node->serial = (dep_access *)malloc(node->serial_count * sizeof(*node->serial));
            if (!node->serial) goto no_memory;
            memcpy(node->serial, serial, node->serial_count * sizeof(*serial));
            for (previous = 0; previous < st->inflight_count; ++previous)
                dep_serial_compare(nodes, &events, &nodes[st->inflight[previous]], node, callback, user, &st->out);
        }
        if (dep_name(node->form->name, "srlz.d")) node->serializer = DEP_SERIALIZE_DATA;
        else if (dep_name(node->form->name, "srlz.i") || dep_name(node->form->name, "rfi")) node->serializer = DEP_SERIALIZE_INSTR;
        if (node->serializer && node->guard.enabled != CDISASM_IA64_EFFECT_FALSE) {
            unsigned kind = node->serializer == DEP_SERIALIZE_INSTR;
            /* Optional layout advice: srlz cannot serialize a writer of its
             * own group (SDM2 sections3.2.1/3.2.2 pp2:18-19). Not a violation
             * by itself and not counted; a boundary before srlz resolves it. */
            if (s->advice && callback && !dep_name(node->form->name, "rfi"))
                for (previous = 0; previous < st->inflight_count; ++previous) {
                    const dep_node *writer = &nodes[st->inflight[previous]];
                    cdisasm_ia64_dependency d;
                    size_t k;
                    if (writer->group != st->group) continue;
                    for (k = 0; k < writer->serial_count; ++k) if (writer->serial[k].mode == DEP_SIDE_FIRST) break;
                    if (k == writer->serial_count) continue;
                    memset(&d, 0, sizeof(d));
                    d.first = writer->location;
                    d.second = node->location;
                    d.resource_id = ia64_dependency_rows[writer->serial[k].resource].resource;
                    d.resource_index = writer->serial[k].index;
                    d.manual_page = ia64_dependency_rows[writer->serial[k].resource].manual_page;
                    d.source_update = ia64_dependency_rows[writer->serial[k].resource].source_update;
                    d.kind = CDISASM_IA64_DEP_SERIALIZER;
                    d.semantics = ia64_dependency_rows[writer->serial[k].resource].semantics;
                    d.confidence = writer->serial[k].guard.enabled == CDISASM_IA64_EFFECT_TRUE &&
                                   node->guard.enabled == CDISASM_IA64_EFFECT_TRUE ?
                                   CDISASM_IA64_DEP_DEFINITE : CDISASM_IA64_DEP_POSSIBLE;
                    d.remedy = CDISASM_IA64_DEP_REMEDY_GROUP;
                    callback(&d, user);
                }
            s->events[kind][st->event_count[kind]++] = n;
            if (node->guard.enabled == CDISASM_IA64_EFFECT_TRUE) {
                size_t kept = 0;
                /* An executed srlz.d completes every earlier-group writer
                 * that has only data requirements. Instruction serialization
                 * completes earlier-group writers once its group has ended. */
                if (node->serializer == DEP_SERIALIZE_DATA) {
                    for (previous = 0; previous < st->inflight_count; ++previous)
                        if (nodes[st->inflight[previous]].group >= st->group || nodes[st->inflight[previous]].serial_instr)
                            st->inflight[kept++] = st->inflight[previous];
                    st->inflight_count = kept;
                } else st->instr_group = st->group;
            }
        }
        if (node->serial_first) {
            /* Bounded history: the oldest in-flight writer is forgotten first. */
            if (st->inflight_count == DEP_MAX_PENDING) {
                memmove(st->inflight, st->inflight + 1, (DEP_MAX_PENDING - 1u) * sizeof(*st->inflight));
                --st->inflight_count;
            }
            st->inflight[st->inflight_count++] = n;
        }
        dep_predicate_effect(node, &st->entry, &st->pending, contaminated);
        {
            /* An executed movl, or adds/addl from a known source, leaves a
             * known value in its target (SDM3 add p3:14, mov imm p3:179, movl p3:187). */
            const char *format = node->form->format;
            uint64_t learned = 0, source;
            int learn = 0, frame = 0;
            if (node->guard.enabled == CDISASM_IA64_EFFECT_TRUE && !node->unpredicatable && ins->operand_count >= 2 &&
                ins->operand[0].kind == CDISASM_IA64_OP_GR && ins->operand[1].kind == CDISASM_IA64_OP_IMMEDIATE) {
                if (!strcmp(format, "X2") && dep_name(node->form->name, "movl")) {
                    learn = 1;
                    learned = ins->operand[1].value;
                } else if (ins->operand_count == 3 && ins->operand[2].kind == CDISASM_IA64_OP_GR &&
                           ((!strcmp(format, "A4") && dep_name(node->form->name, "adds")) ||
                            (!strcmp(format, "A5") && dep_name(node->form->name, "addl"))) &&
                           dep_gr_known(st, (unsigned)ins->operand[2].value, &source)) {
                    learn = 1;
                    learned = source + ins->operand[1].value;
                }
            }
            /* Capture each index before writes of that instruction. Any possibly
             * enabled write invalidates identity, even an already-invalid same-
             * group RAW. Frame and bank changes may rename logical GRs. Versions
             * are even here and odd at a join (dep_session_enter). */
            for (previous = 0; previous < node->count; ++previous) {
                const dep_access *access = &node->access[previous];
                if (access->mode != DEP_WRITE) continue;
                if (access->resource == IA64_DEP_RESOURCE_GR) {
                    st->gr_version[access->index] = 2 * (n + 1);
                    st->gr_valid[access->index >> 6] &= ~(UINT64_C(1) << (access->index & 63u));
                }
                if (access->resource == IA64_DEP_RESOURCE_CFM) {
                    for (p = 32; p < 128; ++p) st->gr_version[p] = 2 * (n + 1);
                    st->gr_valid[0] &= UINT64_C(0xffffffff);
                    st->gr_valid[1] = 0;
                    frame = 1;
                }
                if (access->resource == IA64_DEP_RESOURCE_PSR_BN) {
                    for (p = 16; p < 32; ++p) st->gr_version[p] = 2 * (n + 1);
                    st->gr_valid[0] &= ~UINT64_C(0xffff0000);
                }
            }
            if (learn && ins->operand[0].value) {
                unsigned target = (unsigned)ins->operand[0].value;
                st->gr_value[target] = learned;
                st->gr_valid[target >> 6] |= UINT64_C(1) << (target & 63u);
            }
            /* CFM.sor: alloc sets it from its encoded rotating size (SDM3
             * alloc p3:17); modulo-scheduled branches and clrrrb change only
             * the rename bases (pp3:22-24,37); any other CFM writer may
             * install a frame this path does not show. */
            if (node->alloc && ins->operand_count >= 6) st->rotating_end = 32u + (unsigned)ins->operand[5].value;
            else if (frame && !node->loop && !dep_name(node->form->name, "clrrrb")) st->rotating_end = 0;
        }
        ++st->n;
        ++st->out.instructions;
        /* All instructions can interact with as-yet-unimplemented implicit
         * system resources. Do not equate no modeled reports with DV freedom. */
        ++st->out.unsupported;
        st->out.issues |= CDISASM_IA64_DEP_INCOMPLETE;
        if (ins->stop_after || taken) {
            if (st->instr_group == st->group) {
                size_t kept = 0;
                for (previous = 0; previous < st->inflight_count; ++previous)
                    if (nodes[st->inflight[previous]].group >= st->group) st->inflight[kept++] = st->inflight[previous];
                st->inflight_count = kept;
            }
            st->instr_group = SIZE_MAX;
            ++st->group;
            st->new_group = 1;
            st->entry = st->pending;
            if (ins->stop_after) { ++st->stop; st->stop_start = st->n; }
            if (taken) break; /* remaining slots are unreachable on this path */
        }
        continue;
no_memory:
        /* The node being built is not counted in n. */
        free(node->access);
        free(node->serial);
        memset(node, 0, sizeof(*node));
        st->out.issues |= CDISASM_IA64_DEP_NO_MEMORY;
        return 0;
    }
    ++st->bundles;
    return 1;
}

static void dep_session_free(cdisasm_ia64_dependency_session *s)
{
    size_t k;
    if (!s) return;
    for (k = 0; k < s->state.n; ++k) { free(s->nodes[k].access); free(s->nodes[k].serial); }
    free(s->nodes);
    free(s->events[0]);
    free(s->events[1]);
    free(s);
}

static cdisasm_ia64_dependency_session *dep_session_new(const dep_predicates *entry, int advice)
{
    cdisasm_ia64_dependency_session *s = (cdisasm_ia64_dependency_session *)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->state.entry = s->state.pending = *entry;
    s->state.instr_group = SIZE_MAX;
    s->state.new_group = 1;
    s->advice = advice;
    return s;
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_create(const cdisasm_ia64_dependency_options *options,
                                                            cdisasm_ia64_dependency_session **session)
{
    dep_predicates entry;
    if (!session) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    *session = NULL;
    if (options && ((options->flags & ~CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE) || options->branch_taken || options->bundle_entry))
        return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (dep_entry_state(options, &entry)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    *session = dep_session_new(&entry, options && (options->flags & CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE));
    if (!*session) return CDISASM_IA64_DEP_NO_MEMORY;
    if (options && options->state && dep_supply(&(*session)->state, options->state)) {
        dep_session_free(*session);
        *session = NULL;
        return CDISASM_IA64_DEP_BAD_ARGUMENT;
    }
    return 0;
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_supply(cdisasm_ia64_dependency_session *session,
                                                            const cdisasm_ia64_dependency_state *state)
{
    dep_state checked;
    if (!session || !state || (session->state.out.issues & CDISASM_IA64_DEP_NO_MEMORY)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    /* Validate before changing anything. */
    checked = session->state;
    if (dep_supply(&checked, state)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    session->state = checked;
    return 0;
}

void CDISASM_CALL cdisasm_ia64_dependency_session_destroy(cdisasm_ia64_dependency_session *session)
{
    dep_session_free(session);
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_append(cdisasm_ia64_dependency_session *session,
                                                            const cdisasm_ia64_bundle *bundle, const uint8_t *branch_taken,
                                                            uint32_t flags, cdisasm_ia64_dependency_callback callback, void *user,
                                                            cdisasm_ia64_dependency_report *report)
{
    const uint32_t entry = flags & (CDISASM_IA64_DEP_APPEND_JOIN | CDISASM_IA64_DEP_APPEND_START);
    uint32_t status;
    size_t k;
    if (!session || !bundle || entry == (CDISASM_IA64_DEP_APPEND_JOIN | CDISASM_IA64_DEP_APPEND_START) ||
        (flags & ~(CDISASM_IA64_DEP_APPEND_JOIN | CDISASM_IA64_DEP_APPEND_START | CDISASM_IA64_DEP_APPEND_PROBE)))
        return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (session->state.out.issues & CDISASM_IA64_DEP_NO_MEMORY) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    status = dep_validate_bundle(bundle, branch_taken);
    if (status) return status;
    if (!dep_session_reserve(session, 3)) return CDISASM_IA64_DEP_NO_MEMORY;
    if (flags & CDISASM_IA64_DEP_APPEND_PROBE) session->saved = session->state;
    dep_session_enter(session, entry);
    dep_session_step(session, bundle, branch_taken, callback, user);
    status = session->state.out.issues;
    if (report) *report = session->state.out;
    if (flags & CDISASM_IA64_DEP_APPEND_PROBE) {
        for (k = session->saved.n; k < session->state.n; ++k) {
            free(session->nodes[k].access);
            free(session->nodes[k].serial);
            memset(&session->nodes[k], 0, sizeof(session->nodes[k]));
        }
        session->state = session->saved;
    } else if (!(status & CDISASM_IA64_DEP_NO_MEMORY)) {
        /* Group-boundary accesses are compared only within the current stop
         * interval (of the mark too, when one is set); older ones are no
         * longer needed. */
        size_t limit = session->state.stop_start;
        if (session->has_mark && session->marked.stop_start < limit) limit = session->marked.stop_start;
        for (k = session->released; k < limit; ++k) {
            free(session->nodes[k].access);
            session->nodes[k].access = NULL;
        }
        if (limit > session->released) session->released = limit;
    }
    return status;
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_mark(cdisasm_ia64_dependency_session *session)
{
    if (!session || (session->state.out.issues & CDISASM_IA64_DEP_NO_MEMORY)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    session->marked = session->state;
    session->has_mark = 1;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_ia64_dependency_session_rollback(cdisasm_ia64_dependency_session *session)
{
    size_t k;
    if (!session || !session->has_mark) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    for (k = session->marked.n; k < session->state.n; ++k) {
        free(session->nodes[k].access);
        free(session->nodes[k].serial);
        memset(&session->nodes[k], 0, sizeof(session->nodes[k]));
    }
    session->state = session->marked;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_ia64_analyze_dependencies(const cdisasm_ia64_bundle *bundles, size_t bundle_count,
                                                       const cdisasm_ia64_dependency_options *options,
                                                       cdisasm_ia64_dependency_callback callback, void *user,
                                                       cdisasm_ia64_dependency_report *report)
{
    cdisasm_ia64_dependency_report out = {0, 0, 0, 0, 0, 0};
    cdisasm_ia64_dependency_session *session;
    dep_predicates entry;
    size_t b, capacity = 0;
    if (options && (options->flags & ~CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (!report || (bundle_count && !bundles) || bundle_count > SIZE_MAX / 3) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (dep_entry_state(options, &entry)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    if (options && options->state) {
        dep_state checked;
        memset(&checked, 0, sizeof(checked));
        if (dep_supply(&checked, options->state)) return CDISASM_IA64_DEP_BAD_ARGUMENT;
    }
    /* Validate the entire input before callbacks or report writes. Analysis
     * accepts ordered projections of decoded bundles, without re-decoding bytes. */
    for (b = 0; b < bundle_count; ++b) {
        uint32_t status = dep_validate_bundle(&bundles[b], options && options->branch_taken ? options->branch_taken + b * 3 : NULL);
        if (status) return status;
        if (options && options->bundle_entry && options->bundle_entry[b] > CDISASM_IA64_DEP_APPEND_START)
            return CDISASM_IA64_DEP_BAD_ARGUMENT;
        capacity += bundles[b].logical_count;
    }
    if (!capacity) {
        *report = out;
        return 0;
    }
    session = dep_session_new(&entry, options && (options->flags & CDISASM_IA64_DEP_OPTION_SERIALIZER_ADVICE));
    if (!session || !dep_session_reserve(session, capacity)) {
        dep_session_free(session);
        return CDISASM_IA64_DEP_NO_MEMORY;
    }
    if (options && options->state) dep_supply(&session->state, options->state);
    for (b = 0; b < bundle_count; ++b) {
        if (options && options->bundle_entry) dep_session_enter(session, options->bundle_entry[b]);
        if (!dep_session_step(session, &bundles[b], options && options->branch_taken ? options->branch_taken + b * 3 : NULL,
                              callback, user)) break;
    }
    out = session->state.out;
    dep_session_free(session);
    *report = out;
    return out.issues;
}
