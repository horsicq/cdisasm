/* Copyright (c) 2026 hors<horsicq@gmail.com> */
#include "cdisasm/cdisasm_ia64.h"
#include <string.h>

/* Independently implemented from Intel Itanium SDM Rev2.3: Vol1 Table3-2
 * p1:27, sections4.1 pp1:47-49 and4.5.1 pp1:75-77; Vol3 alloc pp3:16-17,
 * br pp3:25-27, brl pp3:30-31, clrrrb p3:36 and ldfp pp3:161-162.
 * This is a supplied-state analysis layer, never an execution engine. */
uint32_t CDISASM_CALL cdisasm_ia64_frame_validate(const cdisasm_ia64_frame *frame)
{
    if (!frame) return CDISASM_IA64_STATE_BAD_ARGUMENT;
    if (frame->sof > 96 || frame->sol > frame->sof || frame->sor > frame->sof || (frame->sor & 7u) ||
        frame->rrb_gr > 127 || (frame->sor && frame->rrb_gr >= frame->sor) || frame->rrb_fr >= 96 || frame->rrb_pr >= 48)
        return CDISASM_IA64_STATE_BAD_FRAME;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_ia64_frame_map_register(const cdisasm_ia64_frame *frame, uint8_t kind,
                                                   uint64_t number, cdisasm_ia64_register_state *result)
{
    cdisasm_ia64_register_state out = {0, 0, 0};
    uint32_t issues, base = 0, size = 0, rename = 0;
    int gr = kind == CDISASM_IA64_OP_GR || kind == CDISASM_IA64_OP_MEMORY ||
             (kind >= CDISASM_IA64_OP_RR && kind <= CDISASM_IA64_OP_DAHR_INDIRECT);
    if (!result || !kind || kind > CDISASM_IA64_OP_TAG) return CDISASM_IA64_STATE_BAD_ARGUMENT;
    issues = cdisasm_ia64_frame_validate(frame);
    if (issues) return issues;
    if (gr || kind == CDISASM_IA64_OP_FR || kind == CDISASM_IA64_OP_PR) {
        if (number > (kind == CDISASM_IA64_OP_PR ? 63u : 127u)) return CDISASM_IA64_STATE_BAD_ARGUMENT;
        out.flags = CDISASM_IA64_REGISTER_PRESENT;
        out.logical_register = out.physical_register = (uint32_t)number;
        if (gr) {
            base = 32;
            size = frame->sor;
            rename = frame->rrb_gr;
            if (number >= 32u + frame->sof) {
                out.flags |= CDISASM_IA64_REGISTER_OUT_OF_FRAME;
                issues |= CDISASM_IA64_STATE_OUT_OF_FRAME;
            }
        } else if (kind == CDISASM_IA64_OP_FR) {
            base = 32;
            size = 96;
            rename = frame->rrb_fr;
        } else {
            base = 16;
            size = 48;
            rename = frame->rrb_pr;
        }
        /* Rotation increments the visible name of each stored value. The
         * inverse mapping therefore adds the rename base, which decreases on
         * rotate_regs (SDM1 p1:76; SDM3 Table3-1 p3:286). */
        if (number >= base && number < base + size) {
            out.flags |= CDISASM_IA64_REGISTER_ROTATING;
            out.physical_register = base + ((uint32_t)number - base + rename) % size;
        }
    }
    *result = out;
    return issues;
}

static const cdisasm_ia64_form *instruction_form(const cdisasm_ia64_instruction *instruction)
{
    const cdisasm_ia64_form *form;
    unsigned j;
    if (!instruction || !instruction->form_id || instruction->form_id > cdisasm_ia64_form_count() ||
        instruction->qp > 63 || instruction->slot_index > 2) return NULL;
    form = &cdisasm_ia64_forms()[instruction->form_id - 1];
    if (instruction->operand_count != form->operand_count) return NULL;
    for (j = 0; j < form->operand_count; ++j)
        if (instruction->operand[j].kind != form->operand[j].kind) return NULL;
    return form;
}

static int mnemonic_is(const char *name, const char *root)
{
    size_t size = strlen(root);
    return !strncmp(name, root, size) && (name[size] == 0 || name[size] == '.');
}

static int alloc_conflict(const cdisasm_ia64_form *form, const cdisasm_ia64_instruction *instruction)
{
    static const char *const names[] = {
        "alloc", "flushrs", "loadrs", "br.cexit", "br.ctop", "br.wexit", "br.wtop",
        "br.call", "brl.call", "br.ia", "br.ret", "clrrrb", "cover", "rfi"
    };
    unsigned j;
    /* SDM1 3.4.1 p1:42 lists followers with additional resource dependencies.
     * The AR source positions distinguish mov FROM BSPSTORE/RNAT from mov TO. */
    for (j = 0; j < sizeof(names) / sizeof(names[0]); ++j)
        if (mnemonic_is(form->name, names[j])) return 1;
    if (mnemonic_is(form->name, "mov"))
        for (j = form->destinations; j < instruction->operand_count; ++j)
            if (instruction->operand[j].kind == CDISASM_IA64_OP_AR &&
                (instruction->operand[j].value == 18 || instruction->operand[j].value == 19)) return 1;
    return 0;
}

static uint32_t alloc_frame(const cdisasm_ia64_instruction *instruction, const cdisasm_ia64_frame *old,
                            cdisasm_ia64_frame *next)
{
    uint64_t sol = instruction->operand[3].value, outputs = instruction->operand[4].value;
    uint64_t sor = instruction->operand[5].value;
    /* The decoded alloc partition is i=0, l=sol, o=sof-sol. Validate before
     * addition so retained malformed encodings cannot wrap to a legal frame. */
    if (sol > 96 || outputs > 96 - sol || sor > sol + outputs || (sor & 7u))
        return CDISASM_IA64_STATE_STATIC_OPERANDS;
    *next = *old;
    next->sof = (uint32_t)(sol + outputs);
    next->sol = (uint32_t)sol;
    next->sor = (uint32_t)sor;
    if (next->sor != old->sor && (old->rrb_gr || old->rrb_fr || old->rrb_pr))
        return CDISASM_IA64_STATE_ALLOC_ROTATION;
    return 0;
}

uint32_t CDISASM_CALL cdisasm_ia64_check_frame(const cdisasm_ia64_instruction *instruction,
                                            const cdisasm_ia64_frame *frame,
                                            const cdisasm_ia64_group_context *group,
                                            cdisasm_ia64_frame_report *report)
{
    const cdisasm_ia64_form *form;
    cdisasm_ia64_frame_report out;
    cdisasm_ia64_frame next;
    uint64_t values[CDISASM_IA64_MAX_OPERANDS];
    uint32_t issues, rules;
    unsigned j;
    if (!instruction || !report) return CDISASM_IA64_STATE_BAD_ARGUMENT;
    issues = cdisasm_ia64_frame_validate(frame);
    if (issues) return issues;
    form = instruction_form(instruction);
    if (!form) return CDISASM_IA64_STATE_BAD_INSTRUCTION;
    if (group && (group->template_value > 31 || !cdisasm_ia64_templates()[group->template_value].valid ||
                  group->previous_stop > 1 || group->alloc_seen > 1)) return CDISASM_IA64_STATE_BAD_ARGUMENT;
    memset(&out, 0, sizeof(out));
    out.operand_count = instruction->operand_count;
    for (j = 0; j < instruction->operand_count; ++j) values[j] = instruction->operand[j].value;
    out.static_issues = cdisasm_ia64_check_operands(form->id, values, instruction->operand_count, instruction->qp);
    if (out.static_issues & (CDISASM_IA64_OPERAND_BAD_VALUE | CDISASM_IA64_OPERAND_BAD_RELATION))
        out.issues |= CDISASM_IA64_STATE_STATIC_OPERANDS;
    rules = cdisasm_ia64_form_operand_rules(form->id);
    next = *frame;
    if (rules & CDISASM_IA64_OPERANDS_ALLOC) {
        uint32_t alloc_issues = alloc_frame(instruction, frame, &next);
        out.issues |= alloc_issues;
        /* Invalid new sizes have no defined mapping; do not use the old frame
         * to pretend that alloc's target has a meaningful in-frame result. */
        if (alloc_issues & CDISASM_IA64_STATE_STATIC_OPERANDS) {
            if (!group) out.issues |= CDISASM_IA64_STATE_NEEDS_GROUP;
            *report = out;
            return out.issues;
        }
        if (!group) out.issues |= CDISASM_IA64_STATE_NEEDS_GROUP;
        /* qp legality is already a static operand issue, not a group fault. */
        else if (!cdisasm_ia64_check_placement(form->id, group->template_value, instruction->slot_index,
                                              group->previous_stop, 0))
            out.issues |= CDISASM_IA64_STATE_ALLOC_GROUP;
    }
    if (group && group->alloc_seen && alloc_conflict(form, instruction)) out.issues |= CDISASM_IA64_STATE_ALLOC_GROUP;
    /* A rejected sor change has no executable new frame. Map the destination
     * against its requested frame sizes with zero bases, without claiming the
     * rejected transition can occur. The ALLOC_ROTATION issue remains set. */
    if (out.issues & CDISASM_IA64_STATE_ALLOC_ROTATION) next.rrb_gr = next.rrb_fr = next.rrb_pr = 0;
    for (j = 0; j < instruction->operand_count; ++j) {
        issues = cdisasm_ia64_frame_map_register(&next, instruction->operand[j].kind,
                                                instruction->operand[j].value, &out.operand[j]);
        if (issues & ~CDISASM_IA64_STATE_OUT_OF_FRAME) return CDISASM_IA64_STATE_BAD_INSTRUCTION;
        out.issues |= issues;
    }
    (void)cdisasm_ia64_frame_map_register(&next, CDISASM_IA64_OP_PR, instruction->qp, &out.qp);
    if (rules & CDISASM_IA64_OPERANDS_FP_PAIR) {
        out.static_issues &= ~CDISASM_IA64_OPERAND_NEEDS_STATE;
        if (!((out.operand[0].physical_register ^ out.operand[1].physical_register) & 1u))
            out.issues |= CDISASM_IA64_STATE_FP_BANK;
    }
    *report = out;
    return out.issues;
}

uint32_t CDISASM_CALL cdisasm_ia64_apply_frame(const cdisasm_ia64_instruction *instruction,
                                            cdisasm_ia64_frame *frame,
                                            const cdisasm_ia64_frame_effect *effect,
                                            cdisasm_ia64_frame *saved_out)
{
    const cdisasm_ia64_form *form;
    cdisasm_ia64_frame next;
    cdisasm_ia64_frame_report report;
    uint32_t issues;
    unsigned predicate = effect ? effect->predicate : CDISASM_IA64_EFFECT_UNKNOWN;
    unsigned rotate = effect ? effect->loop_rotate : CDISASM_IA64_EFFECT_UNKNOWN;
    int call, ret, loop, alloc, clear, cover;
    if (!instruction || !frame || saved_out == frame || predicate > 2 || rotate > 2) return CDISASM_IA64_STATE_BAD_ARGUMENT;
    issues = cdisasm_ia64_frame_validate(frame);
    if (issues) return issues;
    form = instruction_form(instruction);
    if (!form) return CDISASM_IA64_STATE_BAD_INSTRUCTION;
    call = mnemonic_is(form->name, "br.call") || mnemonic_is(form->name, "brl.call");
    ret = mnemonic_is(form->name, "br.ret");
    loop = mnemonic_is(form->name, "br.ctop") || mnemonic_is(form->name, "br.cexit") ||
           mnemonic_is(form->name, "br.wtop") || mnemonic_is(form->name, "br.wexit");
    alloc = !strcmp(form->name, "alloc");
    clear = mnemonic_is(form->name, "clrrrb");
    cover = !strcmp(form->name, "cover");
    if (mnemonic_is(form->name, "rfi") || mnemonic_is(form->name, "br.ia")) return CDISASM_IA64_STATE_NEEDS_EFFECT;
    if (!(call || ret || loop || alloc || clear || cover)) return 0;
    /* Counted/while loop branches have effects even when their qp is false;
     * the caller provides the independent rotation decision (SDM3 p3:27). */
    if (!loop && !alloc && form->predicated && instruction->qp) {
        if (predicate == CDISASM_IA64_EFFECT_UNKNOWN) return CDISASM_IA64_STATE_NEEDS_EFFECT;
        if (predicate == CDISASM_IA64_EFFECT_FALSE) return 0;
    }
    issues = cdisasm_ia64_check_frame(instruction, frame, effect ? effect->group : NULL, &report);
    if (issues) return issues;
    next = *frame;
    if (alloc) {
        issues = alloc_frame(instruction, frame, &next);
        if (issues) return issues;
    } else if (call) {
        next.sof -= next.sol;
        next.sol = next.sor = next.rrb_gr = next.rrb_fr = next.rrb_pr = 0;
    } else if (ret) {
        if (!effect || !effect->saved_frame) return CDISASM_IA64_STATE_NEEDS_EFFECT;
        issues = cdisasm_ia64_frame_validate(effect->saved_frame);
        if (issues) return issues;
        next = *effect->saved_frame;
    } else if (clear) {
        next.rrb_pr = 0;
        if (!strcmp(form->name, "clrrrb")) next.rrb_gr = next.rrb_fr = 0;
    } else if (cover) {
        memset(&next, 0, sizeof(next));
    } else if (loop) {
        if (rotate == CDISASM_IA64_EFFECT_UNKNOWN) return CDISASM_IA64_STATE_NEEDS_EFFECT;
        if (rotate == CDISASM_IA64_EFFECT_TRUE) {
            if (next.sor) next.rrb_gr = next.rrb_gr ? next.rrb_gr - 1 : next.sor - 1;
            next.rrb_fr = next.rrb_fr ? next.rrb_fr - 1 : 95;
            next.rrb_pr = next.rrb_pr ? next.rrb_pr - 1 : 47;
        }
    }
    if (call && saved_out) *saved_out = *frame;
    *frame = next;
    return 0;
}
