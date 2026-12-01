/* Copyright (c) 2026 hors<horsicq@gmail.com> */
/* MOS recipes with cited manufacturer/community provenance. No execution-state inference. */
#include "cdisasm/cdisasm_mos65xx.h"
#include <string.h>
#include "generated/mos65xx_forms.inc"
#include "generated/mos65xx_profiles.inc"
#include "generated/mos65xx_aliases.inc"

static int mos_equal(const char *a, const char *b)
{
    if (!a || !b) return 0;
    for (; *a && *b; ++a, ++b) {
        unsigned x=(unsigned char)*a, y=(unsigned char)*b;
        if (x>='A' && x<='Z') x+='a'-'A';
        if (y>='A' && y<='Z') y+='a'-'A';
        if (x!=y) return 0;
    }
    return !*a && !*b;
}
static const cdisasm_mos65xx_profile *mos_cpu(cdisasm_mos65xx_cpu_id cpu)
{
    uint32_t i;
    for (i=0;i<CDISASM_MOS65XX_PROFILE_COUNT;++i)
        if (mos65xx_profiles[i].cpu_id==cpu) return &mos65xx_profiles[i];
    return NULL;
}
static int mos_wide(cdisasm_mos65xx_cpu_id cpu)
{
    return cpu==CDISASM_MOS65XX_CPU_65816 || cpu==CDISASM_MOS65XX_CPU_65802;
}
static uint64_t mos_decode_options(cdisasm_mos65xx_cpu_id cpu)
{
    if (mos_wide(cpu))
        return CDISASM_MOS65XX_DECODE_NATIVE | CDISASM_MOS65XX_DECODE_M16 | CDISASM_MOS65XX_DECODE_X16;
    if (cpu == CDISASM_MOS65XX_CPU_6502)
        return CDISASM_MOS65XX_DECODE_UNDOCUMENTED;
    return 0;
}
static const cdisasm_mos65xx_profile *mos_decode_profile(cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags)
{
    const uint64_t options = flags ? flags->bitmap[0] : 0;
    const cdisasm_mos65xx_profile *p;
    unsigned i;
    if (options & ~mos_decode_options(cpu)) return NULL;
    if ((options & (CDISASM_MOS65XX_DECODE_M16 | CDISASM_MOS65XX_DECODE_X16)) &&
        !(options & CDISASM_MOS65XX_DECODE_NATIVE)) return NULL;
    if (flags) for (i=1;i<CDISASM_DECODE_FLAGS_BITMAP_COUNT;++i) if (flags->bitmap[i]) return NULL;
    p = mos_cpu(cpu);
    return p && (!mode || mode == p->mode) ? p : NULL;
}
const char *CDISASM_CALL cdisasm_mos65xx_cpu_name(cdisasm_mos65xx_cpu_id cpu)
{
    const cdisasm_mos65xx_profile *p=mos_cpu(cpu);
    return p?p->name:NULL;
}
cdisasm_mos65xx_cpu_id CDISASM_CALL cdisasm_mos65xx_cpu_from_name(const char *name)
{
    uint32_t i;
    for (i=0;i<CDISASM_MOS65XX_PROFILE_COUNT;++i)
        if (mos_equal(name,mos65xx_profiles[i].name)) return mos65xx_profiles[i].cpu_id;
    for (i=0;i<sizeof(mos65xx_cpu_aliases)/sizeof(mos65xx_cpu_aliases[0]);++i)
        if (mos_equal(name,mos65xx_cpu_aliases[i].name)) return mos65xx_cpu_aliases[i].cpu;
    return CDISASM_CPU_UNKNOWN;
}
uint32_t CDISASM_CALL cdisasm_mos65xx_cpu_mode_mask(cdisasm_mos65xx_cpu_id cpu)
{
    const cdisasm_mos65xx_profile *p=mos_cpu(cpu);
    return p?(p->mode==24?CDISASM_MOS65XX_MODE_MASK_24:CDISASM_MOS65XX_MODE_MASK_16):0;
}
uint32_t CDISASM_CALL cdisasm_mos65xx_profile_count(void) { return CDISASM_MOS65XX_PROFILE_COUNT; }
const cdisasm_mos65xx_profile *CDISASM_CALL cdisasm_mos65xx_profiles(void) { return mos65xx_profiles; }
const cdisasm_mos65xx_profile *CDISASM_CALL cdisasm_mos65xx_profile_at(uint32_t i) { return i<CDISASM_MOS65XX_PROFILE_COUNT?&mos65xx_profiles[i]:NULL; }
uint32_t CDISASM_CALL cdisasm_mos65xx_form_count(void) { return CDISASM_MOS65XX_FORM_COUNT; }
const cdisasm_mos65xx_form *CDISASM_CALL cdisasm_mos65xx_forms(void) { return mos65xx_forms; }
const char *CDISASM_CALL cdisasm_mos65xx_name(uint32_t i) { return i<CDISASM_MOS65XX_NAME_COUNT?mos65xx_names[i]:NULL; }
uint32_t CDISASM_CALL cdisasm_mos65xx_alias_count(void) { return CDISASM_MOS65XX_ALIAS_COUNT; }
const cdisasm_mos65xx_alias *CDISASM_CALL cdisasm_mos65xx_aliases(void) { return mos65xx_aliases; }
cdisasm_status CDISASM_CALL cdisasm_mos65xx_cpu_decode_flag_mask(cdisasm_mos65xx_cpu_id cpu, uint32_t mode, cdisasm_decode_flags *flags)
{
    const cdisasm_mos65xx_profile *p=mos_cpu(cpu);
    if (!flags) return CDISASM_STATUS_INVALID_ARGUMENT;
    cdisasm_decode_flags_reset(flags);
    if (!p || (mode && mode!=p->mode)) return CDISASM_STATUS_INVALID_ARGUMENT;
    flags->bitmap[0]=mos_decode_options(cpu);
    return CDISASM_STATUS_OK;
}
static int mos_form_enabled(const cdisasm_mos65xx_form *form, const cdisasm_mos65xx_profile *profile, const cdisasm_decode_flags *flags)
{
    return (form->profile_mask & profile->profile_mask) &&
           (!(form->flags & CDISASM_MOS65XX_FLAG_UNDOCUMENTED) || (flags && (flags->bitmap[0] & CDISASM_MOS65XX_DECODE_UNDOCUMENTED)));
}
int CDISASM_CALL cdisasm_mos65xx_form_available(const cdisasm_mos65xx_form *form, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags)
{
    const cdisasm_mos65xx_profile *p=mos_decode_profile(cpu,mode,flags);
    return form && p && mos_form_enabled(form, p, flags);
}
uint32_t CDISASM_CALL cdisasm_mos65xx_operand_bytes(const cdisasm_mos65xx_form_operand *operand, cdisasm_mos65xx_cpu_id cpu, const cdisasm_decode_flags *flags)
{
    uint64_t state=flags?flags->bitmap[0]:0;
    if (!operand || !mos_decode_profile(cpu,0,flags) || operand->bytes>3 || operand->width_state>CDISASM_MOS65XX_WIDTH_X) return 0;
    if (mos_wide(cpu) && ((operand->width_state==CDISASM_MOS65XX_WIDTH_M && (state&CDISASM_MOS65XX_DECODE_M16)) ||
        (operand->width_state==CDISASM_MOS65XX_WIDTH_X && (state&CDISASM_MOS65XX_DECODE_X16)))) return operand->bytes+1u;
    return operand->bytes;
}
uint32_t CDISASM_CALL cdisasm_mos65xx_form_length(const cdisasm_mos65xx_form *form, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags)
{
    uint32_t i,length=1;
    if (!cdisasm_mos65xx_form_available(form,cpu,mode,flags) || form->operand_count>CDISASM_MOS65XX_MAX_OPERANDS) return 0;
    for (i=0;i<form->operand_count;++i) {
        const cdisasm_mos65xx_form_operand *r=&form->operand[i];
        uint32_t bytes=cdisasm_mos65xx_operand_bytes(r,cpu,flags),end=r->offset+bytes;
        if ((!bytes && r->kind!=CDISASM_MOS65XX_OP_REGISTER) || end>CDISASM_MOS65XX_MAX_LENGTH) return 0;
        if (end>length) length=end;
    }
    if (length<form->min_length || length>form->max_length) return 0;
    return length;
}
int CDISASM_CALL cdisasm_mos65xx_form_valid(const cdisasm_mos65xx_form *form, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags,
    const uint8_t *code, size_t code_size)
{
    uint32_t length=cdisasm_mos65xx_form_length(form,cpu,mode,flags);
    return code && length && code_size>=length && code[0]==form->opcode;
}
uint32_t CDISASM_CALL cdisasm_mos65xx_form_sample(uint32_t id, cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const cdisasm_decode_flags *flags, uint8_t *code, size_t capacity)
{
    const cdisasm_mos65xx_form *f;
    uint32_t i,j,length;
    if (id>=CDISASM_MOS65XX_FORM_COUNT || !code) return 0;
    f=&mos65xx_forms[id];length=cdisasm_mos65xx_form_length(f,cpu,mode,flags);
    if (!length || capacity<length) return 0;
    memset(code,0,length);code[0]=f->opcode;
    for (i=0;i<f->operand_count;++i) {
        const cdisasm_mos65xx_form_operand *r=&f->operand[i];
        uint32_t bytes=cdisasm_mos65xx_operand_bytes(r,cpu,flags);
        for (j=0;j<bytes;++j) code[r->offset+j]=(uint8_t)(j?0x34:0x12);
        if (r->flags&CDISASM_MOS65XX_OPERAND_RELATIVE) {
            code[r->offset]=0xfe;
            if (bytes>1) code[r->offset+1]=0xff;
        }
        if (r->kind==CDISASM_MOS65XX_OP_BANK) code[r->offset]=(uint8_t)(i+1u);
    }
    return length;
}
uint32_t CDISASM_CALL cdisasm_mos65xx_decode(cdisasm_mos65xx_cpu_id cpu, uint32_t mode, const uint8_t *code, size_t code_size, uint64_t address,
    const cdisasm_decode_flags *flags, cdisasm_mos65xx_instruction *ins)
{
    const cdisasm_mos65xx_profile *p;
    const cdisasm_mos65xx_form *form=NULL;
    uint32_t i,j,id=0,length;
    uint64_t bank;
    if (!ins) return 0;
    memset(ins,0,sizeof(*ins));ins->status=CDISASM_STATUS_INVALID_ARGUMENT;
    p=mos_decode_profile(cpu,mode,flags);
    if (!p || (!code && code_size)) return 0;
    mode=p->mode;
    if (address>(mode==24?UINT64_C(0xffffff):UINT64_C(0xffff))) return 0;
    ins->cpu_id=cpu;ins->mode=mode;ins->address=address;ins->state=flags?flags->bitmap[0]:0;
    ins->e=(ins->state&CDISASM_MOS65XX_DECODE_NATIVE)?0:1;
    ins->m=(ins->state&CDISASM_MOS65XX_DECODE_M16)?0:1;
    ins->x=(ins->state&CDISASM_MOS65XX_DECODE_X16)?0:1;
    if (!code_size) { ins->status=CDISASM_STATUS_END_OF_INPUT;return 0; }
    for (i=mos65xx_dispatch_offsets[code[0]];i<mos65xx_dispatch_offsets[(unsigned)code[0]+1];++i) {
        id=mos65xx_dispatch_forms[i];
        if (mos_form_enabled(&mos65xx_forms[id], p, flags)) { form=&mos65xx_forms[id];break; }
    }
    if (!form) { ins->status=CDISASM_STATUS_INVALID_INSTRUCTION;return 0; }
    length=cdisasm_mos65xx_form_length(form,cpu,mode,flags);
    if (!length) { ins->status=CDISASM_STATUS_INTERNAL_ERROR;return 0; }
    if (code_size<length) { ins->status=CDISASM_STATUS_TRUNCATED;return 0; }
    ins->length=length;ins->form_id=id;ins->name_id=form->name_id;ins->flags=form->flags;ins->operand_count=form->operand_count;
    memcpy(ins->bytes,code,length);bank=address&UINT64_C(0xff0000);
    for (i=0;i<form->operand_count;++i) {
        const cdisasm_mos65xx_form_operand *r=&form->operand[i];
        cdisasm_mos65xx_operand *o=&ins->operand[i];
        uint32_t count=cdisasm_mos65xx_operand_bytes(r,cpu,flags);
        o->type=r->kind;o->bits=(uint8_t)(count*8);o->reg=r->reg;o->index=r->index;o->indirect=r->indirect;o->address_mode=form->address_mode;o->flags=r->flags;
        /* size0 deliberately denotes unknown/dynamic memory access width. */
        for (j=0;j<count;++j) o->raw|=(uint32_t)code[r->offset+j]<<(j*8);
        o->value=o->raw;
        if (r->flags&CDISASM_MOS65XX_OPERAND_RELATIVE) {
            uint32_t sign=UINT32_C(1)<<(o->bits-1);
            o->value=(o->raw&sign)?(int64_t)o->raw-(INT64_C(1)<<o->bits):(int64_t)o->raw;
            o->pc_base=bank|((address+(r->pc_base==CDISASM_MOS65XX_PC_END?length:r->pc_base))&UINT64_C(0xffff));
            o->target=bank|((uint64_t)((int64_t)(o->pc_base&UINT64_C(0xffff))+o->value)&UINT64_C(0xffff));
            o->flags|=CDISASM_MOS65XX_OPERAND_TARGET_KNOWN;
            if (form->flags&CDISASM_MOS65XX_FLAG_BRANCH) ins->branch_target=o->target;
        } else if (o->type==CDISASM_MOS65XX_OP_ADDRESS) {
            o->target=count==3?o->raw:bank|o->raw;o->flags|=CDISASM_MOS65XX_OPERAND_TARGET_KNOWN;ins->branch_target=o->target;
        }
    }
    ins->status=CDISASM_STATUS_OK;
    return length;
}
