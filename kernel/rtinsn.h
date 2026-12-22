#ifndef _WIND_RTINSN_H_
#define _WIND_RTINSN_H_
#include <linux/types.h>
int wind_rt_branch_absolute(unsigned long from, unsigned long to, u8 *out, size_t cap);
int wind_rt_branch_relative(unsigned long from, unsigned long to, u32 *out);
int wind_rt_relocate_inst(u32 insn, unsigned long old_va, unsigned long new_va, u32 *out);
#endif
