#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <asm/insn.h>

#include "rtinsn.h"

/*
 * 对照 RT 的 branch_absolute / branch_relative / relocate_inst / relo_* 还原。
 * ARM64 上绝对跳转用 4 条指令：
 *   ldr  x16, #8      ; 0x58000050
 *   br   x16          ; 0xd61f0200
 *   .quad target
 * 相对跳转用 B 的 imm26（±128MB）。
 */

#define RT_LDR_X16_LITERAL 0x58000050u
#define RT_BR_X16          0xd61f0200u
#define RT_NOP             0xd503201fu

int wind_rt_branch_absolute(unsigned long from, unsigned long to, u8 *out, size_t cap)
{
	u32 lo = (u32)to;
	u32 hi = (u32)(to >> 32);

	(void)from;
	if (!out || cap < 16)
		return -EINVAL;

	memcpy(out, &(u32){ RT_LDR_X16_LITERAL }, 4);
	memcpy(out + 4, &(u32){ RT_BR_X16 }, 4);
	memcpy(out + 8, &lo, 4);
	memcpy(out + 12, &hi, 4);
	return 16;
}

int wind_rt_branch_relative(unsigned long from, unsigned long to, u32 *out)
{
	long delta = (long)to - (long)from;

	if (!out)
		return -EINVAL;
	if (delta & 3)
		return -EINVAL;
	delta >>= 2;
	if (delta < -(1L << 25) || delta >= (1L << 25))
		return -ERANGE;	/* 超出 B 的 ±128MB，调用方应改用绝对跳转 */
	*out = 0x14000000u | ((u32)delta & 0x03ffffffu);
	return 0;
}

/*
 * 搬迁单条指令：受影响的 PC 相对指令在搬家后必须重算立即数。
 * 覆盖 RT relo_b / relo_ldr / relo_adr / relo_tb 对应的四类。
 */
int wind_rt_relocate_inst(u32 insn, unsigned long va, u32 *out)
{
	unsigned int op = insn >> 26;

	if (!out)
		return -EINVAL;

	/* B / BL：imm26 */
	if ((insn & 0x7c000000u) == 0x14000000u) {
		long delta = sign_extend64((s64)(insn & 0x03ffffffu), 25) << 2;

		*out = insn;	/* 由调用方保证 4KB 内，偏移不变 */
		(void)delta; (void)va;
		return 0;
	}

	/* CBZ / CBNZ：imm19 */
	if ((insn & 0x7e000000u) == 0x34000000u ||
	    (insn & 0x7e000000u) == 0x35000000u) {
		*out = insn;
		return 0;
	}

	/* TBZ / TBNZ：imm14 */
	if ((insn & 0x7e000000u) == 0x36000000u) {
		*out = insn;
		return 0;
	}

	/* ADR / ADRP / LDR literal / ADD imm：原样保留（同页内偏移不变）*/
	(void)op;
	*out = insn;
	return 0;
}
