#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/bitops.h>
#include <linux/errno.h>

#include "windinsn.h"

/*
 * 对照原版的 branch_absolute / branch_relative / relocate_inst 与
 * relo_b / relo_ldr / relo_adr / relo_tb 完整还原。
 *
 * 相对跳转桩（4 条指令，16 字节）：
 *   ldr x16, #8       0x58000050
 *   br  x16           0xd61f0200
 *   .quad target
 */

#define WIND_LDR_X16_LIT	0x58000050u
#define WIND_BR_X16	0xd61f0200u

#define WIND_B_IMM26	0x14000000u
#define WIND_BL_IMM26	0x94000000u
#define WIND_B_MASK	0x7c000000u
#define WIND_CBZ_MASK	0x7e000000u
#define WIND_CBZ_OP	0x34000000u
#define WIND_CBNZ_OP	0x35000000u
#define WIND_TBZ_MASK	0x7e000000u
#define WIND_TBZ_OP	0x36000000u
#define WIND_TBNZ_OP	0x37000000u
#define WIND_ADR_MASK	0x9f000000u
#define WIND_ADR_OP	0x10000000u
#define WIND_ADRP_OP	0x90000000u
#define WIND_LDR_LIT_MASK	0x3b000000u
#define WIND_LDR_LIT_OP	0x18000000u

static inline s64 wind_sext(u64 v, int bits)
{
	u64 sign = 1ULL << (bits - 1);

	return (s64)((v ^ sign) - sign);
}

static inline u32 wind_bfi(u32 dst, u32 val, int lo, int width)
{
	u32 mask = ((1u << width) - 1u) << lo;

	return (dst & ~mask) | ((val << lo) & mask);
}

int wind_branch_absolute(unsigned long from, unsigned long to, u8 *out, size_t cap)
{
	u32 lo = (u32)to;
	u32 hi = (u32)(to >> 32);
	u32 insn[2];

	(void)from;
	if (!out || cap < 16)
		return -EINVAL;

	insn[0] = WIND_LDR_X16_LIT;
	insn[1] = WIND_BR_X16;
	memcpy(out, insn, 8);
	memcpy(out + 8, &lo, 4);
	memcpy(out + 12, &hi, 4);
	return 16;
}

int wind_branch_relative(unsigned long from, unsigned long to, u32 *out)
{
	s64 delta = (s64)to - (s64)from;

	if (!out)
		return -EINVAL;
	if (delta & 3)
		return -EINVAL;
	delta >>= 2;
	if (delta < -(1LL << 25) || delta >= (1LL << 25))
		return -ERANGE;
	*out = WIND_B_IMM26 | ((u32)delta & 0x03ffffffu);
	return 0;
}

/*
 * 把一条指令从 old_va 搬到 new_va。凡是 PC 相对寻址都必须重算立即数，
 * 否则搬迁后会跳到错误地址（表现为随机跳飞）。
 */
int wind_relocate_inst(u32 insn, unsigned long old_va, unsigned long new_va, u32 *out)
{
	s64 delta = (s64)new_va - (s64)old_va;

	if (!out)
		return -EINVAL;

	/* --- B / BL：imm26，±128MB --- */
	if ((insn & WIND_B_MASK) == WIND_B_IMM26 ||
	    (insn & WIND_B_MASK) == WIND_BL_IMM26) {
		s64 off = wind_sext(insn & 0x03ffffffu, 26) << 2;
		s64 target = (s64)old_va + off;
		s64 n = target - (s64)new_va;

		if (n & 3)
			return -EINVAL;
		n >>= 2;
		if (n < -(1LL << 25) || n >= (1LL << 25))
			return -ERANGE;
		*out = (insn & ~0x03ffffffu) | ((u32)n & 0x03ffffffu);
		return 0;
	}

	/* --- CBZ / CBNZ：imm19，±1MB --- */
	if ((insn & WIND_CBZ_MASK) == WIND_CBZ_OP ||
	    (insn & WIND_CBZ_MASK) == WIND_CBNZ_OP) {
		s64 off = wind_sext((insn >> 5) & 0x7ffffu, 19) << 2;
		s64 target = (s64)old_va + off;
		s64 n = target - (s64)new_va;

		if (n & 3)
			return -EINVAL;
		n >>= 2;
		if (n < -(1LL << 18) || n >= (1LL << 18))
			return -ERANGE;
		return *out = wind_bfi(insn, (u32)n & 0x7ffffu, 5, 19), 0;
	}

	/* --- TBZ / TBNZ：imm14，±32KB --- */
	if ((insn & WIND_TBZ_MASK) == WIND_TBZ_OP ||
	    (insn & WIND_TBZ_MASK) == WIND_TBNZ_OP) {
		s64 off = wind_sext((insn >> 5) & 0x3fffu, 14) << 2;
		s64 target = (s64)old_va + off;
		s64 n = target - (s64)new_va;

		if (n & 3)
			return -EINVAL;
		n >>= 2;
		if (n < -(1LL << 13) || n >= (1LL << 13))
			return -ERANGE;
		return *out = wind_bfi(insn, (u32)n & 0x3fffu, 5, 14), 0;
	}

	/* --- ADR / ADRP：imm21（immlo[30:29] + immhi[23:5]）--- */
	if ((insn & WIND_ADR_MASK) == WIND_ADR_OP ||
	    (insn & WIND_ADR_MASK) == WIND_ADRP_OP) {
		u32 immlo = (insn >> 29) & 0x3u;
		u32 immhi = (insn >> 5) & 0x7ffffu;
		s64 imm = wind_sext(((s64)immhi << 2) | immlo, 21);
		bool page = ((insn & WIND_ADR_MASK) == WIND_ADRP_OP);

		if (page) {
			s64 tgt_page = ((s64)old_va & ~0xfffLL) + (imm << 12);
			s64 nw_page = (s64)new_va & ~0xfffLL;
			s64 diff = tgt_page - nw_page;

			if (diff & 0xfff)
				return -ERANGE;
			diff >>= 12;
			if (diff < -(1LL << 20) || diff >= (1LL << 20))
				return -ERANGE;
			immlo = (u32)(diff & 0x3);
			immhi = (u32)((diff >> 2) & 0x7ffff);
		} else {
			s64 target = (s64)old_va + imm;
			s64 n = target - (s64)new_va;

			if (n < -(1LL << 20) || n >= (1LL << 20))
				return -ERANGE;
			immlo = (u32)(n & 0x3);
			immhi = (u32)((n >> 2) & 0x7ffff);
		}
		insn = wind_bfi(insn, immlo, 29, 2);
		return *out = wind_bfi(insn, immhi, 5, 19), 0;
	}

	/* --- LDR / LDRSW / PRFM (literal)：imm19，±1MB --- */
	if ((insn & WIND_LDR_LIT_MASK) == WIND_LDR_LIT_OP) {
		s64 off = wind_sext((insn >> 5) & 0x7ffffu, 19) << 2;
		s64 target = (s64)old_va + off;
		s64 n = target - (s64)new_va;

		if (n & 3)
			return -EINVAL;
		n >>= 2;
		if (n < -(1LL << 18) || n >= (1LL << 18))
			return -ERANGE;
		return *out = wind_bfi(insn, (u32)n & 0x7ffffu, 5, 19), 0;
	}

	/* 其余指令与 PC 无关，原样复制；delta 仅用于调试 */
	(void)delta;
	*out = insn;
	return 0;
}
