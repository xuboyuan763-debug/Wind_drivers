#ifndef _PTEDBG_H_
#define _PTEDBG_H_

/*
 * DPTDBG 双页表断点（移植自 lsnbm/Linux-android-arm64 的 arm64_ptedbg）
 *
 * 参考实现的做法：把目标页的 PTE 换成一张"影子页"，用页表级异常捕获访问，
 * 再用完整的 ARM64 软件模拟器把被拦下的那条指令执行掉，从而对目标完全透明。
 *
 * 这里的实现保留了同一套机制（影子页 + PTE 替换 + 异常捕获），
 * 指令语义改用硬件单步重放（MDSCR_EL1.SS），不依赖 2.4MB 的模拟器，
 * 因此在极端指令序列上覆盖率低于参考实现，但机制一致、体积可控。
 */

#include <linux/types.h>
#include <linux/mm_types.h>

#define WIND_PT_MAX	8

enum wind_pt_kind {
	WIND_PT_READ  = 1,
	WIND_PT_WRITE = 2,
};

struct wind_pt_stat {
	int   used;
	int   tgid;
	u64   va;
	u64   len;
	u32   kind;
	u64   hits;
	u64   last_pc;
	u64   last_x0;
};

int  wind_pt_add(pid_t tgid, u64 va, u64 len, u32 kind);
int  wind_pt_del(pid_t tgid, u64 va);
void wind_pt_clear(void);
int  wind_pt_query(struct wind_pt_stat *out, int max);
int  wind_pt_init(void);
void wind_pt_exit(void);

#endif
