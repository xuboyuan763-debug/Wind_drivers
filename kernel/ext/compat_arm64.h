#ifndef _WIND_COMPAT_ARM64_H_
#define _WIND_COMPAT_ARM64_H_

/*
 * 老内核（4.19 / 5.4）缺一些 arm64_reg.h 与 TRBE 需要的定义，
 * 这里补齐最小集合，让移植过来的解码器/执行器能在旧树上编译。
 * 只在缺少时定义，不影响新内核对真实定义的使用。
 */

#include <linux/version.h>
#include <linux/types.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)

#ifndef ARM_SMCCC_OWNER_VENDOR_HYP
#define ARM_SMCCC_OWNER_VENDOR_HYP 6
#endif

#ifndef SMCCC_CONDUIT_NONE
#define SMCCC_CONDUIT_NONE 0x0
#endif
#ifndef SMCCC_CONDUIT_SMC
#define SMCCC_CONDUIT_SMC 0x1
#endif
#ifndef SMCCC_CONDUIT_HVC
#define SMCCC_CONDUIT_HVC 0x2
#endif

/* 旧内核没有 arm_smccc_conduit 枚举 */
enum arm_smccc_conduit {
	WIND_SMCCC_CONDUIT_NONE = SMCCC_CONDUIT_NONE,
	WIND_SMCCC_CONDUIT_SMC = SMCCC_CONDUIT_SMC,
	WIND_SMCCC_CONDUIT_HVC = SMCCC_CONDUIT_HVC,
};

/* TSB CSYNC 在 5.15 前没有，用 DSB ISH 近似（同属共享域同步） */
#ifndef __ASSEMBLY__
static inline void tsb_csync(void)
{
	asm volatile("dsb ish" ::: "memory");
}
#endif

#endif /* < 5.15 */

#endif
