#ifndef _WIND_COMPAT_ARM64_H_
#define _WIND_COMPAT_ARM64_H_

/*
 * 移植来的 arm64_reg.h / arm64_emulate 依赖一些新内核才有的定义。
 * 这里按版本补齐；已存在的（含以宏形式存在的）一律跳过，避免重定义。
 *
 * 这个头由 Makefile 用 -include 强制先于所有源文件展开，
 * 因此不必在每个 .c 里手写 include。
 */

#include <linux/version.h>
#include <linux/types.h>
#include <linux/uaccess.h>

/* ---- SMCCC 相关：5.10 起内核已有，之前缺 ---- */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)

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

enum arm_smccc_conduit {
	WIND_CONDUIT_NONE = SMCCC_CONDUIT_NONE,
	WIND_CONDUIT_SMC = SMCCC_CONDUIT_SMC,
	WIND_CONDUIT_HVC = SMCCC_CONDUIT_HVC,
};

/* 模拟器执行期间要临时打开用户态访问（5.10 才有这对函数） */
#ifndef uaccess_enable_privileged
static inline void uaccess_enable_privileged(void)
{
	asm volatile("msr pan, #0" ::: "memory");
}
#endif
#ifndef uaccess_disable_privileged
static inline void uaccess_disable_privileged(void)
{
	asm volatile("msr pan, #1" ::: "memory");
}
#endif

#endif /* < 5.10 */

/* ---- TSB CSYNC：5.15 起才有；若已是宏则跳过 ---- */
#ifndef tsb_csync
static inline void tsb_csync(void)
{
	asm volatile("dsb ish" ::: "memory");
}
#endif

#endif
