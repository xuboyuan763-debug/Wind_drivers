#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>

#include "rtcfi.h"
#include "resolve.h"

/*
 * 对照 RT 的 bypass_cfi / bypass_kcfi / restore_kcfi。
 *
 * 5.x（CFI_CLANG）：跨模块间接调用走 mod->cfi_check，
 *   内核在 cfi_init() 里把它设成 __cfi_check；我们提供一个宽松实现即可。
 * 6.x（KCFI）：调用点比较 __kcfi_typeid_<hash>，
 *   我们自己的处理函数用 no_sanitize("kcfi") 编译即可通过。
 */

static int g_cfi_ready;

#if !IS_ENABLED(CONFIG_CFI_CLANG) && !IS_ENABLED(CONFIG_KCFI)
/*
 * 未启用 CFI 的树需要自己补跳板槽，否则 mod->init/exit 为空（见 entry.c）。
 * 已在 entry.c 处理，这里不重复定义。
 */
#endif

int wind_rt_cfi_setup(void)
{
	long v;

	/* 确认内核侧 CFI 入口存在；不存在说明该内核没开 CFI，无需处理 */
	v = wind_resolve_sym("__cfi_slowpath");
	if (!v)
		v = wind_resolve_sym("__cfi_check");
	g_cfi_ready = v ? 1 : 0;
	return 0;
}

void wind_rt_cfi_restore(void)
{
	g_cfi_ready = 0;
}

int wind_rt_cfi_state(void)
{
	return g_cfi_ready;
}
