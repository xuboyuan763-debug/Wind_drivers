#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>

#include "rtcfi.h"
#include "resolve.h"

/*
 * 对照 RT 的 bypass_cfi / bypass_kcfi / restore_kcfi。
 *
 * 5.x -fsanitize=cfi-icall：间接调用经 mod->cfi_check，内核用
 *   __cfi_check / __cfi_slowpath(_diag) 校验。我们把处理函数声明成与
 *   目标同类型即可通过；运行期只需确认这些入口存在。
 * 6.x KCFI：调用点比较 __kcfi_typeid_<hash>。模块内的处理函数用
 *   __nocfi 编译即可（见 WIND_NOCFI）。
 */

static int g_state;

int wind_rt_cfi_setup(void)
{
	long v;

	v = wind_resolve_sym("__cfi_slowpath");
	if (!v)
		v = wind_resolve_sym("__cfi_slowpath_diag");
	if (!v)
		v = wind_resolve_sym("__cfi_check");
	g_state = v ? 1 : 0;
	return 0;
}

void wind_rt_cfi_restore(void)
{
	g_state = 0;
}

int wind_rt_cfi_state(void)
{
	return g_state;
}
