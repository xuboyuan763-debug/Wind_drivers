#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/errno.h>

#include "rtchan.h"
#include "rtcfi.h"
#include "rtinsn.h"
#include "memory.h"
#include "sym.h"

/*
 * 对照 RT 的 find_syscall_table / hook / hook_chain_install / hook_uninstall。
 * 通道只做一件事：把 sys_call_table[__NR_ioctl] 换成我们的处理函数。
 */

#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif

static unsigned long g_slot;	/* &sys_call_table[__NR_ioctl] */
static unsigned long g_orig;

static unsigned long rt_find_syscall_table(void)
{
	return wind_kallsyms_lookup_name("sys_call_table");
}

int wind_rt_chan_install(unsigned long handler)
{
	unsigned long sct, slot;
	int r;

	if (g_slot)
		return -EBUSY;
	if (!handler)
		return -EINVAL;

	wind_rt_cfi_setup();

	sct = rt_find_syscall_table();
	if (!sct)
		return -ENOENT;

	slot = sct + (unsigned long)__NR_ioctl * sizeof(unsigned long);
	g_orig = *(unsigned long *)slot;
	if (!g_orig)
		return -EIO;

	/* 先定位再补，避免半写状态 */
	r = wind_patch_kernel_text(slot, &handler, sizeof(handler));
	if (r)
		return r;

	g_slot = slot;
	return 0;
}

void wind_rt_chan_remove(void)
{
	if (!g_slot || !g_orig)
		return;
	wind_patch_kernel_text(g_slot, &g_orig, sizeof(g_orig));
	g_slot = 0;
	g_orig = 0;
	wind_rt_cfi_restore();
}

int wind_rt_chan_state(void)
{
	return g_slot ? 1 : 0;
}
