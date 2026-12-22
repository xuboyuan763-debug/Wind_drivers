#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/errno.h>

#include "windchan.h"
#include "windcfi.h"
#include "windmem.h"
#include "memory.h"
#include "sym.h"

/*
 * 对照原版的 find_syscall_table / hook / hook_uninstall 还原：
 * 通道 = 把 sys_call_table[__NR_ioctl] 换成我们的处理函数。
 */

#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif

static DEFINE_MUTEX(g_wind_chan_lock);
static unsigned long g_slot;
static unsigned long g_orig;

static int wind_patch(unsigned long va, const void *buf, size_t len)
{
#ifdef WIND_USE_WINDPATCH
	return wind_text_patch(va, buf, len);
#else
	return wind_patch_kernel_text(va, buf, len);
#endif
}

int wind_chan_install(unsigned long handler)
{
	unsigned long sct, slot, orig;
	int r = 0;

	if (!handler)
		return -EINVAL;

	mutex_lock(&g_wind_chan_lock);
	if (g_slot) {
		r = -EBUSY;
		goto out;
	}

	sct = wind_kallsyms_lookup_name("sys_call_table");
	if (!sct) {
		r = -ENOENT;
		goto out;
	}

	slot = sct + (unsigned long)__NR_ioctl * sizeof(unsigned long);
	orig = *(unsigned long *)slot;
	if (!orig) {
		r = -EIO;
		goto out;
	}

	wind_cfi_setup();

	r = wind_patch(slot, &handler, sizeof(handler));
	if (r)
		goto out;

	g_orig = orig;
	g_slot = slot;
out:
	mutex_unlock(&g_wind_chan_lock);
	return r;
}

void wind_chan_remove(void)
{
	mutex_lock(&g_wind_chan_lock);
	if (g_slot && g_orig)
		wind_patch(g_slot, &g_orig, sizeof(g_orig));
	g_slot = 0;
	g_orig = 0;
	wind_cfi_restore();
	mutex_unlock(&g_wind_chan_lock);
}

int wind_chan_state(void)
{
	return g_slot ? 1 : 0;
}
