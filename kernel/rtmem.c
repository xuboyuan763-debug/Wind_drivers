#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/version.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/pgtable.h>
#include <asm/memory.h>
#include <asm/tlbflush.h>

#include "rtmem.h"
#include "resolve.h"

/*
 * 对照 RT 的 hook_patch_text / hook_patch_prepare_pages / hotpatch_write 还原。
 * 四步：建可写别名(__set_fixmap) → 写 → 刷 I-cache + 无效化 TLB → 各核重新取指。
 */

static DEFINE_MUTEX(g_rt_patch_lock);
static int g_ng = -1;

static int rt_ng_mappings(void)
{
	long p;
	int v = 0;

	if (g_ng >= 0)
		return g_ng;
	p = wind_resolve_sym("arm64_use_ng_mappings");
	if (p)
		v = *(bool *)p ? 1 : 0;
	g_ng = v;
	return v;
}

static void rt_sync(unsigned long va, size_t len)
{
	unsigned long end = va + len;

	__flush_icache_range(va, end);
	flush_tlb_kernel_range(va, end);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0)
	if (rt_ng_mappings())
		local_flush_tlb_kernel_range(va, end);
#else
	if (rt_ng_mappings())
		local_flush_tlb_all();
#endif
	kick_all_cpus_sync();
}

static void rt_copy_via_fixmap(phys_addr_t pa, void *dst, size_t off, const u8 *src, size_t n)
{
	void *fx = (void *)fix_to_virt(FIX_TEXT_POKE0);

	(void)dst;
	__set_fixmap(FIX_TEXT_POKE0, pa, PAGE_KERNEL);
	memcpy((u8 *)fx + off, src, n);
	/* 解除 fixmap：物理地址 0 + 无权限 */
	__set_fixmap(FIX_TEXT_POKE0, 0, __pgprot(0));
}

static void rt_patch_apply(void *data)
{
	struct rt_patch_arg {
		unsigned long va;
		const void *buf;
		size_t len;
	} *a = data;
	size_t done = 0;
	unsigned long cur = a->va;

	while (done < a->len) {
		unsigned long page = cur & PAGE_MASK;
		size_t off = (size_t)(cur - page);
		size_t chunk = min_t(size_t, a->len - done, PAGE_SIZE - off);
		phys_addr_t pa = virt_to_phys((void *)page);

		rt_copy_via_fixmap(pa, NULL, off, (const u8 *)a->buf + done, chunk);
		done += chunk;
		cur += chunk;
	}
	rt_sync(a->va, a->len);
}

int wind_rt_patch_init(void)
{
	(void)rt_ng_mappings();
	return 0;
}

int wind_rt_patch_text(unsigned long va, const void *buf, size_t len)
{
	struct {
		unsigned long va;
		const void *buf;
		size_t len;
	} a;
	int r;

	if (!va || !buf || !len)
		return -EINVAL;

	a.va = va;
	a.buf = buf;
	a.len = len;

	mutex_lock(&g_rt_patch_lock);
	r = stop_machine(rt_patch_apply, &a, NULL);
	mutex_unlock(&g_rt_patch_lock);
	return r;
}

bool wind_rt_ng_mappings(void)
{
	return rt_ng_mappings() != 0;
}
