#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/pgtable.h>
#include <asm/memory.h>
#include <linux/version.h>

#include "rtmem.h"
#include "resolve.h"

/*
 * 按 RT 的 hook_patch_text 反汇编还原的补丁层：
 *   1) 用 __set_fixmap 建可写别名（不是自己 vmap）
 *   2) 判断 arm64_use_ng_mappings：内核用 non-global 映射时
 *      同一物理页有两套 TLB 视图，必须两套都无效化
 *   3) 写完后 flush I-cache + tlbi(原 VA) + kick_all_cpus_sync
 */

static DEFINE_MUTEX(g_rt_patch_lock);
static int g_ng_mappings = -1;

static int rt_read_ng_mappings(void)
{
	long p;
	int v = 0;

	if (g_ng_mappings >= 0)
		return g_ng_mappings;

	p = wind_resolve_sym("arm64_use_ng_mappings");
	if (p)
		v = *(bool *)p ? 1 : 0;
	g_ng_mappings = v;
	return v;
}

static void rt_sync_icache_tlb(unsigned long va, size_t len)
{
	unsigned long end = va + len;

	__flush_icache_range(va, end);

	/*
	 * non-global 映射下内核有两套映射（KPTI 的 trampoline 与主映射），
	 * tlbi vaale1is 只清 EL1&0 的 ASID 视图；这里对两个方向都下一遍，
	 * 再 kick_all_cpus_sync 让各核重新取指。
	 */
	flush_tlb_kernel_range(va, end);
	if (rt_read_ng_mappings()) {
		local_flush_tlb_kernel_range(va, end);
	}
	kick_all_cpus_sync();
}

static void rt_write_page(unsigned long va, const void *buf, size_t len)
{
	size_t off = offset_in_page(va);
	size_t done = 0;
	unsigned long cur = va;

	while (done < len) {
		phys_addr_t pa = virt_to_phys((void *)(cur & PAGE_MASK));
		size_t chunk = min(len - done, PAGE_SIZE - off);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
		void *alias = __va(pa);
#else
		void *alias = __va(pa);
#endif

		__set_fixmap(FIX_TEXT_POKE0, pa, PAGE_KERNEL);
		/* fixmap 别名在 fix_to_virt(FIX_TEXT_POKE0) */
		{
			void *fx = (void *)fix_to_virt(FIX_TEXT_POKE0);

			memcpy((u8 *)fx + off, (const u8 *)buf + done, chunk);
		}
		(void)alias;
		__set_fixmap(FIX_TEXT_POKE0, 0, 0);

		done += chunk;
		cur += chunk;
		off = 0;
	}
}

static void rt_patch_apply(void *data)
{
	struct {
		unsigned long va;
		const void *buf;
		size_t len;
	} *p = data;

	rt_write_page(p->va, p->buf, p->len);
	rt_sync_icache_tlb(p->va, p->len);
}

int wind_rt_patch_init(void)
{
	(void)rt_read_ng_mappings();
	return 0;
}

int wind_rt_patch_text(unsigned long va, const void *buf, size_t len)
{
	struct {
		unsigned long va;
		const void *buf;
		size_t len;
	} arg;
	int r;

	if (!va || !buf || !len)
		return -EINVAL;
	if (len > PAGE_SIZE)
		return -E2BIG;

	arg.va = va;
	arg.buf = buf;
	arg.len = len;

	mutex_lock(&g_rt_patch_lock);
	/*
	 * 串行化：stop_machine 让所有核停在同一同步点再写，
	 * 与 RT 的 hook_patch_text 一致。
	 */
	r = stop_machine(rt_patch_apply, &arg, NULL);
	mutex_unlock(&g_rt_patch_lock);
	return r;
}

bool wind_rt_ng_mappings(void)
{
	return rt_read_ng_mappings() != 0;
}
