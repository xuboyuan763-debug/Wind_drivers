#include <linux/module.h>
#include <linux/moduleloader.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/insn.h>
#include <linux/version.h>

#include "inlinehook.h"
#include "resolve.h"
#include "memory.h"

/*
 * 可执行内存分配器跨版本差异：
 *   >= 6.10 : module_alloc 已被 execmem API 取代
 *   >= 4.20 : module_alloc / module_memfree
 *   <  4.20 : module_alloc / vfree（4.19 配对释放就是 vfree）
 */
/*
 * module_alloc / module_memfree 都**没有 EXPORT_SYMBOL**，
 * 直接引用会在 insmod 时报 Unknown symbol（6.6 / 5.10 真机均如此）。
 * 因此统一用 kallsyms 在运行时解析；解析不到就退回
 * vzalloc + 置可执行（set_memory_x 走 kallsyms，同样可能未导出）。
 */
typedef void *(*wind_alloc_fn)(unsigned long);
typedef void  (*wind_free_fn)(void *);
typedef int   (*wind_setx_fn)(unsigned long, int);

static wind_alloc_fn g_mod_alloc;
static wind_free_fn  g_mod_free;
static wind_setx_fn  g_set_mem_x;

static void *wind_exec_alloc(unsigned long size)
{
	void *p;

	if (!g_mod_alloc) {
		long v = wind_resolve_sym("module_alloc");

		if (v)
			g_mod_alloc = (wind_alloc_fn)v;
	}
	if (g_mod_alloc) {
		p = g_mod_alloc(size);
		if (p)
			return p;
	}

	/* 兜底：vmalloc 的页默认不可执行，需要显式置 X */
	p = vzalloc(size);
	if (!p)
		return NULL;
	if (!g_set_mem_x) {
		long v = wind_resolve_sym("set_memory_x");

		if (v)
			g_set_mem_x = (wind_setx_fn)v;
	}
	if (g_set_mem_x && g_set_mem_x((unsigned long)p, (int)(size >> PAGE_SHIFT)) == 0)
		return p;
	vfree(p);
	return NULL;
}

static void wind_exec_free(void *p)
{
	if (!p)
		return;
	if (!g_mod_free) {
		long v = wind_resolve_sym("module_memfree");

		if (v)
			g_mod_free = (wind_free_fn)v;
	}
	if (g_mod_free)
		g_mod_free(p);
	else
		vfree(p);
}

static void ih_flush_cpu(void *info)
{
	unsigned long addr = (unsigned long)info;

	wind_flush_kernel_code((void *)addr, 16);
}

static int ih_patch(unsigned long addr, const void *buf, size_t len)
{
	int r = wind_patch_kernel_text(addr, buf, len);

	if (r)
		return r;
	on_each_cpu(ih_flush_cpu, (void *)addr, 1);
	return 0;
}

static void ih_build_stub(u8 *out, unsigned long dest)
{
	u32 lo = (u32)dest;
	u32 hi = (u32)(dest >> 32);
	u32 insn[2] = { 0x58000050u /* ldr x16, #8 */, 0xd61f0200u /* br x16 */ };

	memcpy(out, insn, 8);
	memcpy(out + 8, &lo, 4);
	memcpy(out + 12, &hi, 4);
}

struct wind_ih_hook *wind_ih_install(unsigned long target, unsigned long replace)
{
	struct wind_ih_hook *h;
	u8 stub[IH_STUB_LEN];
	int i, r;

	if (!target || !replace)
		return NULL;

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return NULL;

	h->target = target;
	h->replace = replace;

	/*
	 * trampoline：可执行内存，前 16 字节重放原指令，后面跳回。
	 * 用 module_alloc 而不是 __vmalloc：后者在 6.x 去掉了 prot 参数
	 * （3 参 → 2 参），跨版本签名不一致；module_alloc 各版本都可用，
	 * 且返回的就是可执行映射。
	 */
	h->tramp = (unsigned long)wind_exec_alloc(PAGE_SIZE);
	if (!h->tramp) {
		kfree(h);
		return NULL;
	}

	mutex_lock(&g_ih_lock);
	for (i = 0; i < IH_SAVE_INSNS; i++)
		h->saved[i] = ((const u32 *)target)[i];

	memcpy((void *)h->tramp, h->saved, IH_SAVE_INSNS * 4);
	ih_build_stub((u8 *)h->tramp + IH_SAVE_INSNS * 4,
		      target + IH_SAVE_INSNS * 4);
	wind_flush_kernel_code((void *)h->tramp, PAGE_SIZE);

	ih_build_stub(stub, replace);
	r = ih_patch(target, stub, IH_STUB_LEN);
	if (r) {
		mutex_unlock(&g_ih_lock);
		wind_exec_free((void *)h->tramp);
		kfree(h);
		return NULL;
	}

	h->next = g_hooks;
	g_hooks = h;
	mutex_unlock(&g_ih_lock);

	pr_info("wind-ih: hook %lx -> %lx tramp=%lx\n", target, replace, h->tramp);
	return h;
}

unsigned long wind_ih_tramp_of(struct wind_ih_hook *hook)
{
	return hook ? hook->tramp : 0;
}

unsigned long wind_ih_call_orig(struct wind_ih_hook *hook, struct pt_regs *regs)
{
	if (!hook)
		return 0;
	return ((unsigned long (*)(struct pt_regs *))hook->tramp)(regs);
}

void wind_ih_remove(struct wind_ih_hook *hook)
{
	struct wind_ih_hook **pp;

	if (!hook)
		return;

	mutex_lock(&g_ih_lock);
	for (pp = &g_hooks; *pp; pp = &(*pp)->next) {
		if (*pp == hook) {
			*pp = hook->next;
			break;
		}
	}
	ih_patch(hook->target, hook->saved, IH_SAVE_INSNS * 4);
	mutex_unlock(&g_ih_lock);

	if (hook->tramp)
		wind_exec_free((void *)hook->tramp);
	kfree(hook);
}

void wind_ih_remove_all(void)
{
	struct wind_ih_hook *h, *n;

	mutex_lock(&g_ih_lock);
	h = g_hooks;
	g_hooks = NULL;
	mutex_unlock(&g_ih_lock);

	while (h) {
		n = h->next;
		ih_patch(h->target, h->saved, IH_SAVE_INSNS * 4);
		if (h->tramp)
			wind_exec_free((void *)h->tramp);
		kfree(h);
		h = n;
	}
}
