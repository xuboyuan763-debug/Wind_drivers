#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/stop_machine.h>
#include <linux/mutex.h>
#include <linux/vmalloc.h>
#include <asm/cacheflush.h>
#include <asm/insn.h>
#include <linux/version.h>

#include "inlinehook.h"
#include "memory.h"

#define IH_STUB_LEN	16
#define IH_SAVE_INSNS	4

static struct wind_ih_hook *g_hooks;
static DEFINE_MUTEX(g_ih_lock);

/*
 * 写内核文本：优先 wind_patch_kernel_text（物理映射改写），
 * 失败再尝试把页临时置可写。参考实现在这里用 stop_machine 保证各核一致，
 * 这里同样包一层，避免别的核正在执行被改写的指令。
 */
struct ih_patch_req {
	unsigned long addr;
	const void *buf;
	size_t len;
	int ret;
};

static int ih_patch_worker(void *arg)
{
	struct ih_patch_req *r = arg;

	r->ret = wind_patch_kernel_text(r->addr, r->buf, r->len);
	return 0;
}

static int ih_patch(unsigned long addr, const void *buf, size_t len)
{
	struct ih_patch_req req = { .addr = addr, .buf = buf, .len = len, .ret = -EIO };

	stop_machine(ih_patch_worker, &req, NULL);
	if (req.ret == 0)
		wind_flush_kernel_code((void *)addr, len);
	return req.ret;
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

	/* trampoline：4KB 可执行页，前 16 字节重放原指令，后面跳回 */
	h->tramp = (unsigned long)__vmalloc(PAGE_SIZE, GFP_KERNEL,
					    PAGE_KERNEL_EXEC);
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
		vfree((void *)h->tramp);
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
		vfree((void *)hook->tramp);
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
			vfree((void *)h->tramp);
		kfree(h);
		h = n;
	}
}
