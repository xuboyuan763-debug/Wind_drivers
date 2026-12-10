#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/percpu.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#include <generated/uapi/linux/version.h>
#include "compat.h"
#include "comm.h"
#include "hookch.h"

#define WIND_HOOK_PFX	"[wind-hook] "

static bool g_hook_on;
static atomic64_t g_hook_hits = ATOMIC64_INIT(0);
static atomic64_t g_hook_reqs = ATOMIC64_INIT(0);

struct wind_hook_slot {
	unsigned int op;
	unsigned long arg;
	bool hit;
};

static DEFINE_PER_CPU(struct wind_hook_slot, g_hook_slot);

static int wind_hook_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct wind_hook_slot *s = this_cpu_ptr(&g_hook_slot);
	/* arm64: regs[0..5] = x0..x5，即 syscall 的第 1..6 个参数 */
	unsigned long opt = regs->regs[0];

	s->hit = false;
	if (!READ_ONCE(g_hook_on))
		return 0;
	if (opt != WIND_HOOK_OPT)
		return 0;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return 0;

	s->op  = (unsigned int)regs->regs[1];
	s->arg = regs->regs[2];
	s->hit = true;
	return 1;
}

static int wind_hook_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct wind_hook_slot *s = this_cpu_ptr(&g_hook_slot);
	long ret;

	if (!s->hit)
		return 0;
	s->hit = false;

	atomic64_inc(&g_hook_hits);

	if (s->op == WIND_HOOK_PROBE_OP) {
		regs->regs[0] = WIND_HOOK_PROBE_MAGIC;
		return 1;
	}

	atomic64_inc(&g_hook_reqs);
	ret = wind_dispatch_ioctl(s->op, s->arg);
	regs->regs[0] = (unsigned long)ret;
	return 1;
}

static struct kretprobe g_hook_krp = {
	.kp.symbol_name = "__arm64_sys_prctl",
	.entry_handler	= wind_hook_entry,
	.handler	= wind_hook_ret,
	.data_size	= 0,
	.maxactive	= 32,
};

static const char *const wind_hook_syms[] = {
	"__arm64_sys_prctl",
	"__se_sys_prctl",
	"sys_prctl",
};

int wind_hook_install(void)
{
	int i;

	if (READ_ONCE(g_hook_on))
		return 0;
	for (i = 0; i < ARRAY_SIZE(wind_hook_syms); i++) {
		int r;

		memset(&g_hook_krp, 0, sizeof(g_hook_krp));
		g_hook_krp.kp.symbol_name = wind_hook_syms[i];
		g_hook_krp.entry_handler = wind_hook_entry;
		g_hook_krp.handler = wind_hook_ret;
		g_hook_krp.maxactive = 32;
		r = register_kretprobe(&g_hook_krp);
		if (r == 0) {
			WRITE_ONCE(g_hook_on, true);
			pr_info(WIND_HOOK_PFX "prctl hook 就绪 (%s, opt=0x%x, 无设备节点/无 netlink)\n",
				wind_hook_syms[i], WIND_HOOK_OPT);
			return 0;
		}
		g_hook_krp.kp.addr = NULL;
		pr_warn(WIND_HOOK_PFX "挂 %s 失败 %d\n", wind_hook_syms[i], r);
	}
	pr_err(WIND_HOOK_PFX "所有 prctl 符号都挂不上, 通讯不可用\n");
	return -ENOENT;
}

void wind_hook_remove(void)
{
	if (!READ_ONCE(g_hook_on))
		return;
	WRITE_ONCE(g_hook_on, false);
	unregister_kretprobe(&g_hook_krp);
	g_hook_krp.kp.addr = NULL;
	pr_info(WIND_HOOK_PFX "已卸载\n");
}

int wind_hook_state(void)
{
	return READ_ONCE(g_hook_on) ? 1 : 0;
}
