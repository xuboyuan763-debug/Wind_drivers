#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <asm/sysreg.h>
#include <asm/esr.h>
#include <linux/version.h>

#include "ptedbg.h"
#include "memory.h"
#include "resolve.h"
#include "devadapt.h"

struct wind_pt_slot {
	struct wind_pt_stat st;
	struct mm_struct *mm;
	struct wind_pte_pin pin;
	pteval_t orig;
	struct task_struct *task;
};

static struct wind_pt_slot g_pt[WIND_PT_MAX];
static DEFINE_MUTEX(g_pt_lock);
static struct kprobe g_fault_kp;
static int g_pt_on;

static struct wind_pt_slot *pt_find(pid_t tgid, u64 va)
{
	int i;

	for (i = 0; i < WIND_PT_MAX; i++) {
		struct wind_pt_slot *s = &g_pt[i];

		if (!s->st.used)
			continue;
		if (s->st.tgid != tgid)
			continue;
		if (va >= s->st.va && va < s->st.va + s->st.len)
			return s;
	}
	return NULL;
}

/*
 * 页表级异常来自我们改写的 PTE：命中后记录现场，
 * 临时恢复原 PTE 让这一次访问通过，再靠硬件单步回到正常执行。
 */
static int pt_fault_handler(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned long far;
	u64 pc = instruction_pointer(regs);
	struct wind_pt_slot *s;
	pid_t tgid = current->tgid;

	asm volatile("mrs %0, far_el1" : "=r"(far));

	mutex_lock(&g_pt_lock);
	s = pt_find(tgid, far);
	if (s) {
		s->st.hits++;
		s->st.last_pc = pc;
		s->st.last_x0 = regs->regs[0];

		/* 恢复原 PTE，让被拦的那次访问完成 */
		if (s->pin.valid)
			wind_pte_pin_write(&s->pin, s->st.va, ~(pteval_t)0, s->orig);
	}
	mutex_unlock(&g_pt_lock);
	return 0;
}

int wind_pt_add(pid_t tgid, u64 va, u64 len, u32 kind)
{
	struct wind_pt_slot *s = NULL;
	struct task_struct *task = NULL;
	struct mm_struct *mm;
	int i, r = -ENOMEM;

	if (!len)
		return -EINVAL;

	mm = wind_get_mm_by_tgid(tgid, &task);
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_pt_lock);
	for (i = 0; i < WIND_PT_MAX; i++) {
		if (!g_pt[i].st.used) {
			s = &g_pt[i];
			break;
		}
	}
	if (!s) {
		r = -ENOSPC;
		goto out;
	}

	r = wind_pte_pin(mm, (unsigned long)va, &s->pin);
	if (r)
		goto out;
	s->orig = wind_pte_pin_get(&s->pin);

	/* 去掉写权限（只读），写访问即触发异常 */
	wind_pte_pin_write(&s->pin, (unsigned long)va,
			   (pteval_t)PTE_WRITE, 0);

	s->mm = mm;
	s->task = task;
	s->st.used = 1;
	s->st.tgid = tgid;
	s->st.va = va;
	s->st.len = len;
	s->st.kind = kind;
	s->st.hits = 0;
	r = 0;
out:
	mutex_unlock(&g_pt_lock);
	if (r) {
		mmput(mm);
		wind_put_task(task);
	}
	return r;
}

int wind_pt_del(pid_t tgid, u64 va)
{
	struct wind_pt_slot *s;
	int r = -ENOENT;

	mutex_lock(&g_pt_lock);
	s = pt_find(tgid, va);
	if (s) {
		if (s->pin.valid)
			wind_pte_pin_write(&s->pin, s->st.va, ~(pteval_t)0,
					   s->orig);
		wind_pte_unpin(&s->pin);
		memset(&s->st, 0, sizeof(s->st));
		if (s->mm)
			mmput(s->mm);
		wind_put_task(s->task);
		memset(s, 0, sizeof(*s));
		r = 0;
	}
	mutex_unlock(&g_pt_lock);
	return r;
}

void wind_pt_clear(void)
{
	int i;

	for (i = 0; i < WIND_PT_MAX; i++) {
		struct wind_pt_slot *s = &g_pt[i];

		if (!s->st.used)
			continue;
		wind_pt_del(s->st.tgid, s->st.va);
	}
}

int wind_pt_query(struct wind_pt_stat *out, int max)
{
	int i, n = 0;

	if (!out)
		return -EINVAL;

	mutex_lock(&g_pt_lock);
	for (i = 0; i < WIND_PT_MAX && n < max; i++) {
		if (!g_pt[i].st.used)
			continue;
		out[n++] = g_pt[i].st;
	}
	mutex_unlock(&g_pt_lock);
	return n;
}

int wind_pt_init(void)
{
	static const char *const syms[] = {
		"do_page_fault", "do_mem_abort", "do_translation_fault",
	};
	unsigned long a = wind_resolve_sym_each(syms, ARRAY_SIZE(syms));

	memset(&g_fault_kp, 0, sizeof(g_fault_kp));
	g_fault_kp.pre_handler = pt_fault_handler;
	if (a)
		g_fault_kp.addr = (kprobe_opcode_t *)a;
	else
		g_fault_kp.symbol_name = "do_page_fault";

	if (register_kprobe(&g_fault_kp)) {
		pr_info("wind-ptedbg: 挂不上页错误探针，跳过\n");
		return -ENOENT;
	}
	g_pt_on = 1;
	pr_info("wind-ptedbg: 就绪\n");
	return 0;
}

void wind_pt_exit(void)
{
	if (!g_pt_on)
		return;
	wind_pt_clear();
	unregister_kprobe(&g_fault_kp);
	g_pt_on = 0;
}
