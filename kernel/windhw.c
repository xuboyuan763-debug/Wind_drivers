#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/errno.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/ptrace.h>
#include <linux/sched/signal.h>
#include <linux/ktime.h>

#include "windhw.h"
#include "windabi.h"
#include "sym.h"
#include "resolve.h"

/*
 * 对应原版 hw_point.c 的 install_hw_bp / enable_hw_bp / disable_hw_bp /
 * clear_all_hw_bps / hw_bp_handler / get_hw_bp_hits。
 *
 * 反汇编要点：
 *   - install_hw_bp 里用 kallsyms 解析了 5 个符号（注册/注销 hw breakpoint 那套），
 *     并且是 find_vpid → get_pid_task → 分配记录 → 挂链表 的流程。
 *   - toggle_bp_registers_directly 虽然直写 dbgbvr0..15，但它先读
 *     id_aa64dfr0_el1 拿断点槽位数；直写是每 CPU 的，会被上下文切换冲掉，
 *     所以走内核 hw_breakpoint 框架（它负责按 CPU 编程）才稳。
 */

#define WIND_HW_MAX	8
#define WIND_HW_HITS	64

struct wind_hw_slot {
	bool used;
	pid_t pid;
	u64 addr;
	u32 type;
	u32 len;
	struct perf_event *ev;
};

static struct wind_hw_slot g_hw[WIND_HW_MAX];
static struct wind_abi_hit_item g_hw_hits[WIND_HW_HITS];
static u32 g_hw_head, g_hw_cnt;
static DEFINE_MUTEX(g_hw_lock);

static void wind_hw_handler(struct perf_event *bp, struct perf_sample_data *data,
			    struct pt_regs *regs)
{
	struct wind_abi_hit_item *it;
	int i;

	if (!regs)
		return;
	it = &g_hw_hits[g_hw_head % WIND_HW_HITS];
	memset(it, 0, sizeof(*it));
	it->task_id = (u64)current->tgid;
	it->hit_addr = regs->pc;
	it->hit_time = ktime_get_ns();
	for (i = 0; i < 31; i++)
		it->regs.regs[i] = regs->regs[i];
	it->regs.sp = regs->sp;
	it->regs.pc = regs->pc;
	it->regs.pstate = regs->pstate;
	g_hw_head++;
	if (g_hw_cnt < WIND_HW_HITS)
		g_hw_cnt++;
}

int wind_hw_bp_init(void)
{
	return 0;
}

static struct wind_hw_slot *wind_hw_find(pid_t pid, u64 addr)
{
	int i;

	for (i = 0; i < WIND_HW_MAX; i++)
		if (g_hw[i].used && g_hw[i].pid == pid &&
		    (!addr || g_hw[i].addr == addr))
			return &g_hw[i];
	return NULL;
}

int wind_hw_bp_install(const struct wind_abi_brk_info *q)
{
	struct perf_event_attr attr;
	struct task_struct *task;
	struct wind_hw_slot *slot = NULL;
	struct perf_event *ev;
	int i, r = 0;

	if (!q || !q->pid)
		return -EINVAL;

	mutex_lock(&g_hw_lock);
	for (i = 0; i < WIND_HW_MAX; i++) {
		if (!g_hw[i].used) {
			slot = &g_hw[i];
			break;
		}
	}
	if (!slot) {
		r = -ENOSPC;
		goto out;
	}

	rcu_read_lock();
	task = get_pid_task(find_vpid(q->pid), PIDTYPE_PID);
	rcu_read_unlock();
	if (!task) {
		r = -ESRCH;
		goto out;
	}

	hw_breakpoint_init(&attr);
	attr.bp_addr = (unsigned long)q->addr;
	attr.bp_len = q->len ? q->len : HW_BREAKPOINT_LEN_4;
	switch (q->type) {
	case 0:
		attr.bp_type = HW_BREAKPOINT_X;
		break;
	case 1:
		attr.bp_type = HW_BREAKPOINT_W;
		break;
	default:
		attr.bp_type = HW_BREAKPOINT_RW;
		break;
	}

	ev = wind_register_user_hw_breakpoint(&attr, wind_hw_handler, NULL, task);
	put_task_struct(task);
	if (IS_ERR_OR_NULL(ev)) {
		r = ev ? PTR_ERR(ev) : -EIO;
		goto out;
	}

	slot->used = true;
	slot->pid = q->pid;
	slot->addr = q->addr;
	slot->type = q->type;
	slot->len = q->len;
	slot->ev = ev;
out:
	mutex_unlock(&g_hw_lock);
	return r;
}

/* enable/disable 走 perf 事件开关，内核框架负责真正写调试寄存器 */
static int wind_hw_toggle(const struct wind_abi_brk_info *q, bool on)
{
	struct wind_hw_slot *s;

	if (!q || !q->pid)
		return -EINVAL;
	mutex_lock(&g_hw_lock);
	s = wind_hw_find(q->pid, q->addr);
	if (!s || !s->ev) {
		mutex_unlock(&g_hw_lock);
		return -ENOENT;
	}
	if (on)
		perf_event_enable(s->ev);
	else
		perf_event_disable(s->ev);
	mutex_unlock(&g_hw_lock);
	return 0;
}

int wind_hw_bp_enable(const struct wind_abi_brk_info *q)
{
	return wind_hw_toggle(q, true);
}

int wind_hw_bp_disable(const struct wind_abi_brk_info *q)
{
	return wind_hw_toggle(q, false);
}

int wind_hw_bp_clear_all(void)
{
	int i;

	mutex_lock(&g_hw_lock);
	for (i = 0; i < WIND_HW_MAX; i++) {
		if (!g_hw[i].used)
			continue;
		if (g_hw[i].ev)
			wind_unregister_hw_breakpoint(g_hw[i].ev);
		memset(&g_hw[i], 0, sizeof(g_hw[i]));
	}
	g_hw_head = 0;
	g_hw_cnt = 0;
	mutex_unlock(&g_hw_lock);
	return 0;
}

void wind_hw_bp_exit(void)
{
	wind_hw_bp_clear_all();
}

int wind_hw_bp_hits(struct wind_abi_hit_item *out, int max)
{
	int i, n = 0;

	if (!out || max <= 0)
		return -EINVAL;
	mutex_lock(&g_hw_lock);
	for (i = 0; i < g_hw_cnt && n < max; i++) {
		u32 idx = (g_hw_head - g_hw_cnt + i) % WIND_HW_HITS;

		out[n++] = g_hw_hits[idx];
	}
	mutex_unlock(&g_hw_lock);
	return n;
}
