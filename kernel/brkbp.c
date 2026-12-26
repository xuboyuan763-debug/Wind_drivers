#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/ptrace.h>
#include <linux/ktime.h>
#include <asm/ptrace.h>
#include <asm/esr.h>
#include <asm/sysreg.h>

#include "brkbp.h"
#include "resolve.h"
#include "el0t.h"
#include "vten.h"
#include "windabi.h"

#define BRK_HIT_RING 64

static struct wind_abi_hit_item g_hits[BRK_HIT_RING];
static u32 g_hit_head, g_hit_cnt;

#define BRK_MAX_POINTS 32

static struct wind_brk_point g_bp[BRK_MAX_POINTS];
static DEFINE_MUTEX(g_bp_lock);
static int g_handler_on;

static u32 brk_insn(u32 imm)
{
	return 0xD4200000u | ((imm & 0xffff) << 5);
}

/*
 * 照原版 brk_rebind_code_page：
 *   读用 flags=0；写用 flags=0x11（FOLL_FORCE|FOLL_WRITE）。
 * 对文件映射的代码页写会触发 COW，得到该进程私有副本 —— 原页不变，
 * 所以内核文本完整性与 EL2 的 stage-2 检查都看不到改动。
 * 每次只动 4 字节，并且必须校验返回值等于 4。
 */
static int bp_write(struct task_struct *task, u64 va, const void *buf, int len)
{
	return access_process_vm(task, (unsigned long)va, (void *)buf, len,
				 FOLL_FORCE | FOLL_WRITE);
}

static int bp_read(struct task_struct *task, u64 va, void *buf, int len)
{
	return access_process_vm(task, (unsigned long)va, buf, len, 0);
}

static struct wind_brk_point *bp_find(pid_t tgid, u64 va)
{
	int i;

	for (i = 0; i < BRK_MAX_POINTS; i++) {
		if (g_bp[i].used && g_bp[i].tgid == tgid && g_bp[i].va == va)
			return &g_bp[i];
	}
	return NULL;
}

int wind_brk_arm(pid_t tgid, u64 va, u32 imm)
{
	struct wind_brk_point *p = NULL;
	struct mm_struct *mm;
	struct task_struct *task = NULL;
	u32 orig, patch;
	int i, r;

	mm = wind_get_mm_by_tgid(tgid, &task);
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_bp_lock);
	if (bp_find(tgid, va)) {
		mutex_unlock(&g_bp_lock);
		wind_put_task(task);
		mmput(mm);
		return -EEXIST;
	}
	for (i = 0; i < BRK_MAX_POINTS; i++) {
		if (!g_bp[i].used) {
			p = &g_bp[i];
			break;
		}
	}
	if (!p) {
		mutex_unlock(&g_bp_lock);
		wind_put_task(task);
		mmput(mm);
		return -ENOSPC;
	}

	r = bp_read(task, va, &orig, 4);
	if (r != 4) {
		mutex_unlock(&g_bp_lock);
		wind_put_task(task);
		mmput(mm);
		return -EFAULT;
	}
	/* 已经是 BRK 就不再重复打（原版有同样的重复判定） */
	if ((orig & 0xffe0001fu) == 0xd4200000u) {
		mutex_unlock(&g_bp_lock);
		wind_put_task(task);
		mmput(mm);
		return -EEXIST;
	}
	patch = brk_insn(imm);
	r = bp_write(task, va, &patch, 4);
	if (r != 4) {
		mutex_unlock(&g_bp_lock);
		wind_put_task(task);
		mmput(mm);
		return -EFAULT;
	}

	p->used = 1;
	p->tgid = tgid;
	p->va = va;
	p->orig = orig;
	p->imm = imm & 0xffff;
	mutex_unlock(&g_bp_lock);

	wind_put_task(task);
	mmput(mm);
	return 0;
}

int wind_brk_disarm(pid_t tgid, u64 va)
{
	struct wind_brk_point *p;
	struct mm_struct *mm;
	struct task_struct *task = NULL;
	int r = -ENOENT;

	mm = wind_get_mm_by_tgid(tgid, &task);
	if (!mm)
		return -ESRCH;

	mutex_lock(&g_bp_lock);
	p = bp_find(tgid, va);
	if (p) {
		if (bp_write(task, va, &p->orig, 4) == 4) {
			memset(p, 0, sizeof(*p));
			r = 0;
		} else {
			r = -EFAULT;
		}
	}
	mutex_unlock(&g_bp_lock);

	wind_put_task(task);
	mmput(mm);
	return r;
}

int wind_brk_clear_all(void)
{
	struct task_struct *task = NULL;
	struct mm_struct *mm;
	int i, n = 0;

	mutex_lock(&g_bp_lock);
	for (i = 0; i < BRK_MAX_POINTS; i++) {
		if (!g_bp[i].used)
			continue;
		mm = wind_get_mm_by_tgid(g_bp[i].tgid, &task);
		if (mm) {
			if (bp_write(task, g_bp[i].va, &g_bp[i].orig, 4) == 4)
				n++;
			wind_put_task(task);
			mmput(mm);
		}
		memset(&g_bp[i], 0, sizeof(g_bp[i]));
	}
	mutex_unlock(&g_bp_lock);
	return n;
}

int wind_brk_count(void)
{
	int i, n = 0;

	mutex_lock(&g_bp_lock);
	for (i = 0; i < BRK_MAX_POINTS; i++)
		if (g_bp[i].used)
			n++;
	mutex_unlock(&g_bp_lock);
	return n;
}

static int brk_dispatch(struct pt_regs *regs)
{
	/*
	 * ESR 不能从 regs->regs[0] 取：那是 x0 的现场值。
	 * arm64 的同步异常处理入口里 ESR 来自 ESR_EL1 系统寄存器，
	 * 由 EL1 直接读（这正是原版 brk_break_handler 的做法）。
	 */
	u64 esr = read_sysreg(esr_el1);
	unsigned long pc = regs->pc;
	u32 imm;
	pid_t tgid = current->tgid;
	int i;

	if (ESR_ELx_EC(esr) != ESR_ELx_EC_BRK64)
		return 0;

		/* BRK64 的 ISS[15:0] 就是断点立即数（ESR_ELx_ISS2_SHIFT 只在部分树里定义） */
	imm = (u32)(esr & 0xffff);
	mutex_lock(&g_bp_lock);
	for (i = 0; i < BRK_MAX_POINTS; i++) {
		if (g_bp[i].used && g_bp[i].tgid == tgid &&
		    g_bp[i].va == (u64)(pc & ~3UL) && g_bp[i].imm == imm) {
			struct wind_abi_hit_item *it =
				&g_hits[g_hit_head % BRK_HIT_RING];
			int r;

			memset(it, 0, sizeof(*it));
			it->task_id = (u64)tgid;
			it->hit_addr = (u64)(pc & ~3UL);
			it->hit_time = ktime_get_ns();
			for (r = 0; r < 31; r++)
				it->regs.regs[r] = regs->regs[r];
			it->regs.sp = regs->sp;
			it->regs.pc = regs->pc;
			it->regs.pstate = regs->pstate;
			g_hit_head++;
			if (g_hit_cnt < BRK_HIT_RING)
				g_hit_cnt++;
			regs->pc = pc + 4;
			mutex_unlock(&g_bp_lock);
			return 1;
		}
	}
	mutex_unlock(&g_bp_lock);
	return 0;
}

int wind_brk_handler_init(void)
{
	int r;

	if (g_handler_on)
		return 0;
	r = wind_el0t_register("brkbp", brk_dispatch);
	if (r)
		return r;
	r = wind_el0vten_disable();
	g_handler_on = 1;
	return r;
}

void wind_brk_handler_exit(void)
{
	if (!g_handler_on)
		return;
	wind_el0t_unregister("brkbp");
	wind_el0vten_restore();
	g_handler_on = 0;
}

int wind_brk_hits(struct wind_abi_hit_item *out, int max)
{
	int i, n = 0;

	if (!out || max <= 0)
		return -EINVAL;
	mutex_lock(&g_bp_lock);
	for (i = 0; i < g_hit_cnt && n < max; i++) {
		u32 idx = (g_hit_head - g_hit_cnt + i) % BRK_HIT_RING;

		out[n++] = g_hits[idx];
	}
	mutex_unlock(&g_bp_lock);
	return n;
}
