#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/mm.h>
#include <linux/version.h>

#include "resolve.h"
#include "sym.h"

unsigned long wind_resolve_sym(const char *name)
{
	unsigned long a;
	struct kprobe kp;

	if (!name || !name[0])
		return 0;

	/* 1) kallsyms（已导出则最快） */
	a = wind_kallsyms_lookup_name(name);
	if (a)
		return a;

	/* 2) 一次性 kprobe：能拿到未被 kallsyms 暴露的内部符号 */
	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	if (register_kprobe(&kp) == 0) {
		a = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
		if (a)
			return a;
	}
	return 0;
}

unsigned long wind_resolve_sym_each(const char *const *names, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		unsigned long a = wind_resolve_sym(names[i]);

		if (a)
			return a;
	}
	return 0;
}

int wind_module_base_by_name(const char *name, unsigned long *base,
			     unsigned long *size)
{
	/*
	 * find_module 没有 EXPORT_SYMBOL，直接引用会让 insmod 报未知符号。
	 * 这里用 kallsyms 解析函数指针；6.6+ 的 struct module 布局也变了，
	 * 拿到结构体后只读 base/size 两个与布局无关的字段不可靠，
	 * 因此 6.6 及以上统一返回不支持，调用方改走进程侧扫描。
	 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	(void)name; (void)base; (void)size;
	return -EOPNOTSUPP;
#else
	typedef struct module *(*find_module_fn)(const char *);

	static find_module_fn fn;
	struct module *m;

	if (!name)
		return -EINVAL;
	if (!fn) {
		long v = wind_resolve_sym("find_module");

		if (!v)
			return -EOPNOTSUPP;
		fn = (find_module_fn)v;
	}
	m = fn(name);
	if (!m)
		return -ENOENT;
	if (base)
		*base = (unsigned long)m->core_layout.base;
	if (size)
		*size = (unsigned long)m->core_layout.size;
	return 0;
#endif
}

struct mm_struct *wind_get_mm_by_tgid(pid_t tgid, struct task_struct **task_out)
{
	struct task_struct *t;
	struct mm_struct *mm;

	rcu_read_lock();
	t = find_task_by_vpid(tgid);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();

	if (!t)
		return NULL;

	mm = get_task_mm(t);
	if (task_out)
		*task_out = t;
	else
		put_task_struct(t);
	return mm;
}

void wind_put_task(struct task_struct *t)
{
	if (t)
		put_task_struct(t);
}
