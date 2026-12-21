#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/fs.h>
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

/*
 * 读 /proc/kallsyms 取符号地址。
 *
 * 为什么不用 register_kprobe 兜底：arm64 上装 kprobe 要往目标函数首字节写 BRK，
 * 属于"改内核文本"。在带 Gunyah(EL2) 的机器上，文本页受 stage-2 保护，
 * EL1 写进去直接触发 EL2 故障 → 卡死重启（真机实测）。
 * 读文件纯只读，不碰文本、不碰调试寄存器，安全。
 */

/*
 * 读 /proc/kallsyms 取符号地址的路径默认关闭。
 * 原因：kernel_read / filp_open 是 VFS 命名空间符号，在部分设备内核上
 * 根本没有导出，模块加载时直接报 Unknown symbol kernel_read。
 * 构建内核查得到不代表目标设备内核也有 —— 这份模块是跨内核发布的。
 * 需要时用 WIND_USE_VFS_LOOKUP 显式打开，且必须确认目标内核导出这两个符号。
 */
#ifdef WIND_USE_VFS_LOOKUP
/* kernel_read 在 4.14 前后签名不同 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
static inline ssize_t wkr_read(struct file *f, void *buf, size_t len, loff_t *pos)
{
	return kernel_read(f, buf, len, pos);
}
#else
static inline ssize_t wkr_read(struct file *f, void *buf, size_t len, loff_t *pos)
{
	return kernel_read(f, *pos, buf, len);
}
#endif

#else
unsigned long wind_kallsyms_file_lookup(const char *name)
{
	(void)name;
	return 0;
}
#endif
unsigned long wind_kallsyms_file_lookup(const char *name)
{
	struct file *f;
	char *buf;
	loff_t pos = 0;
	ssize_t n;
	unsigned long addr = 0;
	size_t nlen;

	if (!name || !*name)
		return 0;
	nlen = strlen(name);

	f = filp_open("/proc/kallsyms", O_RDONLY, 0);
	if (IS_ERR_OR_NULL(f))
		return 0;

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf) {
		filp_close(f, NULL);
		return 0;
	}

	/* 分块读，处理跨块的半行 */
	{
		size_t used = 0;

		while ((n = wkr_read(f, buf + used, PAGE_SIZE - 1 - used, &pos)) > 0) {
			char *line, *next;

			used += (size_t)n;
			buf[used] = 0;
			line = buf;
			while ((next = strchr(line, '\n')) != NULL) {
				char *sp1, *sp2;

				*next = 0;
				sp1 = strchr(line, ' ');
				sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
				if (sp1 && sp2 && !strncmp(sp2 + 1, name, nlen) &&
				    (sp2[1 + nlen] == 0 || sp2[1 + nlen] == '\t')) {
					addr = simple_strtoul(line, NULL, 16);
					break;
				}
				line = next + 1;
			}
			if (addr)
				break;
			/* 把没消费完的尾巴挪到开头 */
			if (line > buf) {
				size_t rest = used - (size_t)(line - buf);

				memmove(buf, line, rest);
				used = rest;
			}
		}
	}

	kfree(buf);
	filp_close(f, NULL);
	return addr;
}

/*
 * Android 内核把 VFS 的 filp_open / kernel_read 放进了命名空间，
 * 模块必须显式导入，否则 modpost 报：
 *   uses symbol kernel_read from namespace VFS_internal_... but does not import it
 */
#if defined(MODULE_IMPORT_NS) && defined(WIND_USE_VFS_LOOKUP)
/*
 * 6.13 起 MODULE_IMPORT_NS 的实参从裸标识符改成了字符串字面量，
 * 否则报 error: expected ';' after top level declarator。
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
#endif
