#ifndef _WIND_ABI_H_
#define _WIND_ABI_H_

#include <linux/types.h>

/*
 * 原版通道协议 ABI。
 * 全部结构与偏移来自原版模块的 DWARF（.debug_info），不是推测：
 *   HOOK_ATTACH 16 / HOOK_STATUS 72 / COPY_MEMORY 32 / MODULE_BASE 32
 *   HOOK_READ_REG 24 / BRK_BP_INFO 360 / HW_BP_INFO 360
 *   REGS_INFO 272 / BRK_HIT_ITEM 296 / HWBP_HIT_ITEM 296
 *
 * 命令字：ioctl cmd = 0x259 + op，op ∈ [0, 0x1d]（30 个），
 * 由 my_sys_ioctl_replace 的 sub w9,#0x259 / cmp w9,#0x1d 确认。
 */

#define WIND_CMD_BASE	0x259
#define WIND_CMD_MAX	0x1d
#define WIND_OP(cmd)	((cmd) - WIND_CMD_BASE)

/* 断点类型 */
#define WIND_BP_EXEC	0
#define WIND_BP_WRITE	1
#define WIND_BP_READ	2

struct wind_abi_attach {
	s32 pid;		/*   0 */
	u64 target_addr;	/*   8 */
} __packed;			/* 16 */

struct wind_abi_status {
	u8  active;		/*   0 */
	u8  armed;		/*   1 */
	s32 pid;		/*   4 */
	u64 vaddr;		/*   8 */
	u64 target_addr;	/*  16 */
	float rot[3];		/*  24 */
	float stack_rot[3];	/*  36 */
	u32 stack_count;	/*  48 */
	u32 stack_offset;	/*  52 */
	u64 hit_count;		/*  56 */
	u64 captured_x0;	/*  64 */
} __packed;			/* 72 */

struct wind_abi_copy_mem {
	s32 pid;		/*   0 */
	u64 addr;		/*   8 */
	u64 buffer;		/*  16 */
	u64 size;		/*  24 */
} __packed;			/* 32 */

struct wind_abi_module_base {
	s32  pid;		/*   0 */
	char *name;		/*   8 */
	u64  base;		/*  16 */
	s32  index;		/*  24 */
} __packed;			/* 32 */

struct wind_abi_read_reg {
	s32 reg_idx;		/*   0 */
	u64 value;		/*   8 */
	u64 hit_count;		/*  16 */
} __packed;			/* 24 */

struct wind_abi_regs {
	u64 regs[31];		/*   0 .. 247 */
	u64 sp;			/* 248 */
	u64 pc;			/* 256 */
	u64 pstate;		/* 264 */
} __packed;			/* 272 */

struct wind_abi_brk_info {
	s32  pid;		/*   0 */
	u64  addr;		/*   8 */
	s32  type;		/*  16 */
	s32  len;		/*  20 */
	s32  is_write_gp_regs;	/*  24 */
	s32  gp_reg_count;	/*  28 */
	u32  gp_reg_indices[10];	/*  32 */
	u64  gp_reg_values[10];	/*  72 */
	s32  is_write_fp_regs;	/* 152 */
	s32  fp_reg_count;	/* 156 */
	u32  fp_reg_indices[8];	/* 160 */
	u64  fp_reg_values[8];	/* 192 */
	s32  is_write_hw_addr;	/* 256 */
	u64  hw_addr;		/* 264 */
	s32  alignment_mask;	/* 272 */
	s32  reserved[21];	/* 276 .. 359 */
} __packed;			/* 360 */

struct wind_abi_hit_item {
	u64 task_id;		/*   0 */
	u64 hit_addr;		/*   8 */
	u64 hit_time;		/*  16 */
	struct wind_abi_regs regs;	/* 24 */
} __packed;			/* 296 */

struct wind_abi_set_rot {
	float rot[3];		/*   0 */
	float stack_rot[3];	/*  12 */
	u32   stack_count;	/*  24 */
	u32   stack_offset;	/*  28 */
	u64   reserved[4];	/*  32 .. 67 */
} __packed;			/* 68 */


/*
 * 操作码 → 原版处理函数（由 my_sys_ioctl_replace 的跳表 .rodata+0x3a48
 * 解出 30 项，再逐个看各 case 的调用目标确认）。
 */
enum wind_abi_op {
	WIND_OP0  = 0x0,	/* 无独立调用，走状态查询分支 */
	WIND_OP1  = 0x1,	/* write_process_memory        写进程内存 */
	WIND_OP2  = 0x2,	/* 模块基址查询 */
	WIND_OP3  = 0x3,	/* get_hw_bp_hits              硬件断点命中 */
	WIND_OP4  = 0x4,	/* enable_hw_bp */
	WIND_OP5  = 0x5,	/* enable_hw_bp */
	WIND_OP6  = 0x6,	/* disable_hw_bp */
	WIND_OP7  = 0x7,
	WIND_OP8  = 0x8,	/* install_hw_bp */
	WIND_OP9  = 0x9,	/* get_hw_bp_hits */
	WIND_OP10 = 0xa,	/* enable_hw_bp */
	WIND_OP11 = 0xb,	/* clear_all_hw_bps + touch_destroy */
	WIND_OP12 = 0xc,	/* disable_hw_bp */
	WIND_OP13 = 0xd,
	WIND_OP14 = 0xe,	/* hook_do_attach              挂接 */
	WIND_OP15 = 0xf,	/* hook_do_detach + hook_set_rot */
	WIND_OP16 = 0x10,	/* hook_set_rot */
	WIND_OP17 = 0x11,	/* hook_get_status */
	WIND_OP18 = 0x12,	/* hook_get_status */
	WIND_OP19 = 0x13,	/* read_process_memory         读进程内存 */
	WIND_OP20 = 0x14,
	WIND_OP21 = 0x15,	/* install_brk_bp */
	WIND_OP22 = 0x16,	/* get_brk_bp_hits */
	WIND_OP23 = 0x17,	/* enable_brk_bp */
	WIND_OP24 = 0x18,	/* clear_all_brk_bps + clear_all_hw_bps */
	WIND_OP25 = 0x19,	/* disable_brk_bp */
	WIND_OP26 = 0x1a,	/* update_brk_tracking + clear */
	WIND_OP27 = 0x1b,	/* shushu_touch_init */
	WIND_OP28 = 0x1c,	/* shushu_touch_init */
	WIND_OP29 = 0x1d,	/* shushu_touch_destroy */
};

#endif
