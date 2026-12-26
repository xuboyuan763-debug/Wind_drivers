#ifndef _WIND_BRKBP_H_
#define _WIND_BRKBP_H_
#include <linux/types.h>
#include <linux/mm_types.h>

struct wind_brk_point {
	int      used;
	pid_t    tgid;
	u64      va;
	u32      orig;
	u32      imm;
};

int  wind_brk_arm(pid_t tgid, u64 va, u32 imm);
int  wind_brk_disarm(pid_t tgid, u64 va);
int  wind_brk_clear_all(void);
int  wind_brk_count(void);
struct wind_abi_hit_item;
int  wind_brk_wait_quiescent(pid_t tgid, u64 va, int timeout_ms);
int  wind_brk_hits(struct wind_abi_hit_item *out, int max);
int  wind_brk_handler_init(void);
void wind_brk_handler_exit(void);
#endif
