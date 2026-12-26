#ifndef _WIND_HW_H_
#define _WIND_HW_H_
#include <linux/types.h>
struct wind_abi_brk_info;
struct wind_abi_hit_item;

int  wind_hw_bp_install(const struct wind_abi_brk_info *q);
int  wind_hw_bp_enable(const struct wind_abi_brk_info *q);
int  wind_hw_bp_disable(const struct wind_abi_brk_info *q);
int  wind_hw_bp_clear_all(void);
int  wind_hw_bp_hits(struct wind_abi_hit_item *out, int max);
int  wind_hw_bp_init(void);
void wind_hw_bp_exit(void);
#endif
