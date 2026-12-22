#ifndef _WIND_RTMEM_H_
#define _WIND_RTMEM_H_
#include <linux/types.h>

int  wind_rt_patch_init(void);
int  wind_rt_patch_text(unsigned long va, const void *buf, size_t len);
bool wind_rt_ng_mappings(void);
#endif
