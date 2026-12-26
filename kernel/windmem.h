#ifndef _WIND_RTMEM_H_
#define _WIND_RTMEM_H_
#include <linux/types.h>

int  wind_text_patch_init(void);
int  wind_text_patch(unsigned long va, const void *buf, size_t len);
bool wind_ng_mappings(void);
int  wind_data_patch(unsigned long va, const void *buf, size_t len);
#endif
