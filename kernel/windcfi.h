#ifndef _WIND_RTCFI_H_
#define _WIND_RTCFI_H_
#include <linux/types.h>
int  wind_cfi_setup(void);
void wind_cfi_restore(void);
int  wind_cfi_state(void);
#endif
