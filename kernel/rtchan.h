#ifndef _WIND_RTCHAN_H_
#define _WIND_RTCHAN_H_
#include <linux/types.h>
int wind_rt_chan_install(unsigned long handler);
void wind_rt_chan_remove(void);
int wind_rt_chan_state(void);
#endif
