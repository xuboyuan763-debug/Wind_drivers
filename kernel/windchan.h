#ifndef _WIND_RTCHAN_H_
#define _WIND_RTCHAN_H_
#include <linux/types.h>
int wind_chan_install(unsigned long handler);
void wind_chan_remove(void);
int wind_chan_state(void);
#endif
