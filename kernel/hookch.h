#ifndef _WIND_HOOKCH_H_
#define _WIND_HOOKCH_H_

#include <linux/types.h>

#define WIND_HOOK_OPT		0x5744u
#define WIND_HOOK_PROBE_OP	0xFFFFFFFFu
#define WIND_HOOK_PROBE_MAGIC	0x57444F4Eu

int  wind_hook_install(void);
void wind_hook_remove(void);
int  wind_hook_state(void);

#endif
