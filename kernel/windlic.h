/*
 * windlic.h —— 驱动授权校验
 *
 * 授权串在编译期由 tools/lic_inject.py 注入 kernel/wind_lic_key.h
 * （未注入时视为未授权，驱动拒绝加载）。
 * 到期/无效时统一提示：
 *     [KEY] -> 授权已到期请告知作者续费
 */
#ifndef _WIND_LIC_H_
#define _WIND_LIC_H_

#include <linux/types.h>

int  wind_lic_init(void);          /* 0=可用，负=拒绝加载（已打印原因） */
void wind_lic_exit(void);
bool wind_lic_ok(void);            /* 当前是否有效 */
int  wind_lic_tick(void);          /* 运行期周期复核：0 正常，-EACCES 已失效 */
void wind_lic_status(char *buf, int len);

#endif /* _WIND_LIC_H_ */
