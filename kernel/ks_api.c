/*
 * ks_api.c —— KS(1) 移植模块的统一入口实现
 *
 * 移植清单（全部来自 /root/workspace/KS(1)，只改了 include 与挂载方式）：
 *   ks_touch.c     <- touch.c        内核级触摸注入（evdev read 钩子 + proxy fops）
 *   ks_touch_v2.c  <- touch_v2.c     内核级触摸注入 v2（input_event kprobe 缓存池）
 *   ks_udp.c       <- udp_capture.c  UDP 抓包（kprobe ip_rcv/udp 路径 + 环形缓冲）
 *   uxn.c          <- 新增           UXN(EL0 不可执行) 页级拦截接口
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": ks-api: " fmt

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "ks_api.h"
#include "ks_touch.h"
#include "ks_touch_v2.h"
#include "ks_udp.h"
#include "uxn.h"

long ks_api_touch(void __user *arg)
{
	return touch_event(arg);
}

long ks_api_touch_status(void __user *arg)
{
	return touch_get_status(arg);
}

long ks_api_touch_v2(void __user *arg)
{
	return touch_v2_event(arg);
}

long ks_api_udp_init(void __user *arg)
{
	return udp_capture_init(arg);
}

long ks_api_udp_read(void __user *arg)
{
	return udp_capture_read(arg);
}

long ks_api_udp_stop(void)
{
	return udp_capture_stop();
}

long ks_api_uxn(void __user *arg)
{
	return uxn_control(arg);
}

int ks_api_init(void)
{
	uxn_module_init();

	return 0;
}

void ks_api_exit(void)
{
	touch_exit();
	touch_v2_exit();
	udp_capture_exit();
	uxn_module_exit();
}
