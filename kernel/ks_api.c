#define pr_fmt(fmt) KBUILD_MODNAME ": ks-api: " fmt

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "ks_api.h"
#include "ks_touch.h"
#include "ks_touch_v2.h"
#include "ks_udp.h"
#include "ks_gyro.h"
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

long ks_api_ksgyro_setup(void __user *arg)
{
	return ks_gyro_setup(arg);
}

long ks_api_ksgyro_motion(void __user *arg)
{
	return ks_gyro_motion(arg);
}

long ks_api_ksgyro_get(void __user *arg)
{
	return ks_gyro_get(arg);
}

long ks_api_ksgyro_disable(void)
{
	return ks_gyro_disable();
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
	int ret;

	uxn_module_init();

	ret = ks_gyro_init();
	if (ret)
		pr_info("ks gyro init: %d (可继续使用 wind 自带 gyro)\n", ret);

	return 0;
}

void ks_api_exit(void)
{
	touch_exit();
	touch_v2_exit();
	udp_capture_exit();
	ks_gyro_exit();
	uxn_module_exit();
}
