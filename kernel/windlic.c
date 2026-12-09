/*
 * windlic.c —— 授权校验（编译期注入的授权串 + HMAC 校验 + 到期判断）
 *
 * 为什么日志要自己找 printk：
 *   kernel/Makefile 用 -include windlog.h 把 pr_* / printk 全部编译成空，
 *   授权提示必须能出现在 dmesg/logcat 里，所以这里用 kallsyms 直接取 printk，
 *   绕开 windlog.h 的宏覆盖。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/ktime.h>
#include <linux/errno.h>
#include "compat.h"
#include "sym.h"
#include "lic_core.h"
#include "windlic.h"

/*
 * 授权串与密钥由 tools/lic_inject.py 生成到 kernel/wind_lic_key.h。
 * 该文件不入库（避免把签发密钥提交到公开仓库），没有就当未授权。
 */
#if defined(__has_include)
# if __has_include("wind_lic_key.h")
#  include "wind_lic_key.h"
# endif
#endif

#ifndef WIND_LIC_TOKEN
#define WIND_LIC_TOKEN ""
#endif
#ifndef WIND_LIC_SECRET
static const u8 wind_lic_secret[32] = { 0 };
#else
static const u8 wind_lic_secret[32] = WIND_LIC_SECRET;
#endif

#define LIC_PFX		"[KEY] -> "
#define LIC_MSG_EXPIRED	LIC_PFX "授权已到期请告知作者续费"
#define LIC_MSG_BADSIG	LIC_PFX "授权无效（签名不符），请重新获取"
#define LIC_MSG_EARLY	LIC_PFX "授权尚未生效，请联系作者"
#define LIC_MSG_NONE	LIC_PFX "未注入授权，驱动不可用，请联系作者"

static struct lic_info g_lic;
static bool g_lic_ok;
static u64  g_lic_next_check;
static bool g_lic_warned;

/* 直接用内核 printk，绕开 windlog.h 的宏覆盖 */
static int (*lic_printk)(const char *fmt, ...);

static void lic_raw_printk(const char *s)
{
	if (!lic_printk) {
		unsigned long a = wind_kallsyms_lookup_name("printk");

		if (!a)
			a = wind_kallsyms_lookup_name("_printk");
		lic_printk = (int (*)(const char *, ...))a;
	}
	if (lic_printk)
		lic_printk("%s\n", s);
}

static int lic_check(u64 now)
{
	int r = lic_verify(WIND_LIC_TOKEN, (unsigned long long)now,
			   wind_lic_secret, sizeof(wind_lic_secret), &g_lic);

	if (r == LIC_ERR_NONE) {
		g_lic_ok = true;
		return 0;
	}
	g_lic_ok = false;
	if (WIND_LIC_TOKEN[0] == '\0') {
		lic_raw_printk(LIC_MSG_NONE);
		return -EACCES;
	}
	if (r == LIC_ERR_EXPIRED) {
		lic_raw_printk(LIC_MSG_EXPIRED);
		return -EACCES;
	}
	if (r == LIC_ERR_EARLY) {
		lic_raw_printk(LIC_MSG_EARLY);
		return -EACCES;
	}
	lic_raw_printk(LIC_MSG_BADSIG);
	return -EACCES;
}

int wind_lic_init(void)
{
	u64 now = ktime_get_real_seconds();
	int r = lic_check(now);

	if (r) {
		g_lic_warned = true;
		return r;
	}
	{
		char buf[96];
		int n = scnprintf(buf, sizeof(buf),
				  LIC_PFX "授权有效，剩余 %d 天 (#%u)",
				  lic_remaining_days(&g_lic,
						     (unsigned long long)now),
				  g_lic.key_id);
		buf[n] = '\0';
		lic_raw_printk(buf);
	}
	g_lic_next_check = now + 60;
	return 0;
}

void wind_lic_exit(void)
{
	g_lic_ok = false;
}

bool wind_lic_ok(void)
{
	return READ_ONCE(g_lic_ok);
}

/* ioctl 入口调用：每 60 秒复核一次，过期立刻失效（不必重载驱动） */
int wind_lic_tick(void)
{
	u64 now = ktime_get_real_seconds();

	if (!READ_ONCE(g_lic_ok))
		return -EACCES;
	if (now < READ_ONCE(g_lic_next_check))
		return 0;
	WRITE_ONCE(g_lic_next_check, now + 60);
	if (lic_check(now) != 0) {
		if (!g_lic_warned) {
			g_lic_warned = true;
			lic_raw_printk(LIC_MSG_EXPIRED);
		}
		return -EACCES;
	}
	return 0;
}

void wind_lic_status(char *buf, int len)
{
	int n;
	if (!buf || len <= 0)
		return;
	if (!READ_ONCE(g_lic_ok)) {
		n = scnprintf(buf, len, "unlicensed");
	} else {
		n = scnprintf(buf, len, "ok key=%u tier=%u left=%d",
			      g_lic.key_id, g_lic.tier,
			      lic_remaining_days(&g_lic,
						 (unsigned long long)ktime_get_real_seconds()));
	}
	if (n >= len)
		n = len - 1;
	buf[n] = '\0';
}
