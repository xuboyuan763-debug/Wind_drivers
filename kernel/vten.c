#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/smp.h>
#include <linux/cpumask.h>
#include <linux/version.h>
#include <asm/sysreg.h>

#include "vten.h"

#ifndef CNTKCTL_EL0VCTEN
#define CNTKCTL_EL0VCTEN 0x2UL
#endif

#define VTEN_MAX_CPU 32

static u64 g_saved[VTEN_MAX_CPU];
static int g_on;

static void vten_off_fn(void *info)
{
	unsigned int cpu = smp_processor_id();
	u64 v;

	(void)info;
	if (cpu >= VTEN_MAX_CPU)
		return;
	v = read_sysreg(cntkctl_el1);
	g_saved[cpu] = v;
	write_sysreg(v & ~(u64)CNTKCTL_EL0VCTEN, cntkctl_el1);
	isb();
}

static void vten_on_fn(void *info)
{
	unsigned int cpu = smp_processor_id();
	u64 v;

	(void)info;
	if (cpu >= VTEN_MAX_CPU)
		return;
	v = g_saved[cpu];
	if (!v)
		return;
	write_sysreg(v, cntkctl_el1);
	isb();
	g_saved[cpu] = 0;
}

int wind_el0vten_disable(void)
{
	if (g_on)
		return 0;
	on_each_cpu(vten_off_fn, NULL, 1);
	g_on = 1;
	return 0;
}

void wind_el0vten_restore(void)
{
	if (!g_on)
		return;
	on_each_cpu(vten_on_fn, NULL, 1);
	g_on = 0;
}

int wind_el0vten_state(void)
{
	return g_on;
}
