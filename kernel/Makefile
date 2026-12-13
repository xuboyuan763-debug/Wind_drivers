# 精简体积: 尺寸优化, 去除 unwinder 表
ccflags-y += -DWIND_BUILD_STAMP='"$(shell date -u +%Y%m%d-%H%M)-$(shell git -C $(src)/.. rev-parse --short HEAD 2>/dev/null || echo nogit)"'
ccflags-y += -Os -fno-unwind-tables -fno-asynchronous-unwind-tables
# 生产构建: 全部日志编译为空 (pr_* / printk / dev_*)
ccflags-y += -include $(src)/windlog.h

# 单模块 wind.ko, 合并全部 .o (外部编译 make M=... modules 产出 wind.ko)
obj-m += wind.o
wind-y := sym.o memory.o process.o entry.o hide.o kgsl.o paras.o clonebp_6.0.o emo_vm.o emo_blob.o ace.o windcfg.o pagehook.o sharemem.o el0t.o modhide.o \
          touch.o udp.o gyro.o uxn.o api.o \
          windlic.o lic_core.o hookch.o ipibp.o
wind-y += rthook.o
# 从 lsnbm/Linux-android-arm64 移植的模块
wind-y += chan_shared.o inlinehook.o vmrw.o resolve.o devadapt.o ptedbg.o
