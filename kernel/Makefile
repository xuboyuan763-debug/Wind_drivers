# 精简体积: 尺寸优化, 去除 unwinder 表
ccflags-y += -DWIND_BUILD_STAMP='"$(shell date -u +%Y%m%d-%H%M)-$(shell git -C $(src)/.. rev-parse --short HEAD 2>/dev/null || echo nogit)"'
KBUILD_CFLAGS := $(filter-out -mgeneral-regs-only,$(KBUILD_CFLAGS))
ccflags-y += -Os -fno-unwind-tables -fno-asynchronous-unwind-tables
# 4.x 内核默认 -std=gnu89，移植来的解码器/执行器用了 C99 的循环内声明，
# 只对 <5 的树放宽到 gnu99，不影响 5.x/6.x
ifeq ($(shell test $(VERSION) -lt 5 && echo yes),yes)
ccflags-y += -std=gnu99
endif
# 生产构建: 全部日志编译为空 (pr_* / printk / dev_*)
ccflags-y += -include $(src)/windlog.h
ccflags-y += -include $(src)/ext/compat_arm64.h

# 单模块 wind.ko, 合并全部 .o (外部编译 make M=... modules 产出 wind.ko)
obj-m += wind.o
wind-y := sym.o memory.o process.o entry.o hide.o kgsl.o paras.o ace.o windcfg.o pagehook.o sharemem.o modhide.o \
          touch.o udp.o gyro.o uxn.o api.o \
          windlic.o lic_core.o hookch.o ipibp.o clonebp_6.0.o el0t.o emo_vm.o emo_blob.o
wind-y += rthook.o
# 从 lsnbm/Linux-android-arm64 移植的模块
wind-y += chan_shared.o inlinehook.o vmrw.o resolve.o devadapt.o ptedbg.o ghost.o vinput.o

# ETMDBG 依赖 TRBE/TSB 与 SMCCC 定义（5.15+ 才齐全），低版本用空实现
ifeq ($(shell test $(VERSION) -gt 5 -o \( $(VERSION) -eq 5 -a $(PATCHLEVEL) -ge 15 \) && echo yes),yes)
wind-y += etmdbg.o
else
wind-y += etmdbg_stub.o
endif

# 移植的 ARM64 解码器 / 指令执行器（完整实现，非替代方案）
ext_objs := ext/arm64_decode/arm64_decode.o \
            ext/arm64_decode/arm64_decode_branch.o \
            ext/arm64_decode/arm64_decode_immediate.o \
            ext/arm64_decode/arm64_decode_ldst.o \
            ext/arm64_decode/arm64_decode_register.o \
            ext/arm64_decode/arm64_decode_simd.o \
            ext/arm64_emulate/emulate_inst.o \
            ext/arm64_emulate/arm64_emulate_branch.o \
            ext/arm64_emulate/arm64_emulate_immediate.o \
            ext/arm64_emulate/arm64_emulate_ldst.o \
            ext/arm64_emulate/arm64_emulate_register.o \
            ext/arm64_emulate/arm64_emulate_simd.o \
            ext/arm64_encode/arm64_encode.o
wind-y += $(ext_objs)

# 体积：分节 + 链接期回收未用代码，并去掉调试信息
ccflags-y += -ffunction-sections -fdata-sections -fno-common
ccflags-y += -UDEBUG


# 链接期回收未被引用的函数/数据段（配合上面的 -ffunction-sections）
ldflags-y += --gc-sections
