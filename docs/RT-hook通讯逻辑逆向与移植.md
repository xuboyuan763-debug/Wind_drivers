# RT-hook_ioctl 1.1 通讯逻辑逆向 & 移植方案

样本：`RT-hook_ioctl1.1修复重启新增兼容/5.10.sh`（Rust 刷入器，内含 AArch64 内核模块）
提取：模块 ELF 位于偏移 65669，大小 2,898,840 字节
vermagic：`5.10.252-gcce213662e6a-dirty SMP preempt mod_unload modversions aarch64`

## 一、结论先行：它为什么不会"刷入即重启"

模块**自带完整 CFI 元数据**（Android clang 的 cfi-icall）：

```
__cfi_check / __cfi_check_fail
__typeid__ZTSFvvE_global_addr
__typeid__ZTSFiiE_global_addr
__typeid__ZTSFiiiE_global_addr
__typeid__ZTSFimmP7pt_regsE_global_addr      ← int f(int, int, struct pt_regs*)
```

GKI 的 `do_one_initcall(mod->init)`、kprobe 回调、hook 分发都是**间接调用**，
CFI 会校验目标函数的类型哈希。我们的模块没有这些元数据 → 校验失败 → BUG → 重启。
这与 `init_level`、hook 装没装完全无关，所以"任何 level 都崩"。

## 二、它依赖的内核符号（机制指纹）

```
register_kprobe / unregister_kprobe      ← kprobe 兜底
stop_machine                            ← 文本改写时停所有 CPU
__set_fixmap / __flush_icache_range     ← 映射可写页 + 刷 icache
copy_to_kernel_nofault / copy_to_kernel_nofault
_stext / _end / cpu_hwcaps              ← 内核地址空间范围与能力
access_process_vm / __arch_copy_from_user / __arch_copy_to_user
```

## 三、hook 框架（自有函数）

```
hook_alloc                可执行内存分配器（"executable allocator=%px"）
branch_absolute           生成绝对跳转（adrp/br 或 ldr x16,br）
branch_from_to / branch_func_addr / branch_func_addr_once
hook_patch_text           真正的写入口（stop_machine + fixmap + icache）
hook_chain_add / hook_chain_install   链式安装
fp_hook_wrap / fp_hook_unwrap         函数指针替换（fp=function pointer）
bypass_cfi / bypass_kcfi              ★ CFI 绕过
brk_point_init / enable_brk_bp / disable_brk_bp
brk_break_handler / brk_rebind_code_page / brk_wait_context_quiescent
el0vten_off_on_cpu / el0vten_restore_on_cpu   ← 关 EL0 调试陷入，防断点被用户态触发
```

`hook_chain_install` 反汇编（0x2094）：

```
x0 = chain
  ldr x0, [x0, #8]        // 目标函数地址
  add x1, x19, #0x40      // stub 缓冲
  ldr w2, [x19, #32]      // 补丁长度
  bl  hook_patch_text(addr, stub, len, 1)
```

`bypass_kcfi` 反汇编（0x41d0）：遍历一张 **0x28 字节 × 7 项**的表
（`name, addr, ... , flag@+36`），对 flag==0 的项调用
`m_kallsyms_lookup_name(name)` 取地址并回填，再据此改写 CFI 校验点。

## 四、通讯入口

字符串证据：`"Failed to hook sys_ioctl, rc = %d"`、`sys_ioctl`
→ 它 hook 的是 **`sys_ioctl`**（不是 sys_call_table，也不是 prctl）。
协议与我们早期实现一致：**fd 编码操作码**（601..630），请求指针放第二参数。

## 五、移植清单（按依赖顺序）

1. **必须先解决 CFI**（否则任何调用都崩）
   - 让 5.10 的构建启用 `CONFIG_CFI_CLANG`（依赖 LTO；
     arm64 5.10 无 `ARCH_SUPPORTS_LTO_CLANG_THIN`，只能 FULL）
   - 或改为 Android 预编译 clang（`aosp-clang`）编模块，命名/元数据与 RT 一致
   - 验收：`readelf -sW wind.ko | grep __cfi_check` 必须存在
2. **文本改写层**：`hook_patch_text` 等价实现
   - `stop_machine` + `__set_fixmap` 建可写别名页 + `__flush_icache_range`
   - 比我们现在 `wind_patch_kernel_text` 更稳（当前方案在大页/RO 下可能静默失败）
3. **跳转生成**：`branch_absolute`（±128MB 内 adrp+br，超出用 `ldr x16,#8; br x16` 8+8 字节槽）
4. **CFI 绕过**：`bypass_cfi/bypass_kcfi` —— 修改 `__cfi_check` 分发表或目标函数前的类型哈希，
   使内核的间接调用能通过校验（RT 用 7 项表，逐项 kallsyms 解析）
5. **通讯层**：hook `sys_ioctl` → `if (fd - 0x259 <= 0x1d)` 分发 → 解析请求结构
6. **兜底**：kprobe 版本（`register_kprobe` on `__arm64_sys_ioctl`）

## 六、当前差距

| 项 | RT | 我们 |
|---|---|---|
| CFI 元数据 | 有（cfi-icall） | **无** ← 崩溃根因 |
| 改写方式 | stop_machine + fixmap | patch_kernel_text（会静默失败） |
| 入口 | `sys_ioctl` | sys_call_table / kprobe（都被 CFI 拦） |
| 调试寄存器 | el0vten 关闭 | ipibp 直接写 MDSCR |

## 七、下一步（最小可验证）

先只做第 1 步：产出带 `__cfi_check` 的 `.ko`。
只要 `readelf` 能看到 `__cfi_check`，即使 hook 全关（`init_level=-1`），
加载也不会再重启 —— 那就是决定性验证。

## 八、九个版本逐一对上（逆向结果）

| 脚本 | 模块大小 | vermagic | CFI 形态 | 入口 |
|---|---|---|---|---|
| 5.4.sh | 2,495,792 | 5.4.61-qgki-ga9244def8-dirty | cfi-icall + cfi_jt(46) | sys_ioctl |
| 5.4b.sh | 2,476,824 | 5.4.191-g7aac66291bd5-dirty | cfi-icall + cfi_jt(46) | sys_ioctl |
| 5.4c.sh | 2,488,872 | 5.4.191-qgki-g7aac66291bd5-dirty | cfi-icall + cfi_jt(46) | sys_ioctl |
| 5.10.sh | 2,898,840 | 5.10.252-gcce213662e6a-dirty | cfi-icall + cfi_jt(50) | sys_ioctl |
| 5.15.sh | 2,965,736 | 5.15.167tg@gnmtl离-00023-g952e16e5fc48-dirty | cfi-icall + cfi_jt(48) | sys_ioctl |
| 6.1.sh | 2,566,728 | 6.1.112-00034-g226e9f92a06c-dirty | KCFI（__kcfi_typeid_，无 jt） | sys_ioctl |
| 6.6.sh | 2,022,544 | 6.6.57-4k-gd66e9166bfa1-dirty | KCFI | sys_ioctl |
| 6.12.sh | 1,665,800 | 6.12.58-android16-6-maybe-dirty-4k | KCFI | sys_ioctl |
| 6.18.sh | 1,418,552 | 6.18.21-android17-5-maybe-dirty-4k | KCFI | sys_ioctl |

共同点（9/9）：
1. **全部是 CFI 编译产物**（都有 `__cfi_check`），这是它们在任何 GKI 上都不崩的根本
2. **全部 hook `sys_ioctl`**（字符串 "Failed to hook sys_ioctl, rc = %d"）
3. 5.x 用 `cfi-icall + __cfi_jt_*`；6.x 换成 KCFI（`__kcfi_typeid_*`），所以 6.x 无 jt 表
4. 4.x / 5.4 还有 `qgki` 变体（同一内核的不同 config 分支）

## 九、编译目标对齐

按 RT 的版本把 CI 改成同源编译：

| 我们的条目 | 原 kernel_version | 现在 | ref |
|---|---|---|---|
| android12-5.10 | 5.10.198 | **5.10.252** | `android12-5.10.252_r00` |
| android13-5.15 | 5.15.149 | **5.15.167** | `android13-5.15.167_r00` |

配合 `no_lto=0`（Full LTO）+ `CONFIG_CFI_CLANG=y`，产物才可能带 `__cfi_check`/`__cfi_jt_*`。
