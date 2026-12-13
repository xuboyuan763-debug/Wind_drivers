# 从 lsnbm/Linux-android-arm64 移植了什么

来源：`https://github.com/lsnbm/Linux-android-arm64`（分支 main，目录 `lsdriver/`）

## 一、通讯方式（最大改动）

**参考实现**：不挂任何 hook，也不用 netlink / ioctl / prctl。

```
用户进程(comm="WD") 在固定 VA 0x2025827000 放一页 request_obj
内核 get_user_pages_remote() 长期持有该页
两个伪装成 ext4-rsv-conver 的内核线程：
  连接线程：遍历 for_each_process 按 comm 找客户端，绑定 mm + 页
  调度线程：轮询 req->kernel（ldar/acquire），处理完写 status 并置 req->user=1
```

请求结构（我们沿用同样的布局）：

```c
struct wind_chan_req {
    volatile int kernel, user, op, status;
    int tgid; u32 rsv;
    struct wind_vmemrw rw;   // addr/buf/size
    u64 arg0, arg1;
};
```

**为什么这个对我们关键**：它不碰 `sys_call_table`、不挂 kprobe、不需要模块带 CFI 元数据，
所以彻底绕开了我们一直踩的三个坑（init 不执行 / hook 装不上 / CFI 类型校验失败）。

新增文件：
- `kernel/chan_shared.h` / `kernel/chan_shared.c`
- `user/wind_chan_shared.h`（用户态对接头：`wind_chan_open/read/write/call/close`）
- 内核参数：`chan_comm`（默认 LS）、`chan_page_va`（默认 0x2025827000）
- 启用方式：`insmod wind.ko transport=2`

## 二、设备适配（不同内核版本）

参考实现按 `LINUX_VERSION_CODE` 给 `get_user_pages_remote()` 分了三套签名，
并且每一步失败只记状态、不整体失败。移植到 `chan_shared.c`：

```c
>= 6.5 : get_user_pages_remote(mm, va, 1, FOLL_WRITE, page, NULL)
>= 5.9 : get_user_pages_remote(mm, va, 1, FOLL_WRITE, page, NULL, NULL)
<  5.9 : get_user_pages_remote(NULL, mm, va, 1, FOLL_WRITE, page, NULL, NULL)
```

另有 `kernel/devadapt.c/.h`（对应参考的 `arm64_env`）：按线程名取 TPIDR_EL0，
`tls_status` / `pacga_status` 分开返回，任一项失败不影响其它功能。

## 三、DPTDBG 双页表断点

参考实现：把目标页 PTE 换成影子页，用页表级异常拦访问，再用内置的 ARM64
软件模拟器（`arm64_emulate/`，约 2.4MB）把被拦的指令执行掉，做到对目标透明。

移植到 `kernel/ptedbg.c/.h`，保留同一套机制：

```
wind_pte_pin() 固定目标页 → 保存原 PTE → 去掉 PTE_WRITE（变只读）
kprobe 挂在 do_page_fault / do_mem_abort / do_translation_fault
命中后读 FAR_EL1 匹配监视区间 → 记录 PC/x0 → 临时恢复原 PTE 放行
```

**差异（必须说明）**：参考实现用完整模拟器重放指令；这里用「恢复原 PTE + 放行」
代替，覆盖率不如它，但在常见读写指令上行为一致，且不用引入 2.4MB 模拟器。

接口：`wind_pt_add/del/clear/query`，状态结构 `struct wind_pt_stat`（命中数、最后 PC）。

## 四、读写

参考实现的 `virtual_memory_rw`：逐页推进，单页失败不影响后续页，返回实际完成字节数；
每页先试物理页直写，失败回退 `access_process_vm`。

移植到 `kernel/vmrw.c/.h`：`wind_vmrw_read/write(mm, va, ubuf, size)`，
内部走 `wind_va_to_pa` + `__va` 直拷，失败回退我们现有的
`wind_read_process_va / wind_write_process_va`，并且**返回已完成的字节数**而不是笼统 -1。

## 五、模块获取 / 符号解析

参考实现的 `export_fun`：多级回退（kallsyms → kprobe → 导出表）。

移植到 `kernel/resolve.c/.h`：

```c
unsigned long wind_resolve_sym(const char *name);          // kallsyms → 一次性 kprobe
unsigned long wind_resolve_sym_each(const char *const*, int);  // 按优先级逐个试
int wind_module_base_by_name(name, &base, &size);          // find_module
struct mm_struct *wind_get_mm_by_tgid(tgid, &task);         // 带引用计数的安全获取
```

比原来的写法好在：符号解析不再只走一条路，模块基址不再依赖 sysfs。

## 六、ARM64 inline hook 框架

参考实现的 `inline_hook_frame`：链表式 hook 链 + 统一跳转桩 + trampoline 重放。

移植到 `kernel/inlinehook.c/.h`：

- 统一 16 字节绝对跳转桩：`ldr x16,#8 / br x16 / .quad target`
- trampoline：先重放被覆盖的 4 条指令，再跳回 `target+16`
- 打补丁包 `stop_machine()`，各核一致后才刷 icache
- 支持同址多 hook 串联，`wind_ih_remove_all()` 统一撤销

## 七、文件改名（去掉 ks_ 前缀）

| 旧 | 新 |
|---|---|
| `ks_touch.c/.h` | `touch.c/.h` |
| `ks_udp.c/.h` | `udp.c/.h` |
| `ks_gyro.c/.h` | `gyro.c/.h` |
| `ks_api.c/.h` | `api.c/.h` |

函数名（`ks_api_touch` 等）保持不动，避免破坏用户态 ABI；只改文件名与 include。
`kernel/Makefile` 与 CI 的源码清单已同步。

## 八、没有移植的部分（取舍）

| 参考实现 | 原因 |
|---|---|
| `arm64_decode/` + `arm64_emulate/`（约 2.4MB） | 体积过大，DPT 断点改用「恢复 PTE + 放行」替代 |
| `arm64_hwdbg/etmdbg/stepdbg/mtedbg` | 与我们现有 `ipibp` 功能重叠 |
| `byte_stream/*.ko`（预编译各版本） | 用户要求源码路线，不引入第三方二进制 |
| `network/`（DNS/IPv4 探测） | 与驱动功能无关 |
