# bpf/include

BPF C 编译期头文件。

| 文件 | 说明 |
|---|---|
| `vmlinux.h` | 架构分发的 stub：按 `__TARGET_ARCH_x86`/`__TARGET_ARCH_arm64` include 对应定义 |
| `vmlinux_x86.h` / `vmlinux_arm64.h` | bpftool 从内核 BTF 生成的完整内核类型定义（CO-RE 编译期使用） |
| `bpf_common.h` / `bpf_abi.h` | 编译期常量与 `BPF_ABI_EXPORT` 宏 |
| `abi/*.h` | C ABI 事件结构（唯一事实源，`scripts/gen-abi-layout.sh` 据此生成布局锁） |
| `bpf/` | **vendored libbpf 1.7.0 头文件**（`bpf_helpers.h`、`bpf_helper_defs.h`、`bpf_core_read.h`、`bpf_endian.h`、`bpf_tracing.h`），编译 BPF C 时由 `-I bpf/include` 提供，与 libbpf-sys 的 `libbpf/src/` 同版本 |

`vmlinux*.h` 是随仓库提交的 bpftool 生成产物（2026-08-15 版本），不在本仓库手工编辑；内核
升级后由 `bpftool btf dump file /sys/kernel/btf/vmlinux format c` 重新生成
并整体替换。

`bpf_common.h`、`bpf_abi.h` 与 `abi/*.h` 定义 BPF 与用户态共享的事件结构。agent
只加载自己编译的 BPF 对象，下游依赖的是事件 body 字段名而不是二进制布局，因此事件结构可以演进（例如各事件末尾追加的 `ktime_ns` 发生
时间、oom 的 `occurrence_ns`、hungtask 的 `timeout_secs`）。改结构后运行
`scripts/gen-abi-layout.sh` 重新生成布局锁。

`bpf/` 下的 vendored libbpf 头从 libbpf-sys 1.7.0 的 `libbpf/src/` 原样拷贝
（与运行时链接的 libbpf 同版本），**不**依赖系统 `libbpf-devel`：Alma 8
的 libbpf-devel（0.0.7~0.0.9）头文件过旧，缺少 `BPF_KPROBE` 等宏，且与
libbpf-rs 0.27 的版本不匹配。这些头 include 链自包含（相对 include
`bpf_helper_defs.h` / `bpf_helpers.h`，类型来自 `vmlinux*.h`），因此无需
`linux/bpf.h`、`asm/types.h` 等系统内核头。
