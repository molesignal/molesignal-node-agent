# ADR 0001: BPF 用户态库选型

- 日期：2026-08-15
- 状态：**Accepted**
- 相关：[TECHNICAL_DESIGN.md](../TECHNICAL_DESIGN.md) §5

## 背景

agent 的内核侧由 CO-RE BPF C 程序实现（`vmlinux.h` + `BPF_CORE_READ`），用户态需要一个
库来完成 skeleton 生成、加载、attach/read/detach 与可诊断的错误处理。候选为
`libbpf-rs` 与 `aya`。选型以 `oom` 事件的完整闭环作为验证对象：BPF C 程序、ABI、
skeleton、RAII 生命周期与错误诊断。

## 决策

1. **用户态库：libbpf-rs / libbpf-cargo 0.27**（skeleton 生成 + RAII）。
   不选 aya 的理由：aya 要求 BPF 程序以 Rust 编写，而 agent 的 12 个事件 tracer 与多个
   BPF collector 以 C 编写更直接，且能直接使用 `vmlinux*.h` 与 libbpf 生态的宏。
2. **BPF C 保持 CO-RE**，编译参数 `-mcpu=v1`（kernel 4.18 verifier 基线）；
   `__TARGET_ARCH_x86`/`arm64` 选择 vmlinux 架构定义。
3. **ABI 单一事实源**：`bpf/include/abi/*.h`；`scripts/gen-abi-layout.sh` 用 clang 输出
   `abi-layout.json`（提交到仓库），build.rs 生成 Rust consts，`src/abi.rs` 编译期断言
   size/align/offset；CI 跑 `make gen-abi` 检测 C header 漂移。解码走显式 little-endian
   字节层，不用 `transmute`。
4. **探针生命周期**：perf buffer 先停读 → attach links detach → object 关闭 maps/FDs，由
   字段声明顺序与幂等的 `detach()` 保证。
5. **错误诊断**：verifier rejection（带 libbpf log）、attach target missing（ENOENT）、
   kernel/BTF/tracefs feature missing、lost samples 分别映射到 `BpfError` 的独立变体。
6. **vendored libbpf 头文件**（`bpf/include/bpf/`，1.7.0，与 libbpf-sys 同版本）：编译 BPF C
   不依赖系统 `libbpf-devel`。EL8 的 libbpf-devel（0.0.7~0.0.9）缺 `BPF_KPROBE` 等宏；
   系统头与 libbpf-sys 版本漂移也会造成宏与内联定义不一致。这些头的 include 链自包含
   （相对 include + 类型来自 `vmlinux*.h`），不需要系统内核头。

## 验证产物

- `bpf/oom.bpf.c`：OOM 事件程序（`Dual MIT/GPL` license declaration）。
- `bpf/feasibility.bpf.c`：四类代表性探针的最小 attach 程序（kprobe / tracepoint sched /
  tracepoint skb / perf_event software）。
- `src/linux/`：`OomProbe`（attach/poll/take_events/stats/detach）、`FeasibilityProbe`、
  错误分类。
- `tests/oom_linux.rs`：真实 OOM fixture（cgroup2 `memory.max` 限流触发
  `oom_kill_process`，验证 victim pid/comm、limit pages、malformed=0）。
- `tests/feasibility_linux.rs`：四类探针 attach 与 ENOENT 诊断。
- ABI 锁定：`abi-layout.json` + 编译期断言 + `tests/abi.rs`。

## 验证结果

### 跨平台

- `cargo check/test -p node-ebpf` 在 macOS 上通过（ABI 断言与锁定测试）。
- 非 Linux 平台构建不拉入 libbpf-sys（`[target.'cfg(target_os = "linux")']` 门控依赖与
  build.rs）。
- `oom.bpf.c` 与 `feasibility.bpf.c` 以 `-target bpf -D__TARGET_ARCH_{x86,arm64} -mcpu=v1
  -O2 -g` 在双架构各编译出合法 eBPF ELF。

### Linux 内核（AlmaLinux 10 / kernel 6.12，x86_64）

| 项 | 结果 |
|---|---|
| oom load + attach + RAII poll/detach | ✅ `oom_linux::attach_poll_detach_is_raii_and_idempotent` |
| 真实 OOM fixture 产出 typed record | ✅ victim = fixture child，comm/pid/limit pages 齐全，malformed=0 |
| 四类探针 attach | ✅ kprobe / tracepoint sched / tracepoint skb / perf_event |
| 缺失 attach target 诊断 | ✅ `AttachTargetMissing`（真实内核 ENOENT 分类） |
| lost/malformed 诊断 | ✅ malformed 样本被拒且报告字节长度 |

### libbpf-rs 0.27 使用要点

1. **skeleton API**：`SkelBuilder::open()` 需要调用方提供 `MaybeUninit<OpenObject>` 存储
   （skeleton 全程借用）；probe 用 `Box::leak` 提供 `'static` 存储。生成的 skeleton 各有
   顶层 `mod imp`，需放在独立子模块。
2. **Program API**：attach 方法在 `ProgramMut`（`skel.progs.<name>`）上；
   `attach_tracepoint` 第一参数为 `TracepointCategory`；`attach_kprobe` 为
   `(retprobe, name)`；`PerfBuffer` 非 `Sync`（以 `Mutex<Option<_>>` 包装，保持
   `BpfProbe: Send + Sync`）；`poll` 接收 `Duration`。
3. **perf_event_attr**：libc 0.2.189 不再提供 perf 定义，自定义 128 字节 ABI 兼容的
   `perf_event_attr` 与双架构 syscall 号（x86_64 298 / aarch64 241）。
4. **section 名**：libbpf 1.7 不认 `perf_event/software/cpu_clock`，改用裸 `perf_event`，
   type/config 由 attach 时的 attr 决定。
5. **perf raw 样本 padding**：72 字节 payload 经内核 4 字节 size 字与 8 字节对齐后回调长度
   为 76；解码器接受 `[SIZE, SIZE+8)` 长度区间并读取锁定前缀（`_Static_assert` 保证 BPF 侧
   72 字节）。

## 待补验证

| 项 | 说明 |
|---|---|
| kernel 4.18（EL8）运行时 | CO-RE + `-mcpu=v1` 编译侧已锁定，需 4.18 环境补跑加载 |
| aarch64 运行时 | 编译产物已具备，需 arm64 环境补跑加载 |

任一基线不通过时重新评估选型（aya 或混合方案）。

## 风险与注意

- `vmlinux*.h` 是编译期使用的内核 BTF 快照，不代表任意目标内核；CO-RE 在运行时解析，
  目标内核只需开启 BTF。
- kernel 4.18 需要 `CONFIG_DEBUG_INFO_BTF`（RHEL 8.2+ 默认开启）；没有 BTF 的内核加载时报
  `KernelFeatureMissing`，可诊断，不崩溃。
- libbpf-sys 编译期需要 libelf 与 zlib 开发包。
