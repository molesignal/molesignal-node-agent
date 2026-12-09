# molesignal-node-agent：技术设计

本文描述 `molesignal-node-agent` 的设计目标、架构、数据契约、生命周期与安全模型。
使用方式见 [README](../README.md)，控制面协议见 [control-protocol.md](control-protocol.md)，
BPF 加载方案见 [ADR 0001](adr/0001-bpf-loader.md)。

## 1. 定位

`molesignal-node-agent` 是 MoleSignal 官方的 Linux 节点 Agent，用 Rust 编写，内核侧基于
CO-RE eBPF，承担两类角色：

- **节点可观测性**：主机与容器指标、内核事件、AutoTracing 自动诊断、按需诊断工具和
  continuous profiling。
- **NPM 基石的数据采集器**：在节点侧采集网卡、qdisc、RDMA/DCB、协议栈计数、socket
  状态、内核丢包、TCP 重传、接收路径时延与链路事件，作为 NPM 的基础数据来源。

核心决策：

1. 独立产物 `molesignal-node-agent`。Synthetic 探测的 `probe-agent` 与 AI Mole Agent
   各自独立，不承载主机采集。
2. 内核侧使用 CO-RE BPF C，用户态全部为 Rust（加载、采集、关联、规则、缓冲、导出与
   控制）。
3. 指标走 OTLP Metrics 写入 `host-metrics`；内核事件与 AutoTracing 结果走 OTLP Logs
   写入 `host-events`；profile 以 canonical pprof 写入 MoleSignal Profiles。MoleSignal
   是唯一事实源，agent 不提供第二套数据出口。
4. 节点只发起出站连接，不暴露采集或控制端口；本地只有 loopback health。

## 2. 目标与非目标

### 2.1 目标

- 覆盖主机、容器、内核事件、AutoTracing、按需工具与 continuous profiling。
- 在 MoleSignal 中形成 `host metric -> kernel event -> process/container profile ->
  trace/log` 的同一时间轴与实体关联。
- 支持 Linux kernel 4.18+、`x86_64` 与 `aarch64`；实际支持范围以自动化兼容矩阵为准。
- 提供 systemd 与 Kubernetes DaemonSet 两种正式部署方式。
- 凭证、权限与本地缓存满足最小权限要求。
- 每个 collector 有可验证的数据契约、fixture 测试、性能基线与能力清单条目。

### 2.2 非目标

- 不把 BPF C 改写为 Aya/eBPF Rust。
- 不把 `probe-agent`、Mole Agent 与节点采集器合并。
- 不提供 Elasticsearch、本地文件或 Prometheus scrape 等第二数据出口。
- 不支持 Windows、macOS 节点采集（非 Linux 平台只为开发编译与单元测试）。

## 3. 能力模型

全部能力登记在机器可读的能力清单
`crates/core/host-observe/data/capability-manifest-v1.toml` 中，每项声明种类、默认启用、
依赖、开销级别、canonical 输出名与实现状态；`molesignal-node-agent capabilities` 打印同一
清单。测试拒绝重名条目，也拒绝没有理由的暂缓条目。

| 种类 | 能力 |
|---|---|
| 网络指标 | `netdev`、`netdev_qdisc`、`netdev_hw`、`netdev_dcb`、`netdev_rdma_link`、`netstat`、`sockstat`、`tcp_memory`、`arp` |
| 网络事件 | `dropwatch`、`tcp_retransmit`、`net_rx_latency`、`netdev_events`、`netdev_bonding_lacp`、`netdev_txqueue_timeout` |
| CPU / 调度 | `cpu_util`、`cpu_stat`、`loadavg`、`runqlat`、`softirq`；事件 `softirq_tracing`、`softlockup`、`hungtask` |
| 内存 | `memory_free`、`memory_vmstat`、`memory_events`、`memory_buddyinfo`、`memory_reclaim`；事件 `oom`、`memory_reclaim_events` |
| 存储 | `diskio`、`iolatency`、`mountpoint_perm` |
| 硬件 | 事件 `ras`；加速卡 `ascend_npu`、`metax_gpu`（暂缓） |
| AutoTracing | `cpusys`、`cpuidle`、`dload`、`memburst`、`iotracing` |
| 按需工具 | `dropwatch`、`tcpshark`、`iotracing`、`perf` |
| Profiling | native on-CPU / off-CPU / 内存分配；Java（async-profiler）、Python（py-spy） |

开销级别：`none` 为 procfs/sysctl 读取；`low` 为周期性 netlink/sysfs/ethtool 读取；
`medium` 为带事件 map 的 BPF 探针或子进程采样；`high` 为阈值触发的 perf 采样与火焰图。

## 4. 架构

```mermaid
flowchart LR
  subgraph K["Linux node"]
    S["procfs / sysfs / cgroup / runtime"]
    B["CO-RE BPF C"]
    R["Rust collectors and rules"]
    N["Normalization + entity context"]
    W["Bounded local WAL"]
    X["OTLP / pprof exporter"]
    S --> R
    B --> R
    R --> N --> W --> X
  end

  subgraph M["MoleSignal"]
    I["Authenticated intake"]
    P["WAL / Parquet / object store"]
    Q["SQL / PromQL / Profiles"]
    C["Correlation / alerts / dashboards"]
    I --> P --> Q --> C
  end

  X -->|"metrics: host-metrics"| I
  X -->|"logs: host-events"| I
  X -->|"canonical pprof"| I
```

采用端口与适配器结构：collector 只产出领域类型，不直接依赖 Tonic、HTTP、磁盘或服务端
schema；exporter 与本地 WAL 是可替换适配器。collector 可以用 fixture 测试，完整数据契约
也可以在不加载 BPF 的情况下验证。

### 4.1 代码布局

```text
bin/node-agent/                  CLI、配置、装配、生命周期、health / doctor、managed 模式
crates/core/host-observe/        Metric / Event / Profile / Resource 领域契约、事件 schema、能力清单
crates/modules/node-observe/     collector、AutoTracing 规则、按需工具、容器归因、控制面状态机
crates/support/node-ebpf/        BPF C 程序、ABI、loader、attach、perf buffer
crates/support/node-platform/    procfs / sysfs / cgroup / 容器运行时 / 符号解析
crates/transport/otlp-exporter/  OTLP gRPC 与 HTTP 回落、pprof 上传、批量、重试、本地 WAL
crates/transport/node-control/   控制面 gRPC、mTLS 身份、配置签名校验
```

约束（`scripts/check-dep-graph.py` 在 CI 中强制）：

- `core` 不依赖 Linux、Tokio、Tonic 或具体存储。
- `node-observe` 只通过 trait 使用 platform、BPF 与 exporter 端口。
- `node-ebpf` 只处理内核交互与 ABI，不包含指标命名或事件业务规则。
- `bin/node-agent` 只做 composition root，不放 collector 实现。
- 同一功能的多文件实现放入专属模块目录；单个生产 Rust 文件不超过 500 行。
- BPF skeleton 与 ABI 绑定由构建工具生成，禁止手改。

## 5. BPF 与 Linux 平台

### 5.1 用户态加载器

使用 `libbpf-rs` + `libbpf-cargo`，理由与验证记录见 ADR 0001。要点：

- BPF C 保持 CO-RE，以 `-mcpu=v1` 编译，兼容 kernel 4.18 verifier。
- libbpf 头文件 vendored，编译 BPF 不依赖系统 `libbpf-devel`。
- verifier 拒绝、attach target 缺失、BTF/tracefs 缺失与 lost samples 分别映射为独立错误，
  错误信息指出具体 collector 与恢复方法。

### 5.2 BPF 资产

- C ABI 的唯一事实源是 `bpf/include/abi/*.h`；`abi-layout.json` 锁定 size/align/offset，
  Rust 侧编译期断言，解码走显式 little-endian 字节层，不用 `transmute`。
- 以 perf buffer 作为 kernel 4.18 基线，不为 ring buffer 收窄内核兼容范围。
- attach 与 map 资源由 RAII 持有：先停读，再 detach，最后关闭 map/FD。
- 每个 collector 独立降级，一个可选 kprobe 缺失不会让 agent 退出。

### 5.3 License

仓库为 Apache-2.0。BPF 程序的 `SEC("license")` 按内核要求声明 `GPL` 或 `Dual MIT/GPL`；
部分 BPF 头文件另有 LGPL-2.1/BSD-2-Clause 标识。要求：

- 保留各源文件的版权、SPDX 与 NOTICE 信息。
- 区分源代码许可证与 BPF kernel license 声明，二者不能互相替代。
- 发布产物附带 CycloneDX SBOM、`THIRD_PARTY_NOTICES` 与 `bpf-provenance.json`。

## 6. 数据契约

### 6.1 资源与关联字段

所有信号共享同一套稳定实体字段：

| 实体 | Canonical fields |
|---|---|
| host | `host.id`, `host.name`, `host.arch`, `os.type`, `os.version`, `kernel.version`, `host.boot.id` |
| location | `cloud.region`，以及部署自定义的低基数 location labels |
| Kubernetes | `k8s.cluster.name`, `k8s.node.name`, `k8s.namespace.name`, `k8s.pod.uid`, `k8s.pod.name`, `k8s.container.name` |
| container | `container.id`, `container.name`, `container.runtime` |
| process | `process.pid`, `process.executable.name`, `process.command`（受脱敏与长度限制） |
| agent | `service.name=molesignal-node-agent`, `service.version`, `molesignal.collector.name` |

`host.id` 使用稳定的 machine identity；`host.boot.id` 用于识别重启与 counter reset。
容器与 Pod 以 ID/UID 关联，不以可变名称作为唯一键。命令行、路径与环境变量默认不全量
采集，避免泄露凭证。

### 6.2 Metrics

目标 stream 为 `host-metrics`，通过 `stream-name` metadata/header 选择。canonical 指标名
统一为 `molesignal_host_*`。每个 metric 声明 name、description、unit、kind、temporality、
monotonic、start-time 来源、labels 与 reset 规则。

- 瞬时值输出 OTLP Gauge，不写 temporality/monotonic。
- 自开机以来只增的内核计数输出 OTLP Sum：`is_monotonic=true`、
  `AGGREGATION_TEMPORALITY_CUMULATIVE`，start time 与真实累计区间一致。
- collector 自己计算的区间增量输出 DELTA，每点带准确的区间起止时间。
- 可增可减的总和使用非 monotonic Sum，不伪装成 counter。
- agent、主机或底层 counter reset 开启新的连续 run，reset 后的数值不沿用旧 start time。
- bucket/zone 类数据以带 label 的 series 输出。

MoleSignal 保存 `metric_kind`、`metric_temporality`、`metric_monotonic` 与
`metric_start_time_unix_nano`，并按 temporality 计算 `rate/irate/increase`。验收覆盖
cumulative reset、DELTA retry、temporality 切换与同 timestamp 重放。

### 6.3 Events

目标 stream 为 `host-events`。每个内核事件或 AutoTracing 结果对应一个 OTLP LogRecord：
发生时间写 `time_unix_nano`，agent 实际观察时间写 `observed_time_unix_nano`。

| Field | Meaning |
|---|---|
| `event.schema_version` | 当前为 `1` |
| `event.id` | agent 生成、retry 中保持不变的 UUIDv7 |
| `event.domain` | `host.kernel`、`host.autotracing` 或 `host.tool` |
| `event.name` | `oom`、`tcp_retransmit`、`cpuidle` 等稳定名称 |
| `event.kind` | `anomaly`、`state_change`、`sample`、`task_result` |
| `severity_text` / `severity_number` | collector 显式映射的严重度 |
| `body` | 有界的结构化 JSON payload（上限 256 KiB） |
| `molesignal.collector.name` | 产生事件的 collector |
| `molesignal.task.id` | AutoTracing 或托管任务存在时填写 |

顶层同时带 6.1 节的资源字段。每类事件的 payload 是显式的 Rust struct 并带 schema
version。profile、pcap、火焰图等大对象不进入 LogRecord，事件只保存摘要与 artifact
reference（如 `pprof:sha256:<hex>`）。

### 6.4 Profiles

- profile 编码为 canonical pprof，写入 `POST /api/v1/profiles/upload`。
- labels 至少包含目标 workload、host/container/process identity、language、profile type、
  CPU/内存模式、采样频率与 task ID。
- `service.name` 表示被分析的 workload：容器依次取 pod 名、容器名、容器 id，其余归入
  `host:<主机名>`；采集器身份单独写 `profiler.agent.name=molesignal-node-agent`。
- 常驻 profiling 每个窗口按 workload 拆分上传，超过上限的容器并入主机 profile，不丢样本。

### 6.5 投递、重试与幂等

节点到服务端采用有界的本地 segment WAL，进程崩溃与短期断网后可恢复，语义为
at-least-once：

1. 每个批次在首次生成时得到稳定的批次号，序列化进 WAL，重试不重新生成；批次号随请求
   以 `molesignal-batch-id` metadata/header 发送，供 intake 去重。
2. ACK 只在服务端明确接受后推进；永久错误进入 dead-letter 并暴露原因。
3. 模拟“服务端已提交但响应丢失”时，`increase` 结果与事件数量不翻倍。

WAL 配置总容量、segment 大小、最大保留时间与磁盘满策略。任何丢弃都按 signal 与
collector 计数并发出健康事件，不静默丢数据。

## 7. 生命周期与安全

### 7.1 运行模式

- **standalone**：`MS_*` 环境变量配置 + MoleSignal Service Account API token。
- **managed**：设置 `MS_CONTROL_ENDPOINT` 后，用一次性 enrollment token 注册，之后以 mTLS
  保持控制会话，接收签名配置、诊断任务（`tool`、`profile`、`autotracing_run`）、证书轮换、
  drain 与吊销。

两种模式下数据都走同一个 OTLP/pprof exporter，控制通道不承载数据。

### 7.2 CLI 与本地接口

```text
molesignal-node-agent run
molesignal-node-agent validate-config
molesignal-node-agent doctor
molesignal-node-agent health-check
molesignal-node-agent capabilities
molesignal-node-agent snapshot
molesignal-node-agent tool <dropwatch|tcpshark|iotracing|perf>
molesignal-node-agent version
```

`run` 只在 loopback 上提供 `GET /healthz` 与 `GET /readyz`（关闭期间返回 503）。

### 7.3 Linux 权限

- 新内核使用 `CAP_BPF`、`CAP_PERFMON`，必要时 `CAP_NET_ADMIN`；kernel 4.18 没有细分
  capability，部署模板写明为什么需要 `CAP_SYS_ADMIN`。
- Kubernetes DaemonSet 只读挂载必要的 `/proc`、`/sys`、cgroup、tracefs/debugfs 与符号路径，
  不默认挂载可写的 host root。
- runtime socket、host PID/network namespace 按 collector 声明，不需要时不授予。
- token 与私钥文件权限为 `0600`，状态目录为 `0700`；日志不打印 bearer、私钥、command
  environment 或完整敏感路径。
- AutoTracing 与按需任务有并发、时长、CPU、内存、输出大小与冷却的硬限制。

## 8. 配置

- 配置只来自 `MS_*` 环境变量（managed 模式下叠加控制面下发的签名配置），任何非法值在
  启动前报错。
- collector 使用 allowlist/denylist 与明确的默认状态；启动时输出每个 collector 的
  `enabled/disabled/degraded/unsupported` 及原因。
- 阈值、单位与时间窗口为强类型，拒绝负值、溢出与互相矛盾的规则。
- managed 配置原子切换，观察健康后成为 last-known-good，变差时自动回滚。
- 可选硬件库动态加载，缺少 SDK 只禁用对应 collector。
- 高基数 container/process labels 有预算，超限时报告具体字段与被丢记录数。

## 9. 服务端依赖

agent 依赖 MoleSignal 提供：

- OTLP HTTP/gRPC Bearer 鉴权，以 `stream-name` 选择 `host-metrics`、`host-events`。
- metrics kind/monotonic/temporality/start-time 全链路保留，包括 compaction 与 PromQL。
- 按 `molesignal-batch-id` 的批次去重。
- host event 的推荐 schema/index，以及 host/container 跨信号关联查询、默认 dashboard 与
  alert。
- Profiles 接口接受 canonical pprof，并能按 host/container/task 过滤。
- managed 模式的 Node Agent inventory、enrollment、mTLS、配置版本、任务 lease、配额与审计。

## 10. 发布与运维

- 发布版本跟随 MoleSignal 产品版本，每次 MoleSignal 发布按固定 commit 构建 agent。
- 发布包与镜像覆盖 `x86_64`、`aarch64`，附带 SBOM、`THIRD_PARTY_NOTICES`、
  `bpf-provenance.json` 与 `BUILDINFO`，归档时间戳固定。
- systemd 安装脚本支持 upgrade（先校验配置，健康检查失败自动回滚）、rollback 与 uninstall。
- collector 可单独关闭；回滚 agent 不删除 WAL、身份与诊断信息。

## 11. 验收标准

### 11.1 正确性

- 能力清单中每一项都有实现状态，暂缓项写明理由。
- 所有 metric 的 kind/unit/temporality/monotonic/reset 有 fixture 测试；DELTA 与 cumulative
  的 `rate/irate/increase` 端到端结果正确。
- 所有事件有 versioned schema、稳定 event ID、准确的发生/观察时间与完整的
  host/container 上下文。
- profile 能被 MoleSignal 解析、查询与渲染。

### 11.2 兼容性

- kernel 4.18 与一个现代 LTS kernel，分别覆盖 `x86_64` 与 `aarch64`。
- bare metal 与 Kubernetes；cgroup v1/v2 与容器运行时组合写入测试矩阵。
- 缺少 BTF、tracepoint、kprobe、硬件 SDK 或 runtime metadata 时给出可操作的降级结果。

### 11.3 性能与可靠性

- 默认 collector 集合记录 CPU、RSS、启动时间、BPF lost samples、导出延迟与 spool IO 的
  基线，回归需要书面结论。
- BPF/事件热路径有 benchmark 或可重复的压力测试。
- 断网、进程崩溃、节点重启、服务端限流与响应丢失后，WAL 可恢复且不重复计算 DELTA；
  长时间 soak test 检查 RSS、FD、WAL 积压与 readiness。
- 磁盘满、服务端永久拒绝与 malformed BPF record 均可观测，不会导致崩溃循环。

### 11.4 安全与运维

- DaemonSet 与 systemd 权限逐项说明；镜像与发布包附带 SBOM。
- 凭证轮换不丢数据；吊销后 agent 不能继续写入或接收任务。
- `doctor` 能定位 kernel capability、挂载、BTF、tracefs、endpoint、鉴权、磁盘与时钟问题，
  且不泄露 secret。
