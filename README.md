# MoleSignal Node Agent

`molesignal-node-agent` 是 MoleSignal 官方的 Linux 节点 Agent，用 Rust 编写，内核侧基于
CO-RE eBPF。它在每个节点上常驻，承担两类角色：

- **节点可观测性**：主机与容器指标、内核事件、AutoTracing 自动诊断、按需诊断工具，以及
  continuous profiling。
- **NPM 基石的数据采集器**：在节点侧采集网络数据，作为 NPM 的基础数据来源。覆盖网卡、
  qdisc、RDMA 与 DCB 统计，TCP/UDP 协议栈计数与 socket 状态，内核丢包（dropwatch），
  TCP 重传，接收路径分阶段时延，以及链路、LACP 与发送队列超时事件；网络指标按主机和
  每个容器的网络命名空间分别采集。

指标走 OTLP Metrics、事件走 OTLP Logs、profile 以 canonical pprof 上传，全部写入
MoleSignal。Agent 可以独立运行（standalone），也可以注册到 MoleSignal 控制面接受配置下发
与诊断任务（managed）。

## 能力一览

共 50 项能力，`molesignal-node-agent capabilities` 输出完整清单（依赖、开销级别、输出名和
实现状态）。

| 类别 | 能力 |
| --- | --- |
| 网络指标 | `netdev`、`netdev_qdisc`、`netdev_hw`、`netdev_dcb`、`netdev_rdma_link`、`netstat`、`sockstat`、`tcp_memory`、`arp` |
| 网络事件 | `dropwatch`、`tcp_retransmit`、`net_rx_latency`、`netdev_events`、`netdev_bonding_lacp`、`netdev_txqueue_timeout` |
| CPU / 调度 | `cpu_util`、`cpu_stat`、`loadavg`、`runqlat`、`softirq`；事件 `softirq_tracing`、`softlockup`、`hungtask` |
| 内存 | `memory_free`、`memory_vmstat`、`memory_events`、`memory_buddyinfo`、`memory_reclaim`；事件 `oom`、`memory_reclaim_events` |
| 存储 | `diskio`、`iolatency`、`mountpoint_perm` |
| 硬件 | 事件 `ras`（MCE、EDAC、GHES、PCIe AER 等硬件错误） |
| AutoTracing | `cpusys`、`cpuidle`、`dload`、`memburst`、`iotracing`：超过阈值时自动抓火焰图、D 状态栈、内存大户或 IO 归因 |
| 按需工具 | `dropwatch`、`tcpshark`（TCP 重传）、`iotracing`、`perf`（on-CPU / off-CPU / 内存分配，Java、Python） |
| Profiling | 常驻 on-CPU / off-CPU profiling，按容器拆分上传 |

GPU / NPU 加速卡采集（Ascend、MetaX）在清单中标记为暂缓。

## 运行要求

- Linux x86_64 或 aarch64，内核 ≥ 4.18 且开启 BTF（`/sys/kernel/btf/vmlinux`）。缺少某个
  探针时只有对应 collector 降级，agent 照常运行。
- glibc ≥ 2.28（EL8、Debian 11、Ubuntu 20.04 及以上）。
- root，或 [deploy/kubernetes/README.md](deploy/kubernetes/README.md) 列出的 capability 集合
  （`BPF`、`PERFMON`、`SYS_ADMIN`、`SYS_RESOURCE`、`SYS_PTRACE` 等，每项都写明了用途）。

`molesignal-node-agent doctor` 会逐项检查内核、BTF、权限、挂载、cgroup、容器运行时、
intake 连通与鉴权、磁盘和时钟。

## 快速开始

### systemd

```sh
sudo deploy/systemd/install.sh install ./molesignal-node-agent --no-start
sudo vi /etc/molesignal-node-agent/agent.env     # 至少设置 MS_ENDPOINT
sudo install -m 0600 agent.token /etc/molesignal-node-agent/token
sudo systemctl start molesignal-node-agent
```

`install.sh` 还支持 `upgrade`（新版本先校验配置，健康检查失败自动回滚）、`rollback`、
`uninstall` 和 `status`，配置模板见 [deploy/systemd/agent.env.example](deploy/systemd/agent.env.example)。

### Kubernetes

```sh
kubectl apply -f deploy/kubernetes/node-agent.yaml   # 先改 ConfigMap 里的 MS_ENDPOINT 和镜像 tag
kubectl -n molesignal create secret generic molesignal-node-agent-token --from-file=token=./agent.token
```

DaemonSet 需要的宿主命名空间、挂载与 capability 逐项说明见
[deploy/kubernetes/README.md](deploy/kubernetes/README.md)。

### 容器

```sh
docker run -d --name molesignal-node-agent --privileged --pid=host --network=host \
  -e MS_ENDPOINT=https://<molesignal>:4317 -e MS_TOKEN_PATH=/etc/molesignal-node-agent/token \
  -v /etc/molesignal-node-agent/token:/etc/molesignal-node-agent/token:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /var/lib/molesignal-node-agent:/var/lib/molesignal-node-agent \
  ghcr.io/molesignal/molesignal-node-agent:<version>
```

## 配置

配置只来自 `MS_*` 环境变量，没有配置文件；任何非法值都在启动前报错。
`molesignal-node-agent validate-config` 校验当前配置并打印不含敏感信息的摘要。

### 必填

| 变量 | 说明 |
| --- | --- |
| `MS_ENDPOINT` | OTLP intake 地址，`http(s)://` |
| `MS_TOKEN_PATH` | bearer token 文件，必须存在且权限为 `0600` |

MoleSignal 的 OTLP gRPC 在 4317、HTTP API 在 5080 时，另设 `MS_HTTP_ENDPOINT=http(s)://<host>:5080`，
用于 HTTP 回落与 profile 上传；未设置时两者都用 `MS_ENDPOINT`。

### 常用可选项

| 变量 | 说明 |
| --- | --- |
| `MS_COLLECTORS_ALLOW` / `MS_COLLECTORS_DENY` | 逗号分隔的 collector 名；同一个名字不能同时出现在两边 |
| `MS_LOG_LEVEL` / `MS_LOG_FORMAT` | 日志级别；格式 `text` 或 `json` |
| `MS_HEALTH_ADDR` | health 端点，只允许 loopback，默认 `127.0.0.1:9102` |
| `MS_STATE_DIR` | 状态目录（WAL、AutoTracing 冷却、managed 身份），默认 `/var/lib/molesignal-node-agent` |
| `MS_SPOOL_QUOTA_BYTES` 等 `MS_SPOOL_*` | 本地 WAL 的配额、分段、保留时长与磁盘满策略 |
| `MS_EXPORT_TIMEOUT_MS`、`MS_BATCH_MAX_RECORDS`、`MS_RETRY_*` | 导出超时、批量与重试退避 |
| `MS_SHUTDOWN_TIMEOUT_MS` | 收到 SIGTERM / SIGINT 后的有界退出窗口，默认 10 s |

### Collector 选项

| 变量 | 说明 |
| --- | --- |
| `MS_DROPWATCH_FILTER` | dropwatch 包过滤，默认 `tcp`，设为空值上报全部丢包。支持 tcpdump 子集：`ip ip6 arp tcp udp icmp icmp6`、`[proto] [src\|dst] host/net/port/portrange`、`ether [src\|dst] host MAC`、`ip\|ip6 proto`、`and/or/not`（`&& \|\| !`）与括号；不支持 `tcp[13]` 这类字节偏移 |
| `MS_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS` | 直接内存回收超过该耗时才上报 `memory_reclaim` 事件，默认 900 ms，必须大于 0 |
| `MS_NETDEV_EVENTS_DEVICES` / `MS_NETDEV_HW_DEVICES` / `MS_NETDEV_DCB_DEVICES` | 对应 collector 关注的网卡 |
| `MS_PROFILING_CPU_ENABLED` | 常驻 on-CPU profiling，默认关闭。每个窗口按工作负载拆分上传：容器的 service 依次取 pod 名、容器名、容器 id，其余归入 `host:<主机名>` |
| `MS_PROFILING_OFFCPU_ENABLED` | 常驻 off-CPU profiling，默认关闭，与 on-CPU 共用窗口 |
| `MS_PROFILING_CPU_INTERVAL_SECS` / `MS_PROFILING_CPU_FREQUENCY_HZ` | 窗口长度（默认 10 s）与每 CPU 采样频率（默认 99 Hz，优先硬件 PMU，不可用时回退 cpu_clock） |
| `MS_PROFILING_OFFCPU_MIN_DURATION_US` | off-CPU 最小区间，默认 1000 µs |
| `MS_PROFILING_CPU_MAX_WORKLOADS` | 每窗口最多单独上传的容器数，默认 32，其余并入主机 profile，不丢样本 |

网卡列表用逗号分隔，每项是全匹配正则（`eth0` 精确匹配，`en.*` 匹配一族）。未设置时覆盖全部
网卡，设为空值时不覆盖任何网卡。

**Included / Excluded 过滤**：每个变量是一条非锚定正则。取值必须先命中 Included（若设置），
再不命中 Excluded（若设置），Excluded 优先；设为空值即去掉这条规则。

| 变量 | 作用范围 | 默认 |
| --- | --- | --- |
| `MS_NETDEV_DEVICE_INCLUDED` / `_EXCLUDED` | netdev（主机与容器网络命名空间） | 空 / `^(lo)\|(docker\w*)\|(veth\w*)$` |
| `MS_QDISC_DEVICE_INCLUDED` / `_EXCLUDED` | netdev_qdisc | 空 / 同上 |
| `MS_VMSTAT_INCLUDED_ON_HOST` / `_EXCLUDED_ON_HOST` | `/proc/vmstat` | 22 个常用 key / `total` |
| `MS_VMSTAT_INCLUDED_ON_CONTAINER` / `_EXCLUDED_ON_CONTAINER` | cgroup `memory.stat` | 20 个常用 key / `total` |
| `MS_MEMORY_EVENTS_INCLUDED` / `_EXCLUDED` | cgroup `memory.events` | `watermark_inc\|watermark_dec` / 空 |
| `MS_NETSTAT_INCLUDED` / `_EXCLUDED` | netstat，key 形如 `TcpExt_ListenDrops` | 空 / 空 |
| `MS_MOUNTPOINTS_INCLUDED` | mountpoint_perm | `(^/home$)\|(^/$)\|(^/boot$)` |

### managed 模式

设置 `MS_CONTROL_ENDPOINT` 后，agent 用一次性 enrollment token 向 MoleSignal 控制面注册，
之后以 mTLS 保持控制会话。数据面不变，指标、事件和 profile 照常走上面的 intake。

| 变量 | 说明 |
| --- | --- |
| `MS_CONTROL_ENDPOINT` | 控制面地址，`https://<host>:5086`；未设置即不启用 |
| `MS_ENROLLMENT_TOKEN_PATH` | 一次性 enrollment token 文件，只在尚未注册时读取 |
| `MS_CONTROL_CA_PATH` | 注册时校验控制面证书的 CA；未设置则用公共 Web PKI 根，注册后只信任控制面返回的 CA |
| `MS_CONTROL_SERVER_NAME` | TLS 服务名与地址里的主机名不同时设置 |
| `MS_MANAGED_MAX_TASKS` | 同时运行的托管任务数，1–16，默认 2 |

- **配置下发**：控制面配置带 CA 签名，校验通过后作为本机配置的覆盖项整体生效，观察两个心跳
  间隔，健康没有变差才成为 last-known-good 并持久化，否则自动回滚。可下发的键：
  ```json
  {"collectors": {"allow": [], "deny": ["dropwatch"]},
   "dropwatch_filter": "tcp",
   "memory_reclaim_blocked_threshold_ns": 900000000,
   "profiling": {"oncpu": true, "offcpu": false, "interval_secs": 10,
                 "frequency_hz": 99, "max_workloads": 32, "offcpu_min_duration_us": 1000}}
  ```
- **诊断任务**：`tool`（dropwatch / tcpshark / iotracing / perf）、`profile`，以及
  `autotracing_run`（立即触发一次 cpusys / cpuidle / dload / memburst / iotracing，忽略阈值与
  冷却）。任务产出的事件和 profile 带 `molesignal.task.id`。
- **身份**：私钥（`0600`）、证书与 last-known-good 配置存放在 `$MS_STATE_DIR/control/`，升级
  保留；被吊销时删除身份与私钥。

协议细节见 [docs/control-protocol.md](docs/control-protocol.md)。

## 命令

```sh
molesignal-node-agent run               # 采集主循环
molesignal-node-agent validate-config   # 校验配置并打印非敏感摘要
molesignal-node-agent doctor            # 诊断运行环境
molesignal-node-agent health-check      # 探测本地 /readyz（--endpoint healthz 探存活），供容器探针使用
molesignal-node-agent capabilities      # 打印能力清单
molesignal-node-agent snapshot --ticks 2 --interval-secs 15 [--events]   # 本地跑几轮采集，输出 NDJSON，不导出
molesignal-node-agent version
```

按需工具与常驻 collector、managed 任务共用同一套实现、同一种事件格式：

```sh
molesignal-node-agent tool dropwatch --filter 'tcp and port 443' --duration 60   # 内核丢包
molesignal-node-agent tool tcpshark --tlp --duration 60                          # TCP 重传
molesignal-node-agent tool iotracing --duration 10                               # 按进程 / 文件归因 IO 与 io_schedule 卡顿栈
molesignal-node-agent tool perf --container-id <id> --duration 10 --pprof-out cpu.pb.gz   # on-CPU 火焰图
molesignal-node-agent tool perf --mode offcpu --phase blocked --pid <pid>        # off-CPU：阻塞 / runqueue 时间按栈归因
molesignal-node-agent tool perf --mode physical_usage --probability 10           # 内存分配按栈归因
molesignal-node-agent tool perf --language java --pid <pid> --mode alloc --duration 30    # Java（async-profiler）
molesignal-node-agent tool perf --language python --container-id <id> --duration 10      # Python（py-spy）
```

工具输出 `text` 或 `json`（`--output`），需要 root 与 BTF；Ctrl-C 或 `--duration` 结束，汇总打印到
stderr。

`run` 只暴露 loopback 上的 `GET /healthz`（存活）与 `GET /readyz`（就绪，关闭期间返回 503）。
导出失败的批次先写入本地 WAL，恢复后按幂等批次号补发。

## 架构

```text
bin/node-agent/                  CLI、配置、装配、生命周期、health / doctor、managed 模式
crates/core/host-observe/        Metric / Event / Profile / Resource 领域契约、事件 schema、能力清单
crates/modules/node-observe/     collector、AutoTracing 规则、按需工具、容器归因、控制面状态机
crates/support/node-ebpf/        BPF C 程序、ABI、loader、attach、perf buffer
crates/support/node-platform/    procfs / sysfs / cgroup / 容器运行时 / 符号解析
crates/transport/otlp-exporter/  OTLP gRPC 与 HTTP 回落、pprof 上传、批量、重试、本地 WAL
crates/transport/node-control/   控制面 gRPC、mTLS 身份、配置签名校验
```

依赖方向由 `scripts/check-dep-graph.py` 在 CI 中强制：`core` 不依赖 Linux、Tokio、Tonic 或具体
存储；`node-observe` 只通过 trait 使用 platform、BPF 与 exporter；`node-ebpf` 只处理内核交互与
ABI；`bin/node-agent` 只做装配。设计细节见 [docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md)，
BPF 加载方案见 [docs/adr/0001-bpf-loader.md](docs/adr/0001-bpf-loader.md)。

## 开发

```sh
make build        # cargo build --workspace
make test         # cargo test --workspace
make clippy       # cargo clippy --workspace -- -D warnings
make check-deps   # 依赖方向检查
make gen-abi      # 修改 BPF 事件结构后重新生成 C / Rust ABI 布局锁
```

非 Linux 平台只编译 ABI 类型与错误契约，整个 workspace 都能构建和跑单元测试。Linux 上额外
编译并加载 BPF，需要 clang（LLVM ≥ 12）、bpftool、libelf 与 zlib：

```sh
dnf install clang bpftool elfutils-libelf-devel zlib-devel
```

libbpf 头文件已 vendored 在 `crates/support/node-ebpf/bpf/include/bpf/`（libbpf 1.7.0），
不需要系统的 `libbpf-devel`。BPF 程序以 `-mcpu=v1` 编译，兼容 4.18 内核。

带 `_linux` 后缀的集成测试（例如 `cargo test -p node-ebpf --test oom_linux`）需要 root；
缺少 root、BTF 或 cgroup v2 时跳过并打印原因。

**Soak test**：在 Linux 上以 root 长时间运行 agent，周期性注入限流、断网、token 轮换、重启和
配置变更，并检查 RSS、FD、WAL 积压与 readiness：

```sh
python3 scripts/soak/soak.py run --agent target/release/molesignal-node-agent --out /root/soak/run1
python3 scripts/soak/soak.py report /root/soak/run1
```

`scripts/benchmark-metrics.sh <agent-pid> 60` 采样运行中 agent 的 RSS 与 CPU。

## 发布构建

```sh
scripts/release/build-release.sh          # 本机架构的发布包 → dist/*.tar.gz + SHA256SUMS
scripts/release/build-image.sh            # x86_64 + aarch64 发布包与多架构镜像（OCI 归档）
scripts/release/build-image.sh --push     # 推送镜像到 $IMAGE（默认 ghcr.io/molesignal/molesignal-node-agent）
```

发布版本跟随 MoleSignal 产品版本（构建时通过 `PRODUCT_VERSION` 传入，未设置时用 crate 版本）。
builder 是 AlmaLinux 8，运行时镜像基于 AlmaLinux 9 minimal；发布包附带 CycloneDX SBOM、
`THIRD_PARTY_NOTICES`、`bpf-provenance.json` 与 `BUILDINFO`，`SOURCE_DATE_EPOCH` 固定归档时间戳。

## License

Apache-2.0，见 [LICENSE](LICENSE)。内嵌的 eBPF 程序按内核要求以 `GPL-2.0 OR MIT` 授权；部分
BPF 源文件保留了上游原作者的版权声明。发布包的 SBOM 与 `bpf-provenance.json` 逐项列出。
