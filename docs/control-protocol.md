# Node Agent 控制协议（managed 模式）v1

- 状态：agent 侧已实现（M4.3）：状态机 `node-observe::control`，wire 绑定 `node-control`
  crate（proto vendored 于 `proto/molesignal/node/control/v1/node_control.proto`，与 MoleSignal
  控制面同一份），驱动 `bin/node-agent/src/managed.rs`；任务执行覆盖 `tool`、`profile`（perf 的字段去掉
  `tool`）与 `autotracing_run`（见 §7.1）；配置为 schema v1（见 §6）
- 范围：MoleSignal 控制面与 `molesignal-node-agent` 之间的注册、身份、心跳、配置下发、
  任务租约、结果确认、证书轮换、drain 与吊销
- 不在范围：采集数据。metrics / events / profiles 永远走现有 OTLP/pprof exporter，控制
  通道不得成为第二套数据接入协议（技术方案 7.1）

## 1. 设计约束

1. **独立 inventory 与任务类型**：Node Agent 不复用 Synthetic Agent 的 inventory、
   注册表或 task type；节点任务类型是封闭枚举（第 7 节），不接受任意命令。
2. **agent 主动连接**：只有 agent → 控制面的出站连接；控制面不需要访问节点。
3. **最小信任**：enrollment token 只能换取一次身份；之后一切请求凭 mTLS 客户端证书。
4. **幂等**：每个可重放的消息都带唯一键（配置 revision、`task_id` + `attempt`、结果
   `result_id`），重复投递不产生重复效果。
5. **断连自治**：控制面不可达时 agent 继续以最后一次生效的配置采集和导出；租约到期的
   任务本地取消，不会无限运行。
6. **standalone 与 managed 同一数据面**：managed 只改变配置与任务的来源，collector、
   exporter、WAL 完全相同。

## 2. 传输

- gRPC over TLS 1.3，mTLS；服务 `molesignal.node.control.v1.NodeControl`。
- 单个双向流 `Session(stream AgentMessage) returns (stream ControlMessage)` 承载心跳、
  租约、结果与指令；`Enroll` 与 `RotateCertificate` 是独立的一元调用（enroll 时还没有
  客户端证书）。
- 断流后 agent 指数退避重连（1 s 起，封顶 5 min，±20 % 抖动）。

## 3. 版本与兼容

- `protocol_version = "<major>.<minor>"`，当前 `1.0`。agent 在 `Hello` 中携带，控制面在
  `Welcome` 中回复它选择的版本。
- **major 必须一致**，不一致时控制面以 `UNSUPPORTED_PROTOCOL` 关闭会话，agent 进入
  `Incompatible`，按 standalone 规则继续运行并在 `doctor` 中报告。
- **minor 只做增量**：新增字段与新增消息类型；接收方忽略未知字段、未知 capability 与
  未知可选消息；删除或改语义必须升 major。
- 能力协商：agent 在 `Hello.capabilities` 中列出支持的 task kind 与特性开关；控制面只下发
  双方都声明支持的内容。

## 4. Enrollment 与身份

```
Enroll(EnrollRequest{ enrollment_token, csr_pem, host_id, boot_id, agent_version,
                      protocol_version, capabilities })
  -> EnrollResponse{ node_id, certificate_pem, ca_bundle_pem, not_after }
```

- enrollment token 由控制面签发：绑定 org、可选节点标签、过期时间、最大使用次数（默认 1）。
- agent 本地生成密钥（`0600`），只发送 CSR；私钥永不出节点。
- `node_id` 是控制面分配的稳定 ID；身份文件 `identity.json`（node_id、证书路径、
  not_after）存于 state dir，**升级与卸载默认保留**（与 WAL 同策略）。
- 同一 `host_id` 重复 enroll：控制面吊销旧证书并签发新证书（重装场景），审计记录。

## 5. 会话与心跳

```
AgentMessage::Hello{ node_id, protocol_version, agent_version, capabilities,
                     applied_config_revision, active_leases[], pending_results[] }
ControlMessage::Welcome{ protocol_version, heartbeat_interval, desired_config_revision,
                         server_time }
AgentMessage::Heartbeat{ seq, applied_config_revision, health, collector_states,
                         active_leases[] }
ControlMessage::HeartbeatAck{ seq, desired_config_revision, lease_renewals[], server_time }
```

- 心跳间隔由控制面给出（默认 30 s）；连续 3 个间隔无 `HeartbeatAck` 视为断连。
- `server_time` 用于时钟偏差告警（偏差 > 60 s 时在 health 中报告），**不用于**改本地时钟。
- `Hello` 带上未确认结果与在持租约，用于重连后对账（第 7.4 节）。

## 6. 配置下发

```
ControlMessage::ConfigUpdate{ revision, config, signature }
AgentMessage::ConfigStatus{ revision, state: APPLIED | REJECTED | ROLLED_BACK, reason }
```

- `revision` 单调递增（u64）。agent **只应用比当前生效版本更新的 revision**；
  重复或更旧的 revision 直接回复当前状态，不重复应用。
- 应用流程：schema 校验 → 原子切换（新旧 collector 集合在同一 tick 边界替换）→ 观察
  grace 窗口（默认 2 个心跳间隔）→ health 未退化则标记为 last-known-good 并回复
  `APPLIED`；校验失败回复 `REJECTED`（当前配置不变）；grace 内 health 退化则回退到
  last-known-good 并回复 `ROLLED_BACK`。
- last-known-good 持久化在 state dir；断连重启后以它启动。
- **配置 schema v1**（与 MoleSignal 控制面约定，控制面不透明存储、按节点 revision 自增）：所有键可选，
  未下发的键沿用 agent 本机的环境变量或默认值；未知键拒绝。

  ```json
  {"collectors": {"allow": ["..."], "deny": ["..."]},          // MS_COLLECTORS_ALLOW / DENY
   "dropwatch_filter": "tcp",                                   // MS_DROPWATCH_FILTER
   "memory_reclaim_blocked_threshold_ns": 900000000,            // MS_MEMORY_RECLAIM_BLOCKED_THRESHOLD_NS
   "profiling": {"oncpu": true, "offcpu": false,                // MS_PROFILING_CPU_ENABLED / OFFCPU_ENABLED
                 "interval_secs": 10, "frequency_hz": 99,       // MS_PROFILING_CPU_INTERVAL_SECS / FREQUENCY_HZ
                 "max_workloads": 32,                           // MS_PROFILING_CPU_MAX_WORKLOADS
                 "offcpu_min_duration_us": 1000}}               // MS_PROFILING_OFFCPU_MIN_DURATION_US
  ```

  agent 把它作为本机配置的覆盖项整体校验（任一项不合法即 REJECTED，绝不部分应用），grace 窗口内
  "应用失败或 degraded 的 collector 增多"视为健康退化。

## 7. 任务租约

### 7.1 任务类型（封闭枚举）

`autotracing_run`（手动触发某个 AutoTracing 规则的诊断动作）、`profile`（定时长
profiling）、`tool`（`dropwatch` / `tcpshark` / `iotracing` 等库化工具的一次性运行）。
不存在"执行任意命令"的任务。

`task_id` 是 UUID，同时作为任务产出事件的 `molesignal.task.id`（同一任务的各 attempt
共用）。`tool` 任务的 `spec`（`node_observe::tools::ToolSpec::from_json`，未知字段一律
拒绝，`duration_secs` 必须在 1..=3600）：

```json
{"tool": "dropwatch", "filter": "tcp and port 80", "duration_secs": 60,
 "max_events_per_second": 100, "devices": ["eth0"]}           // 或 "devices_excluded"
{"tool": "tcpshark", "mode": "retransmit", "enable_tlp": false,
 "filter": "port 443", "duration_secs": 60, "max_events_per_second": 100}
{"tool": "iotracing", "duration_secs": 10, "devices": ["259:3"], "max_stack": 10,
 "max_process": 10, "max_files_per_process": 5, "schedule_threshold_ms": 100}
{"tool": "perf", "duration_secs": 10, "container_id": "c86df4740fab", "frequency_hz": 99}  // 或 "pid"
```

iotracing 与 perf 是快照工具：窗口结束时各产出一条 `iotracing` / `perf` 事件（不接受
filter / 限速）。perf 另把完整 pprof 经 profile intake 上传（on-CPU `cpu_on` / off-CPU
`cpu_off`，带 task id；service：容器目标为容器 id、进程目标为 `pid:<pid>`、整机为
`host:<主机名>`），`perf` 事件体的 `profile` 字段引用它，`TaskResult.artifact_refs` 含
`pprof:sha256:<hex>`。

运行期间每条记录作为对应 schema 的事件（`dropwatch` / `tcp_retransmit`，
`source: "tools"`，带 task id）走正常数据面；`TaskResult.summary` 是运行汇总
（events / rate_limited / bpf_rate_limited / filtered / lost_samples）。

`autotracing_run` 的 `spec`（`node_observe::autotracing_run::AutotracingRunSpec`，未知字段拒绝）：

```json
{"rule": "cpusys"}                       // cpusys | cpuidle | dload | memburst | iotracing
{"rule": "dload", "container_id": "c86df4740fab"}   // 仅 cpuidle / dload；完整 id 或唯一前缀
```

立即触发一次该规则的诊断动作：不看阈值、不看冷却，也不改规则的冷却状态。产出与规则自动触发
相同 schema 的 `host_autotracing` 事件，带 task id，事件体另加 `"trigger": "manual"`。cpusys / cpuidle
还会上传 pprof（带 task id），事件体的 `profile` 字段引用它，`artifact_refs` 含 `pprof:sha256:<hex>`。
`TaskResult.summary` 是一行运行汇总，例如 `cpusys: host system CPU 12% over 10s, 4321 samples`。各规则的
手动语义：

| rule | 动作 | 说明 |
| --- | --- | --- |
| `cpusys` | 整机采样一个规则窗口（10 s） | `system_percent` 按窗口计算，delta 为 0 |
| `cpuidle` | 对一个容器采样一个规则窗口（10 s） | 未给 `container_id` 时先采样 1 s，选总 CPU 最高且通过规则过滤器的容器（并列取较小 id）；百分比按窗口计算 |
| `dload` | 抓一个容器及宿主机的 D 状态栈 | 未给 `container_id` 时选 D 状态任务最多的容器；`load_avg` / `dload_avg` 是瞬时任务数 |
| `memburst` | 当前 top RSS 进程与 anon 数据 | 不存在窗口，`anon_window_oldest_bytes` 取当前值 |
| `iotracing` | 跑一个 trace 窗口（10 s） | `reason_snapshot` 取窗口内 util 最高的磁盘，`type: "manual"` |

以下情况任务 FAILED，`summary` 写明原因：spec 不合法；`container_id` 用在 cpusys / memburst /
iotracing 上；指定的容器不存在、前缀有歧义；节点上没有可选容器；采样或 trace 无法挂载。窗口进行中
收到 `LeaseCancel` 时提前结束，结果为 CANCELLED。

### 7.2 消息

```
ControlMessage::LeaseOffer{ task_id, attempt, kind, spec, lease_expires_at, deadline }
AgentMessage::LeaseAccept{ task_id, attempt } | LeaseReject{ task_id, attempt, reason }
HeartbeatAck.lease_renewals[]: { task_id, attempt, lease_expires_at }
ControlMessage::LeaseCancel{ task_id, attempt }
AgentMessage::TaskResult{ result_id, task_id, attempt, status, summary, artifact_refs[] }
ControlMessage::ResultAck{ result_id }
```

### 7.3 规则

- **接受条件**：kind 在已声明能力内、并发与配额未满、`lease_expires_at` 未过、未处于
  draining；否则 `LeaseReject`（原因：`UNSUPPORTED_KIND` / `QUOTA` / `DRAINING` /
  `EXPIRED`）。
- **续约**：控制面在 `HeartbeatAck` 中为仍有效的租约给出新的 `lease_expires_at`；
  agent 侧租约到期（本地单调时钟计时）即取消本地任务并上报 `LEASE_EXPIRED`。
- **幂等**：`(task_id, attempt)` 唯一。重复的 offer：运行中 → 再次 `LeaseAccept`；已完成
  → 重发已存的 `TaskResult`，不重跑（对应 `TaskExecutor` 的幂等语义）。新的 `attempt`
  才代表重试。
- **结果**：`result_id = <task_id>/<attempt>`；结果在收到 `ResultAck` 前保存在 state dir，
  重连后在 `Hello.pending_results` 中声明并重发；大输出只上报 artifact 引用（经 pprof /
  OTLP 数据面上传）。

### 7.4 重连对账

控制面比较 `Hello` 中的在持租约与自己的视图：已被控制面取消或过期的 → `LeaseCancel`；
控制面已收到结果的 → 对 `pending_results` 直接 `ResultAck`。

## 8. 证书轮换

- agent 在证书剩余有效期 < 1/3 时调用 `RotateCertificate(csr_pem)`（凭当前证书鉴权），
  拿到新证书后原子替换文件，下次重连生效；失败按退避重试直至过期。
- 证书过期仍未轮换成功：会话不可建立，agent 进入 `Expired`，继续本地采集，`doctor` 报告。

## 9. Drain 与吊销

```
ControlMessage::Drain{ deadline }        AgentMessage::Drained{}
ControlMessage::Revoke{ reason }
```

- **Drain**（维护、下线前）：停止接受新租约，在 deadline 内等待在跑任务结束，到期取消
  剩余任务，送完待确认结果后回复 `Drained`；采集与导出不受影响。
- **Revoke**（节点下线、凭证泄露）：立即取消所有托管任务，删除身份与私钥，丢弃待确认
  结果，进入 `Revoked` 终态；不再尝试重连，需重新 enroll。数据导出凭 standalone token
  （若配置）继续，否则停止。

## 10. Agent 侧状态机

```
Unenrolled --Enroll ok--> Enrolled --Welcome(同 major)--> Connected --Drain--> Draining
                            ^   |                         |   |                   |
                            |   +--Welcome(major 不同)--> Incompatible            |
                            +------- 心跳 3 次未确认 / 断流（退避重连）-------+-------+
Enrolled/Connected --证书过期--> Expired --轮换成功--> Enrolled
任意状态 --Revoke--> Revoked（终态，清除身份；仅重新 enroll 可回到 Enrolled）
```

证书轮换不是独立状态：剩余有效期 < 1/3 时发出一次 `RotateCertificate` 动作，会话保持
`Connected`。Draining 期间心跳照常，空闲或到 deadline 时发出一次 `Drained`。

实现：`node-observe::control::{session, config, lease}`，全部为确定性的纯状态机（时间
显式传入），覆盖上述每条转移、幂等与边界的测试见各模块。

## 11. 控制面侧（MoleSignal，另行实现）

独立的 Node Agent inventory（node_id、org、host_id、版本、capabilities、最后心跳、
applied revision、collector 状态）；IAM（enrollment token 签发/吊销、节点只读/操作权限）；
审计（enroll、配置下发、任务、drain、revoke）；按 org/节点的任务配额。跨 org 隔离以
证书中的 org 绑定为准。
