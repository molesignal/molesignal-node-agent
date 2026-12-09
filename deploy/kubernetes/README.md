# Kubernetes 部署（DaemonSet）

`node-agent.yaml` 以 DaemonSet 在每个节点运行一个 agent（standalone token 模式）。

```sh
kubectl apply -f node-agent.yaml        # 先改 ConfigMap 里的 MS_ENDPOINT 和镜像 tag
kubectl -n molesignal create secret generic molesignal-node-agent-token --from-file=token=./agent.token
```

## Host namespaces

| 设置 | 原因 |
| --- | --- |
| `hostPID: true` | 读取宿主机所有进程的 `/proc/<pid>`（cgroup 归属、netns、D 状态栈、top RSS），BPF 事件里的 pid 也是宿主机 pid |
| `hostNetwork: true` | 网卡、qdisc、netstat 等指标属于宿主机网络命名空间；health 端点只绑 loopback，探针用 `exec` 在同一网络命名空间内访问 |
| `dnsPolicy: ClusterFirstWithHostNet` | hostNetwork 下仍可解析集群内域名（intake 地址在集群内时） |

## Host mounts

| 挂载 | 模式 | 用途 | 缺失时 |
| --- | --- | --- | --- |
| `/etc/machine-id` | ro | `host.id`（节点身份） | **必需**：否则所有 Pod 读到镜像里的 machine-id，身份冲突 |
| `/etc/os-release` | ro | `os.version` 报宿主机发行版 | 报镜像的发行版 |
| `/var/lib/molesignal-node-agent` | rw | WAL spool、AutoTracing 冷却状态；Pod 重建后继续补发 | 每次重建丢失未送达批次 |
| Secret → `/etc/molesignal-node-agent/token` | ro, 0400 | bearer token（agent 要求仅属主可读） | 启动前配置校验失败 |
| `/sys/kernel/btf` | ro | CO-RE BPF（oom、dropwatch、tcp_retransmit 等） | BPF collector degraded |
| `/sys/kernel/tracing`、`/sys/kernel/debug` | ro | libbpf 解析 tracepoint id；部分内核只有 debugfs 路径 | tracepoint 类 collector degraded |
| `/sys/fs/cgroup` | ro | 容器发现、cgroup 指标、css 同步（只读 `memory.current`） | 无容器维度 |
| `/dev/kmsg` | ro | hungtask/softlockup 读取 SysRq 栈输出 | 栈采集降级为错误文本，事件照发 |
| `/var/run/docker.sock` | ro | 容器名（Docker 节点）；containerd 节点不存在也无妨 | 容器名缺失 |

kubelet 只读端口（`127.0.0.1:10255`）通过 hostNetwork 访问，用于 Pod 名/命名空间；未开启时这些字段缺失，`doctor` 会给出 WARN。

## Capabilities

`drop: [ALL]` 后只加回：

| Capability | 用途 |
| --- | --- |
| `BPF`、`PERFMON` | 加载/挂载 BPF、perf buffer（5.8+） |
| `SYS_ADMIN` | 5.8 以下内核的 BPF；`setns` 读取 netns cookie；读取 `/proc/<pid>/stack` |
| `SYS_RESOURCE` | 旧内核 BPF memlock |
| `SYS_PTRACE`、`DAC_READ_SEARCH` | 读取其他进程的 `/proc` 条目 |
| `NET_ADMIN` | rtnetlink / devlink / qdisc 查询 |
| `SYSLOG` | `dmesg_restrict=1` 时读 `/dev/kmsg` |
| `KILL` | 结束诊断工具的进程组（任务执行器） |

`seccompProfile: Unconfined`：部分 runtime 的默认 seccomp 配置拦截 `bpf()` / `perf_event_open()`。

## 安全策略场景

- **PodSecurity**：命名空间需 `privileged` 级别（hostPID/hostNetwork/hostPath/capabilities 在 `baseline` 下被拒）。清单里的 Namespace 已打标签。
- **SELinux**：enforcing 节点上 hostPath 与 BPF 需要 `spc_t`，在容器 `securityContext.seLinuxOptions.type: spc_t` 中设置。
- **AppArmor**：默认的 `runtime/default` 配置可能拦截 `/sys/kernel/debug` 与 BPF；必要时设置 `appArmorProfile.type: Unconfined`（1.30+）或旧版注解。
- **sysrq**：容器内 `/proc/sysrq-trigger` 被 runtime 以只读方式屏蔽，hungtask/softlockup 的全 CPU 栈采集会降级（事件仍上报，栈字段为错误文本）。需要完整栈时改为 `privileged: true`。

## 滚动更新

`maxUnavailable: 1`，`terminationGracePeriodSeconds: 30`：SIGTERM 后 agent 在 `MS_SHUTDOWN_TIMEOUT_MS`（默认 10 s）内尽量送完 WAL，剩余批次留在 hostPath 的 WAL 里，新 Pod 启动后补发。

## 尚未支持

managed enrollment（mTLS 身份、控制面下发配置）依赖控制协议，当前只支持 standalone token。Helm chart 计划放在 molesignal-helm 仓库。
