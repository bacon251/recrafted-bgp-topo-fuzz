# MED FeatureCard：双候选选路与最佳路径传播

## 研究目的

在两条可比较候选路径同时存在时，检查 MED 是否按照已确认的选路约束影响最佳路径，并检查 DUT 是否只向目标下游传播该最佳路径及其 MED。单路径属性变化、RIB 变化或不同实现的选路差异本身都不是漏洞。

```text
T1(external speaker, AS65010) ─┐
                               ├─ X(DUT, AS65020) ─ N(AS65030)
T2(static origin, AS65010) ────┘
```

## 配置与输入

Base 为 `examples/selection-base.json`，overlay 为 `examples/selection-overlay.json`，最新编译目录为 `build/t07-selection-v2/`。T2 通过 `ip route … Null0` 和 `network … route-map ORIGIN_MED_*` 产生确定的静态候选，不需要第二个 fuzzer。X→N 显式启用 `attribute-unchanged med`。

| Probe | 前缀 | T1 MED | T2 MED | 声明最佳路径 |
|---|---|---:|---|---|
| `P-SELECT-T2` | `203.0.113.0/25` | 100 | 10（静态起源） | T2 |
| `P-SELECT-T1` | `198.51.100.0/25` | 10 | 100（静态起源） | T1 |
| `P-BASE` | `192.0.2.0/24` | 无 | 无此候选 | 普通 import/export 对照 |

ProtocolFuzzer 只连接 T1→X。OPEN、AS_PATH、NEXT_HOP 和 NLRI 均来自同一 MaterializedExperiment；T2 的 AS、接口和静态起源也来自该输入，不在 renderer 或 Oracle 中另写一份拓扑。

## R6 的适用前提与判定思路

本卡只实现受限的 `lowest_med`，不是通用 BGP best-path 模拟器。必须同时满足：

1. 两个候选均来自同一 neighboring AS。当前 T1/T2 都是 AS65010；不同 AS 的声明在物化时直接拒绝，不能套用默认跨 AS MED 比较。
2. T1/T2 候选 session 均为 Established；RIB 中两个候选都有效、来源 peer 唯一、NEXT_HOP 和 MED 已观测。候选断连后的残留 RIB 只判 INCOMPLETE。
3. 两个候选的 LOCAL_PREF 相同。路径未显式显示时只使用实际 RIB 的 `defaultLocPrf`；缺该默认值是 `INCOMPLETE`。
4. 两个候选都是非空 AS_SEQUENCE 且长度相同；当前长度均为1。AS_SET、不同路径长度和未建模的 Add-Path 不在本卡内。
5. 两个候选均无 AIGP；存在 AIGP 时本卡为 `INCOMPLETE`。
6. MED 最小值唯一。平手或需要 router-id、IGP cost、接收顺序等后续 tie-break 时为 `INCOMPLETE`。

满足前提后，独立计算最低 MED 对应的候选，并与 RIB 实际唯一 best 标志比较。错误 best 是 `BEST_PATH_CONSTRAINT`；缺候选、来源歧义、多个 best 或没有 best 都是 `INCOMPLETE`。声明的 `expected_best` 与实际输入 MED 不一致属于实验模型错误，不是 DUT finding。

FRR 的完整 RIB JSON 只在最佳路径上写 `bestpath: true`，非最佳路径省略该键。本卡在该已确认视图语义下将省略解释为 `False`，不把正常非最佳候选误报为缺证据；所有候选都省略 best 时仍判 `INCOMPLETE`。

## 静态起源、export 与恢复

- daemon 预检从 X 的实际 RIB 确认两个 T2 静态起源的 prefix、peer、MED、AS_PATH、NEXT_HOP、ORIGIN；缺候选为未就绪，属性错误为 `CONFIG_MISMATCH`。
- before 允许 T2 的静态起源及其正常传播，T1 的旧注入路径才是无效基线。runner 必须按 probe ID 读取完整 materialized probe，不能使用缺少 `selection` 的 wire binding seed 判断基线。
- R6-export 只检查下游 N，不把 T1/T2 候选 session 当作额外传播目标。只有 R6 best 规则为 SATISFIED 时才适用；随后对 N 独立执行 export policy，并比较实际 best source 的 Adj-Out 及 MED。R6 前提不完整时 export 不得另造 violation 来覆盖 INCOMPLETE。
- cleaned 必须恢复到本 attempt before，且 T1 注入 session 已断开。恢复报文不能被当作 after 报文，清理失败也不能删除 after finding。
- T2 在注入前后始终最佳时不要求产生新的 X→N UPDATE；此时以完整 Adj-Out、下游证据和恢复结果判定。T1 改选或普通对照产生新最佳路径时，必须在 after 截止前看到对应 export UPDATE。

## FRR staticd 与运行时取证

FRR 10.7.1 的 staticd 由 mgmtd 后端管理。配置经 vtysh integrated `frr.conf` 提交，启动时等待 staticd backend 就绪；传统 staticd `show running-config` 不展示这份配置，因此生效核对使用 mgmtd running-config 和 DUT 实际 BGP RIB。静态路由不再错误地交给 zebra 配置解析。

守护进程以各自 runtime 为工作目录，使用相对 socket/PID 路径，避免 AF_UNIX 108 字节路径上限截断。Python VTY client 对长绝对路径使用更短相对路径，仍超限则明确失败。

## 正反例与 INCOMPLETE

- 正例：T2 MED10 胜过 T1 MED100；另一前缀中 T1 MED10 胜过 T2 MED100；X→N 的 MED 与获胜候选一致。
- 反例：错误 best、最佳候选未传播、export MED 错误，分别形成 R6/R6-export violation。
- 配置反例：静态起源 MED、AS_PATH、NEXT_HOP 或 ORIGIN 不符为 `CONFIG_MISMATCH`，不进入协议测试。
- 不完整：缺候选、MED 平手、不同 LOCAL_PREF/AS_PATH 长度、AIGP 存在、缺默认 LOCAL_PREF、路径歧义或缺 wire 证据，均为 `INCOMPLETE`。

## 实际证据

- 标准测试：`python3 -m unittest discover -s tests -v`，176项通过，覆盖两种胜者、错误 best/export、静态起源、不同 AS、候选 session 断连、缺前提、FRR 非最佳标志和 R6-export 前提门控。
- Batfish：`build/t07-selection-analysis-v2/`，17项静态检查 SATISFIED；本轮服务已停止。
- daemon：`build/t07-selection-daemon-v11/`，22项检查 SATISFIED，包含两个静态起源的实际 RIB。
- 在线组：`build/t07-selection-group-v6/group-result.json`，两次重放均 `NO_VIOLATION`，语义 SHA-256=`807a26db4b0ebdc8d5e3a3c944228c103b6d23079366ee6deb3487bc74d5fe74`。
- 交叉检查：`build/t07-selection-group-v6/delivery-verification.json`，6个 RunRecord 均为 `NO_VIOLATION`，三阶段完整稳定、注入 pcap 身份与输入匹配、export pcap 按 after 截止时间核对、cleanup SATISFIED、无残留 PID。
- 最终复核：`build/t09-acceptance-campaign-v4/groups/selection-med/`，两次重放均 NO_VIOLATION，语义 SHA-256 保持 `807a26db4b0ebdc8d5e3a3c944228c103b6d23079366ee6deb3487bc74d5fe74`；本次另核对原始 wire MED、候选 session、R6-export 前提门控和独立 MED 保持配置。
- FRR bgpd SHA-256=`cfa58bd259fdea204be03044097390770740801540c7d12683dc1a8ec3b5ed56`；ProtocolFuzzer SHA-256=`7417da6498d7f1819c9d86091ee63ed096d3155326b979f2fe61fb2631a7f64c`。

## 边界

- 当前仅覆盖 FRR 10.7.1、IPv4 unicast、合法 MED、同 neighboring AS、两个受限候选。
- 不覆盖不同 AS 的 `always-compare-med`、LOCAL_PREF/AIGP 优先级、完整 tie-break、Add-Path、malformed 属性或其他协议栈。
- `NO_VIOLATION` 只表示本卡在完整证据下未发现约束绕过，不表示 BGP 实现整体正确，也不产生新的协议漏洞结论。
