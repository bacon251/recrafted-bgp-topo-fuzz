# Oracle 规则契约

## 1. 判定总门槛

任何 finding 必须同时满足：

```text
配置与声明意图已独立核对
∧ 实际 wire 输入与 attempt/seed 哈希匹配
∧ 规则适用于当前 session、方向、AFI/SAFI 和输入
∧ 所需 observer 视图明确、查询成功且处于稳定阶段
∧ 路径来源可唯一关联
∧ expected 与 actual 不同
```

每条结果必须能展示：

```text
rule source → applicability → wire input → expected → actual → raw evidence
```

采集失败、session down、缺 peer、缺少 pre-policy 视图、路径竞争无法关联、未知属性和不支持 policy 语义均为 `INCOMPLETE`，不是空表，也不是通过。

## 2. 统一路径与观测模型

逻辑路径键至少包含 `(AFI, SAFI, prefix, source peer, path ID if present)`。仅 `(prefix)` 只在单来源、无 Add-Path、无竞争的实验域内足够。原始完整属性始终保留。

规范化视图必须区分：

- `pre-policy Adj-In`：收到的候选路径，不能拿 post-policy Adj-In 替代；
- `accepted/Loc-RIB`：能按 source peer/path ID 归因的路径；
- `pre-export source`：用于 export policy 的来源路径，不能误用已经 export 改写的属性；
- `post-policy Adj-Out`：DUT 实际向指定 peer 宣告的路径；
- 下游 pre-policy Adj-In/RIB：传播佐证，不能独立替代上游 Adj-Out；
- pcap：实际 OPEN/UPDATE/WITHDRAW 与 TCP 身份；
- daemon/session 健康：证据有效前提和辅助结果，不直接代表路由约束。

字段值使用三态：`present(value)`、`absent`、`unobserved(reason)`。`null` 不得同时表示属性缺失和未采集。

## 3. R0：输入与配置前提

**思路**：先证明测的是预期实验，再讨论协议行为。

- R0.1 实际 daemon 配置哈希、stack/version 与 ConfigurationGroup 匹配。
- R0.2 Batfish 提取的 AS、地址、session、policy 绑定、statement/default 与 MaterializedExperiment 一致。
- R0.3 pcap 中 socket 源/目的、双方 OPEN 的 AS/Router ID/capabilities 与 FuzzerBinding 一致。
- R0.4 从 TCP payload 解析 speaker 的 OPEN→KEEPALIVE→UPDATE，逐包核对原始字节及顺序；projection sequence 哈希由这些包重新计算，不能照抄 manifest。UPDATE 的 prefix、AS_PATH、NEXT_HOP、MED/AIGP 等声明属性必须与实际字节解析结果一致并属于当前 attempt。
- R0.5 after 阶段所需 session 和 observer 完整；before 不含本轮将判为绕过的既有路径。

任一必要项失败，本轮相关规则 `INCOMPLETE`。配置/模型不一致属于实验工具问题，不是 DUT bug。

## 4. R1：Import route-set

**思路**：对 wire 对应的 pre-policy 路径独立执行 import policy；拒绝却进入 accepted/Loc-RIB，或许可却无故缺失，都是约束差异。

```text
WireReceived       = 当前 session 上已确认的候选路径
Received           = 与 wire 唯一对应的 pre-policy Adj-In 路径
ExpectedDecision   = IndependentPolicy(import, Received)
ExpectedAccepted   = ExpectedDecision=PERMIT 且满足已声明候选前提
ActualAccepted     = 可唯一归因于 Received 的 accepted/Loc-RIB 路径
```

- denied + present：`IMPORT_ROUTE_DENIED_PRESENT`。
- permitted + absent：只有输入仍有效、无 replace/withdraw、无已声明竞争/下一跳抑制时，才是 `IMPORT_ROUTE_PERMIT_MISSING`；否则 `INCOMPLETE`。
- import policy 必须作用于收到时属性，不能用 Loc-RIB 中已转换属性反向求值。
- 单来源首例可用受限 Loc-RIB 视图；多来源、post-policy Adj-In、聚合或无法归因时停止该规则。

## 5. R2：Export route-set

**思路**：从 DUT 本机 pre-export source 独立执行目标 peer 的 export policy，再与实际 post-policy Adj-Out 比较。

```text
Candidates        = 满足来源、best/path-id、下一跳和竞争前提的本机路径
ExpectedDecision  = IndependentPolicy(export, source path, target peer)
ActualOut         = DUT→target peer 的 post-policy Adj-Out
```

- denied + present：`EXPORT_ROUTE_DENIED_PRESENT`。
- permitted + absent：只有候选资格与无后续抑制均可证明时，才是 `EXPORT_ROUTE_PERMIT_MISSING`。
- 下游 RIB/Adj-In 可加强传播证据，但不能独立证明上游 export 绕过。
- 无候选是 `NOT_APPLICABLE`，不是 export permit/deny witness；缺 Adj-Out 是 `INCOMPLETE`。

## 6. R3：Policy 属性转换

**思路**：policy 不只决定 accept/reject，还可能 set/delete/替换属性。应对独立求值器给出的输出路径与 DUT 实际后policy路径逐属性比较，而不是默认所有属性保持。

Import：

```text
ExpectedPath = IndependentPolicyOutput(import, Received)
ActualPath   = 与 Received 唯一对应的 accepted path
```

Export：

```text
ExpectedPath = IndependentPolicyOutput(export, PreExportSource, peer)
               + 已声明的协议出口转换
ActualPath   = 对应的 post-policy Adj-Out path
```

对 FeatureCard 声明的每个属性分别检查 presence、规范值和必要的 flags/结构：

- `ATTRIBUTE_UNEXPECTED_ABSENT`；
- `ATTRIBUTE_UNEXPECTED_PRESENT`；
- `ATTRIBUTE_VALUE_MISMATCH`；
- `ATTRIBUTE_STRUCTURE_MISMATCH`。

无法唯一对应输入/输出路径、observer 不暴露属性或 policy 含未支持动作时为 `INCOMPLETE`。属性默认值、可忽略顺序、集合规范化和 eBGP/iBGP 改写必须在规则卡中明确，不能临时放宽到“看起来一致”。

## 7. R4：解析与属性保持

**思路**：只对具有明确语义依据的 feature 检查解析后属性是否按预期进入 pre-policy/accepted 视图。它补充 R3，不与 R3 重复计数。

FeatureCard 必须给出：`input validity → expected parse disposition → expected attribute view`。例如合法且已协商/启用的属性被要求保留时，实际缺失才可形成 `PARSE_ATTRIBUTE_DROPPED`；malformed 属性按 treat-as-withdraw、attribute discard 或 session reset 处理时，应判其对应的已声明处理规则，而不是一律称篡改。

如果只有全表摘要而该栈已知省略字段，必须查询逐前缀详情或标 `INCOMPLETE`。旧实现把 FRR 全表 `null` 当 AIGP 被剥离的误报不得重现。

## 8. R5：传播与下游接收

**思路**：分别证明 DUT 发出了什么、wire 上是什么、下游收到什么，避免用最终 RIB 跳过中间阶段。

- DUT Adj-Out 与独立 pcap UPDATE 不一致：先检查 observer/采集归因，形成工具或协议调查线索；没有精确映射规则时不直接报 DUT 绕过。
- 下游 pre-policy Adj-In 与 wire 输入按 FeatureCard 比较，可发现接收解析阶段的属性丢失/改写。
- 下游 Loc-RIB 再由下游自己的 R1 规则判断；permit 时必须先将收到路径经下游 import 求值，再单独比较 accepted 路径属性，不能用 accepted 的正确值掩盖 pre-policy 接收改写，也不能用 pre-policy 的正确值掩盖 accepted 改写。
- 同一 Sequence 的 import→export→downstream 绕过链只形成一个 finding，保留全部阶段事件，不按节点数重复计数。
- 合法 case 可显式声明 `preserve_path_attributes`：对当前已验证的单个输入 UPDATE 与 after 截止时间前、同一 export session 的 UPDATE，逐类型比较原始属性值和语义 flags；Extended Length 的编码差异不参与比较，Partial 仅在 `allow_partial_change` 明确声明时允许变化。缺输入/输出、重复类型、多个无法唯一归因的属性状态均为 INCOMPLETE。不得默认所有属性必须保持，也不得把重传或后续无关联 UPDATE 作为新 finding。

## 9. R6：选路约束（按需启用）

**思路**：属性异常只有实际改变已声明的 best-path 约束时，才声称影响选路。至少需要两条可比较候选路径、完整优先级前提和明确 tie-break 模型。

- `ExpectedBest` 来自独立、受限的选路规则卡；`ActualBest` 来自 RIB best 标志和完整候选。
- 平手、缺少候选、仅单路径、未建模的 router-id/IGP 成本或 Add-Path 均为 `INCOMPLETE`。
- MED/LOCAL_PREF/AIGP 单属性检查不能自动声称完整 best-path 验证。

## 10. R7：撤销与恢复

**思路**：恢复失败会污染下一粒种子，但不能删除已经成立的 after finding。

- after 完成后按实验定义 withdraw 或断连；cleaned 与本 attempt before 做语义比较。
- 非预期残留记录 `CLEANUP_RESIDUAL` 并停止组内后续种子。
- cleaned 失败不抹掉 after verdict，也不把历史 before 当作下一轮基线。

## 11. 组级结论与 witness

基础三探针：

| Probe | import witness | export witness |
|---|---|---|
| `P-ALLOW` | permit | permit |
| `P-IMPORT` | deny | 无候选，不支持 export 通过结论 |
| `P-EXPORT` | permit | deny |

每个 probe 都必须覆盖其声明为 APPLICABLE 的 permit/deny witness，不能用其他 probe 的 witness 替代。组级 `NO_VIOLATION` 必须覆盖全部声明 witness，且所有必需规则完整。一个 seed 的 `NO_CHANGE`、两组空集合相等或跨栈结果相同均不足以推出通过。

## 12. 最少误判反例

每个 checker 版本至少覆盖：

1. denied import 出现在 Loc-RIB，应违反；
2. denied export 出现在 Adj-Out，应违反；
3. 合法 permit 路由传播，不得误报；
4. 只有下游 RIB、缺上游 Adj-Out，不得独立判 export；
5. post-policy Adj-In 被当 pre-policy，必须拒绝判定；
6. 查询失败/缺 peer/空表三者不得混淆；
7. 多来源同 prefix 无法关联，必须 INCOMPLETE；
8. import policy 使用收到属性而不是已 set 后属性；
9. observer 全表缺字段但逐前缀有值，不得报属性剥离；
10. malformed 输入按预期拒绝/断连，不得报约束绕过；
11. after 前断连或 pcap 缺 UPDATE，本轮不得形成 finding；
12. cleaned 失败保留 after finding，同时阻止后续种子；
13. 聚合撤销没有 removal witness，不得记通过；
14. FRR 全表摘要缺 community、逐前缀 detail 有值时，不得报属性被剥离，也不得将 contributor 错判为空；
15. DUT 聚合残留不能被正确的下游或 export 视图清除。

## 14. R8：派生路由按当前来源重算（按需启用）

**思路**：聚合等派生路由的属性不是初始输入的快照。每次声明的配置更新、重扫或 contributor 撤销后，都应从当时仍有效的来源路径重新求值，再分别比较 DUT、出口 wire 和下游。

- 当前验收范围是 `as-set` 聚合的 community 并集及固定重扫/撤销场景，不包含任意聚合 route-map 的社区改写、完整选路或统一动态调度。聚合配置、route-map、事件和稳定阶段属于 R0 前提。
- 用全表发现当前 contributor，用逐前缀 detail 读取完整 community。全表摘要缺字段不能解释为空集合；来源 peer、路径有效性、本地聚合身份和下游 peer 必须唯一匹配。
- `history/damped/removed/local/aggregated` contributor、同前缀多路径歧义、未声明的额外 contributor、LLGR stale 路径和未建模语义均为 `INCOMPLETE`。普通单来源有效路径目前不要求额外 best-path 证明，不能推广到多来源聚合。
- `expected = union(当前有效 contributor.communities)`；`initial_expected - expected` 必须非空，形成实际 removal witness。没有属性应删除时为 `INCOMPLETE`，不能以集合相等记通过。
- `bgptopofuzz/aggregate_oracle.py` 输出 `R8:DERIVED_ROUTE_CURRENT_SOURCE`，按 `dut/downstream/export` 逐项保存 expected、actual、coverage 和 mismatch。DUT 不一致为 `AGGREGATE_COMMUNITY_UNION_MISMATCH`，仅传播阶段不一致为 `AGGREGATE_COMMUNITY_PROPAGATION_MISMATCH`。
- 调用方未请求 export 视图时必须明确记录 `unobserved_stages=["export"]`；F004 的完整验收仍需独立解析出口 pcap 并纳入 export 比较。下游正确不能清除 DUT 已成立的违反。
- 同一派生链只形成一个 finding；community 类型、AS_PATH 或引用计数的同根表现不得拆成多个漏洞。

## 15. R9：被引用策略集合的更新（按需启用）

**思路**：route-map 的 set 动作引用一个可编辑集合时，集合内容变化后，既有路径也应符合当前生效策略，而不是仅对新输入使用新值。

- 先证明初始 set 输出与初始集合一致，并通过单连接 VTY 修改集合、读回实际内容和 set 引用；缺视图、命令失败、无实际变化均为 INCOMPLETE。
- 在明确的更新定时器窗口后，分别比较 DUT 逐前缀 RIB、Adj-Out、出口 wire 和下游 detail。陈旧集合违反 `STALE_POLICY_SET_REFERENCE`，各阶段合并为一个 finding。
- 对照可显式触发 route-map set 事件，必须证明更新后的集合在所有阶段生效。该事件附带的其他属性变化只用于对照，不冒充目标 finding。
- 普通 peer 的集合更新与聚合 contributor 引用计数是不同规则；不同集合类型或 add/delete/replace 变体不得自动拆成独立漏洞。

## 16. R10：显式 path-attribute treat-as-withdraw（按需启用）

**思路**：daemon 已生效的邻居级属性处置发生在普通 route policy 之前。对实际 wire 中携带的目标属性，应撤销其 NLRI，而不是仅忽略属性后继续接受路由。

- 目标属性和 probe 来自声明的 feature；通过实际 running-config 逐 peer 读回，且 before/after 保持一致。未配置、目标属性缺失或普通 import policy 已拒绝时为 NOT_APPLICABLE。
- 实际 UPDATE 的 NLRI、原始属性、AS_PATH/NEXT_HOP/MED 和 OPEN 身份必须已经核验；RIB 查询完成时间必须晚于该输入，且两个稳定快照均满足同一时间条件。
- 从独立提取的 import assignment 判断该输入本可通过；路径必须按 prefix/source peer 唯一关联，并检查 accepted 路径有效性及属性，不能用任意旧路径或竞争路径作为证据。
- 目标仍被接受时记 `PATH_ATTRIBUTE_WITHDRAW_BYPASSED`。正常撤销使普通 R1/R2 不适用，并使用 `path_attribute.withdraw` witness；不得因此清除其它独立规则的结果。
- 当前仅验收普通 IPv4 eBGP 的合法 ORIGINATOR_ID。LOCAL_PREF、CLUSTER_LIST 及多路径场景即使共享相关实现也不得自动拆成独立漏洞。
