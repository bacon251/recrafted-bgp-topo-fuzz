# BGPTopoFuzz 重新开发指示

> 目的：重新建立一套**抽象简单、语义明确、可以被质疑和验证**的开发路线。
>
> 这不是旧实现的使用手册。旧代码和旧产物只用于说明“曾经尝试过什么、为什么不够”，不是新设计的权威，也不要求兼容。

## 0. 工作方式：先求疑，再实现

### 0.1 不假设自己的第一方案就是正确答案

每个小步骤都应先向另一个**未参与方案设计、没有代码修改权限的独立 AI**征求意见。不要问“我的设计是否很好”，而应问：

- 哪个前提可能不成立？
- 请给出一个会导致误判的反例。
- 哪个字段、规则或状态没有消费者，可以删除？
- 是否有更小、更容易验证的替代方案？
- 哪项所需证据实际上无法取得？
- 你反对哪个选择，为什么？

主 AI 必须记录评审意见、采纳/拒绝理由和未决问题。没有实际咨询就不能写“已评审”；意见不一致时不能假装形成共识。评审 AI 不负责改代码，也不替用户决定研究方向。

### 0.2 每个小步骤使用同一节奏

```text
明确本步问题
  → 写清输入、输出和不做什么
  → 用几行说明已有尝试及不足（如果有）
  → 向独立 AI 提出本步问题
  → 记录候选方案、反例和选择理由
  → 实现最小功能
  → 用正例、反例和真实输出验收
  → 把结果及剩余边界写回本文
```

本文给出的方案是**讨论起点，不是必须照抄的答案**。替代方案只要更能满足同一语义和验收条件，就可以采用，但必须记录为什么。

优先级固定为：

```text
语义可解释 > 证据可信 > 最小闭环 > 配置复用 > 属性数量 > 批量规模
```

未通过当前步骤，不开始下一步；不先写通用框架、全属性矩阵或批量 runner。

## 1. 三部分共享的 ExperimentContract

### 1.1 系统边界

```text
BGPTopoFuzz
│
├── TopoGen
│   将人工 ExperimentContract 编译为配置组、种子、约束和 FuzzerBinding
│
├── ProtocolFuzzer
│   按 FuzzerBinding 建连、发送固定 Sequence、保存自身发送日志
│
└── Running_Checking
    控制生命周期，独立抓包和采集 RIB/Adj，求值约束并保存 RunRecord
```

ProtocolFuzzer 使用 `BGP_Fuzzer_debug` 分支，但现有接入方式也需要评审，不因已经存在就保留。

共同术语只需以下几项：

| 术语 | 含义 |
|---|---|
| `ExperimentContract` | 厂商无关的实验意图：拓扑角色、policy、DUT、注入 session、种子和 expected |
| `FeatureVariant` | 为特定实验显式增加的功能配置；首版不需要，后续也不能任意覆盖基础语义 |
| `ExperimentGroup` | 一个 Contract 在某个栈/版本下的完整物化：一套配置、公共观测前提和多个种子 |
| `FuzzerBinding` | ExperimentGroup 中 fuzzer 必需的连接、身份、协商参数和有序种子投影 |
| `Constraint` | 有来源、适用范围、expected 和观测位置的规则，不是“有变化”或“跨栈不同” |
| `Observation` | 某阶段实际采集的证据，不是从 XML 或生成器推断的结果 |
| `RunRecord` | 一个种子的配置、有效输入、三阶段观测、判定和恢复记录 |

首版一个 ExperimentGroup 只有一个 DUT、一个外部 speaker、一个注入 session、一个栈/版本。DUT 是 policy 的实际作用节点。

### 1.2 第一个实验：先用表说明语义

推荐讨论起点：

```text
T（speaker，AS65010）→ X（DUT，AS65020）→ N（普通路由器，AS65030）
```

- T 由 ProtocolFuzzer 驱动，不生成路由器 daemon 配置。
- X 对 T 的 import policy：拒绝 `P-IMPORT`，其余显式 accept。
- 对 N 的 export policy：拒绝 `P-EXPORT`，其余显式 accept。
- N 不配置额外过滤。
- 每个前缀只有一个来源；首版固定 IPv4 unicast，不涉及 best-path、Add-Path、RR 或 aggregation。
- 首版采用新增 speaker 独立链路，不停止或接管已有 peer。

三个人工种子共享一套配置：

| Seed | X 的 pre-policy Adj-In(T) | X 的 Loc-RIB | X→N 的 post-policy Adj-Out | N 的 RIB |
|---|---|---|---|---|
| `P-ALLOW` | 有 | 有 | 有 | 有 |
| `P-IMPORT` | 有 | **无** | 无 | 无 |
| `P-EXPORT` | 有 | **有** | **无** | 无 |

`P-ALLOW` 证明接收和传播链可用；`P-IMPORT` 区分“收到但被 import 拒绝”；`P-EXPORT` 区分“进入 Loc-RIB 但被 export 拒绝”。N 只作传播佐证，不能替代 X 的 Adj-Out。

**共同讨论问题：**

1. 这一组是否足够小，还是仍应拆开 import/export？
2. 新增 speaker 对原实验语义增加了什么，如何显式记录？
3. 哪些 observer 视图若拿不到，就必须停止首例而不是降低判据？
4. `P-ALLOW` 是否足以证明采集链正常，还需要什么 sentinel？

**本步输出：**一页人工 ExperimentContract，包含拓扑、policy、种子、逐表 expected、前提和排除范围。此时尚不写 JSON 或代码。

### 1.3 `CONSTRAINT_VIOLATION` 的总定义

只有同时满足以下条件，才能判违反：

```text
配置已确认符合实验意图
∧ 实际 wire 输入已确认
∧ 规则适用于当前拓扑、session、方向和输入
∧ 所需观测完整且处于规定的稳定阶段
∧ expected 与 actual 不同
```

每条结论必须展示：

```text
规则来源 → 适用前提 → 输入证据 → expected → actual → 原始证据
```

- `INCOMPLETE`：证据不足或执行未完成，不是 bug，也不是通过。
- `UNSUPPORTED`：配置、分析器或 observer 不支持，运行前阻止调度。
- `NO_VIOLATION`：仅表示已声明且适用的规则在当前覆盖范围内满足，不表示协议整体正确。
- 跨栈差异只提供调查线索，不能指定哪一侧有 bug。
- 一个完整 Sequence 确认一次违反只记一个 finding；传播到多个节点不重复计数。
- 不设置含糊的 `REVIEW_REQUIRED` 兜底结论；无法判定就说明缺什么。

### 1.4 首版只定义两条 route-set 规则

**Import：**

```text
WireReceived = 指定 speaker session 上实际收到的候选路由
ExpectedIn   = WireReceived 中经独立 import-policy 求值为 PERMIT 的路由
ActualIn     = after 阶段可明确归属于这些输入的 accepted 路由
```

比较 `ExpectedIn` 与 `ActualIn` 的 missing/unexpected。应接受却未接受、应拒绝却仍被接受都可能是违反。

输入收到情况由 pre-policy Adj-In 和 wire 证据证明。只有在首例的单来源、无本地竞争前缀、无聚合/多路径限制下，才可把 X 的 Loc-RIB 子集作为该 speaker 的 accepted 视图；否则 `INCOMPLETE`。

**Export：**

首例将候选范围故意收窄为：

```text
PreExportCandidates = after 阶段 X 的 Loc-RIB 中：
                      来源于 T、下一跳有效、该前缀无竞争路径的路由
ExpectedOut         = 这些候选中经独立 export-policy 求值为 PERMIT 的路由
ActualOut           = X→N 的 post-policy Adj-Out
```

只比较上述明确候选，不实现通用 BGP export 或 best-path 模拟器。候选资格、post-policy 视图或路径来源无法确认时为 `INCOMPLETE`。下游 RIB 不能独立替代 X 的 Adj-Out。

首版集合键是 `(AFI, SAFI, prefix)`；完整路径属性仍保存，但不临时发明通用路径身份或属性规则。

**permit/deny witness 是组级验收要求，不是每个种子都必须同时具备：**

| Seed | Import 规则 | Export 规则 |
|---|---|---|
| `P-ALLOW` | permit witness | permit witness |
| `P-IMPORT` | deny witness | 无候选，不作为 export 通过证据 |
| `P-EXPORT` | permit witness | deny witness |

无候选的规则不用于支持通过结论，也不凭空产生违反。组级 `NO_VIOLATION` 必须同时覆盖预期的 permit 和 deny witness，且没有缺失的必要证据。

**checker 负例只构造规范化 Observation fixture：**让被拒绝的 import 前缀出现在 accepted 集合、让被拒绝的 export 前缀出现在 Adj-Out，分别检查能否触发规则。不得通过篡改真实路由器来制造“协议 bug”。

**共同讨论问题：**

1. 多来源、post-policy Adj-In、下一跳不可达分别会使哪一步推理失效？
2. export 候选范围是否足够小且可实际观察？
3. 无候选与证据缺失如何区分，避免把空=空当有效通过？
4. 人工真值表、独立求值器和 Batfish 不一致时，为什么不是 DUT bug？
5. 终态 route-set 规则会漏掉什么，应如何写明边界？

**本步输出：**两条规则、适用域、人工真值表、所需 observer 视图和至少五个误判反例。属性、withdraw、best-path 和功能 RIB 暂不进入首版规则。

## 2. 第一部分：TopoGen

### A1. 从首例反推最小 source 和物化结果

**目标：**输入只保留人工必须决定的内容，不复制 OpenConfig，也不预留未来所有功能。

**已有尝试及不足：**旧 schema 过早包含大量对齐字段和高级功能，字段与消费者不清。新设计不承担兼容负担。

**候选最简模型：**

| 内容 | 人工表达 | 派生结果 |
|---|---|---|
| `nodes` | 稳定 ID、router/speaker 类型、AS | Router ID、是否生成 daemon 配置 |
| `links` | 稳定 ID、两个端点 | 接口名、/30 子网、两端 IP |
| `sessions` | 稳定 ID、所引用的链路 | 两端地址、local/remote AS、iBGP/eBGP |
| `policies` | 稳定 ID、绑定 `(node, session, direction)`、有序 statement、显式 default | 各厂商 policy/set 名称 |

ExperimentContract 另外只保存两个角色引用：`dut=X`、`injection_session=T-X`。它们引用稳定 ID，不重复 AS/IP。

首版不设置路由器 `origins`：本例所有测试前缀都由 Seed 按需宣告。以后确有预起源路由需求时再增加该实体。首版 policy 只需精确前缀匹配、有序 accept/reject 和显式默认动作。

必须检查：ID/引用有效、无自环和重复链路、每链路至多一个 session、policy 绑定在 session 端点 router 上、每个前缀单来源、未知字段拒绝。除 statement 外，无语义顺序不得改变生成哈希。

**输入 → 输出：**人工 ExperimentContract → 最小 `source`、完整确定性的 `materialized`、一张“字段→消费者→派生结果”表。

**向独立 AI 请教：**

- 哪些字段仍能删除或推导？
- speaker 应在拓扑中显式存在还是另属实验变体？
- DUT 和注入 session 应显式引用还是完全推导？哪种更少歧义？
- 请给出一个 schema 能表达但 oracle 无法判定的例子，是否应拒绝？

**完成门槛：**未参与开发的人能由 source 重建首例；物化结果可人工核对；每个字段都有消费者；无消费者的 `origins` 等不提前加入。

### A2. 生成最小厂商配置并独立复核

**目标：**先为一个能取得所需视图的 GoBGP 或 FRR 版本生成配置，证明语义映射正确；第二栈复验放在最小闭环之后。

**已有尝试及不足：**旧工作有五栈 renderer 和 dry-run，但配置可解析不等于实际功能语义正确。新实现只保留首例所需映射。

**候选实现：**只生成 DUT、N 等真实路由器的配置，以及 **DUT 上指向 speaker 的 neighbor 和 policy 绑定**；不要给 speaker 生成 daemon 配置。

输出一张逐字段映射表：

```text
语义字段 → 厂商配置片段 → 静态回读证据 → 运行时生效证据 → 不支持项
```

“重新解析生成文件”和“读取 daemon 实际生效状态”是两种证据。拿不到后者时，只能声称静态翻译已验证。

Batfish 只作为实际 FRR 配置的独立读者和 policy 复核器：检查解析、绑定方向及候选路由的 permit/deny。它不证明 UPDATE 到达、收敛或真实 RIB/Adj 内容。模型不一致属于配置/模型问题，不是 DUT finding。

**输入 → 输出：**最小 source + 栈/版本 → 一套实际配置、语义映射表、语法/静态/运行时生效证据。

**向独立 AI 请教：**

- 该栈最小且无歧义的 neighbor、prefix-policy 和 default 映射是什么？
- 哪些附加配置用于保留 pre-policy Adj-In，如何进入分组前提？
- 如何避免 renderer 用自己的同一解释证明配置正确？
- Batfish 在本例增加了哪个独立判断，哪些只是重复？

**完成门槛：**AS、地址、session、statement、default 和方向均可独立核对；修改 peer AS、statement 顺序或 default 能被检出；没有 daemon 生效证据时不夸大验证层级。

### A3. 形成一个配置组和多个有独立 expected 的种子

**目标：**首版只形成 `P-ALLOW/P-IMPORT/P-EXPORT` 一组三种子，证明公共配置与逐种子语义可以共存。

**已有尝试及不足：**旧工作生成过大量 case 并机械分组，但公共配置和逐种子 intent 容易混淆。新首版不展开属性目录。

**候选分组键：**

```text
物化拓扑和地址 + 完整有序 policy + FeatureVariant
+ DUT/speaker/注入 session + 栈/版本 + observer 前提
```

实际厂商配置摘要作为第二道保护。OPEN、AFI/SAFI、目标 session 或 observer 前提改变时，不视为“仅报文不同”。无法确认同组时宁可多一组。

逻辑产物保持用户要求的结构：`source.json`、`case.json`、组级 `intent.json`、必要的 `frr/` 和 `stacks/<stack>/`，以及 `packet-sequence/` 目录。目录中包含固定顺序索引、每条 XML 和每条独立 expected；具体文件名可在评审后冻结，不再先设计一套大型目录规范。

**输入 → 输出：**已复核配置 + 三条种子语义 → 一个自包含 ExperimentGroup、三条 XML、三份独立 expected 和约束引用。

**向独立 AI 请教：**

- 分组键中哪项会过拆或错误合并？
- 何时 OPEN 变化也必须另组？
- 每种子 expected 如何自包含而不复制整套配置？
- XML 去重应比较文本、结构、resolved Sequence 还是 wire bytes？
- 请给出“配置文本相同但绝不能同组”的反例。

**完成门槛：**两次生成的语义及文件集合一致；种子顺序固定；每个 expected 独立；修改 policy、speaker 或 observer 前提会拆组；任意种子都能独立解释其配置和判定来源。

## 3. 第二部分：ProtocolFuzzer

### B1. 生成最小 FuzzerBinding 和配套资产

**目标：**resource/template/reference/response 都是 ExperimentGroup 的投影，不再另写一份实验真值。

**已有尝试及不足：**旧接入中 target、globals、reference 和运行配置的绑定分散，存在“写了参数但未生效”的风险。新设计先冻结身份和参数来源。

**首版 binding 只需：**

- 配置组引用及哈希；
- DUT 的节点、AS、Router ID、监听 IP/port/interface；
- speaker 的 AS、Router ID、源 IP/interface；
- 主动/被动角色、源地址绑定和会话保持方式；
- AFI/SAFI、capabilities 和 AS 编码方式；
- 固定顺序的种子引用及哈希；
- resource/reference/response/template 的引用及哈希。

核心关系：

```text
TCP: speaker.source_ip → dut.listen_ip:dut.listen_port
DUT.neighbor(speaker.source_ip).peer-as = speaker.as
fuzzer 发出 OPEN.MyAS = speaker.as
DUT 返回 OPEN.MyAS = dut.as
fuzzer 发出 OPEN.BGPIdentifier = speaker.router_id
```

speaker AS 是否继承原 peer 角色是实验语义，必须显式决定；不能因此复用正在使用的 peer IP。

**输入 → 输出：**ExperimentGroup → FuzzerBinding、配套 resource/reference/response 和固定种子清单。

**向独立 AI 请教：**

- 新增 speaker 与 peer takeover 在本例中哪个更忠实？
- binding 中是否还有与 Running_Checking 重复或首版无用的字段？
- 两字节 AS、四字节 AS 和 Router ID 的编码边界如何检查？
- 哪些身份关系必须在 socket、DUT 配置和 pcap 三处同时成立？

**完成门槛：**DUT/speaker 地址和 AS 没有第二份来源；socket 源地址显式绑定；任何身份不一致都能在发包前或 wire 校验中失败。

### B2. 证明 resource/reference/template 一致并固定发送

**目标：**固定重放三条有效 Sequence，证明实际发送内容与 binding 一致；首版不做 mutation。

**已有尝试及不足：**旧 hook/replay 可作为机制参考，但 before/after 时机和失败处理不能默认正确。新设计以有效 Sequence 和 wire 证据为准。

**候选检查：**

```text
resource Global@key
  → reference Para@depend
  → template 中明确的 Data 位置
  → 正确类型、编码和位宽
```

InitGlobals 不会因为同名就自动生效。必须检查未消费 Global、缺失 depend、误匹配、溢出和模板字面初值不一致。若采用 InitGlobals，推荐调用与生产发送相同的 updater 离线生成 resolved Sequence；若有更小替代方案，也必须提供同等有效的 wire 证明。

固定顺序执行，保存原始/resolved XML（若适用）、语义哈希、实际 PDU 顺序和 ProtocolFuzzer 自身日志。**Running_Checking 独立负责 pcap 和 RIB/Adj 观测，ProtocolFuzzer 不用自己的日志替代这些证据。**

**输入 → 输出：**FuzzerBinding + 配套资产 → 三条有效 Sequence、发送日志、语义/wire 哈希及实际 OPEN/UPDATE 证据。

**向独立 AI 请教：**

- 哪些参数真的需要 InitGlobals，直接生成字面 XML 是否更简单？
- 如何证明 depend 已消费且没有更新错误节点？
- resolved Sequence 与最终 wire 的哈希如何对应？
- 首个 SYN 前必须完成哪些动作？
- after 前断连或 NOTIFICATION 为什么不能让 Running_Checking 把空表当结果？

**完成门槛：**删除 Global/depend、写错 MyAS 或改变种子顺序均可检出；pcap 中的 TCP 地址、双方 OPEN、UPDATE 和顺序与 binding 一致；没有未生效的“全局参数”。

## 4. 第三部分：Running_Checking

### C1. 先验证 observer 语义和 checker，再运行 DUT

**目标：**证明所需视图确实可读，且两条规则对人工 fixture 能给出正确结果。

**已有尝试及不足：**旧工作有 prefix 比较和局部静态/运行时 oracle，但视图语义、行为变化和 violation 容易混淆。新 checker 只实现共同契约中的两条规则。

**候选实现：**为每个栈先写 observer 矩阵：

```text
Adj-In 是 pre 还是 post-policy？
accepted/Loc-RIB 能否按来源归因？
Adj-Out 是否确为 post-policy？
查询失败、session down、缺 peer、空表分别如何表示？
属性 null 是 absent、未采集还是不支持？
```

独立 policy 求值器先通过人工真值表，不复用 renderer 函数。再用规范化 Observation fixture 验证：permit、deny、missing、unexpected、无候选、缺 Adj-In、错误视图和缺 before。

**输入 → 输出：**ExperimentContract + 栈 observer 能力 → observer 矩阵、独立 policy 真值表、checker 正反 fixture 和覆盖说明。

**向独立 AI 请教：**

- 哪个反例能使当前 Loc-RIB 或 Adj-Out 推理失效？
- 无候选、空表和不可观测如何在数据模型中区分？
- 哪些字段缺失必须让整轮无判定？
- 如何避免 checker 与 renderer 共享同一个错误解释？

**完成门槛：**合法 fixture 不误报，两类拒绝却传播能检出，无候选不伪证通过，缺证据不形成 finding；checker 负例不接触真实路由器。

### C2. 控制一个种子的完整生命周期

**目标：**真实执行首例三条种子，保存 before/after/cleaned 和逐约束结果。

**已有尝试及不足：**旧 runner 有 CLI 注入和快照能力，旧 replay 有固定执行思路，但二者都没有形成当前统一、可解释的闭环。新 coordinator 只复用经过验证的采集机制。

**候选生命周期：**

```text
PREFLIGHT
  → BEFORE_READY（允许 TCP 建连之前）
  → 启动 pcap，允许发送完整 Sequence
  → 保持注入会话，取得 AFTER_COMPLETE
  → 求值约束
  → 关闭会话或执行已定义清理
  → CLEANED
  → COMPLETE
```

每轮使用独立 attempt 标识和结果路径，不能读取上一轮 stale result。首版只支持 `live-after`：after 时所需会话仍 Established、查询成功且连续快照稳定。查询成功返回空才是空表；skipped、缺 peer、断连、超时和解析错误都是不可观测。

after 失败、hash 不匹配或 pcap 缺少输入证明时，该轮 `INCOMPLETE`，不得输出 NO_CHANGE、NO_VIOLATION 或 finding。cleaned 与该种子自己的 before 比较；恢复失败停止组内后续种子，但不抹掉已证据完整的 after 结果。

**输入 → 输出：**冻结 ExperimentGroup + FuzzerBinding + 栈/版本 → 每个种子的 RunRecord：实际资产、三阶段原始/规范化快照、pcap、日志、diff、逐约束 verdict 和恢复状态。

**向独立 AI 请教：**

- 两次快照一致还需要哪些会话和 pcap 条件？
- 哪些瞬态字段可忽略，哪些差异必须视为不确定？
- 清理采用 withdraw 还是断连，对下一种子有何影响？
- after 已发现违反但 cleaned 失败时，如何汇报而不污染环境？

**完成门槛：**三条真实种子逐行符合首例 expected；after 前断连、after hook 失败、缺 Adj-In 都不能形成 finding；恢复失败不会被隐藏。

### C3. 验证重放一致性，再称为最小真实闭环

**目标：**证明相同冻结输入不会因为管理混乱而得到不同语义产物。

**已有尝试及不足：**旧整合曾出现重复运行文件和结果难以对应的问题。新验收比较语义，不要求所有原始字节相同。

**候选验收：**

- 三条种子独立重放两次；种子数量、顺序、有效 wire 语义、配置/约束哈希、规范化三表、verdict 和恢复状态一致。
- run-id、时间、PID、轮询次数、TCP 临时端口、pcap 原始哈希可以不同。
- 任何语义差异都必须调查，不能临时扩大“允许不同”的白名单。
- 首个栈通过后即可称为单栈最小闭环；随后用同一 ExperimentContract 复验第二栈，分别判约束，不直接判跨栈 bug。

**输入 → 输出：**同一冻结组的两次独立 RunRecord → 语义一致性报告、所有差异及解释。

**向独立 AI 请教：**

- 规范化结果哈希应包含哪些内容，哪些会误纳瞬态差异？
- 哪类偶发 INCOMPLETE 或 verdict 翻转最容易被重试掩盖？
- 第二栈复验需要完全相同 expected 吗，哪些栈相关前提应显式变化？

**完成门槛：**真实三条种子、checker 反例和两次重放全部通过；工具故障未被转化成通过或漏洞。到这里才允许说“最小真实闭环已完成”。

## 5. 后续扩展只保留三道门

### 5.1 历史回归

**输入：**原始 issue、受影响/修复版本和原始证据，而不是某个同名旧种子。

**工作：**先写回归卡，说明拓扑、policy、异常输入、触发机制和预期约束；向独立 AI 询问哪些条件是必要的、新增 speaker 是否改变原实验、应使用哪条规则。

**GoBGP issue #3695 特别注意：**现有 AIGP 功能示例与该 issue 的异常 ATOMIC、缺 AS_PATH 和 export deny 不是同一语义，不强行混用。

**输出及门槛：**合法 healthy、受影响版本、修复版本三组真实对照；历史复现不写成新发现。不能回答触发机制时不运行。

### 5.2 单属性扩展

**输入：**一个具体属性和明确实验目的，不是全量 XML 数量。

**工作：**先写 AttributeCard：所需配置/capability、wire 合法性、expected 来源、栈/版本、observer、对照和分组理由。每个属性都请独立 AI 给出正例、负例和必须 INCOMPLETE 的反例。

**输出及门槛：**配置、有效 Sequence、独立 expected、observer 和真实对照全部通过才验收。首个属性建议选择 MED 过滤，以 MED101/MED100 区分 accept/reject，不同时声称验证 best-path。其他属性按真实需求逐个讨论，不预设庞大展开顺序。

### 5.3 组合与批量

**输入：**已全部验收的单属性卡和用户批准的规模。

**工作：**先证明组合没有新的 capability、policy 顺序、选路或 observer 歧义，再讨论批量恢复与隔离。询问独立 AI 当前最小的未验证依赖，以及哪些统计会误算独立发现。

**输出及门槛：**固定顺序可恢复、旧结果不拼接、INCOMPLETE 不靠重试变通过、violation 不靠重试消除、并行环境完全隔离。是否组合、并行和运行多久由用户决定。

## 6. 每步评审记录模板

```text
本步唯一问题：
输入与最小输出：
不做什么：
已有尝试及不足（如有）：
候选方案及理由：

请独立 AI 回答：
1. 哪个前提可能不成立？
2. 请给出误判反例。
3. 是否有更小方案？
4. 哪些证据无法取得？
5. 你反对哪个选择？

评审意见摘要：
采纳/拒绝及理由：
仍需用户决定的语义选择：
实际修改：
真实验证输入、命令和输出：
正例 / 负例 / 无法判定对照：
证据路径：
剩余边界：
```

维护本文时，应更新设计决策、真实输入输出和验证边界，不要改写成函数清单、生成数量清单或项目宣传。

最终始终回答六个问题：**测试的是什么配置、实际发送的是什么、约束从哪里来、expected 如何得到、actual 由什么证明、为什么这次差异确实是违反。**
