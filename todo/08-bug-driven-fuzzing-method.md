# 漏洞反向分析驱动的 BGP 拓扑 Fuzz 方法

## 1. 目的与结论边界

本文件回答一个具体问题：怎样把一个已经确认的协议缺陷，转化为不依赖 finding ID、固定前缀或固定 ASN 的实验能力，再用新增能力寻找下一个缺陷。

研究对象始终是：BGP Path Attributes 在**解析、过滤、保持、转换、派生和传播**过程中，是否绕过已正确配置并独立确认的路由约束。不是单纯发畸形包看进程是否存活，也不是比较两个协议栈是否一致。

本文件使用三种状态：

- **已验证行为**：真实 daemon、wire、RIB/Adj 和对照已经确认；证据在各 finding 目录。
- **已接入能力**：当前代码或指定场景已经有实现；只代表其明确支持的输入子集。
- **PENDING**：本文提出的下一步设计，尚不能当作已经实现的生成、覆盖或检测能力。

六个已确认候选的协议栈身份、配置、报文和复现入口以 [findings/README.md](../findings/README.md) 为准。它们都是本地 `runtime-confirmed / config-gated` 候选；有限公开查重不等于全球首创证明，本文不新增漏洞或外部安全影响声明。

“先形成候选，再补通用实验”是允许的；**先决定它是漏洞，再删掉反例或补一个只会命中该报文的 Oracle**是不允许的。假设可以先于实验，结论必须晚于证据。

## 2. 为什么原有基础实验找不到这些问题

早期基础链路主要覆盖：

```text
合法 AS_SEQUENCE + prefix permit/deny + MED/AIGP 单值转换
  → 单次 announce → RIB/Adj-In/Adj-Out → cleanup
```

这条链验证了配置、投影、抓包、路由集合判定和恢复机制，但存在五个语义盲区：

1. **配置输出域没有覆盖**：合法输入 ASN 非零，不代表 policy 的 set/prepend 也只能产生普通非零值。
2. **输入被压成扁平列表**：`AS_SET`、`AS_CONFED_*` 和段边界消失后，无法发现结构相关过滤错误。
3. **只判断 accept/reject**：多值属性经过 remove/replace 后，成员、类型和传递性的精确变化没有独立 expected。
4. **只观察单次静态配置**：配置集合更新、route-map 重扫、replacement、withdraw 之后才显现的状态错误不可达。
5. **普通过滤规则早于邻居属性处置**：default accept 只能证明路由可以通过普通 policy，不能代替 treat-as-withdraw 等更前置的配置约束。

因此，改进方向不是增加随机报文数量，而是增加**可解释的语义维度、处理阶段和不变量**。

## 3. 总体闭环：从缺陷到能力，再从能力到缺陷

```text
机制覆盖清单 / 源码阅读 / 旧负结果
  ↓ 形成可证伪候选，不先下漏洞结论
原生最小 harness（只筛选语义和可达性）
  ↓
ExperimentSpec + FeatureCard + 独立配置读回
  ↓
ProtocolFuzzer 投影 → 实际 wire → 分阶段 runtime 观察
  ↓
独立 expected 与单变量正/负对照
  ↓
runtime-confirmed 候选 + 根因归因 + 有限公开查重
  ↓
定位实验能力缺口，而非定位“如何认出这个 case”
  ↓
扩展数据模型 / 配置域 / 模板 / observer / Oracle / 状态调度
  ↓
回归旧组 + 新语义对照 + 未见过的新配置/拓扑组合
  └──────────────────→ 新的候选
```

每个 finding 必须同时留下两条记录：

- **协议机制**：输入、配置、事件、预期、实际、可能根因和影响边界；
- **工具学习项**：此前为什么没有覆盖，新增哪一种通用能力，怎样证明它不是事后特判。

源码中的具体函数、引用计数或索引是**根因解释**。Oracle 应尽量依据配置和协议不变量，而不是把“某函数是否执行”当作唯一判据。这样修复实现或换协议栈后，实验仍有意义。

## 4. 用覆盖单元代替无目标的笛卡尔积

一个覆盖单元不是“一包一前缀”，而是：

```text
(base topology, effective policy/feature, typed path attributes,
 event sequence, observation stage, independent rule source)
```

需要显式选择的轴：

| 轴 | 例子 | 要排除的假覆盖 |
|---|---|---|
| 拓扑与身份 | speaker/DUT/downstream 的 AS、地址、Router ID、eBGP/iBGP | renderer 中另写一套 peer、NEXT_HOP 或 AS_PATH |
| policy 绑定 | import/export、statement 顺序、默认动作、引用集合 | 配置存在但未绑定到实际 RIB/peer |
| 配置动作 | prepend、remove、replace、attribute disposition | 只测普通 accept/reject |
| 属性结构 | AS_SEQUENCE/AS_SET/CONFED 段、EC type/subtype/transitivity、多个成员 | 所有值都压平为十进制列表 |
| 输入类别 | 合法、明确 malformed、配置生成的非法输出 | 把三类混成一个“异常包”统计 |
| 动态事件 | 初次宣告、配置更新、重扫、替换、撤销 | 只看一次 after |
| 观察阶段 | wire、pre-policy、accepted、pre-export、Adj-Out、出口 wire、下游 | 只看最终 RIB 或进程存活 |

不展开全量笛卡尔积。每个 FeatureCard 先列出可发现新机制的单元，再采用少量跨轴组合；每个运行单元记录：

```text
planned / supported / attempted / evidence-complete /
permit-or-normal-witness / deny-or-abnormal-witness /
verdict / incomplete-reason / root-family
```

`INCOMPLETE` 不能算通过；同一根因的换值不能算新的漏洞数。覆盖增长是发现新机制的手段，不是把已知 case 改前缀充数。

## 5. 六个漏洞的反向分析与实验改进

### 5.1 总表

| 发现 | 原实验缺口 | 独立的运行时 expected | 已接入的通用能力 | 仍需扩展的方向 |
|---|---|---|---|---|
| [F001](../findings/F001-gobgp-as0-prepend/README.md) | 合法输入 ASN 非零，prepend 等**动作参数**没有边界值覆盖 | 独立 policy 输出；RFC 7607 禁止 originate/propagate AS0 AS_PATH | 结构化 prepend 求值、RIB/出口 wire/下游检查、非零对照 | 从 FeatureCard 自动生成动作参数边界，而非只保存一个手工 case |
| [F002](../findings/F002-gobgp-aspath-set-only/README.md) | 扁平 AS 列表丢失 AS_SET 段类型，且不能复现实现内部占位 0 | 对实际段结构的政策文本独立执行受限 AS-path policy，再判 import decision | GoBGP observer 段结构、独立文本化、`as_path_segments` 直接投影、AS_SET 正例与普通 SEQ 对照 | 扩展受限正则方言和自动组合生成；CONFED 另行验证会话语义 |
| [F004](../findings/F004-frr-aggregate-community-rescan/README.md) | 单次 announce 不含重扫和撤销，也没有聚合派生状态模型 | 当前有效 contributor 的属性并集，与 DUT/出口/下游聚合属性比较 | 主包 R8 与 finding 固定多阶段 scenario、时序/no-map/修复对照共同判定 | **PENDING**：统一事件声明、聚合配置生成和动态 runner |
| [F005](../findings/F005-frr-community-list-update/README.md) | 把被 route-map 引用的 list 当常量，缺少配置版本和更新事件 | 更新后实际生效的 list 经 `set comm-list replace` 得出的属性 | R9、同连接 VTY 更新、RIB/Adj-Out/wire/下游观察和显式重评估对照 | 其他引用位置/删除变化/多实例需独立语义卡，不按变体凑漏洞 |
| [F006](../findings/F006-gobgp-ext-community-remove/README.md) | 只看路由是否接受；EC 缺少 type/subtype/transitivity 和多成员差集语义 | `expected = 输入 EC − 实际 REMOVE 列表匹配的 EC` | pre-policy wire/Adj-In 对照、accepted R3 差集、matched/unmatched 对照 | 扩展 EC 编码和动作类型；不可把 IPv4/IPv6 EC 等直接视为已支持 |
| [F007](../findings/F007-frr-path-attribute-withdraw/README.md) | 普通 import accept 代替了更早的邻居级属性处置约束 | 当前 peer 的实际 `path-attribute treat-as-withdraw` 配置：含目标属性的 NLRI 不应 accepted | feature→renderer→running-config→R10，含无配置同输入对照 | 其他属性需检查早退分支和 session 类型，不能由一个属性推定全部 |

### 5.2 F001：AS0 应该进入配置生成域，而不是污染合法基础输入

原基础种子的 `probe.as_path` 是非空 ASN 列表，ASN 下限为 1，适合“合法输入”。但如果只在这个域内生成，就永远测不到**协议栈自己的策略动作生成保留 ASN**。

正确的拆法是：

```text
输入 probe：AS_SEQUENCE[speaker AS]，合法且没有 AS0
配置动作：set.as_path_prepend(asn ∈ {0, 1, 普通 AS, 最大 AS, …}, repeat ∈ {1, …, 255})
协议不变量：输入无 AS0 时，DUT 不得因动作产生并传播 AS0
```

当前 `model.py` 的 `as_path_prepend` 已允许 ASN=0，合法基础 probe 仍保持非零。这不是放宽 wire 合法性，而是把**配置参数值域**和**输入 AS_PATH 合法性**分开。`as0-prepend-base.json` 与 `nonzero-prepend-base.json` 是语义对照，不应把 AS0 特判写进 renderer。

判定顺序为：

1. 从实际 policy assignment、statement 和动作读回求 expected import；
2. 检查 DUT 路径与 export 的本地 AS prepend 结果；
3. 再独立检查 AS0 的 originate/propagate 不变量；
4. 用相同输入和相同拓扑的非零 prepend 证明正常传播链可用。

GoBGP 的 proto3 JSON 会省略数值 0，因此“asn 字段不存在”只能标为 `unobserved`，不能假装已经精确读回 0。修复版若在加载时拒绝该配置，则该轮是未触发的 `INCOMPLETE`，不能记普通 `NO_VIOLATION`。

**推广而非复制**：选择其他 set/add/replace 动作时，同时问“动作参数的合法配置域是否可能产生协议禁止的输出”。这比继续枚举 AS0 prepend 次数更可能发现新机制。

### 5.3 F002：AS_PATH 判定必须保留结构，并限制独立求值器的能力声明

问题不是正则 `^0$` 本身，而是实现用 `GetAsSeqList()` 把 AS_SET 转为内部占位 0，再让 ONLY 快速路径使用这个值。普通文本路径看到的是 `{65010}`，二者决策不同。

独立判定应保持：

```text
wire AS_PATH bytes
  → [(segment_type=AS_SET, asns=[65010])]
  → policy 文本表示 "{65010}"（格式必须与该后端契约核对）
  → 独立执行已读回的 statement/default
  → expected reject
```

不能用 DUT 的扁平 `GetAsSeqList()` 作为 expected，也不能把 `{65010}` 拆成 `[0,65010]`。`gobgp_experiment.py` 已按 observer 段结构重建 `{…}`、普通序列及联盟段的文本表示，并在 segment 数量或字段缺失时拒绝判定；这是 F002 能进入普通 R1 的原因。

但这还不是“任意 AS_PATH 正则已经支持”：

- Go 使用 RE2，Python `re` 不是同一个完整语言；仅拒绝 `_` 并不足以证明任意表达式兼容。
- 必须区分集合的 ANY/ALL/INVERT 与单个表达式的 INCLUDE/LEFT_MOST/ORIGIN/ONLY。F002 的具体错误发生在单个 `^0$` 的 ONLY 快速路径，不是把 ANY 错叫 ONLY。
- 对 `_ASN_`、分隔符、AS_SET/CONFED 边界的含义，需要 FeatureCard 明确写出并给正反例。
- 不能证明语法的表达式或匹配模式，应在调度前 `UNSUPPORTED`，运行时缺证据则 `INCOMPLETE`，不能临时用 Python 猜一个结果。

建议保留两个独立层次：

1. `TypedASPath`：segment type、顺序、ASNs、flags、AS 宽度；它是 wire/observer 的共同语义模型。
2. `PolicyDialect`：某栈某版本已读回的匹配选项、字符串化契约和允许的正则子集；它不是 wire 结构本身。

此前普通 `ExperimentSpec` 的基础 probe 和声明期求值以扁平 AS_SEQUENCE 为主，AS_SET 通过显式合法 raw case 注入。本次已增加 `as_path_segments`：统一物化、声明期文本求值、ProtocolFuzzer 段块和 R0 结构校验，合法 AS_SET 不再需要手写 raw bytes；`examples/aspath-structured-base.json` 已通过真实 GoBGP 正例和普通 SEQUENCE 对照。

**自动组合生成、完整正则方言和 CONFED 会话语义仍是 PENDING**。现有能力是受约束的结构化垂直切片，不能写成任意结构、任意策略或任意拓扑都已覆盖。

下一轮应优先生成“同 ASN、不同段类型/边界、相同独立 policy 预期”的种子，以及相同结构的匹配/不匹配对照，而不是把 ONLY/ORIGIN/LEFT_MOST 的同一占位错误拆成多个发现。

### 5.4 F006：把属性动作定义成差集，检查 pre-policy 与 accepted 的边界

只检查 `RT:65010:100` 是否删除，测不到 non-transitive 成员被无条件漏掉。需要同时改变：

- 是否匹配 REMOVE 列表；
- transitive 与 non-transitive；
- RT 与 SoO subtype；
- 一个属性中的多个成员。

当前独立规则只支持 two-octet AS-specific RT/SoO 子集：

```text
received = wire EC = pre-policy Adj-In EC（不一致则 INCOMPLETE）
expected = {v ∈ received | v 不匹配实际 REMOVE 的 subtype 和值}
actual   = accepted RIB EC
```

正例中 unmatched RT 和 non-transitive SoO 都应保留；actual 少了 SoO。相同输入无 REMOVE 是基线，matched RT 删除是正常动作对照。只用“属性不同”不够，必须证明差异恰由动作语义解释。

这个检查位于 import 后，因此不能用“non-transitive EC 在某些出口场景应移除”为错误 import 删除开脱。对 export、IPv4/IPv6 EC、其他 subtype 的扩展必须另行定义 expected，不能自动复用当前结论。

### 5.5 F005：把配置引用和更新事件纳入实验真值

`set comm-list replace L` 的值不是 statement 编译后永远不变的常量。实验至少要有两个配置版本：

```text
C0：L = {65000:1}，初始输出已经确认
E ：合法地增加 65000:2，读回 C1，并确认 route-map 引用关系未变
C1：L = {65000:1,65000:2}，经过声明的更新等待窗口
```

预期是当前生效集合替换既有路径的 community；实际在 RIB、Adj-Out、出口 wire 和下游均保留旧值。显式 route-map set 事件只作为重评估对照，其附带 MED 改变不作为漏洞依据。

管理面在这里是**声明的合法实验事件**，不是通过 gRPC/VTY 直接创建错误 RIB 来证明 bug。被测结果仍由普通 wire 输入、已生效策略及 daemon 自己随后的状态产生。这与已排除的 F003 管理面路由注入不同。

推广时先建立依赖图：`match/set action → referenced object → update notification → 已安装路径`。每个引用位置、更新类型和定时语义需要独立 FeatureCard；当前只验收普通 peer 的 community-list 增加，不自动声称 delete/replace、其他 list 类型或所有 FRR route-map 都已覆盖。

### 5.6 F007：已配置的属性处置优先于“普通策略允许”

本例的关键不是 ORIGINATOR_ID 在 eBGP 上可能默认被丢弃，而是管理员明确配置了该 peer 的属性 9 为 treat-as-withdraw。独立允许的普通 import policy 不能覆盖这个更早的约束。

通用判定来源应是：

```text
effective neighbor disposition(attribute, session)
+ 实际 wire 含该属性且 NLRI 本应通过普通 policy
→ expected accepted = false
```

当前 R10 核对 feature、注入 session、实际 running-config、wire 属性、时间范围、来源 peer、独立 import expected 及 accepted 路径。无该配置而接受是正常对照；目标属性不存在为 `NOT_APPLICABLE`；读回缺失、时间不确定或路径歧义为 `INCOMPLETE`。

源码中的早期 attribute-discard 返回解释了为什么 withdraw 分支不可达，但生成器不应只重放属性 9。应按 FeatureCard 遍历**已声明支持且有明确处置语义的属性 × eBGP/iBGP × withdraw/discard/缺省**。相同早退根因只算一个 finding；不同配置语义或独立处理链才形成新的假设。

### 5.7 F004：从单包 Oracle 扩展为派生路由状态机

F004 的必要条件不是“带 community 的聚合”一个字段，而是：

```text
有效 contributor A(community=65000:1) + B(无该 community)
→ as-set 聚合 + route-map 已生效
→ 显式 route-map 重扫完成
→ 只撤销 A，B 仍有效
→ 聚合、出口和下游不应再含 65000:1
```

当前 scenario 的 expected 来自**当时实际有效 contributor 的集合并集**，不是初始属性快照，也不是“旧值没变所以出错”。quiesced、no-route-map 和最小修复对照分别排除了启动时序、route-map 必要性和引用计数根因的其他解释。

它目前仍是 finding 包中的固定多阶段场景，不能描述成统一 runner 已完成聚合 fuzzing。通用化需要补：

- 声明 `aggregate`、contributor 集合、route-map 绑定和允许的派生属性语义；
- 事件序列和每阶段配置/wire/稳定快照；
- 当前 contributor 有效性、路径归因、LLGR/抑制等不适用前提；
- 可比较的 DUT 聚合、Adj-Out、出口 wire 和下游；
- 至少“无重扫/无 map/不同事件顺序”的单变量对照。

普通 community、extended/large community 或 AS_PATH 若共享同一引用计数根因，只作为回归和覆盖，不拆成多个漏洞。

## 6. 提议的统一动态场景模型（PENDING）

将当前 `before → announce → after → cleaned` 扩展为声明的有向事件序列，而不是给 F004/F005 各写一个隐式脚本：

```text
ExperimentSpec
  topology / policies / features / probes        （已有）
  derived_routes[]                              （待实现）
  scenario.events[]                             （待实现）
    - announce(probe_ref)
    - update_config(object_ref, declarative_patch)
    - rescan(policy_ref)
    - replace(probe_ref, attributes_ref)
    - withdraw(probe_ref)
    - observe(rule_refs)
```

事件只能引用现有 node/session/policy/list/probe ID，AS、IP、prefix 和 OPEN 身份仍由 MaterializedExperiment/FuzzerBinding 派生。每个转换保存：

```text
state_id + parent_state + event + event_pcap/VTY record
+ effective config readback + per-node stable observation
+ input/output attribution + expected/actual + verdict
+ cleanup state and blockers
```

最小的聚合状态机为：

```text
S0：配置生效、相关前缀基线干净
  --announce(A,B)--> S1：A/B 有效，初始聚合符合 contributor union
  --rescan(P)------> S2：读回并观察到重扫完成，聚合仍符合当前输入
  --withdraw(A)----> S3：B 仍有效，expected 重算为 B 的属性
  --cleanup--------> S4：所有本轮路径和配置副作用按声明恢复
```

若启动后台定时器、缺有效 contributor、缺少重扫完成证据或 route-map 语义未建模，应停止或标 `INCOMPLETE`，不能靠等待后旧值仍存在来猜。任意清理失败阻止组内后续种子，但保留此前成立的 finding。

F004 已抽象为“R8：派生路由按当前来源重算”，正式规则见 `todo/02-oracle-contract.md`，主包纯实现为 `bgptopofuzz/aggregate_oracle.py`。现有 scenario 与冻结证据核验已复用该规则；下一节的统一事件模型和动态 runner 仍是独立未完成工作，不能由 R8 纯规则推出其已完成。

## 7. 新漏洞的可执行发现流程

### 第一步：按机制选候选，而不是反复扩大已知 payload

优先检查下列转换边界：

- 配置解析值域与协议输出值域不一致；
- 同一属性的 raw、内部对象、策略文本和 observer 表示不一致；
- 集合操作中类型、传递性、成员筛选或默认保留分支遗漏；
- 早期 return 绕过后续显式配置；
- 缓存、引用计数、派生对象在重扫/撤销后没有按当前输入重建；
- policy 引用对象更新后，依赖路径没有重新求值；
- 同一 UPDATE 的多个 NLRI/路径在过滤、替换或撤销时身份混淆。

源码用于发现这些**假设**和确定可达前提；已有测试、issue 和修复用于去重与选择边界，不用于替代本轮实验。

### 第二步：原生 harness 只做语义筛选

最小原生测试可以回答“这种段结构能否到达匹配函数”“正常路径与可疑路径的返回是否不同”“候选 panic 是否真实存在”。它不能回答：

- 生产 daemon 是否安装并绑定了配置；
- 合法 wire 是否能到达该路径；
- 最终 RIB/出口是否违反约束；
- 观察到的空表是否只是会话已关闭。

因此 harness 结果只能是线索或 `unproven reachability`，必须回到主框架的真实协议链。

### 第三步：建立最小 FeatureCard 与独立 expected

```text
机制假设：
配置/capability 前提：
结构化输入与合法性：
单变量正常对照：
事件序列和状态：
独立 expected 的来源：
observer 必需视图：
违反条件 / NOT_APPLICABLE / INCOMPLETE：
不覆盖的语义和不能拆分的同根变体：
```

expected 只能来自独立配置提取、明确 FeatureCard、适用的协议规范或当前有效来源重算。不能让 renderer 和 checker 调用同一私有函数后互相证明，也不能把 DUT 的输出复制为 expected。

### 第四步：用最少对照建立因果链

每次只改变一个语义变量，按机制选取：

| 对照 | 回答的问题 |
|---|---|
| 相同输入、无目标配置/动作 | 没有该功能时正常链是否可用 |
| 合法相邻输入/普通结构 | 是否只由异常结构或处置触发，而非所有路由都失败 |
| 正常匹配动作 | 功能本身是否能工作，是否只错在未匹配分支 |
| 非零动作参数 | 错误是否由保留输出而非 prepend/export 本身引起 |
| 无重扫、无 route-map、已稳定时序 | 动态状态和事件顺序是否为必要条件 |
| 显式重评估或最小源码修复 | 能否使相同输入恢复，支持根因而非环境巧合 |

对照的配置不同就应分 ConfigurationGroup，不得假装共享同一实际配置。`NO_CHANGE`、daemon 存活、fuzzer exit0、空表、缺 peer、跨栈差异和原生 harness 崩溃都不能单独成为 finding。

### 第五步：先证明不是工具问题，再归因和去重

冻结版本、实际 ELF/构建库、配置、投影、输入/出口 pcap、日志和逐阶段快照。独立核验器应从原始证据重算关键结果，不能只读取已保存 verdict。

根因相同的不同值、前缀、匹配模式、版本和上下游节点只算一个 finding。公开已知问题可作回归证据，但不计新漏洞；有限检索未发现也不能写成“已证明从未发现”。

### 第六步：把发现转化为通用覆盖，并启动下一轮

最低交付不是一个新脚本，而是：

1. 统一输入模型或 FeatureCard 的可审查字段；
2. renderer、模板、observer 或事件链中真正缺少的公共能力；
3. 不依赖 finding ID 的独立 expected；
4. 普通正值/前缀/ASN 的 fixture，以及负例、缺证据和路径歧义反例；
5. 原基础组回归和至少一个新的语义组合；
6. 覆盖单元的新增清单及下一个仍未覆盖的机制假设。

重新发现原漏洞只证明回归入口可用；**新覆盖单元的真实执行和不同的可证伪结果**才证明能力有所扩大。若新组合全部正常，应保留负结果并修改机制假设，而不是继续复制已知 case。

## 8. 后续开发优先级与验收

以下是方法上的优先顺序，不改变 `todo/03-backlog.md` 中既有任务的事实状态，也不表示已完成。

### P1：结构化属性与策略方言的单一模型 — IN_PROGRESS

- **已完成 AS_PATH 垂直切片**：保留合法 AS_SEQUENCE 快捷表示，`as_path_segments` 统一驱动物化、模板段块、wire 编解码、observer 和策略文本化；支持四种段类型、四字节 ASN 和短/扩展长度。独立 GoBGP 判定沿用已验证的受限文本语义，Batfish 结构化输入明确 fail closed。
- **已验收**：同 ASN 的 AS_SET/SEQUENCE 有真实正例和对照；非法 AS0/空段、段类型篡改、扩展长度、混合编码分组、缺证据均有测试。证据见 `build/t13-structured-live-v1/verification.json` 和 `build/t13-tests-final.log`。
- **未完成**：EC 成员的同等结构化输入、任意 AS-path 正则方言、完整策略模式和自动配置组合生成。合法结构化编码不自动证明 CONFED 在普通 eBGP 上可用。

### P2：把动态事件和 F004 聚合场景合入主 runner — IN_PROGRESS

- **已完成 R8 判定切片**：`aggregate_community_rule()` 从当前有效 contributor 重算 community；F004 scenario 和冻结证据核验共同调用主包规则，逐前缀 detail 与出口 wire 不可由摘要或下游替代。原始及最新 master 的正例、quiesced、no-map 均通过离线重核验。
- **未完成**：统一 scenario.events、动态 runner、任意聚合 route-map 和自动聚合生成。不能把 R8 纯规则及固定场景复用描述为统一动态调度完成。
- 后续验收：正例、quiesced、no-map、缺重扫证据、错误 contributor 归因和 cleanup 失败均有明确结果；现有 F005 仍通过，两个场景不各建一套长期 runner。

### P3：由 FeatureCard 生成覆盖单元 — PENDING

- 配置动作域包含合法边界值；协议禁止输出由 Oracle 判断，不能由输入合法性检查提前吞掉；
- 对属性结构、动作匹配性、transitivity/subtype、动态事件选择少量跨轴组合；
- 每组保留无动作、正常动作和缺失证据对照，身份仍来自 FuzzerBinding；
- 验收：给出旧版无法表达、现在可自动生成的至少一类配置或报文，而不只是人工新增一个 JSON；所有实际运行单元能追溯到 FeatureCard、coverage ID 和原始证据。

### P4：用新组合寻找新机制，并维护候选台账 — PENDING

- 优先跨处理阶段和状态转换组合，不优先枚举同一根因的 ASNs、属性类型或重复次数；
- 候选台账记录 `hypothesis / native-only / runtime-confirmed / rejected / known-public / tool-error`；
- 每个新机制回到第 5 节做能力缺口分析，再决定下一项最小开发；
- 验收：漏洞数量不能作为唯一指标。至少展示新增覆盖的真实 witness、独立对照、未覆盖边界和工具反例，防止为了数量制造变体或误报。

标准验证仍使用 `python3 -m unittest discover -s tests -v`、相关 CLI 端到端和实际 wire/RIB 对照；构建/import 成功不能替代真实场景验收。已有六个 finding 不要求为写文档反复重跑，后续代码变化则必须重新验证其覆盖的交付物。

## 9. 最小证据与反特判检查表

每个新候选在接受前逐项回答：

- [ ] 机制假设是否能在没有目标漏洞名称的情况下描述？
- [ ] 配置是否已安装、绑定到目标 session/RIB，并保留独立读回？
- [ ] 输入是合法、明确 malformed，还是合法配置生成的禁止输出？
- [ ] pcap 是否证明实际 OPEN/UPDATE/withdraw 与统一 binding 一致？
- [ ] expected 是否独立于 DUT 的处理函数及 renderer 的私有解释？
- [ ] 是否观察了必要的 pre-policy、accepted、export 或下游阶段？
- [ ] 是否至少有一个能排除环境/配置错误的单变量正常对照？
- [ ] 查询失败、缺视图、路径歧义和时序不足是否 fail closed？
- [ ] 同一根因的变体是否只用于覆盖而非凑新漏洞？
- [ ] 通用规则是否能用不同合法值工作，并有负例和 INCOMPLETE 测试？
- [ ] 是否保留版本、二进制哈希、原始报文、日志、快照和核验输出？
- [ ] 新能力是否真的增加了可运行语义组合，而非只增加一个 finding 专用脚本？

任一项只是设想，就标为 PENDING 或 INCOMPLETE。可靠的负结果比无法解释的正结果更有助于下一轮机制选择。

## 10. 评审与证据记录

- 六个 finding 的运行时证据和版本身份不在本文重复展开，以其 README、verification 和原始 artifacts 为准。
- 历史上对 F002 的 Codex 只读意见强调保留策略绑定、允许/拒绝基线、路径身份与缺证据反例；对 F004 的历史审查只涉及局部 C 修复所有权，不构成整个方法或运行时正确性的证明。
- 本次曾请求 Codex 审查本文设计，但本机 Codex 因登录令牌被撤销而未执行；请求和失败日志为 `build/t12-method-review-request.md`、`build/t12-method-codex-review.log`。因此本文不声称完成新一轮 Codex 评审，后续重新登录后应重点复核第 5.3、6、8 节。
- AI 意见只能提出反例和检查方向，不能替代实际 wire、daemon、RIB、独立对照和原始证据。
