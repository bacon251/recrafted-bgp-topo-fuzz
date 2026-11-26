# 统一架构与旧方案取舍

## 1. 研究对象

测试链不是“发一个 UPDATE 看 RIB 是否变化”，而是：

```text
声明的拓扑/policy/feature
  → 厂商配置及独立配置证据
  → 实际 OPEN/UPDATE wire 输入
  → DUT 解析后的 pre-policy Adj-In
  → import 后的候选/Loc-RIB
  → export 前的来源路径与 export 转换
  → post-policy Adj-Out / 对端 pre-policy Adj-In / 对端 RIB
```

Oracle 的对象是这条链上已声明且可证明的约束。属性本身不是天然必须逐字节保持；是否应保持、删除或改写，必须由 policy、BGP 标准语义或明确的 feature 实验卡给出依据。

## 2. 核心数据流

```text
ExperimentSpec (JSON)
  │ validate + normalize + materialize
  ▼
MaterializedExperiment ────────────────┐
  │                                    │
  ├─ ConfigCompiler                    ├─ ConstraintIntent
  │   ├─ daemon configs                │   └─ 声明期引用，不直接冒充独立 expected
  │   └─ ConfigurationGroup            │
  │                                    ├─ FuzzerBinding
  ├─ TemplateCatalog + FeatureOverlay  │   └─ speaker/DUT/OPEN/session/seed hashes
  │   └─ Sequence/Reference/Resource   │
  │                                    │
  ▼                                    ▼
IndependentConfigEvidence       Runtime Coordinator
  ├─ daemon effective readback     ├─ ProtocolFuzzer
  └─ modified Batfish extraction   ├─ pcap
       └─ normalized policy AST        ├─ per-node raw/core snapshots
              │                        └─ before/after/cleaned
              └──────► Independent Oracle ◄──────┘
                             │
                             ▼
                    RunRecord + Finding + coverage
```

## 3. 输入分层

### Base ExperimentSpec

首版包含：

- `nodes`：稳定 ID、`router` 或 `external_speaker`、AS、Router ID；
- `links`：两个端点及显式 IPv4 接口地址；
- `sessions`：引用 link 和两端节点的 BGP 会话，派生 local/remote AS 与地址；
- `policies`：绑定 `(node, session, direction)` 的有序 statement 和显式 default；
- `injection`：明确的 speaker、DUT、session 和有序 probes；
- `features`：基础种子为空，后续由 FeatureOverlay 增加。

外部 speaker 是实验端点，不是需要生成 daemon 配置的路由器；它必须显式存在，才能从同一拓扑派生 socket、OPEN、NEXT_HOP 和 AS_PATH，避免旧代码的硬编码地址。

### FeatureOverlay

只增加具名 feature 及其作用域、参数和模板标签。它不能改变 base policy、prefix、DUT 或 speaker。每个 feature 必须先有 FeatureCard：

```text
daemon 配置与版本支持
OPEN capability / 协商前提
模板 block 与字段编码
合法基线和异常输入
属性在各阶段的 expected 来源
observer 视图与已知缺口
permit / deny / INCOMPLETE 对照
```

标签与 XML block 的映射由可审查 catalog 维护，不能仅凭属性名猜测，也不能把“报文中可包含属性”伪造成“daemon 已启用功能”。

## 4. ConfigurationGroup 与种子

分组键至少包含：

```text
MaterializedExperiment 语义哈希
+ FeatureOverlay
+ stack/version 与实际 renderer 配置哈希
+ DUT/speaker/injection session
+ OPEN capabilities 与 AS 编码
+ observer 能力和稳定判定前提
```

一个组一套配置、一个 resource、一组公共健康检查、多个有序 Sequence。`P-ALLOW`、`P-IMPORT`、`P-EXPORT` 共享一组配置，但每个 probe 有独立 expected 和 RunRecord。实际配置不同就不得为了批量而合并。

## 5. Batfish 的正确定位

现有修改版 Batfish 只确认了 FRR `match metric` 的解析/转换支持，并不是通用“中间变量提取器”。后续需要增加专用 question/导出接口，读取 vendor-independent `Configuration`、BGP process 和 `RoutingPolicy`，导出：

- neighbor/session 与实际 import/export policy 绑定；
- policy statement 顺序、条件 AST、动作 AST 和默认动作；
- prefix/community/AS-path 等 referenced sets；
- 对实际 wire route 的独立 `testRoutePolicies` 输入/输出，必要时以 `searchRoutePolicies` 补充 witness；
- parse/conversion warning、不支持语义和源配置哈希。

Batfish 不证明 UPDATE 到达、daemon 实际收敛或 Adj/Loc-RIB 内容。静态分析结果与 JSON 不一致时先阻止实验并排查 renderer/提取器，不能记 DUT finding。

## 6. ProtocolFuzzer 投影

- 保留其 XML 描述、发包、变异、固定重放和日志机制。
- 全量目录按 catalog 中审查过的标签裁剪；OPEN、KEEPALIVE、UPDATE 的顺序和长度由投影器确定。
- AS、Router ID、source/destination IP 来自 FuzzerBinding；probe 的 prefix、AS_PATH、NEXT_HOP 来自 MaterializedExperiment，不允许固定文档地址。
- `InitGlobals` 是派生 asset，不是第二份输入。生成器同时做消费闭包检查，运行时以 pcap 验证 OPEN 和 UPDATE。
- 默认冻结 session 身份与策略定位所需字段；变异白名单由实验声明。畸形长度、缺失属性和非法组合必须显式标记，不能由通用 binary mutation 意外产生后再强行解释。

## 7. 对旧实现的明确取舍

| 旧机制 | 决策 | 原因 |
|---|---|---|
| `topo` core snapshot、50 项测试、pre-policy 证据思路 | 迁移并收窄接口 | 已验证且直接服务运行时证据 |
| `TopoGenFuzz` OpenConfig 对齐大 schema、五栈 renderer | 不整体继承 | 字段多但消费者和真实语义验证不足 |
| `vibe` ConfigurationGroup/campaign 思路 | 保留概念，重写调度 | 旧批量与反馈耦合，配置/语义来源分散 |
| 固定 `NEXT_HOP=192.0.2.1`、固定 speaker AS | 删除 | 必须由拓扑派生 |
| 所有 RIB 变化都记 violation | 删除 | 变化不是约束 |
| 只查 denied 路由是否出现 | 扩展 | 还应检查 permit 路由缺失及属性转换 |
| 通用“AIGP 缺失即篡改” | 删除 | expected 必须考虑输入合法性、视图能力与阶段语义 |
| 跨栈 `REVIEW_REQUIRED` | 删除 | 无法判定就是 INCOMPLETE；跨栈只作调查线索 |
| `NO_CHANGE` 作为组级通过 | 删除 | 无变化可能意味着输入未生效或证据缺失 |
| 每步强制独立 AI 审批 | 删除 | 以可运行反例和独立证据代替形式流程 |

## 8. 扩展顺序

1. 严格基础契约、物化、三种子真值表与 FuzzerBinding；
2. 单栈最小 renderer、daemon 生效证据和 Batfish 独立 policy 提取；
3. observer、route-set import/export Oracle 与真实三节点闭环；
4. ProtocolFuzzer 标签投影、InitGlobals 消费验证和组内固定重放；
5. 一个属性 FeatureCard 打通解析/保持/转换规则，再扩展属性与组合；
6. 第二栈复验、批量隔离和冻结长跑。

该顺序是验证依赖顺序，不限制属性模型设计；属性证据从第一版数据模型和 RunRecord 中就保留。
