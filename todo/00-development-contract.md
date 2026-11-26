# 开发契约

本文件是后续开发和 AI 接手的任务规范。研究方向以用户最新说明为准：检查 BGP Path Attributes 在解析、过滤、保持、转换和传播过程中，是否绕过**已经正确配置并独立确认的路由约束**。

## 1. 权威顺序

1. 用户最新的明确研究方向和纠正；
2. 当前仓库代码、实际配置、wire、daemon 输出和原始 artifacts；
3. `todo/` 中已验收的决策；
4. 项目进度记录；
5. `ref_from_stack_and_fuzzer/` 和旧仓库文档。

旧 handoff、旧 README 和历史“完成”声明都不是当前事实。旧代码只能按机制迁移，不能整目录混入后继续维护多套平行框架。

## 2. 唯一系统与唯一真值来源

- 权威仓库：本仓库根目录；其他副本不得作为并行权威实现。
- 厂商无关 `ExperimentSpec` 是实验意图的唯一来源；物化后的 `MaterializedExperiment` 是渲染器、模板投影、FuzzerBinding 和约束引用的共同输入。
- JSON、daemon 配置、Batfish、ProtocolFuzzer XML、runtime observer 不得各自维护一份 AS、地址、policy 或 prefix 真值。
- ProtocolFuzzer 和 Batfish 是固定版本的外部工具；接入代码和必要的协议目录快照纳入本仓库，不复制它们的全部源码。
- 旧 `TopoGenFuzz`、`vibe-BGPTopoFuzz`、`topo` 只作迁移来源，不再是新功能的并行权威实现。

## 3. 每个 TODO 必须写清

```text
ID / 状态 / 唯一问题
输入和最小输出
不做什么
会保留或推翻的旧机制
语义约束与可能的误判反例
实际修改位置
验收命令、正例、负例、INCOMPLETE 对照
证据路径和验证层级（离线 / 静态 / 实机）
剩余边界
```

状态只能是 `PENDING`、`IN_PROGRESS`、`BLOCKED`、`DONE`。只有实际验收证据满足完成门槛才能标 `DONE`；生成文件数量、import/compile 成功和工具返回 0 都不是端到端验收。

## 4. 实现约束

- 先用一个三节点、三种子案例打通数据语义，再增加属性和协议栈；这不是把属性 Oracle 推迟到系统之外。
- 配置变体只能增加明确声明的 feature 配置，不能隐式覆盖基础拓扑、policy、DUT 或注入 session。
- 未实现、未知字段、歧义视图和缺失证据必须 fail closed。不得把查询失败、缺 peer、断连、不支持或解析失败写成空表。
- 不预先实现全 RFC 选路器、全属性语义或通用插件平台。每增加一个字段都必须有生成器、配置、模板或 Oracle 中的实际消费者。
- renderer 和运行时 checker 不得用同一份私有解释互相证明正确。运行时 expected 来自独立配置提取结果和实际 wire route。
- 所有生成物确定性排序并带语义哈希；源 JSON 的对象键顺序和非语义数组顺序不改变哈希，policy statement 和 probe 顺序属于语义。
- 原始配置、XML、pcap、CLI/API 输出、日志和快照不可被规范化结果替代。

## 5. Oracle 纪律

- 每条规则单独记录来源、适用前提、expected、actual、证据路径和 verdict。
- verdict 使用 `SATISFIED`、`CONSTRAINT_VIOLATION`、`INCOMPLETE`、`NOT_APPLICABLE`；调度前能力缺口使用 `UNSUPPORTED`。
- 任一证据完整的规则被违反即可形成 finding，不能被其他规则的 `INCOMPLETE` 隐藏；但必须同时报告未完成覆盖。
- `NO_VIOLATION` 只用于全部必需规则完整、预期 permit/deny witness 均覆盖且没有 finding 的实验组，不能由 `NO_CHANGE` 或空表相等推出。
- 跨栈差异、RIB 变化、属性缺省、daemon 存活和抓包存在都不是独立的 bug 判据。
- 合法输入与 malformed 输入分开报告；历史复现、配置错误、observer 误报和候选协议缺陷分开统计。

详细规则见 `todo/02-oracle-contract.md`。

## 6. ProtocolFuzzer 与实验管理

- 全量 XML 是结构目录，不是可发送种子。配置标签先解析为 capability/attribute/NLRI 选择，再投影成单个 Sequence 并重算长度。
- `InitGlobals` 只承担 session 身份等真正需要跨 asset 同步的值。每个 Global 必须能追踪到 `resource → reference depend → 唯一模板字段 → resolved bytes → pcap`；未消费或误消费都阻止运行。
- OPEN、AS_PATH、NEXT_HOP、NLRI 的默认固定/可变异策略由实验声明，不能由 C++ 中写死的名字隐式决定。
- 一个 ConfigurationGroup 启动一次拓扑，组内执行多个种子；配置、stack/version、OPEN 或 observer 前提变化必须拆组。
- 每种子保存独立 attempt、before/after/cleaned、实际输入哈希和恢复状态。功能 finding 不靠重试消除，INCOMPLETE 不靠重试记通过。
- 暂不扩展反馈引导；保留 ProtocolFuzzer 发包、变异和固定重放能力，oracle 独立判断，不把 fuzzer 自己的发送日志当 wire/RIB 证据。

## 7. 权限和协作

- 可把边界清晰、非破坏性的只读分析或编码任务交给 Codex；主开发者必须复核语义、运行测试并整合，不建立第二套仓库或自动合并流程。
- 不执行全局 `pkill`、全量 prune、删除历史证据或停止无关拓扑。清理只能针对本 attempt 明确拥有的 PID/namespace/runtime。
- 本地可逆修改可直接进行。commit/push 只在用户授权的提交流程中执行；最终 push 前必须完成标准测试和真实闭环验收。
- 不把 token、私钥、凭据或完整敏感连接命令写入仓库和 artifacts。

## 8. 评审而非形式审批

不沿用“每个小步骤必须询问另一个 AI”的形式门槛。需要评审的是高风险语义：policy 方向、路径身份、属性转换依据、observer 视图、配置分组和 finding 归因。评审必须记录实际反例与采纳理由；未发生的评审不得写成已完成。代码测试、独立 Batfish 证据和真实 wire/RIB 对照是必需验证，AI 意见不能替代它们。
