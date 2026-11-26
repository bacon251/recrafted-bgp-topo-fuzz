# Recrafted BGP Topo Fuzz 项目开发

始终遵循用户级 `project-development` 父 skill。

## 项目目标

研究 BGP Path Attributes 在解析、过滤、保持、转换和传播过程中，是否绕过已正确配置并独立确认的路由约束。统一配置生成、独立路由规则提取、ProtocolFuzzer 测试和运行时 Oracle，不维护多套平行框架。

## 权威位置与阅读顺序

1. 用户最新指令；
2. 本仓库 `todo/00-development-contract.md`；
3. `todo/01-architecture.md` 与 `todo/02-oracle-contract.md`；
4. `todo/03-backlog.md`；
5. 本目录 `references/current-progress.md`；
6. 当前代码、测试与原始 artifacts；
7. `ref_from_stack_and_fuzzer/` 仅作历史参考。

## 开发约束

- `ExperimentSpec`/MaterializedExperiment 是唯一实验意图来源，所有 AS/IP/policy/probe/Fuzzer 身份从它派生。
- 配置正确性由 daemon 回读和独立 Batfish 证据分层确认；Batfish 不替代 wire/RIB。
- finding 必须保留规则来源、适用前提、实际 wire、expected、actual 和原始证据。
- 查询失败、缺视图、路径歧义和不支持语义为 INCOMPLETE，不是空表或通过。
- 属性保持/转换必须有明确 FeatureCard 或 policy 依据，不默认所有属性原样保留。
- ProtocolFuzzer 和 Batfish 是固定版本外部工具；接入资产纳入本仓库，外部路径通过本地配置提供。
- 不停止无关拓扑、不删除历史证据、不执行全局清理，不把旧“完成”声明当本轮验证。

## 实验与报告

严格区分离线 fixture、静态 Batfish、daemon 生效回读和真实 wire/RIB 验证。报告 stack/version/source commit 或二进制哈希、ConfigurationGroup、probe、attempt 和证据路径。跨栈差异不是独立漏洞结论；合法和 malformed 输入分开；一个 Sequence 的一条绕过链只算一个 finding。
