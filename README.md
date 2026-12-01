# recrafted-bgp-topo-fuzz

面向 BGP Path Attributes 解析、过滤、保持、转换和传播过程的拓扑约束 fuzz 实验系统。目标不是比较“RIB 是否变化”，而是证明：**已正确配置并独立确认的路由约束，是否被实际报文处理链绕过。**

本仓库是当前唯一权威实现。旧项目仅作为采集、策略判定和 ProtocolFuzzer 接入机制的迁移来源，不再平行开发。

## 当前状态

已验证能力：

- 严格、厂商无关的 `ExperimentSpec` JSON，显式 router/external speaker、link、session、有序 import/export policy 和 injection probes；
- 确定性物化、语义哈希，以及 `P-ALLOW` / `P-IMPORT` / `P-EXPORT` 三探针真值表；
- 从同一拓扑派生 socket、OPEN、AS_PATH、NEXT_HOP 和 InitGlobals，固定版本 ProtocolFuzzer 全量模板投影与真实发包；
- FRR 10.7.1 配置、Batfish snapshot、静态 session/policy/Trace 检查、daemon 生效回读和独立约束提取；
- rootless 在线 Observation、before/after/cleaned、独立 pcap、组内恢复和固定重放；
- 单栈 route-set、MED 过滤/转换/保持、合法 AIGP metric 解析/保持，以及受限双候选 MED 选路 FeatureCard；
- 结构化 AS_PATH 段输入、四字节 ASN、短/扩展长度投影，以及按当前 contributor 重算 community 的 R8 派生路由判定。

**当前边界**：没有通用属性 AST、AIGP best-path 或完整 BGP tie-break。结构化属性与多阶段场景仅覆盖各 FeatureCard/finding 明确声明的子集，通用生成与动态场景统一仍为后续工作。Batfish/daemon `SATISFIED` 证明配置证据；`CONSTRAINT_VIOLATION` fixture 是 checker 负例；真实组级 `NO_VIOLATION` 只覆盖对应 FeatureCard，不是协议整体正确性证明。最近一次标准验收为310项 unittest 通过（`build/t13-tests-final.log`）；结构化 AS_SET 的真实 GoBGP 正例/对照和 R8 的 FRR 冻结 wire/RIB 核验见 `build/t13-structured-live-v1/verification.json`、`build/t13-f004-latest-verification.json`。

## 快速开始

只依赖 Python 3.10+ 标准库：

```bash
python3 -m bgptopofuzz validate examples/import-export-base.json
python3 -m bgptopofuzz compile examples/import-export-base.json \
  --output build/import-export-base
python3 -m bgptopofuzz compile examples/import-export-base.json \
  --output build/t02-base --frr --batfish
python3 -m unittest discover -s tests -v
```

`compile` 输出：

- `materialized.json`：规范化拓扑、派生 session 地址/AS、完整 probe 属性和语义哈希；
- `constraints.json`：声明期规则及 expected，明确标记仍需独立配置证据；
- `fuzzer-binding.json`：DUT/speaker、TCP、OPEN、InitGlobals 和固定顺序种子。

输出目录必须为空，避免把不同实验或旧 artifacts 混合。`--frr` 增加 `frr/X.conf`、`frr/N.conf` 和 `config-manifest.json`；`--batfish` 同时生成 `batfish/snapshot/`。不会给 external speaker T 生成 daemon 配置。

安装 `pybatfish` 和 `pandas` 并启动 Batfish coordinator 后，可独立读取生成配置：

```bash
python3 -m bgptopofuzz analyze-batfish build/t02-base \
  --output build/t02-analysis
```

分析保存 raw query 和 `config-evidence.json`，逐项核对 AS、地址、import/export 绑定、router-router session、每个 probe 的 Action 与 route-map Trace。`SATISFIED` 表示静态配置与声明一致；`CONFIG_MISMATCH` 表示生成/模型问题，均不是 DUT 漏洞结论。external speaker 是 Batfish 外部边界，只有 router-router session 要求静态 Established。

Linux user/network namespace 可用时，可进一步加载真实 FRR daemon。`FRR_ROOT` 指向 FRR 10.7.1 解包根目录，需包含 `usr/lib/frr/{bgpd,zebra,mgmtd,staticd}`、`usr/bin/vtysh`、NSS wrapper，以及包内 `etc/pam.d/frr` 和 `etc/frr/vtysh.conf`：

```bash
python3 -m bgptopofuzz daemon-check build/t02-base \
  --frr-root "$FRR_ROOT" --output build/t02-daemon
```

该命令建立独立节点 namespace，启动 zebra→mgmtd→staticd→bgpd，保存 running-config、prefix-list、route-map JSON AST、BGP summary 和注入链路 ping，并在结束后按本 runtime 的 PID 文件清理。staticd 配置通过 vtysh integrated `frr.conf` 提交，staticd backend 就绪后才继续；静态起源还会核对 DUT 实际 RIB。`daemon-evidence.json` 中的 `SATISFIED` 不代表已发送 UPDATE，也不代表 RIB/Adj 约束已经通过。

可从实际 daemon 证据生成独立约束，避免 Oracle 与 renderer 共用同一解释：

```bash
python3 -m bgptopofuzz extract-constraints build/t02-base build/t03-daemon \
  --output build/t03-extracted-constraints.json
python3 -m bgptopofuzz evaluate-observation BEFORE.json AFTER.json \
  build/t03-extracted-constraints.json build/t02-base P-ALLOW \
  --output build/P-ALLOW.verdict.json
```

Oracle 对 pre-policy Adj-In、Loc-RIB 和 post-policy Adj-Out 分别判定 import/export permit/deny。缺 wire、断连、脏基线、视图语义错误和路径歧义为 `INCOMPLETE`；只有证据完整的规则违反才形成 finding，且不会被其他未完成视图掩盖。

从同一 FuzzerBinding 生成 ProtocolFuzzer 资产：

```bash
python3 -m bgptopofuzz project-fuzzer build/t02-base --output build/t04-fuzzer
```

输出包括共享 `resource.xml/reference.xml/response.xml`、有序 `templates/`，以及每种子的 `resolved.xml` 和 `wire.json`。resource 中的 InitGlobals 必须完整映射到 reference depend 和唯一模板字段；OPEN、AS_PATH、NEXT_HOP、NLRI 及所有长度字段都由独立 wire 解析复核。固定目录和 response 的来源 commit/SHA-256 记录在 `bgptopofuzz/assets/bgp/source.json`。

有限真实执行使用 ProtocolFuzzer 的 `-l` RunPoc；当前源码的 `-r` 不终止主循环。`bgptopofuzz/assets/protocol-fuzzer-rootless.patch` 提供显式禁用 sudo 命令和内建 pcap 的开关，runner 使用独立 AF_PACKET 抓包，并在首个 SYN 前等待 ready。

在已打补丁的 ProtocolFuzzer 二进制和 FRR_ROOT 就绪后，运行完整配置组：

```bash
python3 -m bgptopofuzz run-group build/t02-base build/t04-fuzzer \
  build/t03-extracted-constraints.json \
  --frr-root "$FRR_ROOT" \
  --protofuzzer /path/to/protofuzzer \
  --output build/t05-group --replays 2
```

runner 对每种子保存 before/after/cleaned、原始 FRR JSON、双向 pcap、RunRecord 和 verdict。pcap 会解析 speaker 的 OPEN→KEEPALIVE→UPDATE 原始字节并重算 sequence 哈希，同时核对 MED/AIGP 等声明属性。before 不完整或含残留禁止发包；after 在断连前稳定采集；cleaned 失败停止后续种子但保留 after finding。每个 probe 都必须覆盖自己的声明 witness，不能由其他 probe 代替。重放比较排除 version、uptime、TCP 临时端口等瞬态差异。基础组交叉验证证据为 `build/t05-group-v5/group-result.json` 和 `build/t05-group-v5/delivery-verification.json`。

多个配置组使用顺序 campaign，不并行复用拓扑，也不启用反馈引导：

```bash
python3 -m bgptopofuzz run-campaign examples/two-group-campaign.json \
  --frr-root "$FRR_ROOT" \
  --protofuzzer /path/to/protofuzzer \
  --output build/t08-two-group-campaign --replays 2
```

manifest 中的相对路径以仓库根目录为工作目录。campaign 在启动任何拓扑前核对各组 materialized、binding、projection、独立约束、实际配置文件哈希和 FRR 目标版本，并将实际 stack、OPEN/capabilities 与 observer 配置纳入语义指纹，拒绝重复语义组；每组使用独立 runtime，逐组保存进度。任一完整 finding 不会被其他组的 `INCOMPLETE` 吞掉。最终四组验收使用 `examples/acceptance-campaign.json`，证据为 `build/t09-acceptance-campaign-v4/campaign-result.json` 和同目录 `delivery-verification.json`：基础、MED、AIGP、选路各两次真实重放，共30个 RunRecord 均通过。

标准分发构建使用 `python3 -m build`。sdist 包含 examples、测试与开发文档；wheel 包含 CLI、FRR/Batfish 接入资产和 BGP 全量模板。构建产物写入本地 `build/`，不上传生成目录。

在基础种子上追加 MED FeatureOverlay：

```bash
python3 -m bgptopofuzz compile examples/import-export-base.json \
  --feature examples/med-filter-overlay.json \
  --output build/t06-med --frr --batfish
python3 -m bgptopofuzz project-fuzzer build/t06-med --output build/t06-med-fuzzer
```

MED 配置同时包含 `match metric`、`set metric` 和 `neighbor … attribute-unchanged med`。R4 检查解析，R3 检查 import/export 转换，R5 检查下游保持；不把它误写成 best-path 验证。完整语义和证据见 `todo/04-med-feature-card.md`。Batfish 的对应最小语法 patch 位于 `bgptopofuzz/assets/batfish-frr-attribute-unchanged.patch`，它不替代 daemon/运行时语义验证。

AIGP 使用独立的 `examples/aigp-overlay.json`，在两个 session 上配置 `neighbor aigp`。合并器按嵌套 detail paths 读取 `aigpMetric`，避免把 FRR 全表摘要缺字段误报为属性剥离；合法 metric 语义见 `todo/05-aigp-feature-card.md`，不声称 best-path。

异常 UPDATE 使用 `project-malformed` 和 `run-gobgp-case`，已从 FRR 扩展到 GoBGP v4.2/v4.3/v4.7/v4.8。GoBGP 的 AS、peer、AFI/SAFI、confederation member 和基础 prefix policy 均从同一 ExperimentSpec 派生；普通 eBGP 下 policy 绑定 global RIB，并通过原生 CLI 校验定义、statement、动作、prefix-set 和方向。当前每节点每方向只支持一个 policy，不支持的组合 fail closed。RIB 在断连前采集，pcap 同时核对 OPEN、KEEPALIVE 和异常 UPDATE。五项历史错误处理缺陷的原始/修复证据、二进制哈希和复现命令见 `todo/07-malformed-attribute-findings.md`，不是新 CVE 声明。

受限双候选 MED 选路使用 `examples/selection-base.json` 和 `examples/selection-overlay.json`。T1/T2 必须来自同一 neighboring AS，R6 还要求相同 LOCAL_PREF、等长非空 AS_SEQUENCE、无 AIGP 和唯一最低 MED；缺前提为 `INCOMPLETE`。T2 静态起源由真实 daemon RIB 确认，R6-export 只检查目标下游。完整规则与证据见 `todo/06-selection-feature-card.md`。

## 基础示例

```text
T (external speaker, AS65010)
  │ 10.0.12.0/30
  ▼
X (DUT, AS65020)
  │ 10.0.23.0/30
  ▼
N (router, AS65030)
```

X 对 T 的 import 拒绝 `198.51.100.0/24`，对 N 的 export 拒绝 `192.0.2.0/24`，两个 default 都显式 accept。`203.0.113.0/24` 是正常放行对照。speaker 的 NEXT_HOP 和 AS_PATH 缺省时从拓扑派生，不在渲染器中写死。

## 设计与开发规范

- `todo/00-development-contract.md`：任务、证据、权限和完成定义；
- `todo/01-architecture.md`：统一数据流、ConfigurationGroup、Batfish/ProtocolFuzzer 边界；
- `todo/02-oracle-contract.md`：逐条 Oracle 推理、observer 视图和误判反例；
- `todo/03-backlog.md`：T00–T11 实际执行状态和验收门槛；
- `todo/08-bug-driven-fuzzing-method.md`：六案的反向成因分析、通用实验改进和下一轮发现闭环；
- `todo/09-oracle-template-guide.md`：Oracle 前后判定对比、结构化模板及各基础属性的修改方法；
- `findings/README.md`：GoBGP/FRR 当前 master 的六个独立候选及各自复现证据；
- `ref_from_stack_and_fuzzer/`：FRR/GoBGP 断言参考与旧 handoff，仅作历史材料。

## 核心判定原则

每条 finding 必须给出 `规则来源 → 适用前提 → 实际 wire 输入 → expected → actual → 原始证据`。缺 pre-policy 视图、session 断开、路径来源歧义、observer 不暴露属性和不支持策略均为 `INCOMPLETE`，不能写成空表或 `NO_VIOLATION`。跨栈差异只用于调查，不直接指定哪一侧有 bug。
