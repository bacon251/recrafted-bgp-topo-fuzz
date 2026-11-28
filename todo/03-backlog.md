# 执行 Backlog

状态只依据实际代码和证据更新。完成定义遵循 `00-development-contract.md`。

## T00 旧实现与工具盘点 — DONE

- 确认三个旧实现的职责分裂与可迁移机制。
- 确认旧 `topo` 参考实现当时 50 个 unittest 通过；该历史结果不替代本仓库验证。
- 确认 ProtocolFuzzer `BGP_Fuzzer_debug` 基线为 `9d20f6d`，全量 XML 是需裁剪的目录。
- 确认现有 Batfish 修改只增加 FRR MED match 等能力，不等于通用约束提取器。
- 证据：本轮只读审查与测试输出；未启动或停止真实拓扑。

## T01 统一契约与确定性物化 — DONE

**唯一问题**：能否用一份严格、厂商无关 JSON 同时派生拓扑、三种子约束引用和 Fuzzer 身份，而没有第二份 AS/IP/prefix 真值。

**最小输出**：严格 schema 校验、确定性物化、`constraints.json`、`fuzzer-binding.json`、三节点示例和正反 unit tests。

**不做**：daemon renderer、在线发包、Batfish 提取、通用属性语义。

**完成门槛**：重复生成哈希一致；非语义数组/对象键顺序不影响哈希；statement/probe 顺序影响语义；无效引用、地址冲突、方向错误和未知字段被拒绝；三探针真值表为 accept/reject/accept 与 accept/N-A/reject。

**实际验收（2026-11-26）**：`python3 -m unittest discover -s tests -v` 19 项通过；`validate` 和 `compile` 实际执行成功，独立临时目录重复编译的三份文件逐字节一致，`git diff --check` 通过。证据为 `build/import-export-base/`；experiment SHA-256=`0b86dfa15b2f8d7a2d1dcbd9e477c46460a4704382be2564f76e8fdbc3eaeb26`，binding SHA-256=`10dbbe117552bb632f2af99231cb802422783e05c768902e03449305fcfb6fe2`。测试还修复了合法两字节 AS 被错误写成 AS_TRANS 的编码问题。未进行 daemon、Batfish 或在线验证。

## T02 最小配置编译与独立 Batfish 提取 — DONE

**输入**：T01 物化结果，一个选定的 FRR 或 GoBGP 版本。

**输出**：实际 daemon 配置、daemon 生效回读、Batfish policy/session AST、JSON↔配置差异报告。

**门槛**：AS、地址、policy 方向、statement/default 独立一致；修改 peer AS、statement 顺序/default 可检出；不支持字段 fail closed。只能声称实际做到的静态或运行时验证层级。

### T02a FRR 配置与 Batfish 静态证据 — DONE

- `compile --frr --batfish` 已生成 X/N 的真实 FRR 配置和 Batfish snapshot，不给 external speaker 伪造 daemon 配置。
- 实际 Batfish 0.36.0 / pybatfish 2026.09.17.3748 分析为 `SATISFIED`：12 项检查覆盖解析、链路、3 个 peer 绑定、2 个 router-router session 和 5 个适用 policy decision；raw Input_Route/Action/Output_Route/Trace 已保存。
- 两个实检负例均为 `CONFIG_MISMATCH`：peer AS 65010→65011 被定位；默认 accept→deny 恰好使两个 import permit probe 失败。
- 证据：`build/t02-analysis-final/`、`build/t02-bad-peer-analysis-final/`、`build/t02-bad-policy-analysis-final/`。
- 边界：export 的 Batfish 内部 NextHopDiscard 未作为 wire 属性预期；当前是静态配置验证，不是 daemon 生效或真实 RIB 证据。

### T02b Daemon 生效回读与当前 prefix-policy AST — DONE

- 隔离 rootless T/X/N namespace 中实际启动 zebra+bgpd，只为 router 生成/加载 daemon 配置；直接 VTY socket 先 `enable`，不绕过 PAM。
- FRR 10.7.1 正向 `build/t02-daemon-v3/` 为 `SATISFIED`：11 项检查覆盖 X↔N Established、T→X 连通、running-config 指令、3 个 peer 绑定、2 个 route-map AST 和清理。
- `show route-map NAME json` 保存并核对 `sequenceNumber/type/matchClauses/setClauses`，覆盖当前 prefix-policy 的条件、动作、顺序和 default。
- 错误默认动作和错误 peer AS 的真实 daemon 实例分别为 `CONFIG_MISMATCH`，证据在 `build/t02-daemon-bad-policy/`、`build/t02-daemon-bad-peer/`；三轮均确认无残留 PID。
- 边界：尚未发送 UPDATE，也未判定 RIB/Adj 或属性绕过；通用属性 AST 和 FeatureCard 语义由 T06 以后逐项实现，当前完成仅限已支持的 prefix-policy 子集。

## T03 Route-set observer 与 Oracle — IN_PROGRESS

**输入**：T02 独立约束和规范化三表快照。

**输出**：R0/R1/R2 checker、原始+核心快照、正反 fixtures 和覆盖报告。

**门槛**：`02-oracle-contract.md` 的 12 个反例全部有测试；permit/deny 双侧可判；缺证据不形成 finding；真实三探针闭环后才称单栈 route-set 完成。

### T03a 独立约束与离线 Route-set Oracle — DONE

- `extract-constraints` 从 daemon 实际 route-map/prefix-list AST 生成约束，包含自动生成但已实际观测的 `ACCEPT_ALL`，不从声明 JSON 重建 expected。
- `evaluate-observation` 实现 import/export permit/deny 双侧判定、逐规则证据、单 finding 去重、witness 和前置证据门槛。
- 49 项 unittest 通过，覆盖 denied、permit missing、post-policy 误用、查询失败/空表、路径歧义、断连、脏基线和下游证据边界；测试不依赖 build 目录。
- 更新后的真实 daemon `build/t03-daemon/` 为 13 项 SATISFIED；实际导出约束 `build/t03-extracted-constraints.json`。
- 用该约束进行 CLI 合成重放：三个正常 probe 均 NO_VIOLATION，两条 denied fixture 均 CONSTRAINT_VIOLATION，证据在 `build/t03-fixtures/`。
- 边界：当前 finding 来自合成 Observation fixture，不是在线协议漏洞；真实 UPDATE 后的 observer/三探针验收尚未执行。

### T03b 在线 Observation 与真实三探针 — DONE

- FRR Observation 已覆盖 RIB、pre-policy Adj-In、post-policy Adj-Out、filtered 和邻居状态，查询失败不转换为空表；支持 FRR `filteredRoutes`/`receivedRoutes` 输出差异。
- 真实三探针在断连前连续 after、断连后 cleaned，pcap 在首个 SYN 前 ready；before 不完整或含 probe 残留会禁止发包。
- 两次独立重放均为 `NO_VIOLATION`，permit/deny witness 全覆盖，规范化语义哈希一致；6 个 RunRecord 均通过交叉检查，证据为 `build/t05-group-v5/` 和 `build/t05-group-v5/delivery-verification.json`。

## T04 ProtocolFuzzer 标签投影与身份绑定 — DONE

**输入**：MaterializedExperiment、FuzzerBinding、固定版本全量 XML/catalog。

**输出**：OPEN/KEEPALIVE/UPDATE Sequence、reference、resource/InitGlobals、resolved wire 摘要。

**门槛**：OPEN MyAS/BGPIdentifier、socket、DUT neighbor 和 pcap 一致；NEXT_HOP/AS_PATH/NLRI 由拓扑派生；每个 Global 有消费证据；缺 depend、错 AS、错顺序可检出；全量目录不能直接发送。

**实际验收**：56 项 unittest 通过，覆盖两/四字节 AS、Global 消费闭包、OPEN/UPDATE wire、错误身份/NLRI/顺序。`build/t04-fuzzer/` 为三 probe 共享 resource/reference/response 的确定性投影。当前源码在新目录构建的 ProtocolFuzzer 通过 `-l` RunPoc 真实发送三种 Sequence，返回码均 0；pcap 核对双方 OPEN 和 speaker UPDATE，after 表符合 allow/import deny/export deny。证据为 `build/t04-live/live-summary.json` 与 `t04.pcap`，pcap SHA-256=`02d1d6d3d26e94da1efd60a9233ab64691d40712b1c010afa1dfb5333129d068`。`-r` 在当前源码只解析而未用于停止，故有限执行使用 `-l`。内建 sudo/tcpdump 有 rootless 报错，实际证据由独立 AF_PACKET 抓取；T05 必须显式管理这些副作用，不能隐瞒。

## T05 单栈真实 ConfigurationGroup 闭环 — DONE

**输入**：T02–T04，三探针共享一套配置。

**输出**：组级 preflight、逐种子 before/after/cleaned、pcap、RunRecord、恢复记录和组级 witness。

**门槛**：真实三探针独立重放两次语义一致；缺 after、断连、pcap 缺输入均为 INCOMPLETE；finding 不被其他不完整检查掩盖；清理失败阻止后续种子。

**实际验收**：`run-group --replays 2` 返回 `NO_VIOLATION`，两次语义 SHA-256 均为 `03e65b0223b2eddd6dc0fbf3418ca09abdd0a9dfb9aa01532be97389f188bbc5`。62 项 unittest、ProtocolFuzzer 补丁版构建、三阶段快照、pcap、Oracle、cleanup 和 export 抓包交叉检查均通过；无 sudo/内建抓包错误，无残留 runtime PID。最终证据为 `build/t05-group-v5/group-result.json` 和 `delivery-verification.json`。

## T06 首个属性 FeatureOverlay 与属性 Oracle — DONE

**候选**：MED 过滤或已有证据最充分的 AIGP，选择取决于 T02 的独立提取能力，不预设属性数量。

**输出**：FeatureCard、feature 配置变体、对应 XML 标签、R3/R4 规则、合法和异常输入对照。

**门槛**：配置确实支持并生效；expected 来自独立 policy/feature 语义；observer 缺字段不误报；合法 baseline、拒绝对照和 INCOMPLETE 对照通过。

**实际验收**：MED overlay 增加 `match metric`、`set metric`、`attribute-unchanged med` 与两个 /25 探针，基础三探针不变。94 项 unittest、Batfish FRR 测试/allinone 构建、15 项静态检查、13 项 daemon 检查均通过。两次真实组重放均 NO_VIOLATION，语义 SHA-256=`22312287df5ede2bf332da7458a836b1c8b76c0a313e80bf76a712636791b565`；10 个 RunRecord 证明 MED100→200、MED101 拒绝、R3/R4/R5、双向 pcap 与恢复。FeatureCard 见 `todo/04-med-feature-card.md`。未配置 attribute-unchanged 时 FRR 默认清除 MED 不是漏洞，旧的错误保持预期已明确排除。

## T07 属性目录扩展与传播/选路规则 — DONE

- 每属性独立 FeatureCard 和验收，不按全量 XML 数量记完成。
- 逐阶段检查解析、过滤、保持、转换、传播；R5 与上游事件合并为一个 finding。
- R6 仅在双路径和完整选路前提下启用；不能用单路径声称 best-path 影响。

### T07a AIGP 合法 metric 解析与保持 — DONE

- AIGP overlay 在两个 session 显式启用 `neighbor aigp`，新增合法 metric100 /25 探针；XML TLV type=1、length=11、8 字节 metric。
- 119 项 unittest、Batfish FRR 测试/allinone 构建、14 项静态检查、13 项 daemon 检查通过。
- 两次真实组重放均 NO_VIOLATION，语义 SHA-256=`82eec2eafe6967b3cf0bc643aebd4aa297468db086804ce7446c8f809a847fbf`；8 个 RunRecord 的 RIB/Adj-In/Adj-Out/下游 detail 均为100。
- 修正了嵌套 detail paths 绑定，避免把摘要缺字段误报为属性剥离。FeatureCard 见 `todo/05-aigp-feature-card.md`；当前不覆盖 best-path 或 malformed AIGP。

### T07b 独立双路径选路规则 — DONE

- 两个候选来自同 neighboring AS；R6 要求相同 LOCAL_PREF、等长非空 AS_SEQUENCE、无 AIGP 和唯一最低 MED，缺前提均为 INCOMPLETE，不冒充完整 BGP 选路器。
- T2 静态起源经 vtysh→mgmtd→staticd 生效，daemon 在 DUT 实际 RIB 核对两个候选；staticd 传统 running-config 不作为配置证据。socket 使用相对路径，避免 AF_UNIX 108 字节截断。
- 146项 unittest、17项 Batfish 静态检查和22项 daemon 检查通过。`build/t07-selection-group-v6/` 两次真实重放均 NO_VIOLATION，语义 SHA-256=`807a26db4b0ebdc8d5e3a3c944228c103b6d23079366ee6deb3487bc74d5fe74`。
- `delivery-verification.json` 交叉检查6个 RunRecord：两种 best、export MED、三阶段稳定、注入/export pcap、cleanup 和无残留 PID 均通过。T2 未改选时无新 export UPDATE 属预期；cleanup 报文与 after 分阶段核对。
- FeatureCard 见 `todo/06-selection-feature-card.md`；当前不覆盖不同 AS MED、完整 tie-break、AIGP best-path 或 malformed。

## T08 批量实验与运行管理 — DONE

- `run-campaign` 在启动前核对 materialized/binding/projection/constraints、实际配置文件哈希和 FRR 目标版本；重复语义组、错误引用和篡改配置均拒绝执行。
- 每组包含多个有序 Sequence，组间顺序执行并使用独立 runtime；每组完成保存进度，不启用反馈。任一 CONSTRAINT_VIOLATION 优先于其他组 INCOMPLETE。
- 176项 unittest 通过，覆盖组去重、哈希/版本 preflight、独立输出、逐 probe witness、原始 wire 序列、候选/session 门控和 finding 优先级。指纹包含实际 stack、OPEN/capabilities 与 observer 配置。
- 最终 `build/t09-acceptance-campaign-v4/` 真实执行基础、MED、AIGP、选路四组，每组两次重放，campaign 为 NO_VIOLATION，SHA-256=`bc927ba9b75116ffcbdcbfdb90678acc8e2fb8c24853460f9ff68493b7b29c95`。
- `delivery-verification.json` 核对30个 RunRecord 的原始 wire 序列及 MED/AIGP、下游 import、R6、逐 probe witness、三阶段恢复和无残留 PID，全部 SATISFIED。基础/MED/AIGP/选路语义 SHA-256 分别为 `bee09547e2669b534ddbedaa200befe3f6c9d29a9c56aa13388238eb3b92707e`、`8a36c95d490bffd25b9d6025ecb0f2663a9a5cf54b10e68dd277c72d52fef8d9`、`82eec2eafe6967b3cf0bc643aebd4aa297468db086804ce7446c8f809a847fbf`、`807a26db4b0ebdc8d5e3a3c944228c103b6d23079366ee6deb3487bc74d5fe74`。历史结果没有拼接冒充本次执行。

## T09 最终验收与上传 — DONE

- 176项 unittest 全部通过；四组真实 campaign 共30个 RunRecord、两次重放和正/负/INCOMPLETE 对照通过，最终证据为 `build/t09-acceptance-campaign-v4/`。
- `python3 -m build` 隔离构建通过；从 sdist 运行176项测试通过，wheel 独立 CLI compile/project-fuzzer 通过。源码/复现命令无机器相关绝对路径，未提交 build/log/cache。
- README 已列出支持边界、外部工具版本、复现命令和最终证据；双轴复核的实质问题均已修复并复验。
- 已上传 `https://github.com/bacon251/recrafted-bgp-topo-fuzz.git` 的 main：root commit `d27e17a`，复核修复 commit `dbd341c`。远程哈希已读取核对，未强制推送。


## T10 异常 UPDATE 属性错误处理与双栈复现 — DONE

**唯一问题**：能否复用同一 ExperimentSpec、模板投影和运行时 Oracle，验证至少两个协议栈的五个独立异常属性错误处理缺陷，而不是修改文档前缀或把工具故障冒充协议漏洞。

**输入和最小输出**：`examples/malformed-cases.json`、既有 FRR AIGP overlay、基础 ExperimentSpec、FRR 10.7.1 与 GoBGP v4.2/v4.3/v4.7/v4.8。每项保存独立 case、原始 wire/pcap、stack/version/binary SHA-256、daemon 日志、运行时状态和修复对照。

**不做什么**：不引入反馈引导，不声称全属性或完整选路覆盖，不把公开历史缺陷冒充新 CVE，不声明 two-host external-live，不用任意 per-peer policy 的未实现语义冒充已配置约束。

**保留或推翻的旧机制**：保留模板标签投影、InitGlobals、固定重放和独立 observer；删除 RunPoc 的无数据预连接。malformed 输入显式构造，不依赖不可解释的 binary mutation。GoBGP policy 使用普通 eBGP 下实际生效的 global-RIB 绑定，不使用无效的 per-peer 表。

**语义约束与反例**：异常处置逐项区分 attribute-discard、treat-as-withdraw 和 NOTIFICATION；缺 wire、未 Established、查询失败和未安装 policy 为 INCOMPLETE。合法 Prefix-SID length 6 对照、AS4_PATH flags 的 treat-as-withdraw 预期、confederation member 前提、断连后 `NOT_APPLICABLE` 视图均单独覆盖。

**实际修改位置**：`bgptopofuzz/malformed.py`、`fuzzer.py`、`runner.py`、`oracle.py`、`gobgp_lab.py`、`gobgp_experiment.py`、`assets/gobgp_netns.sh`、`assets/protocol-fuzzer-rootless.patch`、`assets/frr-aigp-malformed-fix.patch`、`examples/malformed-cases.json` 及对应测试。完整 FeatureCard 和 finding 为 `todo/07-malformed-attribute-findings.md`。

**验收命令与结果**：
- `python3 -m unittest discover -s tests -v`：216 项通过。
- `python3 examples/verify_malformed_evidence.py`：五个 finding 全部通过独立 wire、二进制、daemon、policy、RIB 和修复对照检查。
- FRR 原始/修复各两次全 witness 重放：原始均 `CONSTRAINT_VIOLATION`，修复均 `NO_VIOLATION`；证据 `build/t10-frr-aigp-group-original-final/`、`build/t10-frr-aigp-group-fixed-final/`。
- GoBGP 四个原始 panic 与四个修复 `NO_VIOLATION`，另有合法 Prefix-SID 对照；证据 `build/t10-findings/`。
- shell `bash -n`、patch reverse apply check、`git diff --check`、`python3 -m build --outdir build/t10-dist` 均通过。

**剩余边界**：当前 GoBGP global-RIB policy 仅支持每节点每方向一个 policy；无通用属性 AST、完整 best-path、全 per-peer policy 或外部主机安全评估。公开 unknown-well-known 候选没有实际 panic，未计入五项。早期工具故障和无效配置不是 DUT finding。


## T11 当前版本结构化属性与多 NLRI 新缺陷实验 — IN_PROGRESS

**唯一问题**：在固定当前版本的同一 ExperimentSpec 上，能否通过逐路径过滤、属性转换和恢复证据发现此前未公开且可独立重放的缺陷。

**输入和最小输出**：FRR `9665a0db07b25dd0329bbe06483b169405cd871e` 与 GoBGP v4.11.0 `53ceb78fe284018ce83a92f3039198f0a86dc823`；多 NLRI case 只引用 FuzzerBinding probe；输出逐前缀 global/Adj-In、wire、清理历史和源码/二进制身份。

**不做什么**：不把 T10 历史复现、静态疑点、连接拒绝、harness 崩溃或有限负结果计为新漏洞；不引入反馈引导或平行 runner。

**保留或推翻的旧机制**：保留统一投影与 oracle；补齐 GoBGP cleanup hook、返回码传播、逐轮历史和每前缀观察。直接 wire Large Community 的精确容量及 clone/set 语义否定了本轮共享切片污染假设。

**实际验证**：225 项测试覆盖清理负例；30 次重连全部有 cleaned=Idle/空 RIB，但仅 15 个完整 stream，无 panic，结果 INCOMPLETE（`build/t11-gobgp-session-cleaned-30/`）。多 NLRI 真实实验 wire 完整，`203.0.113.0/24` 进入 global RIB、`198.51.100.0/24` 仅在 Adj-In，双 witness 和清理完整，结果 NO_VIOLATION（`build/t11-gobgp-multi-prefix/`）。FRR 原生属性工具完成 829267 次调用，原生测试 failures=0，无异常（`build/t11-frr-native/native-fuzz.log`）。当前 229 项 unittest 通过，证据交叉检查为 `build/t11-multinlri/verification.json`。

**实际验收更新（2026-11-27）**：
- FRR 多 NLRI 已完成两次真实重放，NO_VIOLATION；GoBGP AS_PATH 快速匹配候选与 FRR 聚合重扫候选已有运行时证据，均不计 T10 历史复现。
- FRR 聚合 route-map 重扫的输入、daemon 读回、DUT/下游和 export wire 已独立核验；修正的启动时序与无 route-map 对照通过，最小源码修复版同输入通过。证据索引为 `build/t11-frr-aggregate/candidate.json`，机器核验为 `build/t11-frr-aggregate-v2/verification.json` 与 `fix-verification.json`。
- 全量 `python3 -m unittest discover -s tests -v` 为 241 项通过；`git diff --check` 通过。通用声明属性 wire 保持规则已接入主 runner，并通过真实双轮正反组（`build/ai-attributed-control-20261127T073416Z/`、`ai-attributed-unknown-20261127T073416Z/`）。未知 AIGP TLV 有原生测试先例，不计新漏洞。公共记录查重、统一聚合实验接入和其他独立机制仍在进行，数量目标未完成。

**剩余边界**：不得把 candidate 直接写成 reportable-vulnerability 或“已证明全球首创”；本地 config-gated 不是 external-live。诊断脚本尚需抽成主包的通用实验，不能成为第二套 runner。正常结果不得写成 NO_BUGS，INCOMPLETE 不得写成 NO_VIOLATION。

- F001 已建立独立复现包 `findings/F001-gobgp-as0-prepend/`：GoBGP AS0 prepend 的 RIB→出口 wire→下游拒绝链与合法非零对照完整；主包使用有效 policy 读回及 RFC7607 通用规则，不硬编码 finding ID。包内脚本实际端到端验证为 AS0 CONSTRAINT_VIOLATION、control NO_VIOLATION、独立核验 PASS，见 `build/F001-package-check-v5/`。当前为待用户验证的单项 runtime-confirmed / config-gated 候选；Adj-Out 未验证、proto3 AS0 字段回读不可精确观察，未声称安全边界或公开首创。266 项 unittest 通过。


### T11 最新 master 与新机制进展（2026-11-28）

- FRR 最新构建源码为 `8444060ab1c69bd9627b2a665a704c41b1e60d27`，bgpd SHA-256=`e69b83c991f8f9887f244e928828cb4f09c3c450c692d27fd10b3c0791f11a70`；F004/F005 已在此版本重新运行并通过原始 wire、对照和独立核验。
- GoBGP F006 已建立独立包：非目标 REMOVE 错误删除 non-transitive EC；两次正例、相同输入无动作对照及目标删除对照通过。通用模型、配置读回和 R3 独立 EC Oracle 已接入主 runner，不按 case ID 特判。
- 当前295项 unittest 通过；AS4_PATH AS0 只作公开已知问题回归，不计入新漏洞数量。FRR path-attribute withdraw 的第三个独立候选 F007 已完成正例/同输入无配置双 replay、最终 pcap 哈希与独立核验，包入口 `findings/F007-frr-path-attribute-withdraw/reproduce.sh`。项目隔离构建 `python3 -m build --outdir build/t11-final-dist` 通过。
