# Current Progress

最后更新：2026-11-30（Asia/Shanghai）

## 权威现场

- 新唯一开发目录：本仓库根目录。
- 最终远程：`https://github.com/bacon251/recrafted-bgp-topo-fuzz.git`，尚未上传。
- 旧实现 `TopoGenFuzz`、`vibe-BGPTopoFuzz`、`topo` 只作迁移来源，不记录或依赖机器相关绝对路径。
- ProtocolFuzzer：外部固定源码，`BGP_Fuzzer_debug` HEAD `9d20f6d`；二进制路径由 `--protofuzzer` 提供。
- Batfish：外部固定源码，HEAD `d9ca7b2494`；现有自定义代码含 FRR MED match，不是完整约束导出口。

## 已完成事实

- 审查了用户 handoff、FRR/GoBGP 断言参考和旧实现关键代码。
- 曾在旧 `topo` 参考实现实际运行 `python3 -m unittest discover -s test -v`：50 项通过；仅是历史只读核对。
- ProtocolFuzzer `./protofuzzer --help` 可运行；确认支持 template 目录、replay、resource InitGlobals 和 reference depend。
- 发现旧模板生成器硬编码 `NEXT_HOP=192.0.2.1`，不能原样迁移。
- 旧 observer/attribute oracle 存在视图缺失与属性缺失混淆风险；历史 FRR AIGP 误报不得复现。
- 已制定开发契约、统一架构、Oracle 规则契约和 T00–T09 backlog。

## T01 已验收（离线）

- 新包 `bgptopofuzz` 已实现严格 ExperimentSpec、物化、声明期约束和 FuzzerBinding；示例为 `examples/import-export-base.json`。
- `python3 -m unittest discover -s tests -v`：19 项通过，覆盖真值表、派生身份、确定性、四字节 AS、无效引用/地址/方向和 fail-closed。
- `validate`/`compile` 已实际执行，两个独立输出目录的三份 JSON 逐字节一致；`git diff --check` 通过。
- 本地 ignored 证据：`build/import-export-base/`；experiment SHA-256=`0b86dfa15b2f8d7a2d1dcbd9e477c46460a4704382be2564f76e8fdbc3eaeb26`，binding SHA-256=`10dbbe117552bb632f2af99231cb802422783e05c768902e03449305fcfb6fe2`。
- 修复了测试发现的 MyAS 编码错误：仅 ASN>65535 使用 AS_TRANS，合法两字节 AS 保持原值。

## T02a 已验收（Batfish 静态）

- `compile --frr --batfish` 生成 X/N FRR 10.7.1 目标配置、Batfish snapshot、config manifest；external speaker T 不生成 daemon 配置。
- `python3 -m unittest discover -s tests -v`：30 项通过。
- 实际 Batfish 0.36.0、pybatfish 2026.09.17.3748：正向 `build/t02-analysis-final/` 为 SATISFIED，12 项检查通过；raw peer、session、Input_Route/Action/Output_Route/Trace 已保存。
- 实检负例：错误 peer AS 和错误默认动作分别在 `build/t02-bad-peer-analysis-final/`、`build/t02-bad-policy-analysis-final/` 得到 CONFIG_MISMATCH。
- 本轮启动的 Batfish 服务已停止；未启动或修改真实路由拓扑。
- Batfish export 的内部 NextHopDiscard 只保留原始证据，未当作最终 wire 属性预期。

## T02b 已验收（daemon 生效，prefix-policy 子集）

- 新增 rootless `daemon-check`：T/X/N 独立 namespace，X/N 启动 zebra+bgpd，直接 VTY `enable` 后读取 running-config、route-map JSON、prefix-list 和 BGP summary；不绕过 PAM。
- `python3 -m unittest discover -s tests -v`：36 项通过，shell `bash -n` 和 `git diff --check` 通过。
- FRR 10.7.1 正向 `build/t02-daemon-v3/`：11 项 SATISFIED，包含 X↔N Established、T→X ping、3 个 peer、2 个 policy AST 和清理；bgpd SHA-256=`cfa58bd259fdea204be03044097390770740801540c7d12683dc1a8ec3b5ed56`。
- 错误默认动作和错误 peer AS 的真实 daemon 负例均为 CONFIG_MISMATCH，证据在 `build/t02-daemon-bad-policy/`、`build/t02-daemon-bad-peer/`；全部无残留 PID。
- T02 当前 prefix-policy 子集已完成；通用属性 AST 不是本轮能力。

## T03a 已验收（离线 Oracle）

- 新增 daemon 实际 AST → `extracted-constraints.json`，包括实际采集的 ACCEPT_ALL；expected 不再由 renderer/声明 JSON 重建。
- 新增 Route-set `evaluate-observation`：import/export permit/deny、R0 前提、路径关联、单 finding、witness 和原始路径证据。
- `python3 -m unittest discover -s tests -v`：49 项通过，测试 fixture 自包含、不依赖 build。
- 更新 daemon `build/t03-daemon/` 为 13 项 SATISFIED；实际导出 `build/t03-extracted-constraints.json`。
- CLI 合成重放：P-ALLOW/P-IMPORT/P-EXPORT 正常结果均 NO_VIOLATION，两条 denied fixture 均 CONSTRAINT_VIOLATION；证据在 `build/t03-fixtures/`。

## T04 已验收（投影与真实发送）

- 固定 ProtocolFuzzer commit `9d20f6d27287277434dfc0f8314f777cfe85bb91` 的全量模板/response 已纳入 `bgptopofuzz/assets/bgp/`，包含来源与 SHA-256。
- `project-fuzzer` 生成一组共享 resource/reference/response 和三份 Sequence；InitGlobals、字段编码、长度、两/四字节 AS 和独立 wire 均校验。
- `python3 -m unittest discover -s tests -v`：56 项通过。
- 当前源码在新目录构建成功；三种 RunPoc 返回码均 0，pcap 核对双方 OPEN、speaker AS_PATH/NEXT_HOP/NLRI，after 表符合 allow/import deny/export deny。
- 证据：`build/t04-fuzzer/`、`build/t04-live/live-summary.json`；pcap SHA-256=`02d1d6d3d26e94da1efd60a9233ab64691d40712b1c010afa1dfb5333129d068`，新二进制 SHA-256=`85ce098f6be76cc502386b17582c5157387fabc7a24817d997169cfb14e2eeff`。
- `-r` 不终止当前主循环，有限运行使用 `-l`。内建 sudo/tcpdump 的 rootless 副作用由 T05 继续显式管理；独立 AF_PACKET pcap 有效。

## T03b/T05 已验收（单栈最小真实闭环）

- 新增 FRR Observation、双向 AF_PACKET pcap、组级 runner 和逐种子 RunRecord；before 不允许不完整或 probe 残留，after 断连前稳定采集，cleaned 后比较恢复。
- rootless patch 明确禁用 ProtocolFuzzer sudo/内建 pcap；独立抓包在首个 SYN 前 ready。
- `python3 -m unittest discover -s tests -v`：62 项通过；补丁版 ProtocolFuzzer 构建通过。
- `run-group --replays 2` 最终为 `NO_VIOLATION`，两次语义 SHA-256 均为 `03e65b0223b2eddd6dc0fbf3418ca09abdd0a9dfb9aa01532be97389f188bbc5`。
- 6 个真实 RunRecord 交叉检查全部通过：三阶段稳定、有效 wire、组内恢复、export pcap 和无 sudo 错误；无残留 runtime PID。
- 最终证据：`build/t05-group-v5/group-result.json`、`build/t05-group-v5/delivery-verification.json`。

## T06 已验收（MED FeatureCard）

- overlay 只追加 `match metric`、`set metric`、`attribute-unchanged med` 和 /25 探针，基础三探针不变；R4 解析、R3 转换、R5 下游保持均接入独立 daemon AST。
- `python3 -m unittest discover -s tests -v`：94 项通过，含 MED 正反例、共享 reference 和非整字节 NLRI。
- Batfish FRR grammar tests 与 allinone 构建通过；静态 15 项、daemon 13 项检查通过。patch/source 已纳入 `bgptopofuzz/assets/`。
- 两次真实组重放均 `NO_VIOLATION`，语义 SHA-256=`22312287df5ede2bf332da7458a836b1c8b76c0a313e80bf76a712636791b565`；10 个 RunRecord 交叉检查通过，MED 在 X→N/N 均为200，无残留 PID。
- 最终证据：`build/t06-med-v2-analysis/`、`build/t06-med-v2-daemon/`、`build/t06-med-v2-group/`、`todo/04-med-feature-card.md`。
- 未配置 attribute-unchanged 时 FRR 清除 MED 是默认行为，不是漏洞；早期错误保持预期未作为 finding 接受。

## T07a 已验收（AIGP 合法 metric）

- AIGP overlay 在 T→X 与 X→N 显式启用 `neighbor aigp`，XML TLV length=11、metric100；R3/R4/R5 使用逐前缀 detail。
- `python3 -m unittest discover -s tests -v`：119 项通过；Batfish FRR tests/allinone 构建通过；静态14项、daemon13项检查通过。
- 两次真实组重放均 `NO_VIOLATION`，语义 SHA-256=`82eec2eafe6967b3cf0bc643aebd4aa297468db086804ce7446c8f809a847fbf`。
- 8 个 RunRecord 的 RIB/Adj-In/Adj-Out/下游 detail 均为 `aigpMetric=100`；无残留 PID。
- 最终证据：`build/t07-aigp-analysis/`、`build/t07-aigp-daemon/`、`build/t07-aigp-group-v2/`、`todo/05-aigp-feature-card.md`。
- 修正了嵌套 detail paths 绑定，未把中间采集错误当协议 finding。当前不覆盖 AIGP best-path 或 malformed。

## T07b 已验收（受限双候选 MED 选路）

- 权威输入为 `examples/selection-base.json` + `examples/selection-overlay.json`，编译目录 `build/t07-selection-v2/`。T1/T2 均为 AS65010；不同 neighboring AS 的最低 MED 声明会在物化时被拒绝。R6 要求相同 LOCAL_PREF、等长非空 AS_SEQUENCE、无 AIGP、唯一最低 MED，否则 INCOMPLETE。
- `build/t07-selection-analysis-v2/`：Batfish 17 项 SATISFIED；本轮服务已停止。`build/t07-selection-daemon-v11/`：22 项 daemon 检查 SATISFIED，含两个静态起源在 X 的实际 RIB、MED、AS_PATH、NEXT_HOP、ORIGIN。
- `build/t07-selection-group-v6/`：两次真实重放均 NO_VIOLATION，语义 SHA-256=`807a26db4b0ebdc8d5e3a3c944228c103b6d23079366ee6deb3487bc74d5fe74`。`delivery-verification.json` 的6个 RunRecord 均通过三阶段稳定、R6 best/export、after 截止时间内的 export pcap、cleanup 和无残留 PID 检查。
- 标准测试146项通过；FeatureCard 为 `todo/06-selection-feature-card.md`。T2 始终最佳时没有新 export UPDATE 是合法情况；T1 改选后的 pcap 与 cleaned 恢复报文按 after 原始 attempt 时间分开。
- staticd 配置必须经 vtysh integrated `frr.conf` → mgmtd 提交；生效回读使用 mgmtd running-config 和实际 RIB，而非 staticd 传统 running-config。静态路由与 zebra 配置分离，启动时等待 staticd backend 就绪。
- AF_UNIX 路径上限为108字节；守护进程以各自 runtime 为 cwd 使用相对 socket/PID 路径，Python VTY client 对长绝对路径使用更短相对路径，仍超限则明确失败。
- daemon-check 与 runner 已共用 `effective_checks`；runner before 检查按 probe ID 读取完整 materialized probe，不再把缺 selection 的 wire binding seed 当作完整声明。FRR 非最佳路径省略 `bestpath` 在完整 RIB 中解释为 False。
- 早期 group/v2/v3 启动失败、v4 静态起源误判、v5 非最佳标志误判及不同 AS 旧实验均不是协议 finding 或完成证据。

## T08 已验收（多 ConfigurationGroup 运行管理）

- `run-campaign` 在启动前核对 materialized/binding/projection/constraints、实际配置文件哈希和 FRR 目标版本；重复语义组、错误引用和篡改配置均拒绝执行。组间顺序独立 runtime，逐组保存进度，不启用反馈，finding 不被其他组 INCOMPLETE 吞掉。
- 176项 unittest 通过。最终 `build/t09-acceptance-campaign-v4/` 基础、MED、AIGP、选路四组各两次真实重放均 NO_VIOLATION，campaign SHA-256=`bc927ba9b75116ffcbdcbfdb90678acc8e2fb8c24853460f9ff68493b7b29c95`。
- `delivery-verification.json` 核对30个 RunRecord 的原始 wire 序列及 MED/AIGP、下游 import、接收/安装属性、候选 session、R6、逐 probe witness、三阶段恢复和无残留 PID，全部 SATISFIED。四组语义 SHA-256 分别为 `bee09547e2669b534ddbedaa200befe3f6c9d29a9c56aa13388238eb3b92707e`、`8a36c95d490bffd25b9d6025ecb0f2663a9a5cf54b10e68dd277c72d52fef8d9`、`82eec2eafe6967b3cf0bc643aebd4aa297468db086804ce7446c8f809a847fbf`、`807a26db4b0ebdc8d5e3a3c944228c103b6d23079366ee6deb3487bc74d5fe74`。
- 双轴复核发现的 wire 属性/哈希、R5 下游 import 与接收/安装、R6 前提、session 门控、export 默认 MED 转换、逐 probe witness 和 stack/observer 指纹缺口均已修复并有反例。FeatureOverlay 追加 statement/probe 是契约允许行为，不是覆盖。MED 新哈希与旧组不同仅因 observer 统一补充 `aigp: null`，路由与属性行为未变。
- `python3 -m build` 隔离构建通过；从生成的 sdist 运行176项测试通过；仅从 wheel 安装目录完成真实 CLI compile/project-fuzzer。wheel 包含 campaign、FRR/Batfish/BGP 资产，sdist 包含 fixture_support、examples 和文档。

## T09 已完成（最终验收与上传）

- 用户指定远程 `https://github.com/bacon251/recrafted-bgp-topo-fuzz.git` 的 main 已上传并核对：root commit `d27e17a`，复核修复 commit `dbd341c`。HTTPS 凭据不可用，最终通过本机已认证的 SSH push URL 推送，未使用不安全凭据或强制推送。
- 最终真实证据为 `build/t09-acceptance-campaign-v4/`：四组各两次重放，30个 RunRecord 全部 SATISFIED；campaign SHA-256=`bc927ba9b75116ffcbdcbfdb90678acc8e2fb8c24853460f9ff68493b7b29c95`。
- 176项 unittest、隔离构建、sdist 测试和 wheel CLI 验证通过。双轴复核的实质问题已修复并复验；没有剩余已知阻断项。
- 当前没有通用属性 AST、AIGP best-path 或 malformed 验收；这些是后续工作，不影响本次明确边界的交付。

## 不得误判

- 已有最终四组真实闭环；没有发现可据此声明的新协议漏洞，NO_VIOLATION 仅限当前 FeatureCard。
- 旧仓库的历史实验结果不自动成为新仓库的验证结果。
- 全量 XML 是结构目录，不是可直接发送的种子。
- 最终 push 必须在实际验收后执行，不能把计划数量当完成数量。


## T10 已验收（异常属性错误处理，双栈五项历史复现）

- 研究链保持 `ExperimentSpec → 配置/独立读回 → ProtocolFuzzer 投影 → 实际 wire → 原生会话/RIB/Oracle → 同输入修复对照`。不把 fuzzer 返回 0、进程存活、断连后的空 RIB 或公开 issue 文本单独当作漏洞证据。
- FRR 10.7.1 AIGP transitive flag：原始包 bgpd SHA-256=`cfa58bd259fdea204be03044097390770740801540c7d12683dc1a8ec3b5ed56`，路由被撤销；单行上游回移修复版=`74dd719c2db1481e73792153e3b632fc58f5a8a4a3f00356775424468ecc93b3`，路由保留且三阶段 `aigp=None`。原始/修复各两次全 witness 组分别为 `CONSTRAINT_VIOLATION` 和 `NO_VIOLATION`，见 `build/t10-frr-aigp-group-original-final/` 与 `build/t10-frr-aigp-group-fixed-final/`。
- GoBGP 四个独立原始 panic：v4.3.0 NEXT_HOP 长度、v4.2.0 AS4_PATH 索引、v4.3.0 联盟空 AS_PATH、v4.3.0 Prefix-SID 嵌套长度。对应修复版本 v4.7.0/v4.7.0/v4.7.0/v4.8.0 均通过。合法 Prefix-SID length 6 对照也通过。证据统一在 `build/t10-findings/`，机器交叉验证为同目录 `verification.json`，验证命令 `python3 examples/verify_malformed_evidence.py`。
- 五项均标为历史修复版本回归复现，不是新 CVE。GoBGP 二进制身份和源码 commit 已记录在机器清单；Go 工具链为 go1.25.0。分类为本地 config-gated network namespace，未声明 external-live。
- ProtocolFuzzer 的 RunPoc 预连接已删除；before 仅等待管理 API，after 在断连前读取两次 RIB。GoBGP API Established=6，空 RIB `{}` 与前缀映射均可解析，通知后 Adj-In 明确为 `NOT_APPLICABLE`。
- GoBGP 普通 eBGP 的 prefix policy 绑定 global RIB，并读回定义、statement 顺序、动作、prefix-set 和默认方向；每节点每方向限一个 policy，其他组合 fail closed。statement 名使用 policy ID 派生唯一值。
- 原始/修复 FRR 的 bgpd、zebra、mgmtd、staticd、vtysh、`libfrr`、`libyang` 必须匹配；先前混用发行包、错误前缀和 ABI 的失败是工具问题，不是 finding。
- 已运行 216 项 unittest、shell `bash -n`、patch reverse apply check、`git diff --check` 和 `python3 -m build --outdir build/t10-dist`。完整 FeatureCard、复现命令及边界见 `todo/07-malformed-attribute-findings.md`，backlog 为 T10。
- `gobgp-unknown-well-known` 实际返回 `3/2` 且没有 panic，未计入五项；公开 payload 的长度描述不替代 wire 证据。
- T10 的开发前远程基线为 `67e2c4b133d98101c0384ade049f2cb0e31b7524`；最终交付状态以 `git log` 和远程 main 的实际读取结果为准。


## T11 进行中（当前版本结构化实验）

- 当前目标已改为每栈至少三个此前未公开的新问题；T10 五项历史复现不计入。目前没有验收通过的新问题，不能声称目标完成。
- GoBGP v4.11.0 源码 commit `53ceb78fe284018ce83a92f3039198f0a86dc823`，bgpd SHA-256=`1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975`。FRR 当前源码 commit `9665a0db07b25dd0329bbe06483b169405cd871e`。
- GoBGP 每次 RunPoc 断连后执行 `cleanup-gobgp`，验证 Idle 和所有 probe 的 global RIB 为空；after/cleanup 逐轮历史缺一不可通过，fuzzer 非零不会吞掉已成立的 finding。ProtocolFuzzer 补丁已与实际源码同步并通过 reverse-apply 检查。
- `build/t11-gobgp-session-cleaned-30/`：30 次 cleaned 均完整，只有 15 个完整会话、15 次正常 Peer Down，无 panic；仍为 INCOMPLETE，不是漏洞。
- 多 NLRI case 通过 probe ID 派生 NLRI，GoBGP expected 来自实际 policy/statement/prefix-set 读回。`build/t11-gobgp-multi-prefix/` 的实际 wire、允许/拒绝前缀的 global/Adj-In 和清理均为完整证据，结果 NO_VIOLATION；不构成新发现。
- Codex 只读复核及本地源码核对否定普通 wire Large Community 精确容量下的直接跨前缀污染假设；AS_SEQUENCE/AS_SET/联盟段计数实现与待测契约一致，未产生 finding。
- FRR 原生工具实际完成 829267 次 `bgp_attr_parse()`，原生测试 `failures: 0`，没有异常；只是有限负结果。当前全量 unittest 为229项通过。机器核对记录 `build/t11-multinlri/verification.json`。
- 下一项具体工作：用同一多 NLRI case 和 FRR 独立提取约束逐路径判定，再扩展属性转换/传播；任何候选需真实 wire+daemon、合法对照、当前版本重放和公开记录查重。


### T11 最新用户纠正与 AS_PATH 候选

- 用户允许先确认候选，再将其抽象为不特判的框架实验；要求尽量使用最新版本，且构建/优化每步请 Codex 提供改进意见和串联审查。当前 GoBGP v4.11.0 是远端最高标签，FRR 本地 HEAD 与远端 HEAD 均为 `9665a0db07b25dd0329bbe06483b169405cd871e`。
- GoBGP 原生 wire→Parse/Validate→ProcessMessage→policy 条件实验发现：`AS_SET{65010}` 通过语义校验，`GetAsString()` 为 `{65010}`，原始 `^0$` 正则不匹配，但单 ASN 快速路径返回 true；普通 SEQ{65010} 为 false/false。SEQ{0} 只是条件层正对照，真实校验拒绝 AS0，未混入可达性结论。
- 分类：harness-confirmed / state-integrity / unproven reachability / unassessed；尚不是接受的新漏洞。证据 `build/t11-gobgp-aspath-candidate/candidate.json`、`native-test-validated.log`；下一门槛是 daemon 实际策略过滤、合法对照、当前源码公开记录查重。
- FRR 多 NLRI 修改只有局部测试，尚未真实运行。Codex 串联审查要求先补：从实际抓包解码完整 NLRI 并直接对照 binding、拒绝未支持的异常多 NLRI disposition、wire 列表/映射键一致性；另指出 baseline/路径归因和 export 重复事件风险。真实验收前必须处理，不能仅依赖当前 Oracle 输出。
- Codex 复核记录位于 `build/t11-frr-multinlri/codex-step-review.md` 和 `codex-aspath-candidate.md`。Go 原生测试使用 `build/go-toolchain/go/bin/go`（go1.25.0）；系统 `/usr/bin/go` 1.18.1 不适配当前模块。


### T11 AS_PATH 运行时证据（已核验，尚待严格去重）

- `examples/aspath-policy-base.json` 定义通用 `match.as_path`；renderer 为每个 statement 生成独立 AS-path set。Oracle 从 daemon assignment、statement、set 和当前 Adj-In 段结构求值，不使用 GoBGP 的扁平 AS 投影。
- 在 v4.11.0 及当前 HEAD `d8432482aa237573e845a47bafcf13dc62249964`，合法 `AS_SET{65010}` 被 `^0$` 快速路径误匹配并绕过默认 reject 进入 global RIB。两次 release 新进程均复现；普通 SEQ 同前缀拒绝、P-ALLOW 允许对照通过，after 身份/属性稳定，清理完整。
- 机器核验：`build/t11-gobgp-aspath-live/verification.json`；原始记录 `build/t11-gobgp-aspath-set-live-v2/`、`build/t11-gobgp-main-aspath-set/`、两个 control 目录。release bgpd SHA-256=`1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975`，HEAD 二进制 SHA-256=`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。
- 公开相关修复 `f22b5dd3fc1af617a93b7440cc4a6fd7ce585fd9` 只覆盖 INCLUDE 漏匹配；本次是 ONLY 将0占位误作真实 ASN，当前 HEAD 仍可复现。Codex 最终意见支持这是相关修复未覆盖的新行为，但根因关联必须保留，不能把 ONLY/ORIGIN/LEFT_MOST 硬拆成多个独立漏洞。分类仍是 runtime-confirmed、config-gated、非 external-live 的 vulnerability-candidate，不声称全球唯一或外部安全影响。
- Codex 审查 `build/t11-gobgp-aspath-live/codex-final-review.md`。FRR ACL deny replace/exclude 虽有原生行为差异，但文档未定义转换语义，已按 INCOMPLETE 降级，见 `build/t11-frr-aspath-acl/candidate.json`。
- 当前全量 unittest 为234项通过。多 NLRI 已补抓包 NLRI→binding 直接校验、wire 键集合一致性及异常组合拒绝；FRR 多 NLRI 真实组仍未运行，baseline 归因/export 事件归并仍是审查中边界。


### T11 FRR 多 NLRI 与聚合作战候选

- `build/t11-frr-multi-live-v2/` 已在 FRR 10.9.0-dev（bgpd SHA-256=`3cb25b328829fd3805b7bf7aed484e444e2fb288996a94b73c42ded20c81cb52`）完成两次真实重放，组合 P-ALLOW+P-IMPORT、单发对照、wire 映射、全部 witness 和 cleanup 均一致，NO_VIOLATION；机器记录 `build/t11-frr-multinlri/verification.json`。该结果不计漏洞。
- FRR 空 AS_SEQUENCE 在 enforce-first-as 开关两侧均正确 treat-as-withdraw，正常 AS 和空路径对照正常。早期 harness 退出已用 gdb 定位到不安全的 aspath 字符串观察并修正，不能误报 daemon 缺陷。证据 `build/t11-frr-empty-aspath/`。
- Codex 聚合审查发现当前源码静态链：route-map 更新重扫 `bgp_aggregate_route()` 会再次增加现有 contributor 的 community 引用，未先清空；之后一次撤销可能留下陈旧 community 并继续传播。原生源生测试尚未组合“route-map 修改→撤销唯一携带者”。
- 当前分类为 static-confirmed / config-gated / unassessed，不是已接受的新漏洞。候选与唯一运行时门槛在 `build/t11-frr-aggregate/candidate.json`。AS_PATH/ecommunity/lcommunity 的同一重扫引用计数问题不得拆成多个 finding。
- 当前标准测试仍为234项通过，日志 `build/t11-frr-multinlri/all-tests-final.log`。下一步是实际 FRR 拓扑的初始终态、route-map 生效回读、撤销 wire 和下游属性对照。

### T11 FRR 聚合重扫运行时与修复对照（已核验）

- 原先 static-confirmed 分类已被实际运行替代；普通撤销必然出错的早期解释被撤回。原普通组未排空启动 route-map 定时器，不能据此归因。
- 最新正例为 `build/t11-frr-aggregate-v2-rescan-20261127T051017Z/`：注入前实际记录 AGG 在空 RIB 时已处理；显式 MED100→200 重扫后撤销唯一携带者，DUT、Adj-Out 对应的 export wire 和下游仍保留已撤销 contributor 的 community。候选为 `build/t11-frr-aggregate/candidate.json`，runtime-confirmed / config-gated，尚不声称 external-live 或全球首创。
- 修正对照 `build/t11-frr-aggregate-quiesced-v3/`（启动处理先于注入）与 `build/t11-frr-aggregate-no-map-v3/`（无聚合 route-map）均正常删除属性。独立核验 `build/t11-frr-aggregate-v2/verification.json` 重放 export UPDATE/withdraw，三组状态一致。
- 最小修复 `build/t11-frr-aggregate-v2/community-rescan-fix.patch` 在全量重扫入口清理 community hash 与缓存；实际 ELF bgpd SHA-256=`a6986f0316053e0cf8ad3ba39d1860340f7c199fd50a5b6c7ed82433420c7460`。同输入修复实验 `build/t11-frr-aggregate-fixed-elf-20261127T054740Z/` 为 NO_VIOLATION，原始/修复二进制身份分别核验，见 `fix-verification.json`。Codex 对 C 所有权、空指针和调用范围审查见 `codex-patch-review.md`；一次更广泛的审查因内容过滤失败，不作为验收。
- 公共检索精确函数名无 issue 结果；宽泛搜索出现的无关路由问题不能证明或否定同机制。GitHub API rate limit 和一次 TLS fetch 失败已保留，尚未完成充分历史/PR 查重，不能写成“从未发现”已被证明。
- 工具侧修复：合法 withdraw 的属性长度现在从 withdrawn 区域末尾读取；`include_base_attributes` 只保留 seed 基础属性并始终替换同类型自定义字段。新增合法/截断 withdraw 与自定义属性删除测试；全量 238 项 unittest 通过，`git diff --check` 通过。工具错误均不计协议漏洞。
- 同前缀 replacement 实验正在独立验证，不能和上述 route-map 重扫混为一个机制。诊断副本仍未合入主 runner，不得当作第二套长期框架。

### T11 最新独立实验与通用属性 Oracle

- `build/ag-rep-v3-062529/`：FRR 同前缀去除 community 的 replacement 在无 route-map、无重扫条件下为 NO_VIOLATION；独立重放 export wire 后 contributor、aggregate、Adj-Out 与下游均一致，无新缺陷。
- `build/ai-v3-run-control-20261127T070716Z/` 与 `ai-v3-run-unknown-20261127T070716Z/`：当前 FRR 的合法 AIGP 对照两次组重放均 NO_VIOLATION；未知 TLV 的 input 含 metric+未知字段，export 仅含 metric。`build/t11-frr-aigp/verification.json` 直接证实属性差异，但原生 `bgp_aigp_tlvs` topotest 已明确期待该行为，故不计“从未发现的新漏洞”。
- 主包新增 `attributes.py`，runner 对合法 case 的 `preserve_path_attributes` 做通用 wire 保持检查，不使用特定属性或漏洞 ID 特判；合法 case 进入普通 Oracle，Partial 仅在显式声明时允许变化。比较限定于已验证的当前输入、after 时间范围和同一 export session，跨 TCP 段重组、重传去重、缺证据与多状态歧义均有反例。
- 最终 `build/ai-attributed-control-20261127T073416Z/` 为 NO_VIOLATION，`ai-attributed-unknown-20261127T073416Z/` 为 CONSTRAINT_VIOLATION，双轮语义一致；主仓库 241 项 unittest 通过，见 `build/t11-current-tests-attributed.log`。这证明规则能发现差异，不把已有行为记成新漏洞。
- GoBGP 当前版本的多 literal community ALL 正常；前导零因未定义规范化契约关闭；零长度 AS_SEQUENCE 被真实 wire parser 拒绝。这些均不计新发现。近期历史已读取，独立候选审查记录为 `build/t11-gobgp-independent-candidates.md`。

### T11 F001 单漏洞复现包（2026-11-27，待用户验证）

- GoBGP HEAD `d8432482aa237573e845a47bafcf13dc62249964`，bgpd SHA-256=`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。显式 prepend AS0 的合法输入 `[65010]` 在 DUT RIB 成为 `[0,65010]`，实际出口为 `[65020,0,65010]`；下游日志 `AS_PATH contains AS 0` 并 treat-as-withdraw。合法非零对照为 `[65020,65010]`→`[65020,65020,65010]`，NO_VIOLATION。分类为 runtime-confirmed / config-gated / state-integrity，未声明 external-live 或全球首创。
- `findings/F001-gobgp-as0-prepend/` 保存统一拓扑、实际配置、ProtocolFuzzer 模板、物化/投影中间文件、原始 pcap、RIB/日志和独立核验。`reproduce.sh all` 在 `build/F001-package-check-v5/` 实际运行通过：AS0 exit3 与 control exit0 均符合预期，最终 verification PASS；冻结证据核验亦 PASS。
- 该组 R3 通用 Oracle 不按 case ID 特判；AS0 的 proto3 回读省略明确标为 unobserved，Adj-Out 查询失败不冒充已验证。已完成原生最小修复对照：源码副本 `build/gobgp-as0-fixed` 在动作构造入口拒绝 AS0，四个相关原生测试通过；patch、原始失败、测试命令和 rollback dry-run 在 F001 `fix/`。修复版 bgpd SHA-256=`a73788d939db562ea015c6d3a7bd666f86e530a4780fca549c78c5b4d4a0544c` 已实际运行：AS0 配置在注入前被拒绝并保留 INCOMPLETE，合法非零对照 NO_VIOLATION；证据 `findings/F001-gobgp-as0-prepend/fix/runtime/`。修复复现入口 `EXPECT_CONFIG_REJECT=1 GOBGPD=build/gobgp-as0-fixed-bin ... reproduce.sh all` 已在 `build/F001-fixed-package-check/` 实际通过。已完成包内 `novelty-review.json` 所限定的公开查重，未发现直接匹配但不声称完整历史证明。用户人工复验尚未完成；266 项 unittest 通过，见包内 `evidence/tests.log`。

### T11 GoBGP F002/F003 复现包

- `findings/F002-gobgp-aspath-set-only/`：当前 HEAD 与 release 的 AS_SET{65010} 在 `^0$` 默认拒绝 policy 下进入 global RIB；普通 SEQ 拒绝、允许前缀通过，release/HEAD 正例不是不同漏洞。一键复现和原始 pcap 独立核验均在 `build/F002-package-check/` 通过。公开 INCLUDE 修复 f22b5dd 与 ONLY 占位误匹配边界已明确，不声称全球首创。
- `findings/F003-gobgp-structured-zero-aspath/` 仅保留历史记录。用户明确排除本地 gRPC 管理权限输入，不计入漏洞目标；主包管理面入口已移除，旧复现脚本只对应历史快照。F001/F002 的 GoBGP master `d8432482aa237573e845a47bafcf13dc62249964` 经远端核验未变化，当前运行时证据仍对应该 commit。
- `findings/README.md` 为索引。F001 不再重跑，FRR 新机制和总数量目标仍在进行。

### FRR F004/F005 与后续筛选（2026-11-28）

- FRR AS0 prepend 实验没有生效 route-map set，按 CONFIG_MISMATCH 停止，不是漏洞。合法非零 prepend 在 `build/frr-prepend-control-group-final/` 标准双 replay 为 NO_VIOLATION，主包已支持由有效 setClauses 驱动的 AS_PATH 转换/传播判定。
- `findings/F004-frr-aggregate-community-rescan/` 保存 route-map 重扫→撤销唯一 community contributor 后 DUT/export/下游残留；原始/时序/无 map/修复证据与包内复现 `build/F004-package-check/` 均通过。该包是固定多阶段场景重放，不声称反馈引导。
- `findings/F005-frr-community-list-update/`：普通 peer `set comm-list replace L` 的 list 增加后，DUT/Adj-Out/wire/下游仍保留旧值；显式 route-map set 事件对照恢复。主包统一配置、VTY 单连接更新、ProtocolFuzzer 投影、逐前缀/邻居 detail 和双 replay 闭环；`build/F005-package-check-v2/` 通过。R9 已记录于 `todo/02-oracle-contract.md`。
- 第三个独立 FRR 机制仍在筛选；F005 的缺失依赖尚无修复版运行时对照，不能拆分 add/delete/replace 或其他 list 类型凑数。


### T11 最新 master 复验与 F006（2026-11-28）

- 新构建 FRR master `8444060ab1c69bd9627b2a665a704c41b1e60d27`，bgpd SHA-256=`e69b83c991f8f9887f244e928828cb4f09c3c450c692d27fd10b3c0791f11a70`。构建阻塞是本地 autotools、安装布局和 Python/zlib 链接，不是协议 finding。F004/F005 均已在该二进制复验，对照正常，证据分别为 `build/F004-latest-master/verification.json`、`build/F005-latest-master-v2/verification.json`。
- GoBGP 新增 F006：合法 UPDATE 含 transitive RT 与 non-transitive SoO，无关的 `set-ext-community remove` 只指定另一 RT，却在 import 后删除 SoO。两次独立单 replay、两次无动作相同输入及仅目标 RT 对照完整；`findings/F006-gobgp-ext-community-remove/verification.json` 与 `build/F006-package-check/verification.json` 均 PASS。不是 gRPC 路由注入，不声称 external-live。
- FRR AS4_PATH AS0 的当前 master 触发已有公开记录 `issues/23576`、`issues/8941`，不计新漏洞；早期 Oracle 扁平 AS_PATH/segment 不匹配是工具问题。新式 peer 的实际路由正常保留。
- 最新通用规则覆盖 EC remove、AS4_PATH disposition 和邻居级 path-attribute withdraw。FRR F007 已在同一 master 完成双 replay 正例、相同输入无配置双 replay、独立策略/配置/wire/RIB 核验；`findings/F007-frr-path-attribute-withdraw/verification.json` 与 `build/F007-package-check-v3/verification.json` 均 PASS。每栈现有三个独立 runtime-confirmed 候选，均为本地 config-gated，不声称 external-live。
- 当前全量 unittest 为295项通过，日志 `build/t11-path-attribute-tests-v4.log`；先前版本和失败实验不得拼接成新版本的验收。


## T12 漏洞驱动方法沉淀（2026-11-30）

- 新增 `todo/08-bug-driven-fuzzing-method.md`：将 F001/F002/F004/F005/F006/F007 逐一反向映射到配置域、属性结构、observer、Oracle 和动态事件能力缺口，给出“候选→真实证据→通用改进→新组合”的闭环。`findings/README.md` 和根 README 已加入口。
- 关键事实：当前 `as_path_prepend` 动作允许 ASN0，合法基础 probe 仍要求 ASN≥1；GoBGP 运行时 AS-path policy 判定保留段结构，但基础输入/声明期求值仍主要是扁平 AS_SEQUENCE，AS_SET 是显式 raw case。自动结构化生成仍为 PENDING。
- F004 聚合重扫只有 finding 包中的固定 scenario，主包没有通用聚合状态机；F005/F007 有主框架规则但仅覆盖文档声明的窄子集。下轮设计按结构化属性/策略方言→统一动态事件→FeatureCard 覆盖生成→新机制候选排序，均不视为已完成。
- 本次只有文档与索引修改，没有协议代码变化，没有重跑六个已通过的协议实验。`python3 build/t12-validate-method-doc.py` 的32项链接/结构/边界检查通过，结果 `build/t12-doc-verification.json`；`git diff --check` 通过。295项 unittest 是此前实现的验收记录，不冒充本轮新增验证。
- 已请求 Codex 审查本方法，但本机令牌撤销导致401，未得到评审。请求 `build/t12-method-review-request.md`、失败日志 `build/t12-method-codex-review.log`；输出文件为空，不得记成已评审。历史 F002/F004 Codex 意见只作限定范围内的参考。


## T13 Oracle 与结构化模板已验收（2026-11-30）

- 对比基线为 `264318b`，六案已有规则为 `06cb928`。本次实际新增：`as_path_segments` 统一驱动物化、ProtocolFuzzer 段块、R0 wire 解码、GoBGP policy 文本和 prepend observer；`aggregate_oracle.py` 的 R8 当前 contributor 重算，并接入 F004 scenario/冻结核验。指南 `todo/09-oracle-template-guide.md` 给出前后判定和全部基础属性修改方法。
- 结构化合法 probe 禁止 AS0/空段，旧 `as_path` 快捷形式不变，二者互斥；支持四种段类型、两/四字节 ASN、短/扩展长度。不同类型可以编码不代表任意会话/policy 合法；Batfish 结构化输入 fail closed，完整正则方言仍未实现。
- R8 要求有效 contributor、唯一来源、逐前缀 community detail 和 removal witness；DUT/downstream/export 分别记录。F004 仍不是统一动态 runner，原始证据未修改，manifest 已同步辅助代码和说明哈希。
- 验收：源码与 sdist 各310项 unittest 通过（`build/t13-tests-final.log`、`build/t13-sdist-tests.log`）。GoBGP 结构化 AS_SET 无 raw AS_PATH 覆盖，真实正例为 IMPORT_ROUTE_DENIED_PRESENT，普通 SEQUENCE 正常拒绝，`build/t13-structured-live-v1/verification.json` PASS。F004 原始/最新 master 三组冻结证据均通过 R8，`build/t13-f004-frozen-verification.json`、`build/t13-f004-latest-verification.json` PASS。
- 标准构建通过。系统 Python 无 ensurepip，未改系统环境；wheel 用 pip target + `python -I` 验证，基础 wire 与源码一致，`build/t13-wheel-verification.json` PASS。Codex 新审查仍因 refresh token  revoked 401 未执行，不能记作评审。
