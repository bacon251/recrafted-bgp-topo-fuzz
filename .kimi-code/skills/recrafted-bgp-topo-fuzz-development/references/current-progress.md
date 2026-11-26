# Current Progress

最后更新：2026-11-27（Asia/Shanghai）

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
