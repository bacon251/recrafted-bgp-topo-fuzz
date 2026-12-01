# Oracle 扩展前后对比与协议模板修改指南

## 1. 本次实际修改了什么

对比基线是 commit `264318b`：已有基础 R0/R1/R2、MED/AIGP、受限选路、清理和 T10 历史异常属性复现，但还没有六个当前 finding 的规则。

六个 finding 带来的一批规则已在 HEAD `06cb928` 中存在。本次没有把它们重新包装成“新功能”，而是补两个仍未统一的缺口：

1. **结构化 AS_PATH 输入与投影**：`as_path_segments` 从 ExperimentSpec 进入 FuzzerBinding，直接驱动 ProtocolFuzzer 的段块，不再为合法 AS_SET 手写 raw bytes。R0 比较完整段结构，GoBGP policy 文本化和 prepend observer 复用同一结构模块。
2. **R8 派生路由重算**：`aggregate_community_rule()` 从当前有效 contributor 重算 community，分别比较 DUT、下游及调用方提供的 export wire；F004 场景和冻结证据核验均调用主包规则。

**没有在本次完成**：统一动态 runner、任意 AS-path 正则方言、任意聚合 route-map、自动配置组合生成、反馈引导或新漏洞声明。F004 仍是固定多阶段场景，只是判定已经归入主包。结构化 AS_PATH 暂不支持 Batfish `testRoutePolicies` 输入；遇到这种情况会明确失败，运行时应使用 segment-aware Oracle，不能压平为 AS_SEQUENCE 伪造静态证据。

## 2. 判定能力的前后对比

| 判定对象 | 基线 `264318b` | 六案后已有能力 | 本次扩展后的明确结果 |
|---|---|---|---|
| R0 配置、OPEN、UPDATE、身份、长度 | 能核对普通 AS_SEQUENCE、NEXT_HOP、NLRI、OPEN、pcap | 增加 raw malformed 与逐路径检查 | 还能直接投影并核对 AS_SET/CONFED 段、段顺序、四字节 ASN、短/扩展长度；篡改段类型会失败 |
| R1 import route-set | prefix/MED permit/deny，pre-policy→accepted | GoBGP 按实际段结构求 AS-path policy，可判 F002 | 结构化输入不再依赖 raw case；合法 AS_SET 可从统一 JSON 到达同一独立 R1 判定 |
| R2 export route-set | denied 路由不得进入 Adj-Out，permit 候选需有证据 | 增加更完整的来源/路径身份检查 | 不变；下游 RIB 仍不能独立证明 export |
| R3 属性转换 | MED 等已声明转换 | AS_PATH prepend、AS0 输出不变量、EC REMOVE 差集 | AS_PATH observer/编码/策略文本共享段模型；不把 EC import 规则扩大为未验证的 export 规则 |
| R4 解析与属性处置 | 合法 AIGP、部分 malformed disposition | AS4_PATH disposition 等 | 合法结构化 AS_PATH 的 wire 身份更完整；AS0、空段和任意 malformed 仍需显式 raw case |
| R5 传播 | MED/AIGP 分阶段保持与下游接收 | AS_PATH prepend 的出口/下游检查 | R8 可分别报告 DUT、downstream、export mismatch，防止正确下游掩盖 DUT 陈旧属性 |
| R6 选路 | 同 neighboring AS、双候选、受限 MED 选路 | 不变 | 不变；单路径属性变化仍不能声称完整 best-path 影响 |
| R7 恢复 | before/after/cleaned、残留阻止后续种子 | 固定多阶段场景与配置更新证据 | R8 需要初始和当前 contributor；没有 removal witness 为 `INCOMPLETE` |
| R8 派生路由 | 无 | F004 只在 finding scenario 中判定 | 主包提供 `R8:DERIVED_ROUTE_CURRENT_SOURCE`，F004 场景和冻结 pcap/RIB 核验共同使用 |
| R9 引用集合更新 | 无 | `set comm-list replace` 的 list 更新后检查陈旧路径（F005） | 不变；仍限当前 additive community-list FeatureCard |
| R10 邻居属性处置 | 无 | 显式 path-attribute treat-as-withdraw（F007） | 不变；合法 ORIGINATOR_ID/eBGP 之外不能自动推广 |
| daemon panic/异常处置 | 有明确 wire 和版本对照的历史复现 | 不变 | 不变；进程存活、fuzzer exit0 或空 RIB 仍不是独立 Oracle |

### 六案分别由什么规则发现

| Finding | 基线为什么不能判 | 现在使用的独立依据 | 本次新增部分 |
|---|---|---|---|
| F001 AS0 prepend | 只有合法扁平输入和普通 route-set，没有动作输出及 RFC 7607 检查 | 实际 policy 的 prepend 输出 + AS0 originate/propagate 不变量 + 非零对照 | 复用结构化 observer/导出段解码，检测规则本身此前已存在 |
| F002 AS_SET ONLY 误匹配 | 扁平 AS 列表无法区分 AS_SET，也无独立段文本 policy 求值 | 实际 segment→受限 policy 文本→statement/default→accepted RIB | **统一 JSON 直接生成 AS_SET，不再需要手写 `01 01 fd f2`** |
| F004 聚合重扫残留 | 单包 before/after 不含 contributor、重扫和撤销语义 | 当前有效 contributor 并集、removal witness、DUT/export/downstream | **主包 R8 + 场景/冻结证据共同调用**；不是动态 runner 完成声明 |
| F005 list 更新陈旧 | 没有配置版本和更新事件 | 实际更新后的 list、route-map 引用及 RIB/Adj-Out/wire/下游 | 无；沿用 R9 |
| F006 EC REMOVE 误删 | 只看路由 accept/reject，无 EC 成员差集 | wire=pre-policy，expected=输入减去匹配 REMOVE 项，再与 accepted 比较 | 无；沿用 R3，不把 non-transitive 的 export 规则套到 import |
| F007 withdraw 被绕过 | 普通 import accept 代替邻居属性处置 | 实际 peer 配置、wire 属性、独立普通 import 前提、accepted RIB | 无；沿用 R10 |

## 3. 构造真实约束违反时，应该修改哪里

目标是让合法报文进入一个**独立计算后应拒绝、应撤销或应精确转换**的分支，再观察 DUT 是否违反。不是修改 expected、把 Oracle 改成必报 violation，或通过管理面直接写一条错误路由。

修改位置分三类：

| 位置 | 应该放什么 | 不应放什么 |
|---|---|---|
| `ExperimentSpec.topology/policies/features` | peer/AS/地址、prefix 约束、prepend、REMOVE、community-list、path-attribute disposition、事件前提 | 另一份手工 socket/OPEN/NEXT_HOP 真值；未经启用的 feature 假设 |
| `ExperimentSpec.injection.probes` | NLRI、合法 AS_PATH/段结构、合法 NEXT_HOP、MED/AIGP 和 probe 顺序 | AS0/空段等非法或另行声明的输入；任意缺失的必需属性 |
| case/ProtocolFuzzer 投影 | 合法 EC/community 等扩展属性、明确的 raw/malformed 输入、多 NLRI、后续 withdraw | 用 binary mutation 意外改变 OPEN、策略定位字段或长度后再强行解释 |

一次真实实验至少要保留：

```text
已安装且读回一致的约束
→ 会话和 OPEN 身份正确
→ UPDATE 必需属性、编码、NLRI 与长度正确
→ 除目标语义外没有独立的拒绝理由
→ 有正常对照、缺证据 INCOMPLETE 和清理记录
```

## 4. 各基础属性怎样修改

### 4.1 TCP、OPEN 和 InitGlobals：先保证测的是预期 peer

这些通常**不应该为了制造路由违规而修改**：

- TCP source/destination/port 来自注入 link 和 BGP session；
- OPEN `MyAS` 来自 speaker AS，`BGPIdentifier` 来自 speaker Router ID；
- 大于 65535 的 speaker AS 使用 `MyAS=AS_TRANS(23456)` 和四字节 AS capability；
- `InitGlobals` 由 `compile_fuzzer_binding()` 派生，经 resource→reference depend→唯一模板字段消费，最终由 pcap 核对。

如果只改 XML 中的 AS、IP 或 Router ID 而不改统一拓扑，daemon neighbor 和实际 wire 很可能不一致，结果是 `INCOMPLETE` 或工具错误，不是约束绕过。

### 4.2 ORIGIN（type 1）

普通 IPv4 unicast 探针保留：

```text
flags=0x40（well-known transitive）
type=1
length=1
value=0（IGP）
```

当前基础物化固定 `origin=IGP`。如果要研究 EGP/INCOMPLETE、错误 flags 或长度，应建立明确 FeatureCard 或使用显式 raw case；不要直接修改物化 JSON 让 renderer 与 checker 脱节。ORIGIN 异常可能独立改变选路或错误处置，不能作为无关扰动。

### 4.3 AS_PATH（type 2）

普通输入保持 `flags=0x40`，由 speaker AS 派生单个非空 AS_SEQUENCE。旧的快捷写法仍然有效：

```json
{"id": "P-ALLOW", "prefix": "203.0.113.0/24", "as_path": [65010]}
```

新的结构化写法：

```json
{
  "id": "P-IMPORT",
  "prefix": "198.51.100.0/24",
  "as_path_segments": [
    {"type": "AS_SET", "asns": [65010]}
  ]
}
```

支持 `AS_SET=1`、`AS_SEQUENCE=2`、`AS_CONFED_SEQUENCE=3`、`AS_CONFED_SET=4`。输入 JSON 推荐段名，物化后保存数值类型；两种写法互斥，避免双真值。每个合法基础段必须有 1–255 个 ASN，ASN 不得为 0。AS_SET/CONFED_SET 成员按集合语义规范化排序，SEQUENCE 的顺序保留。

投影器根据 OPEN 四字节 AS capability选择两/四字节 ASN 编码，根据实际 AS_PATH 字节数选择短/扩展长度，并重算 SegmentLength、AttrLength 和 BGP Length。不同长度编码的 seed 若不能共享 reference，应拆 ConfigurationGroup，不能绕过检查。

**用于 F002 的关键点**：wire 是 `AS_SET{65010}`，不是 AS0，也不是扁平 `[65010]`。策略配置 `^0$` 和默认 reject 决定其应被拒绝；普通 `AS_SEQUENCE[65010]` 是同策略拒绝对照。

**用于 F001 的关键点**：不要把 AS0 填进合法输入。只在 policy 中设置：

```json
"set": {"as_path_prepend": {"asn": 0, "repeat": 1}}
```

合法 `[65010]` 经 DUT 动作后不应产生并传播 AS0。非零 prepend 是必要对照。

**AS_CONFED 的边界**：当前只保证段编码和结构观察，不自动证明其在普通 eBGP 会话上语义合法。需要 confederation topology/feature 前提和独立处置契约。

### 4.4 NEXT_HOP（type 3）

普通 IPv4 probe 应使用注入 speaker 在该 link 上的地址，例如当前拓扑的 `10.0.12.1`，编码为 `flags=0x40, type=3, length=4`。

NEXT_HOP 由拓扑派生，不应恢复旧实现的固定 `192.0.2.1`。如果把它改为不可达、其他 peer 地址或错误长度，可能独立造成路由不安装或 treat-as-withdraw，使目标 policy 结论失效。研究此类输入时必须单独声明 next-hop/错误处理规则。

### 4.5 NLRI 与 Withdrawn Routes

NLRI 决定命中哪条 prefix policy：

- `P-ALLOW` 用允许前缀，证明会话、RIB 和正常传播可用；
- `P-IMPORT` 用 import 应拒绝的前缀或属性组合；
- `P-EXPORT` 用 import 可接受、export 应拒绝的前缀；
- 多 NLRI 共享同一属性，但必须逐前缀计算 policy 和路径身份。

prefix 必须写规范网络地址，不能带 host bits。基础 announce 的 Withdrawn Routes 为空；F004 后续阶段需要真实 withdraw NLRI，而不是再发一个 announce 期待旧属性消失。投影器负责 NLRI bit length、attribute length 和总长度。

### 4.6 MED（type 4）

合法输入在 probe 中声明：

```json
{"id": "P-MED", "prefix": "203.0.113.0/25", "med": 100}
```

模板添加 `attribute.med`，编码为 optional non-transitive、四字节值。配置可分别 `match med=100` 和 `set med=200`，Oracle 比较 pre-policy 与转换后的值。FRR 普通 eBGP export 默认清除 MED；只有显式 `attribute-unchanged med` 时才要求保持，不能把默认行为报成漏洞。

### 4.7 COMMUNITY（type 8）

当前通过显式合法 raw attribute 附加，flags 通常为 `0xc0`，每个 community 为四字节两个 16 位数。例如 `65000:99` 为：

```text
fd e8 00 63
```

F005 输入 community 是观察起点，真正约束是 import `set comm-list replace L`。先发路由确认初始替换结果，再合法修改 L 并读回；不能只发同一个 UPDATE 就声称更新依赖失效。

### 4.8 EXTENDED_COMMUNITY（type 16）

F006 在一个 EC 属性中同时放入 unmatched transitive RT 和 non-transitive SoO：

```text
00 02 fd f2 00 00 00 32  # RT:65010:50，不是 REMOVE 目标
40 03 fd f2 00 00 00 c8  # non-transitive SoO:65010:200
```

外层 Path Attribute flags 是 `0xc0`；每个八字节 EC 的 type/subtype 又决定具体编码和传递性，不能把两层 flags 混为一谈。

配置只删除 `RT:65010:100`，所以 expected 是保留上述两个成员。对照包括：无 REMOVE 的相同输入、仅目标 RT 的正常删除。不要为了让报文“更像漏洞”把 REMOVE 目标改成 SoO，否则独立 expected 就变了。

### 4.9 ORIGINATOR_ID（type 9）

F007 使用合法 optional non-transitive 编码：

```text
80 09 04 c0 00 02 09
```

关键配置在 DUT 注入 peer：

```text
neighbor 10.0.12.1 path-attribute treat-as-withdraw 9
```

普通 import policy 必须独立允许该 NLRI，这样 accepted RIB 仍存在才证明显式 withdraw 被绕过。未配置该 feature 的相同输入正常接受是对照；普通 eBGP 默认丢弃属性本身不等于应撤销路由。

### 4.10 AIGP、LOCAL_PREF、AS4_PATH 等特殊属性

- AIGP 使用 probe 的 `aigp` 值和显式 feature，在注入与下游 session 启用；合法 metric TLV 为 type1、length11、八字节 metric。未知 TLV、错误 flags 或长度另走 malformed disposition。
- LOCAL_PREF 是 iBGP 语义，不能作为普通 eBGP 探针的无害填充。其出现可能独立触发属性处置，需要先建模会话类型。
- AS4_PATH 的段内 ASN 始终按四字节编码，和 AS_PATH 的两/四字节协商宽度不是一回事。需要 AS4 capability、NEW/OLD speaker 和 RFC 7607/6793 的独立 FeatureCard；当前已知 AS4_PATH AS0 行为不计新漏洞。

## 5. 长度、flags 和必需属性为什么不能随手 binary mutation

一个可判定的 UPDATE 至少要保留唯一的 ORIGIN、AS_PATH、NEXT_HOP（IPv4 unicast）、正确的属性长度、正确的 NLRI 和 BGP Header Length。扩展长度只能由真实长度选择，不应只改 flags 让报文变成另一种无法解释的输入。

如果研究目标就是 malformed，必须显式声明：

```text
输入非法点 + 预期 attribute-discard/treat-as-withdraw/NOTIFICATION
+ session 是否仍有效 + RIB/Adj-In 的适用视图 + 合法边界对照
```

协议栈拒绝一个坏报文不等于发现漏洞；合法输入被错误处理或错误进入约束禁止的状态，才可能与研究方向一致。

## 6. 结构化 AS_SET 的实际运行入口

`examples/aspath-structured-base.json` 的 P-IMPORT 直接使用 `as_path_segments`。`structured-aspath-set` case 不覆盖 AS_PATH，只保留投影后的基础属性；`structured-aspath-sequence-control` 仅将相同输入改为普通 AS_SEQUENCE。

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
OUT=build/structured-demo
python3 -m bgptopofuzz compile examples/aspath-structured-base.json \
  --output "$OUT/compiled"
python3 -m bgptopofuzz project-fuzzer "$OUT/compiled" --output "$OUT/base"
python3 -m bgptopofuzz project-malformed "$OUT/compiled" "$OUT/base" \
  structured-aspath-set --catalog examples/aspath-structured-cases.json \
  --output "$OUT/set"
python3 -m bgptopofuzz run-gobgp-case "$OUT/compiled" "$OUT/set" \
  build/gobgp-main-bin --gobgp-cli build/gobgp-main-cli \
  --protofuzzer build/protocol-fuzzer-rootless/protofuzzer \
  --output "$OUT/set-run"
```

普通 AS_SEQUENCE 对照使用同一拓扑，只覆盖目标属性：

```bash
python3 -m bgptopofuzz project-malformed "$OUT/compiled" "$OUT/base" \
  structured-aspath-sequence-control --catalog examples/aspath-structured-cases.json \
  --output "$OUT/sequence"
python3 -m bgptopofuzz run-gobgp-case "$OUT/compiled" "$OUT/sequence" \
  build/gobgp-main-bin --gobgp-cli build/gobgp-main-cli \
  --protofuzzer build/protocol-fuzzer-rootless/protofuzzer \
  --output "$OUT/sequence-run"
```

当前 GoBGP master 上，第一项是已知 F002 的 `IMPORT_ROUTE_DENIED_PRESENT`，用于证明**新生成路径能到达原 Oracle**；普通序列应被拒绝并得到 `NO_VIOLATION`。这不是一个新漏洞，也不是 fuzzer 崩溃。输出目录必须为空，version/binary hash 以各自 RunRecord 为准。

R8 的纯规则反例运行：

```bash
python3 -m unittest discover -s tests -p 'test_aggregate_oracle.py' -v
```

F004 的实际拓扑、启动与 pcap 复现仍使用 `findings/F004-frr-aggregate-community-rescan/reproduce.sh`；其冻结证据核验会从逐前缀 RIB detail 和出口 pcap 调用同一个 R8，而不是只信任保存的 verdict。

## 7. 本次实际验证

- `python3 -m unittest discover -s tests -v`：310 项通过，日志 `build/t13-tests-final.log`。覆盖结构化 AS_PATH、R8 正反例、无 removal witness、路径歧义、未知 community 视图及原有回归。
- GoBGP master 二进制 SHA-256=`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。`structured-aspath-set` 从统一 JSON 直接生成合法 AS_SET，没有 raw AS_PATH 覆盖；实际结果为 `IMPORT_ROUTE_DENIED_PRESENT`。普通 AS_SEQUENCE 对照正确拒绝且为 `NO_VIOLATION`，两组清理完整。独立核验 `build/t13-structured-live-v1/verification.json` 为 PASS。
- F004 原始冻结证据与最新 master `8444060ab1c69bd9627b2a665a704c41b1e60d27` 的三组保存证据，均通过主包 R8 重算：rescan 违反、quiesced/no-map 正常，DUT/downstream/export 三阶段一致。输出分别为 `build/t13-f004-frozen-verification.json`、`build/t13-f004-latest-verification.json`。这是离线原始证据复核，没有重跑 F004 拓扑。
- Codex 的 `login status` 虽显示本地登录状态，但实际审查请求再次因令牌撤销返回401。请求及错误保留于 `build/t13-oracle-template-review-request.md`、`build/t13-oracle-template-codex-review.log`，未将空输出记为评审。
- 标准构建 `python3 -m build --outdir build/t13-dist` 成功；从 sdist 运行310项测试通过。系统缺 `ensurepip`，没有修改系统环境；wheel 使用 pip 独立 target 和 `python -I` 完成编译、投影与 `project-malformed`，基础结构化 wire 与源码一致，`build/t13-wheel-verification.json` PASS。完整任务记录见 `todo/03-backlog.md` 的 T13。
