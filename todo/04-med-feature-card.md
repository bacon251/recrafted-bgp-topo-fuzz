# MED FeatureCard：过滤、转换与保持

## 研究目的

验证 MED 在以下阶段是否遵循已确认的配置约束，而不是把“所有属性跨 AS 原样保留”当作通用规则：

```text
wire MED100/101
  → FRR pre-policy Adj-In
  → import match metric / set metric
  → Loc-RIB
  → export + neighbor attribute-unchanged med
  → Adj-Out / 下游 RIB
```

## 配置与报文

Base 使用 `examples/import-export-base.json`，overlay 使用 `examples/med-filter-overlay.json`。overlay 只追加语句、探针和 `med_unchanged_session`，不改变基础三探针。

| Probe | wire MED | import 预期 | export/下游预期 |
|---|---:|---|---|
| `P-MED-ALLOW` (`203.0.113.0/25`) | 100 | `match metric 100` 接受并 `set metric 200` | 200 |
| `P-MED-DENY` (`198.51.100.0/25`) | 101 | `match metric 101` 拒绝 | 无候选 |

FRR 在 eBGP 出口默认清除 MED；只有显式配置 `neighbor … attribute-unchanged med` 时才把保持 MED 作为本实验约束。该行为对应 FRR 的 `PEER_FLAG_MED_UNCHANGED` 处理。未配置该选项时的清除行为不是漏洞。

## 独立证据链

1. Batfish 检查配置解析、peer 绑定、route-map Trace 以及 `testRoutePolicies` 的 MED 输出。`batfish-frr-attribute-unchanged.patch` 只补充语法接受，不证明 MED 传播语义。
2. daemon 的 running-config 和 `show route-map … json` 核对 statement 顺序、`match metric`、`set metric` 和默认动作。
3. 独立约束从 daemon 实际 AST 提取，不从 renderer 反推。
4. R4 比较 wire 对应 pre-policy MED 与输入 MED。
5. R3 分别比较 Loc-RIB 与 Adj-Out 是否符合独立 AST 的 set/export 结果。
6. R5 先独立执行下游 import；`R5:RECEIVE_MED` 比较 pre-policy Adj-In 的 MED，`R5:DOWNSTREAM_MED` 将收到路径经下游 import 求值后再比较 accepted/Loc-RIB，避免任一阶段的改写被另一阶段掩盖。DUT 已宣告但下游缺证据时为 INCOMPLETE，不能记 N/A。
7. 两次真实重放、三阶段稳定快照、双向 pcap 和 cleaned 全部通过才可称当前 FeatureCard 闭环。

## 正例与反例

- 正例：MED100→200 在 Loc-RIB、Adj-Out 和下游均为200；MED101 被过滤且 pre-policy 证据保留。
- 反例：MED 输入被改错、import 未改成200、export/下游值不符、denied 前缀进入 RIB，分别触发 R4/R3/R5 或 route-set violation。
- 缺失：视图不可用、路径来源歧义或 wire 不完整时为 INCOMPLETE，不形成 finding。
- 未配置 `attribute-unchanged med` 的默认清除只用于语义对照，不写成协议缺陷。

## 实际证据

- Batfish：`build/t06-med-v2-analysis/`，15 项静态检查 SATISFIED。
- daemon：`build/t06-med-v2-daemon/`，13 项 SATISFIED。
- 在线组：`build/t06-med-v2-group/group-result.json`，两次重放均 NO_VIOLATION，语义 SHA-256=`22312287df5ede2bf332da7458a836b1c8b76c0a313e80bf76a712636791b565`。
- 交叉检查：`build/t06-med-v2-group/delivery-verification.json`，10 个真实 RunRecord，MED 在 X→N 与 N 均为200，清理完成且无残留 PID。
- 最终复核：`build/t09-acceptance-campaign-v4/groups/med-filter/`，两次重放均 NO_VIOLATION，语义 SHA-256=`8a36c95d490bffd25b9d6025ecb0f2663a9a5cf54b10e68dd277c72d52fef8d9`。新哈希相对旧组仅因 observer 统一补充 `aigp: null`；本次另核对原始 wire MED、下游 import、接收/安装属性及独立 MED 保持配置。

## 边界

- 本卡不验证 best-path，只验证过滤、属性转换和保持；选路需要独立双路径 FeatureCard。
- 不把 Batfish 的出口内部 NextHopDiscard 或通用 route 输出直接当作 wire 语义。
- 当前仅覆盖 FRR 10.7.1、IPv4 unicast、单一外部 speaker 和 MED；不能推广为所有属性或其他栈的行为。
