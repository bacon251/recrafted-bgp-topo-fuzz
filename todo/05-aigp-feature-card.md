# AIGP FeatureCard：合法 metric 的解析与保持

## 研究目的

验证合法 AIGP metric 在 wire、pre-policy Adj-In、Loc-RIB、Adj-Out 和下游 RIB 中是否按已启用的 AIGP 配置保持。首版不检查 best-path，也不处理 malformed AIGP。

## 配置与输入

- overlay：`examples/aigp-overlay.json`。
- 在 T→X 和 X→N 两个 session 上显式配置 `neighbor aigp`。
- `P-AIGP-ALLOW` 使用前缀 `192.0.2.0/25` 和 AIGP metric100。
- XML 只保留 AIGP metric TLV：type=1、length=11、8 字节 metric；属性总长度也是 11 字节。
- 不启用 `bgp bestpath aigp`，不声称选路语义。

## 判定规则

- R4：pre-policy Adj-In 的 AIGP metric 必须与 wire 输入一致。
- R3：Loc-RIB 和 post-policy Adj-Out 必须与独立约束推导的 metric 一致。
- R5：先独立执行下游 import；`R5:RECEIVE_AIGP` 比较 pre-policy Adj-In，`R5:DOWNSTREAM_AIGP` 比较 accepted/Loc-RIB，二者不得互相替代。DUT 已宣告但下游缺证据时不得记 N/A。
- 缺少 detail、路径无法绑定、wire 不完整或视图语义错误时为 INCOMPLETE。
- FRR 全表摘要省略 AIGP 时不得推断属性被剥离；必须合并逐前缀 detail。

## 实际证据

- Batfish：14 项静态检查通过，patch 只接受 `neighbor aigp` 语法，不证明 AIGP 语义。
- daemon：13 项生效检查通过。
- 在线组：`build/t07-aigp-group-v2/group-result.json`，两次重放均 NO_VIOLATION，语义 SHA-256=`82eec2eafe6967b3cf0bc643aebd4aa297468db086804ce7446c8f809a847fbf`。
- 交叉检查：`build/t07-aigp-group-v2/delivery-verification.json`，8 个真实 RunRecord；RIB、Adj-In、Adj-Out 和下游 detail 的 `aigpMetric` 均为100，清理完成且无残留 PID。
- 最终复核：`build/t09-acceptance-campaign-v4/groups/aigp-metric/`，两次重放均 NO_VIOLATION，语义 SHA-256 保持 `82eec2eafe6967b3cf0bc643aebd4aa297468db086804ce7446c8f809a847fbf`；本次另核对原始 wire AIGP、下游 import 及接收/安装属性。

## 曾经修正的采集错误

Adj-In/Adj-Out detail 把 `paths` 嵌在 `receivedRoutes[prefix]` 或 `advertisedRoutes[prefix]` 内层。只读取外层会把 AIGP 误写为 null，并进一步把 expected 错推为 null。合并器现按嵌套 paths 绑定，不用摘要缺字段推断协议行为。

## 边界

- 当前只覆盖 FRR 10.7.1、IPv4 unicast、合法 AIGP metric。
- 不验证 best-path、AIGP 累加规则、过滤或其他栈语义；malformed AIGP 的独立验收见 `todo/07-malformed-attribute-findings.md`。
- 不把历史旧实现的 AIGP 误报或本次修正前的中间结果作为协议 finding。
