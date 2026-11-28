# F007：FRR 忽略 eBGP 邻居的 ORIGINATOR_ID treat-as-withdraw 约束

## 结论

在最新 FRR master `8444060ab1c69bd9627b2a665a704c41b1e60d27` 上，对普通 eBGP peer 配置：

```text
neighbor 10.0.12.1 path-attribute treat-as-withdraw 9
```

配置已实际生效。收到合法且格式正确的 ORIGINATOR_ID（type 9）后，包含该属性的 UPDATE 仍被接受并传播；按已配置的 CLI 约束，该 NLRI 应被 treat-as-withdraw。

- Evidence：`runtime-confirmed`；reachability：`config-gated`。
- Oracle：`R1/R7:PATH_ATTRIBUTE_TREAT_AS_WITHDRAW`，code=`PATH_ATTRIBUTE_WITHDRAW_BYPASSED`。
- 正例两次 replay 均一致；未配置该功能的同输入对照正常接收路由。
- 这是普通 wire 输入对已配置路由处置约束的绕过，不是 gRPC 管理面修改。
- 不声称 external-live、外部安全边界或全球首创。

## 拓扑、配置与输入

```text
T / AS65010 / 10.0.12.1/30 → X(DUT) / AS65020 / 10.0.12.2/30
X / 10.0.23.1/30 ↔ N / AS65030 / 10.0.23.2/30
```

`topology/withdraw.json` 与 `topology/accept.json` 只相差 `path_attribute_withdraw` feature。后者没有该配置。基础 import/export policy 中的允许和拒绝 probe 均保留，独立 daemon 提取结果用于确认普通策略允许目标路由。

目标为 `203.0.113.0/24`。ProtocolFuzzer 从同一 `ExperimentSpec` 派生 OPEN、AS_PATH、NEXT_HOP 和 NLRI，并追加：

```text
80 09 04 c0 00 02 09
```

这是 optional、non-transitive、长度为4的合法 ORIGINATOR_ID，值为 `192.0.2.9`。原始 UPDATE 同时保留合法 ORIGIN、AS_PATH `[65010]` 和 NEXT_HOP `10.0.12.1`。

## 启动和复现

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F007-frr-path-attribute-withdraw/reproduce.sh
```

默认使用最新 master 构建根 `build/frr-master-20261128-root`。可通过 `FRR_ROOT`、`PROTO_FUZZER`、`OUT` 指定其它已核验二进制及新输出目录。

脚本自动编译配置、生成模板、运行 daemon 生效核验、启动隔离拓扑、注入合法 UPDATE，并对两组各做两次 replay。无需手工启动 BGP。

预期：

```text
withdraw exit=3 expected=3  # 配置约束被绕过
baseline exit=0 expected=0  # 同输入，未启用该处置，正常接收
verification: PASS
```

只核验冻结证据：

```bash
python3 findings/F007-frr-path-attribute-withdraw/verify_evidence.py \
  --output build/F007-frozen-verification.json
```

## 实验现象

| 项目 | 正例 | 无配置对照 |
|---|---|---|
| running-config | 目标 peer 配置属性9为 treat-as-withdraw | 无此配置 |
| wire | 合法 ORIGINATOR_ID + 必需属性 + NLRI | 相同 |
| DUT accepted RIB | 目标路由仍存在，来自 10.0.12.1，AS_PATH `[65010]` | 正常存在 |
| 下游 | 路由仍被传播 | 正常传播 |
| Oracle | PATH_ATTRIBUTE_WITHDRAW_BYPASSED | NO_VIOLATION |

`evidence/*/replay-*/seeds/P-ALLOW/` 保存原始输入/出口 pcap、策略与 before/after/cleaned 证据。独立核验器从实际 wire 和配置读回重新计算结果，不能只凭 daemon 存活或 fuzzer 返回0判定。pcap 同时记录采集中哈希和停止后的 `final_pcap_sha256`；核验使用最终哈希，防止把后续连接结束报文误当作哈希不匹配。

## 根因与边界

`source/bgp_attr.c` 的 `bgp_attr_originator_id()` 对 eBGP 先执行属性丢弃并 `BGP_ATTR_PARSE_PROCEED`，随后才可能出现 `peer->withdraw_attrs` 检查；因此该配置不会到达预期的 withdraw 处置。LOCAL_PREF 和 CLUSTER_LIST 也有类似早期返回，但它们不拆成多个漏洞计数。

配置依据是 `source/bgp_vty.c` 对命令的明确说明：含指定属性的 incoming UPDATE 应 treat-as-withdraw。普通 import policy 的允许前提来自独立提取，不由 renderer 自己重建。

本包仅验收合法 ORIGINATOR_ID、IPv4 unicast、单来源 eBGP。不声称所有属性、多路径或外部部署影响均已覆盖。
