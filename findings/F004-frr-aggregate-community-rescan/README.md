# F004：FRR 聚合 route-map 重扫后遗留已撤销 contributor 的 community

## 结论

在当前 FRR HEAD 上，对带 `as-set` 的聚合路由执行 route-map 重扫，再撤销唯一携带某 community 的 contributor，DUT 聚合、实际出口和下游仍保留旧 community。

这不是普通的“路由发生变化”误报：Oracle 从当前所有有效 contributor 重新求 community 并集；撤销后预期为空，实际仍为 `65000:1`。时序对照、无 route-map 对照和最小修复对照均清除该属性。

- Evidence：`runtime-confirmed`；reachability：`config-gated`；security：`vulnerability-candidate`，但不是 external-live。
- 原发现源码 commit：`9665a0db07b25dd0329bbe06483b169405cd871e`，bgpd `10.9.0-dev`。
- 最新 master `8444060ab1c69bd9627b2a665a704c41b1e60d27` 已复验；bgpd SHA-256=`e69b83c991f8f9887f244e928828cb4f09c3c450c692d27fd10b3c0791f11a70`，三组重放和独立核验在 `build/F004-latest-master/verification.json`，全部 PASS。
- 原始 bgpd SHA-256：`3cb25b328829fd3805b7bf7aed484e444e2fb288996a94b73c42ded20c81cb52`。
- 修复 bgpd SHA-256：`a6986f0316053e0cf8ad3ba39d1860340f7c199fd50a5b6c7ed82433420c7460`。
- 没有配置下游 community-filter，因此不声称已证明安全边界绕过；也不声称全球首创。

## 拓扑和配置

```text
T / AS65010 / 10.0.12.1/30  →  X(DUT) / AS65020 / 10.0.12.2/30
X / 10.0.23.1/30             ↔  N / AS65030 / 10.0.23.2/30
```

| 对象 | 前缀或属性 |
|---|---|
| contributor A | `203.0.113.0/25`，community `65000:1` |
| contributor B | `203.0.113.128/25`，无 community |
| 聚合 | `203.0.113.0/24`，`as-set`，route-map `AGG` |
| 重扫 | 将 AGG 的 MED 从 100 改为 200，触发 route-map 更新 |
| 撤销 | 只撤销 A，保留 B |

权威输入为 `topology/experiment.json`。实际 FRR 配置在 `intermediate/frr/`，配置哈希在 `intermediate/config-manifest.json`。两个输入的 ProtocolFuzzer 投影分别在 `templates-P-A/`、`templates-P-B/`；其中的 `seeds/*/wire.json` 保存解析后的预期字节。

`tools/scenario.py` 保存固定场景流程，`tools/speaker.py` 执行基于投影字节的 announce/rescan/withdraw 顺序。这是显式多阶段固定重放，不声称反馈引导 fuzzing。输入不是手写的另一套 AS/IP/prefix 真值。

## 一键复现

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F004-frr-aggregate-community-rescan/reproduce.sh
```

默认写入 `build/F004-manual/`。可用 `OUT="$PWD/build/F004-my-check"` 指定新输出目录。

脚本依次运行：

1. `rescan`：原始正例；
2. `quiesced`：先让初始 route-map 处理完成，再注入；
3. `no-map`：没有聚合 route-map；
4. `fixed`：同输入、同 MED200 重扫、撤销，使用最小修复版。

最后重新读取输入与出口 pcap，核验正例和两个对照，并检查修复记录、实际二进制身份与清理。默认 `FRR_ROOT=build/frr-current-root`，`FRR_FIXED=build/frr-aggregate-community-fix-root`。

仅核验原始三组冻结证据：

```bash
python3 findings/F004-frr-aggregate-community-rescan/tools/verify_evidence.py \
  findings/F004-frr-aggregate-community-rescan/evidence/rescan \
  findings/F004-frr-aggregate-community-rescan/evidence/quiesced \
  findings/F004-frr-aggregate-community-rescan/evidence/no-map \
  --frr-root build/frr-current-root --frr-root build/frr-current-root \
  --frr-root build/frr-current-root --output build/F004-frozen-verification.json
```

## 预期现象

| 组 | 撤销 A 后的 contributor community 并集 | DUT/下游实际 community | 结果 |
|---|---|---|---|
| rescan | 空 | 仍有 `65000:1` | CONSTRAINT_VIOLATION |
| quiesced | 空 | 空 | NO_VIOLATION |
| no-map | 空 | 空 | NO_VIOLATION |
| fixed | 空 | 空，并有修正后的出口 UPDATE | NO_VIOLATION |

`evidence/*/run-record.json` 保存完整状态、配置回读、输入 wire 与 Oracle；`initial-observation.json`、`rescan-observation.json`、`withdrawn-observation.json` 和对应稳定性历史保留原始 RIB/Adj 视图；`injection.pcap`、`export.pcap` 为原始报文。

## 根因与修复边界

`bgp_aggregate_route()` 的全量重扫重置计数器，却保留 community hash，并对现有 contributor 再次增加引用。撤销唯一携带者时只减一次，因此残留引用仍使旧 community 留在聚合中。源码中的精确引用计数是根因解释，运行时实际观测到的是残留属性。

`tools/community-rescan-fix.patch` 在全量重扫入口清空 community hash/cache。真实修复 ELF 而非 libtool wrapper 已运行同一实验；`tools/verification.json`、`tools/fix-verification.json` 是已有的机器核验结果。原始 FRR 源码没有被原地修改。

同一根因的 ordinary community、extended community、large community 或 AS_PATH 表现不得拆成多个漏洞。没有证明外部攻击面或下游过滤安全影响。有限公开精确符号检索未发现直接匹配，见 `candidate.json`，不构成完整历史证明。

## 主包 R8 复用更新（2026-11-30）

`tools/scenario.py` 的最终判定和 `tools/verify_evidence.py` 的独立复核已改为调用 `bgptopofuzz/aggregate_oracle.py` 的 `R8:DERIVED_ROUTE_CURRENT_SOURCE`。规则从当前有效 contributor 重算 community，分别记录 DUT、downstream 和 export；无 removal witness 或逐前缀 detail 缺失时为 `INCOMPLETE`。这不表示统一动态 runner 已完成。

原始 pcap、RIB、日志、RunRecord 和修复证据没有被改写。适配器使用全表发现 contributor、逐前缀 detail 读取属性，避免将 FRR 摘要缺字段当成空 community。原始三组冻结证据核验为 `build/t13-f004-frozen-verification.json`；最新 master 三组保存证据核验为 `build/t13-f004-latest-verification.json`，均 PASS。`manifest.sha256` 仅更新本次说明和判定辅助程序的哈希。
