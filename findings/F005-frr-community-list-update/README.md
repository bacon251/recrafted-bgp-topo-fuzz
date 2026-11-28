# F005：FRR 普通 peer 的 set 引用 community-list 更新后仍保留旧属性

## 结论

当前 FRR HEAD 上，入方向 route-map 使用 `set comm-list replace L`，且 L 只被这个 set 动作引用。当 L 从 `65000:1` 增加到 `{65000:1,65000:2}` 后，已安装路径、Adj-Out、出口 UPDATE 和下游仍只有 `65000:1`。

这违反了当前生效策略对既有路径的转换约束。独立对照通过显式 route-map set 事件触发重评估，四个阶段均正确得到 `{65000:1,65000:2}`。两次重放均一致。

- Evidence：`runtime-confirmed`；reachability：`config-gated`。
- Security：`vulnerability-candidate`，但未证明外部安全边界或下游过滤绕过。
- 当前源码 commit：`8444060ab1c69bd9627b2a665a704c41b1e60d27`。
- 当前 bgpd：`10.9.0-dev`，SHA-256=`e69b83c991f8f9887f244e928828cb4f09c3c450c692d27fd10b3c0791f11a70`。
- 原发现版本 `9665a0db07b25dd0329bbe06483b169405cd871e` 及旧证据保留；新版证据在 `build/F005-latest-master-v2/`，双 replay 和独立核验均 PASS。
- 这是普通 peer 的更新依赖问题，与 F004 的聚合 community hash 引用计数不同。

## 拓扑和唯一实验输入

```text
T / AS65010 / 10.0.12.1/30  →  X(DUT) / AS65020 / 10.0.12.2/30
X / 10.0.23.1/30             ↔  N / AS65030 / 10.0.23.2/30
```

`topology/base.json` 和 `topology/control.json` 只相差 feature 的 `trigger_route_map`。二者都包含：

- `community_lists`：L 初始允许 `65000:1`。
- X 入方向 `replace-allow`：匹配 `203.0.113.0/24`，执行 `set comm-list replace L`。
- 没有其他 match 规则引用 L。
- 普通 `P-IMPORT`/`P-EXPORT` 反例仍保留，覆盖组内 permit/deny witness。
- `case.json` 的合法输入 community 为 `65000:99`，实际 UPDATE 由 ProtocolFuzzer 投影生成。

运行时先确认初始输出是 `65000:1`，再只向 L 添加 `65000:2`，等待超过默认 5 秒的 route-map 更新定时器，最后读取逐前缀 RIB、逐邻居 Adj-Out、下游 detail 和实际出口 pcap。

对照组额外执行 `set metric 0`，利用明确的 route-map set 事件触发重评估。MED 是该对照的显式触发动作，不是漏洞计数依据；判定只比较 community。

## 启动与复现

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F005-frr-community-list-update/reproduce.sh
```

默认输出 `build/F005-manual/`。可用 `OUT="$PWD/build/F005-my-check"` 指定新目录。

在当前 master 上复验可使用：
```bash
FRR_ROOT="$PWD/build/frr-master-20261128-root" \
SOURCE_IDENTITY="$PWD/findings/F005-frr-community-list-update/source-identity-latest-master.json" \
OUT="$PWD/build/F005-latest-check" bash findings/F005-frr-community-list-update/reproduce.sh
```

脚本从统一 ExperimentSpec 编译 FRR 配置、生成 ProtocolFuzzer 投影、执行 daemon 生效核验，再调用主包 `run-group` 两次。配置更新使用同一 VTY 连接，由主包 `vty.configure()` 保留上下文。无需手工启动 BGP，也不需要第二套 runner。

预期：

```text
positive exit=3 expected_exit=3   # CONSTRAINT_VIOLATION
control exit=0 expected_exit=0    # NO_VIOLATION
最终 verification: PASS
```

只核验已保存证据：

```bash
python3 findings/F005-frr-community-list-update/verify_evidence.py \
  --output build/F005-frozen-verification.json
```

## 预期现象

| 阶段 | 正例 | 有效对照 |
|---|---|---|
| 更新前 DUT/出口 | `65000:1` | `65000:1` |
| 实际更新后的 L | `65000:1,65000:2` | 相同 |
| DUT RIB / Adj-Out / 出口 / 下游 | 仍为 `65000:1` | 均为 `65000:1,65000:2` |
| Oracle | `STALE_POLICY_SET_REFERENCE` | `NO_VIOLATION` |

原始记录在 `evidence/positive/` 和 `evidence/control/`。每组包含两个 replay、输入/出口 pcap、真实配置、VTY 响应、逐前缀详情、稳定观测和清理结果。`verify_evidence.py` 重新解析 export pcap，并重算 Oracle，而不是只读取 verdict。

## 根因与未覆盖边界

源码快照在 `source/routemap.c` 和 `source/bgp_routemap.c`：

- `route_map_add_match()` 注册被引用对象的依赖；
- `route_map_add_set()` 没有对应的 set 引用注册；
- `route_set_community_change()` 在应用时读取当前 list；
- 因而 list 更新可能不重评估既有普通 peer 路径，而新输入/显式 route-map 事件可以使用新值。

这是源码链与实际行为的相互印证，不用静态疑点代替运行时证据。尚无修复版运行时结论；不把不同 list 类型或 add/delete/replace 变体拆成多个 finding。公开查重、外部可达性和下游安全策略影响仍需分别评估。
