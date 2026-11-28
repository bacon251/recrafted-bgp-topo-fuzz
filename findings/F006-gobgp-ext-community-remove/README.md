# F006：GoBGP 无关 EC REMOVE 错误删除 non-transitive Extended Community

## 结论

GoBGP 最新 master `d8432482aa237573e845a47bafcf13dc62249964` 上，import policy 只配置 `remove RT:65010:100`，合法输入却同时携带 `RT:65010:50` 和 non-transitive `SoO:65010:200`。实际 pre-policy Adj-In 保留两者，accepted global RIB 却只剩 `RT:65010:50`。

策略没有要求删除 SoO；按输入属性与已生效 REMOVE 列表计算，expected 是两个 EC，actual 缺了 `SoO`。这是 `R3:POLICY_EXTENDED_COMMUNITY_REMOVAL / ATTRIBUTE_VALUE_MISMATCH`，不是路由被误拒、进程崩溃或管理面改 RIB。

- Evidence：`runtime-confirmed`；reachability：`config-gated`。
- 影响：已配置策略的完整性受到破坏；尚未证明外部安全边界绕过。
- bgpd `4.11.0`（当前 master 构建），SHA-256=`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。
- 正例两次独立新进程 replay 均复现；无 REMOVE 的相同输入两次均保留两个 EC；仅含目标 RT 的正常删除对照通过。

## 拓扑和配置

```text
T / AS65010 / 10.0.12.1/30 → X(DUT) / AS65020 / 10.0.12.2/30
X / 10.0.23.1/30 ↔ N / AS65030 / 10.0.23.2/30
```

权威输入为 `topology/remove.json` 与 `topology/accept.json`。二者只改变 X 的 import statement 是否包含 `set.extended_community_remove.values = ["RT:65010:100"]`。观察路由为 `203.0.113.0/24`。

`cases.json` 中 `remove-unmatched-rt` 的 EC 原始值为：

```text
00 02 fd f2 00 00 00 32  # transitive RT:65010:50，非删除目标
40 03 fd f2 00 00 00 c8  # non-transitive two-octet SoO:65010:200
```

daemon 实际回读的动作为 `type=2 / REMOVE`、`communities=["rt:^65010:100$"]`。Oracle 根据这个回读和实际 wire 求值；没有使用 gRPC 创建或修改路由。GoBGP CLI 只用于读取配置、会话和 RIB。

## 启动与测试

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F006-gobgp-ext-community-remove/reproduce.sh
```

脚本使用主包 `compile → project-fuzzer → project-malformed → run-gobgp-case`，自动创建并清理 rootless namespace、启动最新 master 的 GoBGP、通过 ProtocolFuzzer 发送 OPEN/KEEPALIVE/UPDATE、读取 RIB 并独立核验。

可用 `OUT="$PWD/build/F006-my-check"` 指定新输出目录。`GOBGPD`、`GOBGP`、`PROTO_FUZZER` 可指定同版本二进制，默认使用仓库 `build/` 中当前已核验的构建。

预期输出：

```text
unmatched-01 exit=3 expected=3  # 错误删除 SoO
unmatched-02 exit=3 expected=3
baseline-01 exit=0 expected=0   # 同输入，无 REMOVE，两个 EC 都保留
baseline-02 exit=0 expected=0
matched exit=0 expected=0       # 仅含 RT:65010:100，被正常删除
verification: PASS
```

只核验冻结证据：

```bash
python3 findings/F006-gobgp-ext-community-remove/verify_evidence.py \
  --output build/F006-frozen-verification.json
```

## 观察现象

| 组 | wire / Adj-In | 策略后 global RIB | 判定 |
|---|---|---|---|
| unmatched | `RT:65010:50` + non-transitive SoO | 只剩 `RT:65010:50` | CONSTRAINT_VIOLATION |
| baseline | 同上 | 两者均存在 | NO_VIOLATION |
| matched | 仅目标 `RT:65010:100` | 无 EC | NO_VIOLATION |

每项保留原始 `injection.pcap`、实际 TOML、策略读回、会话状态、前后 RIB、清理记录和 ProtocolFuzzer 模板。`verify_evidence.py` 从 pcap 重新解码 EC，并调用同一通用 Oracle 重算，而不是只信任已保存 verdict。

## 根因与边界

`source/policy.go` 中 `RegexpRemoveExtCommunities()` 在检查 subtype 和正则表示式之前，对 non-transitive EC 直接 `continue`，未将它加入保留列表；最终 `SetExtCommunities(newComms, true)` 替换整个属性。因此任何 REMOVE 都会丢弃所有 non-transitive EC，而不仅是匹配项。

这里使用 non-transitive two-octet AS-specific、subtype 3 的 SoO 编码。RFC 4360 关于跨 AS 发送前移除 non-transitive EC 的规定不能替代本次 import 动作的精确差集约束。没有声称对任意 EC、IPv6 EC、export 或外部部署均已验证。

本地历史仅显示该函数在 `6afb03af2a59ac7123a2ab9fd0c43962c5365069` 中加入并带有此行为；公开精确符号检索见 `novelty-review.json`。这些检查不能证明全球首次发现，故分类为新的、独立的 vulnerability-candidate，而非已分配 CVE。
