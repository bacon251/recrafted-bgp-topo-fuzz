# F002：GoBGP 将 AS_SET 的内部占位 0 误用于 AS_PATH ONLY 匹配

## 结论

对于配置 `as-path-list = ["^0$"]`、默认 `reject-route` 的 import policy，合法 `AS_SET{65010}` 不应匹配 `^0$`，因此 `198.51.100.0/24` 应被拒绝。实际实验中该路径却进入 DUT global RIB，得到 `IMPORT_ROUTE_DENIED_PRESENT`。

这是独立于 F001 的**过滤/匹配缺陷**：F001 是策略动作生成保留 AS 0；本项是把 AS_SET 的内部占位 0 当成匹配输入。不要按 ONLY、ORIGIN、LEFT_MOST 拆成多个 finding。

- Evidence：`runtime-confirmed`；reachability：本地 `config-gated`，不是 external-live。
- 当前 HEAD：`d8432482aa237573e845a47bafcf13dc62249964`；bgpd SHA-256=`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。
- release v4.11.0：源码 `53ceb78fe284018ce83a92f3039198f0a86dc823`；bgpd SHA-256=`1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975`。
- 安全影响、FIB 下发和实际外部部署范围尚未评估；这里证明的是 import 约束被绕过。

## 根因与实际路径

`internal/pkg/table/path.go` 的 `GetAsSeqList()` 对非 AS_SEQUENCE 段追加 0 占位。单独的 AS_SET{65010} 因而变成内部列表 `[0]`。`internal/pkg/table/policy.go` 的 `singleAsPathMatch.Match` 在 ONLY 模式看到 `len==1 && aspath[0]==0` 就返回 true，但普通正则路径中的文本为 `{65010}`，不匹配 `^0$`。

原始 UPDATE 的 AS_PATH 值为：

```text
01 01 fd f2
```

即 AS_SET、段内一个 ASN、65010。输入没有 AS 0，不是畸形 AS 0 报文。

## 拓扑、配置与测试模板

```text
T / AS65010 / 10.0.12.1/30  →  X(DUT) / AS65020 / 10.0.12.2/30
X / 10.0.23.1/30             ↔  N / AS65030 / 10.0.23.2/30
```

输入 `P-IMPORT` 为 `198.51.100.0/24`，NEXT_HOP=`10.0.12.1`。X 的 import 顺序：

1. `allow-P-ALLOW`：精确允许 `203.0.113.0/24`；
2. `accept-zero-only`：AS_PATH 匹配 `^0$` 才允许；
3. 默认 reject。

文件：

- 厂商无关输入：`topology/experiment.json`。
- 实际 daemon 配置：`plan/configs/X-gobgp.conf`、`N-gobgp.conf`。
- 配置哈希：`plan/config-manifest.json`。
- 实际 AS_SET 模板：`templates/aspath-set.xml`；共享 resource/reference/response 也在该目录。
- case 列表：`cases.json`，含 AS_SET 正例、普通 AS_SEQUENCE 对照和允许前缀对照。
- 派生拓扑与 Fuzzer 身份：`intermediate/materialized.json`、`fuzzer-binding.json`。
- 投影及预期原始字节：`intermediate/projection-manifest.json`、`input-wire.json`。

启动仍由主框架 `run-gobgp-case` 调用 rootless namespace 脚本完成；ProtocolFuzzer 负责 OPEN、KEEPALIVE、UPDATE。本项只需 import 前后的 RIB，无需依赖下游传播或 Adj-Out。

## 一键复现

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F002-gobgp-aspath-set-only/reproduce.sh
```

默认输出 `build/F002-manual/`。如需另一目录：

```bash
OUT="$PWD/build/F002-my-check" bash findings/F002-gobgp-aspath-set-only/reproduce.sh
```

依次运行当前 HEAD 正例、release 正例、release 重复正例、普通 AS_SEQUENCE 拒绝对照、允许前缀对照。预期退出状态：

```text
head exit=3 expected_exit=3
release exit=3 expected_exit=3
release-repeat exit=3 expected_exit=3
sequence exit=0 expected_exit=0
allow exit=0 expected_exit=0
最终 verification: PASS
```

默认使用 `build/gobgp-main-bin`、`build/gobgp-v4.11.0-bin` 及各自 CLI；可用脚本顶部列出的环境变量指定二进制。不同二进制属于新的基线，不能沿用上述版本哈希。

只核验包内原始证据：

```bash
python3 findings/F002-gobgp-aspath-set-only/verify_evidence.py \
  --output build/F002-frozen-verification.json
```

## 现象与证据

| 组 | 实际 AS_PATH | 独立预期 | global RIB | 结果 |
|---|---|---|---|---|
| head | `AS_SET{65010}` | 不匹配 `^0$`，默认拒绝 | 路径存在 | CONSTRAINT_VIOLATION |
| release | 同上 | 拒绝 | 路径存在 | CONSTRAINT_VIOLATION |
| release-repeat | 同上 | 拒绝 | 路径存在 | CONSTRAINT_VIOLATION |
| sequence | `AS_SEQUENCE[65010]` | 拒绝 | 空 | NO_VIOLATION |
| allow | 普通 `[65010]`，允许前缀 | prefix 语句允许 | 路径存在 | NO_VIOLATION |

每组都保留 `run-record.json`、实际 `injection.pcap`、after RIB、fuzzer/CLI 执行日志和 runner 的 `TOPO_DOWN`。核验器会重新读取原始 pcap、解析 NLRI/属性，并检查实际 policy statement、AS-path set、路径归因和清理状态。

## 公开关系与限制

公开提交 [f22b5dd](https://github.com/osrg/gobgp/commit/f22b5dd3fc1af617a93b7440cc4a6fd7ce585fd9) 处理的是 INCLUDE 对集合成员的漏匹配；本项是 ONLY 把占位 0 误当真实 ASN。当前 HEAD 的正例仍实际复现，这是“公开修复未覆盖本行为”的直接证据，但不据此声称全球首创。

本包没有修复版运行时对照，也没有证明外部安全边界、FIB 影响或完整 AS_PATH 正则覆盖。原始记录与 Codex 审查副本一并保留，工具错误不计协议漏洞。
