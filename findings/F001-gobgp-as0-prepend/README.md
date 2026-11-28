# F001：GoBGP 配置 AS 0 prepend 后生成并传播含保留 AS 的路径

## 结论与边界

在记录的 GoBGP HEAD 上，合法输入 `AS_SEQUENCE [65010]` 经显式 `set-as-path-prepend as="0", repeat-n=1` 后，DUT global RIB 成为 `[0,65010]`，实际发给下游的 UPDATE 为 `[65020,0,65010]`。

RFC 7607 第 2 节要求不得 originate/propagate 含 AS 0 的 AS_PATH。此实验结果是 `CONSTRAINT_VIOLATION / RESERVED_AS_IN_AS_PATH`。这是**本地已复现的协议语义缺陷候选**，不是 panic，也不声称外部攻击者可达或已经证明全球首创。请用下述入口独立验证。

- Work status：`confirmed-behavior`；evidence：`runtime-confirmed`。
- Reachability：`config-gated`；security disposition：`unassessed`。
- 规范依据：[RFC 7607 §2](https://www.rfc-editor.org/rfc/rfc7607#section-2)。
- 源码：`build/gobgp-main`，commit `d8432482aa237573e845a47bafcf13dc62249964`。
- bgpd SHA-256：`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。
- 二进制输出 `gobgpd version 4.11.0`，但实际基线是上述 HEAD，**不是 release v4.11.0 的标签提交**。
- 相关源码为 `internal/pkg/table/policy.go` 的 `NewAsPathPrependAction`、`AsPathPrependAction.Apply`，以及 `path.go` 的 `Path.PrependAsn`。构造函数接受显式 `"0"`，Apply 将它交给 `PrependAsn`。本轮没有修改协议栈生产源码。

## 网络拓扑

```text
T: external speaker             X: DUT                    N: downstream GoBGP
AS 65010                        AS 65020                  AS 65030
Router ID 10.255.0.10           Router ID 10.255.0.20     Router ID 10.255.0.30
10.0.12.1/30  <-------------->  10.0.12.2/30
                                10.0.23.1/30  <-------->  10.0.23.2/30
```

| 项目 | 配置/观察 |
|---|---|
| 输入 session | T `10.0.12.1` → X `10.0.12.2:179`；X passive |
| 出口 session | X `10.0.23.1` ↔ N `10.0.23.2`；N 主动、X passive；connect-retry=1 秒 |
| 输入 NLRI | `203.0.113.0/24` |
| 输入属性 | ORIGIN=IGP，AS_PATH=`[65010]`，NEXT_HOP=`10.0.12.1` |
| X import | `X-import-T` 对该前缀 accept，并 prepend AS 0 一次；拒绝另一独立前缀 `198.51.100.0/24` |
| X export | `X-export-N` 对本 probe accept；默认 accept |
| 合法对照 | 仅把 prepend ASN 改为 `65020`，其余拓扑和输入不变 |

权威拓扑输入为 `topology/as0.json` 和 `topology/nonzero.json`。实际生效配置是：

- `plan/as0/configs/X-gobgp.conf`、`plan/as0/configs/N-gobgp.conf`。
- `plan/control/configs/X-gobgp.conf`、`plan/control/configs/N-gobgp.conf`。
- 拓扑文件和实际配置哈希分别在同目录 `topo.conf`、`config-manifest.json`。

每个 statement 使用独立 prefix-set，避免同名集合覆盖或把 allow 前缀误并入 deny 语句。这些是实验工具的正确性前提，不计作协议缺陷。

## 启动方式与测试模板

不需要手工配置宿主机 BGP，也不使用 sudo。`run-gobgp-case` 调用 `bgptopofuzz/assets/gobgp_netns.sh` 创建 T/X/N 三个 rootless network namespace，启动 X/N 的真实 gobgpd，并在注入前等待出口会话 Established。gRPC 通过各节点私有 Unix socket 读取实际 policy/RIB。

`reproduce.sh` 自动完成：

```text
topology JSON → compile → project-fuzzer → project valid case → run-gobgp-case
                                      ↓
                 ProtocolFuzzer OPEN/KEEPALIVE/UPDATE → pcap/RIB/log/Oracle → cleanup
```

- 实际测试模板：`templates/P-ALLOW.xml`。
- 共享 `resource.xml`、`reference.xml`、`response.xml` 位于同一目录。
- `cases.json` 选择 `P-ALLOW` 的合法基础属性，不把 AS 0 放入输入报文。
- `intermediate/*/materialized.json` 是派生拓扑，`fuzzer-binding.json` 给出 OPEN/地址/NLRI 身份，`projection-manifest.json` 和 `input-wire.json` 给出实际投影及预期字节。
- `project-malformed` 在此处只是复用现有合法 case 投影入口；`disposition=valid`、保留基础属性、没有异常字段。这不是向输入注入 AS 0。

默认使用已有二进制：

```text
build/gobgp-main-bin
build/gobgp-main-cli
build/protocol-fuzzer-rootless/protofuzzer
```

可用 `GOBGPD`、`GOBGP`、`PROTO_FUZZER` 环境变量指定同版本的其他二进制。若二进制不同，应将其视为新的实验基线，而不是沿用本包哈希。

## 一键重新生成并运行

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F001-gobgp-as0-prepend/reproduce.sh all
```

默认写入 `build/F001-manual/`。不会覆盖非空输出目录；另选新目录可这样运行：

```bash
OUT="$PWD/build/F001-my-check" bash findings/F001-gobgp-as0-prepend/reproduce.sh all
```

只跑一组：

```bash
bash findings/F001-gobgp-as0-prepend/reproduce.sh as0
bash findings/F001-gobgp-as0-prepend/reproduce.sh control
```

两组的**预期**终端输出分别为：

```text
as0 exit=3 expected_exit=3
control exit=0 expected_exit=0
```

`all` 在最后调用独立核验，只有正例确实是约束违反、对照正常、二进制哈希符合且 wire/RIB/路由清理记录都匹配时才输出 `"status": "PASS"`。退出码 3 是框架报告 violation，不是 daemon 崩溃。

## 只核验已保存的原始证据

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
python3 findings/F001-gobgp-as0-prepend/verify_evidence.py \
  --output build/F001-frozen-verification.json
```

核验器重新从 pcap 的 TCP 字节流解析出口 UPDATE，不直接相信 Oracle 的 `actual_export` 字段。它还检查输入字节、RIB、下游结果、日志、daemon 存活、路由清理、daemon PID 退出和 runner 的 `TOPO_DOWN` 记录。二进制哈希只绑定实际 ELF，不独立证明该 ELF 的构建来源。包内文件哈希见 `manifest.sha256`。

## 应观察到的实验现象

| 观察点 | AS 0 正例 | 非零合法对照 |
|---|---|---|
| 实际输入 | `[65010]`，没有 AS 0 | 相同 |
| X global RIB | `[0,65010]` | `[65020,65010]` |
| X→N 出口 UPDATE | `[65020,0,65010]` | `[65020,65020,65010]` |
| N global RIB | 没有该前缀 | 有该前缀及上述 AS_PATH |
| N daemon 日志 | `AS_PATH contains AS 0`，`treated as withdraw` | 没有该错误 |
| daemon/清理 | 进程存活，cleanup COMPLETE | 相同 |
| Oracle | `RESERVED_AS_IN_AS_PATH` | `NO_VIOLATION` |

原始证据：

- `evidence/as0/run-record.json`：policy 回读、输入 pcap 校验、before/after/cleanup 和 Oracle。
- `evidence/as0/injection.pcap`、`export.pcap`：真实输入与 X→N 出口。
- `evidence/as0/gobgpd-X.log`、`gobgpd-N.log`：DUT 和下游原始日志；`runtime-up.log`、`runtime-down.log` 保存 runner 的启动/停止结果。
- `evidence/control/`：合法对照的同类文件。
- `evidence/tests.log`：当前实现 266 项 unittest 通过；仅证明工具回归状态，不等于协议正确。

手工查看报文可使用：

```bash
tshark -r findings/F001-gobgp-as0-prepend/evidence/as0/export.pcap \
  -Y 'bgp.type == 2' -V
tshark -r findings/F001-gobgp-as0-prepend/evidence/as0/injection.pcap \
  -Y 'bgp.type == 2' -V
```

AS 0 出口 AS_PATH 的原始值为：

```text
02 03 00 00 fd fc 00 00 00 00 00 00 fd f2
```

即 AS_SEQUENCE 中依次是 `65020, 0, 65010`。实验结束后 runner 只清理自己创建的拓扑，不保留后台 daemon。

## 明确没有证明的事项

- proto3 JSON 会省略数值 0，故 AS 0 的 `as_prepend.asn` 回读标为 **unobserved**，不是用缺字段冒充精确配置证明。实际 RIB/wire 路径变化才是行为证据。
- 当前 peer 的 `adj-out` 查询返回 `not found neighbor`，所以本包不声称验证了 Adj-Out。判定使用 DUT RIB、实际出口 UPDATE 和 N 的 RIB/日志。
- 三个 namespace 都位于同一台 Linux 主机，不是 external-live、双主机远程安全验证。
- 没有观察到 panic、内存破坏或新的下游 AS 0 接收缺陷；N 对该路由执行了 treat-as-withdraw。
- `novelty-review.json` 记录了有限的公开 issue/PR 查重：没有直接匹配项，但不构成完整历史证明。本包证明的是上述固定版本的可复现行为，仍待人工复验。

## 可选的最小修复对照（不改变原始复现）

`fix/as0-prepend-validation.patch` 在 `NewAsPathPrependAction` 的数值解析后拒绝 AS 0。`last-as`、普通非零 prepend、空 AS 且 repeat=0 的分支保持不变。修复仅应用于源码副本 `build/gobgp-as0-fixed`，原始 GoBGP 生产源码及本包默认复现二进制不变。

`fix/command-record.json` 保存原始/修复命令、退出状态、修改文件和回滚方式。原始构造测试失败并输出 `[0 65010]`；修复副本的四个相关原生测试通过，见 `fix/native-test.log`。`fix/original.sha256`、`fix/modified.sha256` 和 `fix/rollback-check.log` 分别保存修改前哈希、修改后哈希及 patch 反向应用 dry-run。

修复版 daemon 也已实际验证：AS 0 配置在加载时明确返回 `failed to set policies: AS number 0 is reserved`，未进入发包；非零对照在相同修复二进制上正常完成。AS 0 的原始记录仍保留 `INCOMPLETE`，因为它是未触发的修复对照，不能记成普通通过。机器核验见 `fix/runtime-verification.json`，真实日志及记录在 `fix/runtime/`。

可复现修复对照：

```bash
GOBGPD="$PWD/build/gobgp-as0-fixed-bin" EXPECT_CONFIG_REJECT=1 \
OUT="$PWD/build/F001-fixed-check" \
  bash findings/F001-gobgp-as0-prepend/reproduce.sh all
```

这些修复对照不能替代前面的原始 wire/RIB 证据。原始复现仍使用未修复的 `build/gobgp-main-bin`。
