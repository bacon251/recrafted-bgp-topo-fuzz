# F003（已排除）：GoBGP 结构化 AddPath 历史管理面记录

**用户已明确排除此项：本地 gRPC 管理权限不构成当前实验认可的协议 bug，不计入漏洞数量，也不是最新 master 的后续验证对象。下文仅为历史证据，不要求复现。主包中的该管理面入口已按此范围移除；旧脚本只对应当时快照。**

# 历史记录：GoBGP 结构化 AddPath 接受零 ASN 的 AS_SEQUENCE 并写入 RIB

## 结论与范围

当前 GoBGP HEAD 的 gRPC `AddPath` 接受 `AS_SEQUENCE` 中 AS 列表为空的结构化路径，并将其存入 global RIB。原生服务测试进一步证明：该路径可以序列化为 UPDATE，但该 UPDATE 随后被 GoBGP 自己的接收解析器以 `AS PATH segment has zero AS count` 拒绝。

这是 `local-control / bug-only` 的状态一致性缺陷。调用方通过本地管理 socket 主动提供该对象；本项不声称外部攻击者可利用、peer 已经收到该异常路径或远程安全影响。

- 基础源码 commit：`d8432482aa237573e845a47bafcf13dc62249964`。
- 原始 bgpd SHA-256：`30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942`。
- 修复 bgpd SHA-256：`6aa7ddc28ac63cc600e12127c7de083c9df5491a0bb8d070affe3ca585f65fc8`。
- 原始 daemon 输出 `gobgpd version 4.11.0`，但实际源码是上述 HEAD，不应只按版本字符串区分二进制。

## 与 F001/F002 的区别

- F001：路由策略主动生成保留 AS 0。
- F002：AS_PATH 快速匹配误用 AS_SET 的占位 0。
- F003：结构化管理输入的 `apiutil.UnmarshalAttribute` 只检查 ASNs 数量是否超过 255，没有拒绝空列表，随后路径进入 RIB。

公开 [PR #3675](https://github.com/osrg/gobgp/pull/3675) 修复的是 AS4_PATH 合并转换时生成空段，不是这里的结构化 AddPath 入口。其他空段类型和 AS4_PATH 变体不拆成多个 finding。

## 拓扑、输入与启动方式

复用 `topology/experiment.json` 中的三节点拓扑：

```text
T / AS65010  →  X / AS65020（DUT，管理面入口）  ↔  N / AS65030
T-X: 10.0.12.0/30；X-N: 10.0.23.0/30
```

本项测试的输入是**本地结构化 gRPC AddPath**，不是 BGP wire UPDATE：

```json
{"id":"structured-zero-as-sequence","seed":"P-ALLOW","segments":[{"type":2,"asns":[]}]}
```

`P-ALLOW` 从 `FuzzerBinding` 派生 prefix=`203.0.113.0/24`、NEXT_HOP=`10.0.12.1`。`intermediate/materialized.json` 和 `fuzzer-binding.json` 保留这份对应关系；runner 会验证 binding 的 experiment 哈希与 probe 字段，拒绝陈旧/篡改输入。

`reproduce.sh` 通过现有 `compile`、`write_plan` 和 `gobgp_netns.sh` 创建隔离 namespace 并启动 daemon，再构建 `client.go`，调用 X 的私有 Unix socket。这里不需要 BGP speaker，也不运行 ProtocolFuzzer，因为该 wire parser 本来就正确拒绝零 ASN 段；本项是统一配置/身份系统下的管理面补充实验。

实际 daemon 配置位于 `plan/configs/`，配置哈希为 `plan/config-manifest.json`。输入 case 为 `case.json`，管理客户端源码为 `client.go`，主包对应资产是 `bgptopofuzz/assets/structured_client.go`。

## 一键复现原始与修复行为

```bash
cd /home/loging/recrafted-bgp-topo-fuzz
bash findings/F003-gobgp-structured-zero-aspath/reproduce.sh
```

默认输出 `build/F003-manual/`。可指定新目录：

```bash
OUT="$PWD/build/F003-my-check" bash findings/F003-gobgp-structured-zero-aspath/reproduce.sh
```

脚本从 `client.go` 构建同一个管理客户端，分别用于原始和修复 daemon；因此不是两个不同客户端各发不同对象。默认使用：

```text
build/gobgp-main-bin
build/gobgp-api-fixed-bin
build/gobgp-main-cli
build/go-toolchain/go/bin/go
build/gobgp-main（客户端构建所需 Go module）
```

预期终端结果：

```text
original exit=3 expected_exit=3
fixed exit=0 expected_exit=0
最终 verification: PASS
```

只核验包内保存的证据：

```bash
python3 findings/F003-gobgp-structured-zero-aspath/verify_evidence.py \
  --output build/F003-frozen-verification.json
```

## 实验现象

| 观察点 | 原始 bgpd | 修复 bgpd |
|---|---|---|
| gRPC AddPath | `ACCEPTED` | `REJECTED`，明确报告空段校验错误 |
| global RIB | 含 `TYPE_AS_SEQUENCE`，没有 `numbers` | 没有零 ASN 段 |
| Oracle | `STRUCTURED_ZERO_AS_COUNT_STORED` | `NO_VIOLATION` |
| daemon | 调用后存活 | 调用后存活 |
| 拓扑清理 | `TOPO_DOWN` | `TOPO_DOWN` |

原始证据在 `evidence/original/`，修复证据在 `evidence/fixed/`。两组均包含 `run-record.json`、`api-result.json`、client 日志、实际配置、daemon 日志和 runtime 记录。核验器还检查客户端哈希、case、prefix、patch 哈希、原始/修复二进制及清理。

原生 `native/original.log` 记录了“存储→序列化→接收解析拒绝”的完整链，`native/wire.hex` 是对应 UPDATE 字节，`native/zero-aspath_test.go` 为诊断测试源码。其 AS_PATH 值为 `02 02 00 00`：AS_SEQUENCE，计数为 0。

## 修复与判定边界

`fix/apiutil-zero-segment.patch` 在结构化 AS_PATH 转换时拒绝空 `Numbers` 列表；正常的整体空 AS_PATH 列表不经过这个拒绝分支。`fix/native-command.json` 和 `fix/native.log` 保存已有的 race-enabled 原生修复测试、构建和修复运行记录。

当前主包 Oracle 要求管理调用结果可归因、RIB 结构和路径身份可读、原始/修复客户端相同且清理完整。无关 RPC 错误、错误视图、错误 binding 或不完整清理均为 INCOMPLETE。新入口的六个离线测试及真实原始/修复闭环均已执行。

本项没有 peer UPDATE 或外部触发证据，不声称覆盖 wire 传播，也不把“修复拒绝异常输入”计成第二个漏洞。
