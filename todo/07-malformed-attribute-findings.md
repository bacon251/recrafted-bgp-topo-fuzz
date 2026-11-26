# T10：BGP UPDATE 异常属性错误处理 FeatureCard 与 finding

## 唯一问题与结论

对同一拓扑和已经生效的配置，异常 Path Attribute 在解析、校验、转换及后续序列化时，是否绕过应有的错误处置？

本轮在两个协议栈验证了五个独立的历史缺陷。它们属于同一研究类别——**BGP UPDATE 异常属性错误处理**，但具有不同输入、代码路径和影响，不是同一报文换前缀得到的五个结果。

这些是**历史修复版本上的回归复现**，不是五个新 CVE 或首次披露。原始实验在本地隔离 network namespace 中进行，属于 `config-gated`，不声明 two-host `external-live` 或新的安全披露结论。

## 统一实验链

```text
ExperimentSpec / FeatureOverlay
  → daemon 配置及独立生效读回
  → 全量模板按 case 投影，OPEN/KEEPALIVE/UPDATE 身份从拓扑派生
  → ProtocolFuzzer 实际发送，pcap 逐字节核对 UPDATE 和哈希
  → 原生前缀策略、会话和 RIB 读回
  → malformed-disposition Oracle
  → 同输入的 vulnerable / fixed 对照
```

- FRR 使用已有的独立 Batfish/daemon 约束证据。`build/t10-frr-aigp-group-projection/` 保留基础 `P-ALLOW`、`P-IMPORT`、`P-EXPORT`，并把 malformed AIGP 作为同组第四探针。
- GoBGP 使用 `gobgp policy`、`gobgp policy prefix`、`gobgp global policy import/export` 的实际读回，校验 policy 定义、statement 顺序、动作、prefix-set 和方向默认动作。
- 当前 GoBGP 后端只支持每节点每方向一个 global-RIB policy。多个同方向 policy 或其他 match/action 直接拒绝生成，不悄悄丢弃。任意 per-peer policy 不在本轮覆盖范围内。
- before 等待管理 API 和空基线；after 在 ProtocolFuzzer 关闭 TCP 前采集两次相邻快照。GoBGP API 的 Established 数值为 6，空 RIB 为 `{}`，有路由的响应是前缀映射，不能混用。
- 对发送 NOTIFICATION 后关闭的会话，Adj-In 是 `NOT_APPLICABLE`，不是伪造的空表，也不是 `present=false` 的属性视图。

## 五项 finding

### T10-F001：FRR AIGP transitive flag 导致整路由撤销

- **规范与预期**：RFC 7311 §3.2 要求 malformed AIGP 按 attribute-discard 处理。AIGP 是 optional non-transitive；错误的 transitive flag 不应使其他合法 NLRI 被撤销。预期路由保留，AIGP 不进入 RIB 或下游。
- **原始行为**：FRR 10.7.1 的 `bgp_attr_malformed()` 没有 AIGP 的 proceed 分支，最终 treat-as-withdraw。pre-policy Adj-In、Loc-RIB、下游 Adj-In 都没有该路由。
- **修复对照**：回移上游 `1f731e4f993b57681f307e74d5a3aedd21bcfc8d`，只增加 `case BGP_ATTR_AIGP: return BGP_ATTR_PARSE_PROCEED`。两次同组重放均保留路由，三阶段 `aigp=None`，基础 permit/deny witness 和恢复全部完成。
- **UPDATE SHA-256**：`0ba851c493fac4fc870e9e053f2da9d69fc6a6193859a471219e6f917ab02ec1`。
- **二进制 SHA-256**：原始 `cfa58bd259fdea204be03044097390770740801540c7d12683dc1a8ec3b5ed56`；修复 `74dd719c2db1481e73792153e3b632fc58f5a8a4a3f00356775424468ecc93b3`。
- **证据**：`build/t10-frr-aigp-group-original-final/` 和 `build/t10-frr-aigp-group-fixed-final/`。原始组语义 SHA-256=`af2d06fae57d4b88c45e322541d22a69757cacb3911722cd4684f9c17a00c4b9`，修复组=`0062387d906a108816adc7819f758c12a6fe2366d9febe903a5493c525d7f89e`。
- **回退**：`bgptopofuzz/assets/frr-aigp-malformed-fix.patch` 可用 `git apply -R` 回退；已实际执行 reverse apply check。

### T10-F002：GoBGP 短 NEXT_HOP 在值校验时越界

- **预期**：非法 NEXT_HOP 长度应按 treat-as-withdraw 处理，不能使 daemon 崩溃。
- **根因**：GoBGP v4.3.0 的解码先返回长度错误，却仍保留空 `netip.Addr` 的属性对象；`ValidateAttribute()` 随后执行 `ip[0]`，在 `pkg/packet/bgp/validate.go:137` 触发 `index out of range [0] with length 0`。
- **实际输入**：ORIGIN、空 AS_PATH、两字节 NEXT_HOP；NLRI 使用拓扑的 `203.0.113.0/24`，不是照抄公开 PoC 的地址。
- **对照**：相同 UPDATE 在 v4.7.0 不再 panic，daemon 日志明确 treat-as-withdraw，global RIB 与 Adj-In 均无该路径。
- **UPDATE SHA-256**：`9fb05daeb02adf6f9330d1b538da40e9909c640bae0e8af1c624a86da9ff9406`。
- **二进制 SHA-256**：原始 `d053be30649a63bb4d3f4ec10ea48c6b2d1ecac60061b8110812a0bcd89b386b`；修复 `4837b2d00f31c7b6892efa9df2aa33096e00d75e02ff14e46197be4cea15a1ac`。
- **证据**：`build/t10-findings/gobgp-next-hop-original/`、`build/t10-findings/gobgp-next-hop-fixed/`。历史来源为 GoBGP issue 3305。

### T10-F003：GoBGP AS4_PATH 删除后的陈旧索引

- **预期**：本例 AS4_PATH flags 错误，应按 treat-as-withdraw 处理，不能因内部属性索引失效而 panic。没有把本例错误地声明为 RFC 6793 attribute-discard。
- **根因**：v4.2.0 的 `UpdatePathAttrs4ByteAs()` 先删除位于 AS_PATH 前面的 AS4_PATH，再使用旧的 AS_PATH 下标，于 `internal/pkg/table/message.go:206` 触发 `index out of range [1] with length 1`。
- **对照**：v4.7.0 修正索引，进程存活，日志为 treat-as-withdraw，RIB 为空。
- **UPDATE SHA-256**：`f75d06a3ab94e536cf0c051f660b1162e1e8a3ce442c238e5d5d2d448e1d96b5`。
- **二进制 SHA-256**：原始 `a042e7926cbcc85014d92e9ca7f674cdbbeb9f449f0b2157cf1ddef839286382`；修复 `4837b2d00f31c7b6892efa9df2aa33096e00d75e02ff14e46197be4cea15a1ac`。
- **证据**：`build/t10-findings/gobgp-as4-original/`、`build/t10-findings/gobgp-as4-fixed/`。历史来源为 GoBGP issue 3308。

### T10-F004：GoBGP 联盟 eBGP 空 AS_PATH 校验越界

- **预期**：返回 UPDATE Message Error / Malformed AS Path，即 `error=3, subcode=11`，而不是进程 panic。
- **根因**：零长度 AS_PATH 解码被接受；联盟 eBGP 校验直接读取 `p.Value[0]`，在 `pkg/packet/bgp/validate.go:162` 越界。
- **配置前提**：仅开启 confederation 不足以进入该分支。实际配置由注入 session 的 speaker AS 派生 `member-as-list`，且保留 eBGP 关系；pcap 同时确认 OPEN 身份。
- **对照**：v4.7.0 返回 `3/11`。会话随后关闭，因此 Adj-In 为 `NOT_APPLICABLE`；global RIB 为空且没有 panic。
- **UPDATE SHA-256**：`c66bc40efe8217d0394a50faba23332d0e1437309cd5eab3760b3316b9b43eae`。
- **二进制 SHA-256**：原始 `d053be30649a63bb4d3f4ec10ea48c6b2d1ecac60061b8110812a0bcd89b386b`；修复 `4837b2d00f31c7b6892efa9df2aa33096e00d75e02ff14e46197be4cea15a1ac`。
- **证据**：`build/t10-findings/gobgp-confed-original/`、`build/t10-findings/gobgp-confed-fixed/`。历史来源为 GHSA-frrj-87jh-2772。

### T10-F005：GoBGP Prefix-SID 接受后在序列化时越界

- **预期**：SRv6 SID Structure 的固定结构长度必须为 6。异常 Prefix-SID 被丢弃，普通 IPv4 unicast 路由仍可接受，不能在后续转换/传播中崩溃。
- **根因**：v4.3.0 解码接受声明 `Length=5` 的对象，但序列化按该长度分配五字节并写六个固定字段。`table.ProcessMessage()` 为接收路径计算属性哈希时即触发 `prefix_sid.go:561` 的 `index out of range [5] with length 5`，无需 BMP 或专门开启 SRv6。
- **对照**：v4.8.0 检查固定长度，日志为 attribute-discard，global RIB 和 pre-policy Adj-In 都保留该路径。
- **UPDATE SHA-256**：`769210155fb7e564d2c3cd0baa2f2592e377269d7936e6eb5b17ef0661adfc0f`。
- **二进制 SHA-256**：原始 `d053be30649a63bb4d3f4ec10ea48c6b2d1ecac60061b8110812a0bcd89b386b`；修复 `0da95ef0909246441b8ce590f1dd0861d9adfbdb4b2c375f20a890156fd08f0e`。
- **证据**：`build/t10-findings/gobgp-prefix-sid-original/`、`build/t10-findings/gobgp-prefix-sid-fixed/`。历史来源为 GHSA-r67m-v5vv-5cqh 和 RFC 9252 §3.2.1、§7。
- **合法边界对照**：仅把结构长度改为 6，v4.8.0 接受路径且保留属性，见 `build/t10-findings/gobgp-prefix-sid-valid/`。该对照排除了“RIB 永远为空”或“异常路径未到达”的解释。

## 工具修复，不计为 DUT finding

- RunPoc 不再在真正的 Sequence 前执行一次无数据 connect/close；该预连接使被动 GoBGP peer 拒绝后续会话。补丁为 `bgptopofuzz/assets/protocol-fuzzer-rootless.patch`。
- 明确区分 before 的 API ready 与 after 的 Established；RIB 必须在断连前读取，不能把 session teardown 产生的空表当成异常处置。
- GoBGP 全局唯一 statement 名由 policy ID 派生；prefix policy 在普通 eBGP 下绑定 global RIB，不使用不会生效的 per-peer 表。
- 原生 CLI 使用相对 UDS 目标和明确的工作目录，兼容 v4.2；记录全部命令、退出码、stdout/stderr 和版本哈希。
- 原始版/修复版 FRR 使用同一源码构建的关键 daemon 与匹配的 `libfrr`/`libyang`。早期混用发行包、构建路径和库的失败是实验工具问题，未当作协议结论。

## 复现

以下命令在仓库根目录运行，所有输出目录必须为空。`build/t02-base` 是基础编译结果；`PF` 是已打补丁的 ProtocolFuzzer。每个 GoBGP 二进制由对应 tag 源码和 go1.25.0 构建，CLI 与 daemon 同版本。

```bash
PF=build/protocol-fuzzer-rootless/protofuzzer

python3 -m bgptopofuzz project-malformed build/t02-base build/t04-fuzzer \
  gobgp-next-hop-length --catalog examples/malformed-cases.json \
  --output build/t10-gobgp-nexthop-projection-v4
python3 -m bgptopofuzz project-malformed build/t02-base build/t04-fuzzer \
  gobgp-as4-path-index --catalog examples/malformed-cases.json \
  --output build/t10-gobgp-as4-projection-v2
python3 -m bgptopofuzz project-malformed build/t02-base build/t04-fuzzer \
  gobgp-confed-empty-aspath --catalog examples/malformed-cases.json \
  --output build/t10-gobgp-confed-projection
python3 -m bgptopofuzz project-malformed build/t02-base build/t04-fuzzer \
  gobgp-prefix-sid-structure-length --catalog examples/malformed-cases.json \
  --output build/t10-gobgp-prefix-sid-projection-v2
```

将下表的 `PROJECTION`、`VERSION`、`OUTPUT` 代入，分别运行受影响版本和修复版本：

```bash
python3 -m bgptopofuzz run-gobgp-case build/t02-base "$PROJECTION" \
  "build/gobgp-v${VERSION}-bin" --gobgp-cli "build/gobgp-v${VERSION}-cli" \
  --protofuzzer "$PF" --output "$OUTPUT"
```

| case | PROJECTION | 原始 VERSION / OUTPUT 后缀 | 修复 VERSION / OUTPUT 后缀 |
|---|---|---|---|
| NEXT_HOP | `build/t10-gobgp-nexthop-projection-v4` | `4.3.0` / `gobgp-next-hop-original` | `4.7.0` / `gobgp-next-hop-fixed` |
| AS4_PATH | `build/t10-gobgp-as4-projection-v2` | `4.2.0` / `gobgp-as4-original` | `4.7.0` / `gobgp-as4-fixed` |
| 联盟空 AS_PATH | `build/t10-gobgp-confed-projection` | `4.3.0` / `gobgp-confed-original` | `4.7.0` / `gobgp-confed-fixed` |
| Prefix-SID | `build/t10-gobgp-prefix-sid-projection-v2` | `4.3.0` / `gobgp-prefix-sid-original` | `4.8.0` / `gobgp-prefix-sid-fixed` |

输出统一放在 `build/t10-findings/<OUTPUT>/`。每条目录含原始 pcap、fuzzer 命令、daemon 日志、配置与 policy 读回、before/after RIB 和 RunRecord。

FRR 同组四探针运行：

```bash
python3 -m bgptopofuzz project-malformed build/t07-aigp-v2 build/t07-aigp-v2-fuzzer \
  frr-aigp-flag-trans --catalog examples/malformed-cases.json \
  --output build/t10-frr-aigp-group-projection

python3 -m bgptopofuzz run-group build/t07-aigp-v2 build/t10-frr-aigp-group-projection \
  build/t09-constraints/aigp.json --frr-root "$FRR_ORIGINAL_ROOT" \
  --protofuzzer "$PF" --output build/t10-frr-aigp-group-original-final --replays 2

python3 -m bgptopofuzz run-group build/t07-aigp-v2 build/t10-frr-aigp-group-projection \
  build/t09-constraints/aigp.json --frr-root build/frr-10.7.1-aigp-fix-standard-root \
  --protofuzzer "$PF" --output build/t10-frr-aigp-group-fixed-final --replays 2
```

`FRR_ORIGINAL_ROOT` 指向未修改的 FRR 10.7.1 包。修复 root 使用 FRR 标准的 `/usr`、`/usr/lib/x86_64-linux-gnu`、`/usr/lib/frr`、`/etc`、`/var` 构建布局；`bgpd`、zebra、mgmtd、staticd、vtysh、`libfrr` 和 `libyang` 必须来自相匹配的构建，不能只替换一个 libtool 启动脚本或混用 ABI。

交叉验证及回退检查：

```bash
python3 examples/verify_malformed_evidence.py
git -C build/frr-10.7.1-aigp-fix apply --check --reverse \
  "$PWD/bgptopofuzz/assets/frr-aigp-malformed-fix.patch"
```

实际回退命令为 `git -C build/frr-10.7.1-aigp-fix apply -R "$PWD/bgptopofuzz/assets/frr-aigp-malformed-fix.patch"`；未在验证后反向修改已保存的修复源码。

## 已执行验证

- `python3 -m unittest discover -s tests -v`：216 项通过。
- FRR：两个原始全 witness 组均 `CONSTRAINT_VIOLATION`；两个修复组均 `NO_VIOLATION`，重放语义一致且恢复完成。
- GoBGP：四个原始 case 均命中独立 panic；四个修复 case 均 `NO_VIOLATION`，合法 Prefix-SID 对照也通过。
- `python3 examples/verify_malformed_evidence.py`：逐项通过，机器清单为 `build/t10-findings/verification.json`。
- `python3 -m build --outdir build/t10-dist`：sdist 和 wheel 构建成功。
- shell `bash -n`、patch reverse apply check、`git diff --check` 均通过。

## 未计入 finding 的候选与边界

- `gobgp-unknown-well-known` 没有计入数量。实际合法 framed UPDATE 在 v4.3.0 返回 `3/2`，没有 panic；公开文本中的长度描述不能直接替代实际 wire 证据。历史目录 `build/t10-gobgp-unknown-v4.3-no-preconnect/` 保留该结果。
- 本轮没有反馈引导、全属性覆盖、完整 best-path、任意 per-peer policy 或跨主机外部触发声明。
- `NO_VIOLATION` 只表示对应 case 在指定修复版本上的预期处置成立，不表示协议栈没有其他错误。
- 早期会话失败、错误配置、混用二进制/动态库、observer 时序和 JSON 解析错误全部作为工具问题保留，没有冒充协议漏洞。
