Reading additional input from stdin...
OpenAI Codex v0.172.0
--------
workdir: /home/loging/recrafted-bgp-topo-fuzz
model: gpt-6.1-terra
provider: openai
approval: never
sandbox: read-only
reasoning effort: low
reasoning summaries: none
session id: 01a21d1e-8af3-7910-a9a8-d653cfe06d6b
--------
user
Read-only correctness review of findings/F002-gobgp-aspath-set-only/README.md, candidate.json, reproduce.sh, verify_evidence.py and the five run-record.json files. Compare with build/gobgp-main/internal/pkg/table/path.go GetAsSeqList and policy.go singleAsPathMatch.Match. Confirm whether legal AS_SET{65010} is expected to miss ^0$ and default reject, while ONLY incorrectly accepts the zero placeholder. Check source identity, control interpretation and whether this is one behavior rather than split modes. Note the known public commit f22b5dd3fc1af617a93b7440cc4a6fd7ce585fd9 covers INCLUDE and this record concerns current-HEAD ONLY. Do not edit, run daemons, browse or hunt other candidates.
warning: `[features].multi_agent` is deprecated. It still controls the V1 fallback. `[agents].enabled = false` disables subagent tools even when the model selects a subagent version, unless `[features].multi_agent_v2` is enabled.
warning: `[features].multi_agent` is deprecated. It still controls the V1 fallback. `[agents].enabled = false` disables subagent tools even when the model selects a subagent version, unless `[features].multi_agent_v2` is enabled.
hook: SessionStart
hook: SessionStart
hook: SessionStart
hook: SessionStart
hook: SessionStart Failed
hook: SessionStart Failed
hook: SessionStart Failed
hook: SessionStart Failed
hook: UserPromptSubmit
hook: UserPromptSubmit
hook: UserPromptSubmit
hook: UserPromptSubmit Failed
hook: UserPromptSubmit Failed
hook: UserPromptSubmit Failed
codex
I’ll review the supplied evidence and the two source paths read-only, focusing on source identity, the controls, and whether the records support a single ONLY-specific behavior.
exec
/usr/bin/bash -lc 'cat findings/F002-gobgp-aspath-set-only/README.md findings/F002-gobgp-aspath-set-only/candidate.json findings/F002-gobgp-aspath-set-only/reproduce.sh findings/F002-gobgp-aspath-set-only/verify_evidence.py' in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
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
{
  "id": "F002",
  "title": "GoBGP single-ASN AS_PATH fast matching treats an AS_SET placeholder as zero",
  "work_status": "confirmed-behavior",
  "evidence_level": "runtime-confirmed",
  "impact_class": "validation-poisoning",
  "reachability_class": "config-gated",
  "security_disposition": "unassessed",
  "lifecycle": "open",
  "rule": "R1 import route-set; effective AS_PATH regex and default reject",
  "oracle_code": "IMPORT_ROUTE_DENIED_PRESENT",
  "baseline_id": "F002-GOBGP-ASPATH-ONLY",
  "root_cause": "GetAsSeqList represents non-sequence segments with zero; the ONLY fast matcher then treats the placeholder as an ASN",
  "related_public_fix": "https://github.com/osrg/gobgp/commit/f22b5dd3fc1af617a93b7440cc4a6fd7ce585fd9",
  "relation_boundary": "the public change addresses INCLUDE membership; ONLY placeholder mismatch remains reproducible on current HEAD; modes are not split into separate findings",
  "newness_claim": "current-HEAD behavior and a related but non-covering public fix are recorded; worldwide first discovery is not claimed",
  "security_scope": "local config-gated import-policy bypass; no external security or FIB impact is claimed",
  "positive_evidence": "evidence/head/run-record.json",
  "control_evidence": "evidence/sequence/run-record.json",
  "reproduction": "reproduce.sh",
  "independent_verification": "verify_evidence.py",
  "runtime_fix_verified": false
}
#!/bin/bash
set -euo pipefail
PKG=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$PKG/../.." && pwd)
GOBGPD=${GOBGPD:-"$ROOT/build/gobgp-main-bin"}
GOBGP=${GOBGP:-"$ROOT/build/gobgp-main-cli"}
GOBGPD_RELEASE=${GOBGPD_RELEASE:-"$ROOT/build/gobgp-v4.11.0-bin"}
GOBGP_RELEASE=${GOBGP_RELEASE:-"$ROOT/build/gobgp-v4.11.0-cli"}
PROTO_FUZZER=${PROTO_FUZZER:-"$ROOT/build/protocol-fuzzer-rootless/protofuzzer"}
OUT=${OUT:-"$ROOT/build/F002-manual"}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
mkdir -p "$OUT"
python3 -m bgptopofuzz compile "$PKG/topology/experiment.json" --output "$OUT/compiled"
python3 -m bgptopofuzz project-fuzzer "$OUT/compiled" --output "$OUT/base-projection"
for item in head:aspath-set-policy:current:3 release:aspath-set-policy:release:3 release-repeat:aspath-set-policy:release:3 sequence:aspath-sequence-policy:release:0 allow:aspath-prefix-allow-control:release:0; do
  IFS=: read -r label case_id version expected <<< "$item"
  python3 -m bgptopofuzz project-malformed "$OUT/compiled" "$OUT/base-projection" \
    "$case_id" --catalog "$PKG/cases.json" --output "$OUT/$label-projection"
  if [ "$version" = release ]; then binary=$GOBGPD_RELEASE; cli=$GOBGP_RELEASE; else binary=$GOBGPD; cli=$GOBGP; fi
  set +e
  python3 -m bgptopofuzz run-gobgp-case "$OUT/compiled" "$OUT/$label-projection" "$binary" \
    --gobgp-cli "$cli" --protofuzzer "$PROTO_FUZZER" --output "$OUT/evidence/$label" \
    > "$OUT/$label-cli.log" 2>&1
  rc=$?
  set -e
  cp "$OUT/evidence/$label/runtime/down.stdout.txt" "$OUT/evidence/$label/runtime-down.log"
  printf '%s exit=%d expected_exit=%d\n' "$label" "$rc" "$expected"
  [ "$rc" -eq "$expected" ] || { cat "$OUT/$label-cli.log" >&2; exit 1; }
done
python3 "$PKG/verify_evidence.py" --evidence-root "$OUT/evidence" --output "$OUT/verification.json"
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from bgptopofuzz.fuzzer import parse_ipv4_nlri, parse_malformed_update
from bgptopofuzz.gobgp_experiment import observed_as_path_text
from bgptopofuzz.runner import pcap_update_messages


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", type=Path,
                        default=Path(__file__).resolve().parent / "evidence")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    package = Path(__file__).resolve().parent
    identity = json.loads((package / "source-identity.json").read_text())
    groups = []
    for label in ("head", "release", "release-repeat", "sequence", "allow"):
        record = json.loads((args.evidence_root / label / "run-record.json").read_text())
        positive = label in ("head", "release", "release-repeat")
        verdict = "CONSTRAINT_VIOLATION" if positive else "NO_VIOLATION"
        require(record["oracle"]["verdict"] == verdict, label + ": wrong verdict")
        if positive:
            require(record["oracle"]["code"] == "IMPORT_ROUTE_DENIED_PRESENT", label + ": wrong rule")
        expected_hash = identity["head_bgpd_sha256"] if label == "head" else identity["release_bgpd_sha256"]
        require(record["stack"]["sha256"] == expected_hash, label + ": binary identity differs")
        require(record["process_alive"] is True and record["cleanup_alive"] is False,
                label + ": process lifecycle differs")
        require(record["cleanup_history"]["status"] == "COMPLETE", label + ": cleanup incomplete")
        require((args.evidence_root / label / "runtime-down.log").read_text().strip() == "TOPO_DOWN",
                label + ": topology was not stopped")
        before, after = record["before_rib"], record["after_rib"]
        require(before["status"] == "COMPLETE" and before["route_present"] is False,
                label + ": dirty baseline")
        require(after["status"] == "COMPLETE" and after["stable"] is True,
                label + ": unstable observation")
        received, accepted = after["adj_in"]["paths"], after["global_rib"]["paths"]
        require(len(received) == 1, label + ": missing unique received path")
        prefix = received[0]["nlri"]["prefix"]
        require(prefix == ("203.0.113.0/24" if label == "allow" else "198.51.100.0/24"),
                label + ": wrong prefix")
        text = observed_as_path_text(received[0])
        expected = prefix == "203.0.113.0/24" or re.fullmatch(r"^0$", text) is not None
        require(record["expected_import"] == {prefix: expected}, label + ": expected policy differs")
        require(bool(accepted) == (not expected if positive else expected),
                label + ": actual import decision differs")
        if expected:
            require(len(accepted) == 1 and accepted[0]["peer-address"] == received[0]["peer-address"],
                    label + ": accepted path attribution is ambiguous")
        definitions = record["policy_evidence"]["queries"]["definitions"]["data"]
        definition = next(item for item in definitions if item["name"] == "X-import-T")
        require([(item["name"], item["actions"]["route_action"]) for item in definition["statements"]] ==
                [("allow-P-ALLOW", 1), ("accept-zero-only", 1), ("X-import-T__default", 2)],
                label + ": effective statements differ")
        sets = record["policy_evidence"]["queries"]["as_path_sets"]["data"]
        require(any(item.get("list") == ["^0$"] for item in sets), label + ": effective regex differs")
        pcap = record["pcap"]
        require(pcap["update_confirmed"] is True, label + ": input UPDATE was not confirmed")
        require(hashlib.sha256((args.evidence_root / label / "injection.pcap").read_bytes()).hexdigest() ==
                pcap["pcap_sha256"], label + ": copied pcap differs")
        messages = pcap_update_messages(args.evidence_root / label / "injection.pcap",
                                        "10.0.12.1", "10.0.12.2")
        require(len(messages) == 1, label + ": ambiguous input UPDATE")
        decoded = parse_malformed_update(messages[0])
        require(decoded["attributes"] == pcap["update"]["attributes"], label + ": raw attributes differ")
        require(parse_ipv4_nlri(bytes.fromhex(decoded["nlri_hex"])) == [prefix],
                label + ": raw NLRI differs")
        if positive:
            require(text == "{65010}" and re.fullmatch(r"^0$", text) is None,
                    label + ": the input is not a nonmatching AS_SET")
            as_path = next(item for item in decoded["attributes"] if item["type"] == 2)
            require(as_path["value"] == "01 01 fd f2", label + ": wrong raw AS_SET")
        else:
            require(re.fullmatch(r"^0$", text) is None, label + ": control unexpectedly matches")
        groups.append({"label": label, "verdict": verdict, "as_path_text": text,
                       "expected_import": expected, "actual_import": bool(accepted),
                       "bgpd_sha256": record["stack"]["sha256"]})
    result = {"status": "PASS", "groups": groups,
              "scope": "import-policy bypass in local namespaces; no external-live or FIB claim",
              "evidence_root": str(args.evidence_root.resolve())}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()

exec
/usr/bin/bash -lc 'cat /home/loging/.agents/skills/project-development/SKILL.md; cat todo/00-development-contract.md' in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
---
name: project-development
description: Use when starting, continuing, developing, debugging, or reporting on any multi-turn software or experimental project; synchronizes the real project state, maintains a project-specific child skill, and standardizes minimal, evidence-driven interaction with the user.
---

# 项目开发管理

用于持续项目，不用于一次性闲聊。核心原则是：**用户决定方向和验收；助手对齐事实、完成小而完整的增量、保存可追溯记忆。**

<SUBAGENT-STOP>
如果只是被分派一个边界明确的只读或编码子任务，执行该子任务，不创建或更新项目管理文件。
</SUBAGENT-STOP>

## 1. 先判断交互模式

### 提问、解释、方案比较

- 先直接回答当前问题，不自动进入开发，不启动远程实验，不扩张成大型规划。
- 只读取回答问题所需的材料；已知事实不必重新向用户确认。
- 区分通用原理、本项目事实和个人建议。
- 除非与问题直接相关，不附加任务清单或替用户决定下一步。

### 开发、调试、实验

先对齐当前事实，再做最小可验证增量。用户指令已经明确时，用一两句话说明执行范围后直接开始，不反复请求确认。

只有以下信息缺失且会改变行动时才询问：

- 哪个目录、仓库或远程环境是本次修改的权威目标；
- 被测对象、版本、拓扑或实验基线存在冲突；
- 操作会停止正在运行的实验、删除证据、清理远程环境或改变共享状态；
- 需要 commit、push、发布或其他超出本地可逆修改的动作；
- 需求存在两种会导致明显不同实现的解释。

不得把已经能从代码、artifacts 或用户指定记录中查到的信息再问一遍。

### 汇报、周报、论文或阶段性总结

先读证据再写，不从聊天印象或旧规划拼进度。至少核对：

1. 项目子 skill 的当前进度；
2. 当前权威代码和必要的 git 历史；
3. 实验报告、原始 artifacts、快照、日志和验证输出；
4. 用户最近指定的新方向或纠正意见。

严格分开：实机已验证、离线/合成验证、历史结果、正在开发、仅有设计。每个实验结论尽量带协议栈、版本、源码 commit 或二进制哈希、拓扑/配置、时间和证据路径。缺哪项就明确写未知，不补猜。

## 2. 事实优先级与记忆

出现冲突时按以下顺序判断：

1. 用户最新明确指令和纠正；
2. 当前权威环境的实际代码、运行状态和原始证据；
3. 项目子 skill 的进度记录；
4. 用户指定的历史 session 和报告；
5. 旧 README、总纲、规划及助手记忆。

旧文档中的“当前状态”和“下一步”不能未经核对就当事实。历史 session 的结论也要尽量用代码或 artifacts 复核；无法实时复核时注明其时间点和来源。

不得保存密码、token、私钥或完整敏感连接命令。记录路径、版本、commit、证据和必要的无凭据复现命令即可。

## 3. 每个持续项目维护一个子 skill

项目子 skill 放在项目内的 Kimi 原生目录（不要同时在 `.agents/skills` 复制一份）：

```text
.kimi-code/skills/<project-name>-development/
├── SKILL.md
└── references/
    └── current-progress.md
```

- `SKILL.md` 保存稳定的项目目标、权威位置、阅读顺序、开发约束、实验/报告注意事项，并明确遵循 `project-development` 父 skill。
- `current-progress.md` 保存会变化的事实：权威仓库、已完成及证据、当前实验身份、未完成边界、运行状态的最后已知时间、需要避免的误判。
- 子 skill 是组织和阅读约定，不依赖工具提供继承机制；开始项目任务时必须同时遵循父、子文件。
- 一次性问答不创建文件。只有确认进入持续开发，或用户明确要求管理时，才创建子 skill。
- 开始任务先读当前进度；完成有实际状态变化的任务后更新。纯解释问题不必更新。
- 进度文件只记对后续对接有用的信息，不复制整段聊天、命令输出或冗长日志。

## 4. 开发准则：少而精，第一性原理，有序扩大

1. **先写清最小问题**：这次只改变哪个变量、要观察什么、什么证据能证明完成。
2. **复用现有闭环**：优先扩展现有脚本、配置、observer 和 artifacts，不另起平行框架。
3. **最小垂直切片**：先让一个真实用例从输入到证据完整跑通，再抽象公共接口。
4. **单变量对照**：实验保留 baseline/negative control；不能用环境变化冒充目标行为。
5. **不提前泛化**：没有第二个真实需求前，不造插件系统、通用管理器或多后端。
6. **按证据扩大**：小规模稳定、可重复、可清理后，才增加场景、节点、协议栈或并行度。
7. **保留原始事实**：规范化结果不能替代原始报文、配置、日志和快照。
8. **明确未完成**：验证失败、未运行、环境不可达和证据缺口必须直说，不能靠缩小对照来制造成功。

## 5. 开发前对接

信息明确时，只需简短说明：

```text
目标：本次唯一增量
位置：实际修改的仓库/远程目录
对象：协议栈/服务及版本（实验任务必填）
方法：复用什么、改什么、不做什么
验证：命令、对照和 artifacts
现场：实验后保持运行还是恢复；未明确则不擅自停止或清理
```

只有第 1 节列出的关键冲突才需要等待用户回答。不要把这份模板变成每次都要用户审批的长表单。

## 6. 开发与实验过程

- 多步骤任务使用简短 TODO；不设置用户未要求的“监工”“自动合并”或独立验收角色。
- 中间只汇报新事实、关键选择、失败和需要用户决策的阻塞，不逐条复述工具调用。
- 远程实验前记录目标版本和现场；使用本地时间，保留时区。
- 不执行全局 `pkill`、全量 prune 或无法区分其他任务的清理。
- 不擅自 commit、push、删除历史证据或覆盖原报告。
- 标准验证受阻时先修复标准路径；仍未验证就明确标注，不能将编译/导入成功当成端到端完成。

## 7. 完成后汇报与进度更新

汇报按实际需要包含：

- 完成了什么，修改了哪些权威位置；
- 协议栈、版本、commit/二进制哈希和拓扑/配置身份；
- 实际运行的验证及结果，而不只是建议运行的命令；
- 证据路径和当前现场状态；
- 未完成、异常、证据缺口和可能误读；
- 如有一个自然的下一步，只建议最小增量，由用户决定是否执行。

同步更新子 skill 的 `current-progress.md`。没有证据的“完成”、没有执行的“已验证”和没有用户决定的“下一阶段已确定”都不得写入。
# 开发契约

本文件是后续开发和 AI 接手的任务规范。研究方向以用户最新说明为准：检查 BGP Path Attributes 在解析、过滤、保持、转换和传播过程中，是否绕过**已经正确配置并独立确认的路由约束**。

## 1. 权威顺序

1. 用户最新的明确研究方向和纠正；
2. 当前仓库代码、实际配置、wire、daemon 输出和原始 artifacts；
3. `todo/` 中已验收的决策；
4. 项目进度记录；
5. `ref_from_stack_and_fuzzer/` 和旧仓库文档。

旧 handoff、旧 README 和历史“完成”声明都不是当前事实。旧代码只能按机制迁移，不能整目录混入后继续维护多套平行框架。

## 2. 唯一系统与唯一真值来源

- 权威仓库：本仓库根目录；其他副本不得作为并行权威实现。
- 厂商无关 `ExperimentSpec` 是实验意图的唯一来源；物化后的 `MaterializedExperiment` 是渲染器、模板投影、FuzzerBinding 和约束引用的共同输入。
- JSON、daemon 配置、Batfish、ProtocolFuzzer XML、runtime observer 不得各自维护一份 AS、地址、policy 或 prefix 真值。
- ProtocolFuzzer 和 Batfish 是固定版本的外部工具；接入代码和必要的协议目录快照纳入本仓库，不复制它们的全部源码。
- 旧 `TopoGenFuzz`、`vibe-BGPTopoFuzz`、`topo` 只作迁移来源，不再是新功能的并行权威实现。

## 3. 每个 TODO 必须写清

```text
ID / 状态 / 唯一问题
输入和最小输出
不做什么
会保留或推翻的旧机制
语义约束与可能的误判反例
实际修改位置
验收命令、正例、负例、INCOMPLETE 对照
证据路径和验证层级（离线 / 静态 / 实机）
剩余边界
```

状态只能是 `PENDING`、`IN_PROGRESS`、`BLOCKED`、`DONE`。只有实际验收证据满足完成门槛才能标 `DONE`；生成文件数量、import/compile 成功和工具返回 0 都不是端到端验收。

## 4. 实现约束

- 先用一个三节点、三种子案例打通数据语义，再增加属性和协议栈；这不是把属性 Oracle 推迟到系统之外。
- 配置变体只能增加明确声明的 feature 配置，不能隐式覆盖基础拓扑、policy、DUT 或注入 session。
- 未实现、未知字段、歧义视图和缺失证据必须 fail closed。不得把查询失败、缺 peer、断连、不支持或解析失败写成空表。
- 不预先实现全 RFC 选路器、全属性语义或通用插件平台。每增加一个字段都必须有生成器、配置、模板或 Oracle 中的实际消费者。
- renderer 和运行时 checker 不得用同一份私有解释互相证明正确。运行时 expected 来自独立配置提取结果和实际 wire route。
- 所有生成物确定性排序并带语义哈希；源 JSON 的对象键顺序和非语义数组顺序不改变哈希，policy statement 和 probe 顺序属于语义。
- 原始配置、XML、pcap、CLI/API 输出、日志和快照不可被规范化结果替代。

## 5. Oracle 纪律

- 每条规则单独记录来源、适用前提、expected、actual、证据路径和 verdict。
- verdict 使用 `SATISFIED`、`CONSTRAINT_VIOLATION`、`INCOMPLETE`、`NOT_APPLICABLE`；调度前能力缺口使用 `UNSUPPORTED`。
- 任一证据完整的规则被违反即可形成 finding，不能被其他规则的 `INCOMPLETE` 隐藏；但必须同时报告未完成覆盖。
- `NO_VIOLATION` 只用于全部必需规则完整、预期 permit/deny witness 均覆盖且没有 finding 的实验组，不能由 `NO_CHANGE` 或空表相等推出。
- 跨栈差异、RIB 变化、属性缺省、daemon 存活和抓包存在都不是独立的 bug 判据。
- 合法输入与 malformed 输入分开报告；历史复现、配置错误、observer 误报和候选协议缺陷分开统计。

详细规则见 `todo/02-oracle-contract.md`。

## 6. ProtocolFuzzer 与实验管理

- 全量 XML 是结构目录，不是可发送种子。配置标签先解析为 capability/attribute/NLRI 选择，再投影成单个 Sequence 并重算长度。
- `InitGlobals` 只承担 session 身份等真正需要跨 asset 同步的值。每个 Global 必须能追踪到 `resource → reference depend → 唯一模板字段 → resolved bytes → pcap`；未消费或误消费都阻止运行。
- OPEN、AS_PATH、NEXT_HOP、NLRI 的默认固定/可变异策略由实验声明，不能由 C++ 中写死的名字隐式决定。
- 一个 ConfigurationGroup 启动一次拓扑，组内执行多个种子；配置、stack/version、OPEN 或 observer 前提变化必须拆组。
- 每种子保存独立 attempt、before/after/cleaned、实际输入哈希和恢复状态。功能 finding 不靠重试消除，INCOMPLETE 不靠重试记通过。
- 暂不扩展反馈引导；保留 ProtocolFuzzer 发包、变异和固定重放能力，oracle 独立判断，不把 fuzzer 自己的发送日志当 wire/RIB 证据。

## 7. 权限和协作

- 可把边界清晰、非破坏性的只读分析或编码任务交给 Codex；主开发者必须复核语义、运行测试并整合，不建立第二套仓库或自动合并流程。
- 不执行全局 `pkill`、全量 prune、删除历史证据或停止无关拓扑。清理只能针对本 attempt 明确拥有的 PID/namespace/runtime。
- 本地可逆修改可直接进行。commit/push 只在用户授权的提交流程中执行；最终 push 前必须完成标准测试和真实闭环验收。
- 不把 token、私钥、凭据或完整敏感连接命令写入仓库和 artifacts。

## 8. 评审而非形式审批

不沿用“每个小步骤必须询问另一个 AI”的形式门槛。需要评审的是高风险语义：policy 方向、路径身份、属性转换依据、observer 视图、配置分组和 finding 归因。评审必须记录实际反例与采纳理由；未发生的评审不得写成已完成。代码测试、独立 Batfish 证据和真实 wire/RIB 对照是必需验证，AI 意见不能替代它们。

exec
/usr/bin/bash -lc "rg -n -A 65 -B 12 'func .*GetAsSeqList|func .*singleAsPathMatch.*Match' build/gobgp-main/internal/pkg/table/{path,policy}.go" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
build/gobgp-main/internal/pkg/table/policy.go-797-const (
build/gobgp-main/internal/pkg/table/policy.go-798-	INCLUDE singleAsPathMatchMode = iota
build/gobgp-main/internal/pkg/table/policy.go-799-	LEFT_MOST
build/gobgp-main/internal/pkg/table/policy.go-800-	ORIGIN
build/gobgp-main/internal/pkg/table/policy.go-801-	ONLY
build/gobgp-main/internal/pkg/table/policy.go-802-)
build/gobgp-main/internal/pkg/table/policy.go-803-
build/gobgp-main/internal/pkg/table/policy.go-804-type singleAsPathMatch struct {
build/gobgp-main/internal/pkg/table/policy.go-805-	asn  uint32
build/gobgp-main/internal/pkg/table/policy.go-806-	mode singleAsPathMatchMode
build/gobgp-main/internal/pkg/table/policy.go-807-}
build/gobgp-main/internal/pkg/table/policy.go-808-
build/gobgp-main/internal/pkg/table/policy.go:809:func (lhs *singleAsPathMatch) Equal(rhs *singleAsPathMatch) bool {
build/gobgp-main/internal/pkg/table/policy.go-810-	return lhs.asn == rhs.asn && lhs.mode == rhs.mode
build/gobgp-main/internal/pkg/table/policy.go-811-}
build/gobgp-main/internal/pkg/table/policy.go-812-
build/gobgp-main/internal/pkg/table/policy.go-813-func (lhs *singleAsPathMatch) String() string {
build/gobgp-main/internal/pkg/table/policy.go-814-	switch lhs.mode {
build/gobgp-main/internal/pkg/table/policy.go-815-	case INCLUDE:
build/gobgp-main/internal/pkg/table/policy.go-816-		return fmt.Sprintf("_%d_", lhs.asn)
build/gobgp-main/internal/pkg/table/policy.go-817-	case LEFT_MOST:
build/gobgp-main/internal/pkg/table/policy.go-818-		return fmt.Sprintf("^%d_", lhs.asn)
build/gobgp-main/internal/pkg/table/policy.go-819-	case ORIGIN:
build/gobgp-main/internal/pkg/table/policy.go-820-		return fmt.Sprintf("_%d$", lhs.asn)
build/gobgp-main/internal/pkg/table/policy.go-821-	case ONLY:
build/gobgp-main/internal/pkg/table/policy.go-822-		return fmt.Sprintf("^%d$", lhs.asn)
build/gobgp-main/internal/pkg/table/policy.go-823-	}
build/gobgp-main/internal/pkg/table/policy.go-824-	return ""
build/gobgp-main/internal/pkg/table/policy.go-825-}
build/gobgp-main/internal/pkg/table/policy.go-826-
build/gobgp-main/internal/pkg/table/policy.go-827-// Match reports whether the AS path matches. aspath is the list from
build/gobgp-main/internal/pkg/table/policy.go-828-// GetAsSeqList and segments are the segments of the AS_PATH attribute.
build/gobgp-main/internal/pkg/table/policy.go:829:func (m *singleAsPathMatch) Match(aspath []uint32, segments []bgp.AsPathParamInterface) bool {
build/gobgp-main/internal/pkg/table/policy.go-830-	if len(aspath) == 0 {
build/gobgp-main/internal/pkg/table/policy.go-831-		return false
build/gobgp-main/internal/pkg/table/policy.go-832-	}
build/gobgp-main/internal/pkg/table/policy.go-833-	switch m.mode {
build/gobgp-main/internal/pkg/table/policy.go-834-	case INCLUDE:
build/gobgp-main/internal/pkg/table/policy.go-835-		// The "_" of a regular expression also matches the delimiters
build/gobgp-main/internal/pkg/table/policy.go-836-		// of AS_SET and AS_CONFED_SEQUENCE, so look at the AS numbers
build/gobgp-main/internal/pkg/table/policy.go-837-		// of every segment, not only those of AS_SEQUENCE.
build/gobgp-main/internal/pkg/table/policy.go-838-		for _, s := range segments {
build/gobgp-main/internal/pkg/table/policy.go-839-			if slices.Contains(s.GetAS(), m.asn) {
build/gobgp-main/internal/pkg/table/policy.go-840-				return true
build/gobgp-main/internal/pkg/table/policy.go-841-			}
build/gobgp-main/internal/pkg/table/policy.go-842-		}
build/gobgp-main/internal/pkg/table/policy.go-843-	case LEFT_MOST:
build/gobgp-main/internal/pkg/table/policy.go-844-		if m.asn == aspath[0] {
build/gobgp-main/internal/pkg/table/policy.go-845-			return true
build/gobgp-main/internal/pkg/table/policy.go-846-		}
build/gobgp-main/internal/pkg/table/policy.go-847-	case ORIGIN:
build/gobgp-main/internal/pkg/table/policy.go-848-		if m.asn == aspath[len(aspath)-1] {
build/gobgp-main/internal/pkg/table/policy.go-849-			return true
build/gobgp-main/internal/pkg/table/policy.go-850-		}
build/gobgp-main/internal/pkg/table/policy.go-851-	case ONLY:
build/gobgp-main/internal/pkg/table/policy.go-852-		if len(aspath) == 1 && m.asn == aspath[0] {
build/gobgp-main/internal/pkg/table/policy.go-853-			return true
build/gobgp-main/internal/pkg/table/policy.go-854-		}
build/gobgp-main/internal/pkg/table/policy.go-855-	}
build/gobgp-main/internal/pkg/table/policy.go-856-	return false
build/gobgp-main/internal/pkg/table/policy.go-857-}
build/gobgp-main/internal/pkg/table/policy.go-858-
build/gobgp-main/internal/pkg/table/policy.go-859-var (
build/gobgp-main/internal/pkg/table/policy.go-860-	_regexpLeftMostRe = regexp.MustCompile(`^\^([0-9]+)_$`)
build/gobgp-main/internal/pkg/table/policy.go-861-	_regexpOriginRe   = regexp.MustCompile(`^_([0-9]+)\$$`)
build/gobgp-main/internal/pkg/table/policy.go-862-	_regexpIncludeRe  = regexp.MustCompile("^_([0-9]+)_$")
build/gobgp-main/internal/pkg/table/policy.go-863-	_regexpOnlyRe     = regexp.MustCompile(`^\^([0-9]+)\$$`)
build/gobgp-main/internal/pkg/table/policy.go-864-)
build/gobgp-main/internal/pkg/table/policy.go-865-
build/gobgp-main/internal/pkg/table/policy.go-866-func NewSingleAsPathMatch(arg string) *singleAsPathMatch {
build/gobgp-main/internal/pkg/table/policy.go-867-	switch {
build/gobgp-main/internal/pkg/table/policy.go-868-	case _regexpLeftMostRe.MatchString(arg):
build/gobgp-main/internal/pkg/table/policy.go-869-		asn, _ := strconv.ParseUint(_regexpLeftMostRe.FindStringSubmatch(arg)[1], 10, 32)
build/gobgp-main/internal/pkg/table/policy.go-870-		return &singleAsPathMatch{
build/gobgp-main/internal/pkg/table/policy.go-871-			asn:  uint32(asn),
build/gobgp-main/internal/pkg/table/policy.go-872-			mode: LEFT_MOST,
build/gobgp-main/internal/pkg/table/policy.go-873-		}
build/gobgp-main/internal/pkg/table/policy.go-874-	case _regexpOriginRe.MatchString(arg):
build/gobgp-main/internal/pkg/table/policy.go-875-		asn, _ := strconv.ParseUint(_regexpOriginRe.FindStringSubmatch(arg)[1], 10, 32)
build/gobgp-main/internal/pkg/table/policy.go-876-		return &singleAsPathMatch{
build/gobgp-main/internal/pkg/table/policy.go-877-			asn:  uint32(asn),
build/gobgp-main/internal/pkg/table/policy.go-878-			mode: ORIGIN,
build/gobgp-main/internal/pkg/table/policy.go-879-		}
build/gobgp-main/internal/pkg/table/policy.go-880-	case _regexpIncludeRe.MatchString(arg):
build/gobgp-main/internal/pkg/table/policy.go-881-		asn, _ := strconv.ParseUint(_regexpIncludeRe.FindStringSubmatch(arg)[1], 10, 32)
build/gobgp-main/internal/pkg/table/policy.go-882-		return &singleAsPathMatch{
build/gobgp-main/internal/pkg/table/policy.go-883-			asn:  uint32(asn),
build/gobgp-main/internal/pkg/table/policy.go-884-			mode: INCLUDE,
build/gobgp-main/internal/pkg/table/policy.go-885-		}
build/gobgp-main/internal/pkg/table/policy.go-886-	case _regexpOnlyRe.MatchString(arg):
build/gobgp-main/internal/pkg/table/policy.go-887-		asn, _ := strconv.ParseUint(_regexpOnlyRe.FindStringSubmatch(arg)[1], 10, 32)
build/gobgp-main/internal/pkg/table/policy.go-888-		return &singleAsPathMatch{
build/gobgp-main/internal/pkg/table/policy.go-889-			asn:  uint32(asn),
build/gobgp-main/internal/pkg/table/policy.go-890-			mode: ONLY,
build/gobgp-main/internal/pkg/table/policy.go-891-		}
build/gobgp-main/internal/pkg/table/policy.go-892-	}
build/gobgp-main/internal/pkg/table/policy.go-893-	return nil
build/gobgp-main/internal/pkg/table/policy.go-894-}
--
build/gobgp-main/internal/pkg/table/path.go-931-func (path *Path) GetAsString() string {
build/gobgp-main/internal/pkg/table/path.go-932-	s := bytes.NewBuffer(make([]byte, 0, 64))
build/gobgp-main/internal/pkg/table/path.go-933-	if aspath := path.GetAsPath(); aspath != nil {
build/gobgp-main/internal/pkg/table/path.go-934-		return bgp.AsPathString(aspath)
build/gobgp-main/internal/pkg/table/path.go-935-	}
build/gobgp-main/internal/pkg/table/path.go-936-	return s.String()
build/gobgp-main/internal/pkg/table/path.go-937-}
build/gobgp-main/internal/pkg/table/path.go-938-
build/gobgp-main/internal/pkg/table/path.go-939-func (path *Path) GetAsList() []uint32 {
build/gobgp-main/internal/pkg/table/path.go-940-	return path.getAsListOfSpecificType(true, true)
build/gobgp-main/internal/pkg/table/path.go-941-}
build/gobgp-main/internal/pkg/table/path.go-942-
build/gobgp-main/internal/pkg/table/path.go:943:func (path *Path) GetAsSeqList() []uint32 {
build/gobgp-main/internal/pkg/table/path.go-944-	return path.getAsListOfSpecificType(true, false)
build/gobgp-main/internal/pkg/table/path.go-945-}
build/gobgp-main/internal/pkg/table/path.go-946-
build/gobgp-main/internal/pkg/table/path.go-947-func (path *Path) getAsListOfSpecificType(getAsSeq, getAsSet bool) []uint32 {
build/gobgp-main/internal/pkg/table/path.go-948-	asList := []uint32{}
build/gobgp-main/internal/pkg/table/path.go-949-	if aspath := path.GetAsPath(); aspath != nil {
build/gobgp-main/internal/pkg/table/path.go-950-		for _, param := range aspath.Value {
build/gobgp-main/internal/pkg/table/path.go-951-			segType := param.GetType()
build/gobgp-main/internal/pkg/table/path.go-952-			if getAsSeq && segType == bgp.BGP_ASPATH_ATTR_TYPE_SEQ {
build/gobgp-main/internal/pkg/table/path.go-953-				asList = append(asList, param.GetAS()...)
build/gobgp-main/internal/pkg/table/path.go-954-				continue
build/gobgp-main/internal/pkg/table/path.go-955-			}
build/gobgp-main/internal/pkg/table/path.go-956-			if getAsSet && segType == bgp.BGP_ASPATH_ATTR_TYPE_SET {
build/gobgp-main/internal/pkg/table/path.go-957-				asList = append(asList, param.GetAS()...)
build/gobgp-main/internal/pkg/table/path.go-958-			} else {
build/gobgp-main/internal/pkg/table/path.go-959-				asList = append(asList, 0)
build/gobgp-main/internal/pkg/table/path.go-960-			}
build/gobgp-main/internal/pkg/table/path.go-961-		}
build/gobgp-main/internal/pkg/table/path.go-962-	}
build/gobgp-main/internal/pkg/table/path.go-963-	return asList
build/gobgp-main/internal/pkg/table/path.go-964-}
build/gobgp-main/internal/pkg/table/path.go-965-
build/gobgp-main/internal/pkg/table/path.go-966-func (path *Path) GetLabelString() string {
build/gobgp-main/internal/pkg/table/path.go-967-	return bgp.LabelString(path.GetNlri())
build/gobgp-main/internal/pkg/table/path.go-968-}
build/gobgp-main/internal/pkg/table/path.go-969-
build/gobgp-main/internal/pkg/table/path.go-970-// PrependAsn prepends AS number.
build/gobgp-main/internal/pkg/table/path.go-971-// This function updates the AS_PATH attribute as follows.
build/gobgp-main/internal/pkg/table/path.go-972-// (If the peer is in the confederation member AS,
build/gobgp-main/internal/pkg/table/path.go-973-//
build/gobgp-main/internal/pkg/table/path.go-974-//	replace AS_SEQUENCE in the following sentence with AS_CONFED_SEQUENCE.)
build/gobgp-main/internal/pkg/table/path.go-975-//	1) if the first path segment of the AS_PATH is of type
build/gobgp-main/internal/pkg/table/path.go-976-//	   AS_SEQUENCE, the local system prepends the specified AS num as
build/gobgp-main/internal/pkg/table/path.go-977-//	   the last element of the sequence (put it in the left-most
build/gobgp-main/internal/pkg/table/path.go-978-//	   position with respect to the position of  octets in the
build/gobgp-main/internal/pkg/table/path.go-979-//	   protocol message) the specified number of times.
build/gobgp-main/internal/pkg/table/path.go-980-//	   If the act of prepending will cause an overflow in the AS_PATH
build/gobgp-main/internal/pkg/table/path.go-981-//	   segment (i.e.,  more than 255 ASes),
build/gobgp-main/internal/pkg/table/path.go-982-//	   it SHOULD prepend a new segment of type AS_SEQUENCE
build/gobgp-main/internal/pkg/table/path.go-983-//	   and prepend its own AS number to this new segment.
build/gobgp-main/internal/pkg/table/path.go-984-//
build/gobgp-main/internal/pkg/table/path.go-985-//	2) if the first path segment of the AS_PATH is of other than type
build/gobgp-main/internal/pkg/table/path.go-986-//	   AS_SEQUENCE, the local system prepends a new path segment of type
build/gobgp-main/internal/pkg/table/path.go-987-//	   AS_SEQUENCE to the AS_PATH, including the specified AS number in
build/gobgp-main/internal/pkg/table/path.go-988-//	   that segment.
build/gobgp-main/internal/pkg/table/path.go-989-//
build/gobgp-main/internal/pkg/table/path.go-990-//	3) if the AS_PATH is empty, the local system creates a path
build/gobgp-main/internal/pkg/table/path.go-991-//	   segment of type AS_SEQUENCE, places the specified AS number
build/gobgp-main/internal/pkg/table/path.go-992-//	   into that segment, and places that segment into the AS_PATH.
build/gobgp-main/internal/pkg/table/path.go-993-func (path *Path) PrependAsn(asn uint32, repeat uint8, confed bool) {
build/gobgp-main/internal/pkg/table/path.go-994-	var segType uint8
build/gobgp-main/internal/pkg/table/path.go-995-	if confed {
build/gobgp-main/internal/pkg/table/path.go-996-		segType = bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ
build/gobgp-main/internal/pkg/table/path.go-997-	} else {
build/gobgp-main/internal/pkg/table/path.go-998-		segType = bgp.BGP_ASPATH_ATTR_TYPE_SEQ
build/gobgp-main/internal/pkg/table/path.go-999-	}
build/gobgp-main/internal/pkg/table/path.go-1000-
build/gobgp-main/internal/pkg/table/path.go-1001-	original := path.GetAsPath()
build/gobgp-main/internal/pkg/table/path.go-1002-
build/gobgp-main/internal/pkg/table/path.go-1003-	asns := make([]uint32, repeat)
build/gobgp-main/internal/pkg/table/path.go-1004-	for i := range asns {
build/gobgp-main/internal/pkg/table/path.go-1005-		asns[i] = asn
build/gobgp-main/internal/pkg/table/path.go-1006-	}
build/gobgp-main/internal/pkg/table/path.go-1007-
build/gobgp-main/internal/pkg/table/path.go-1008-	var asPath *bgp.PathAttributeAsPath

exec
/usr/bin/bash -lc "cat findings/F002-gobgp-aspath-set-only/source-identity.json; for f in findings/F002-gobgp-aspath-set-only/evidence/*/run-record.json; do printf '\\n%s\\n' \""'$f"; jq '"'{stack, oracle, expected_import, before_rib, after_rib, policy_evidence, pcap, process_alive, cleanup_alive, cleanup_history}' \""'$f"; done' in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
{
  "baseline_id": "F002-GOBGP-ASPATH-ONLY",
  "head_source_root": "build/gobgp-main",
  "head_commit": "d8432482aa237573e845a47bafcf13dc62249964",
  "head_bgpd_sha256": "30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942",
  "release_commit": "53ceb78fe284018ce83a92f3039198f0a86dc823",
  "release_bgpd_sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
  "protocol_fuzzer_source_commit": "9d20f6d27287277434dfc0f8314f777cfe85bb91",
  "protocol_fuzzer_sha256": "6431b709e66f1ffd7cfedd446ae41c996d75d622134a1138eec5d959de399229",
  "relevant_tracked_source_diff": false,
  "environment": "local rootless network namespaces; not external-live"
}

findings/F002-gobgp-aspath-set-only/evidence/allow/run-record.json
{
  "stack": {
    "sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
    "version": "gobgpd version 4.11.0"
  },
  "oracle": {
    "code": null,
    "evidence": [
      {
        "actual": {
          "adj_in": true,
          "global_rib": true
        },
        "expected": true,
        "prefix": "203.0.113.0/24"
      }
    ],
    "rule": "R1 import route-set",
    "verdict": "NO_VIOLATION",
    "witnesses": [
      "import.permit"
    ]
  },
  "expected_import": {
    "203.0.113.0/24": true
  },
  "before_rib": {
    "additional_rib": {},
    "adj_in": {
      "reason": "injection session is not Established",
      "status": "NOT_APPLICABLE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "203.0.113.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {},
      "paths": [],
      "peer": null,
      "prefix": "203.0.113.0/24",
      "returncode": 0,
      "route_present": false,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": false,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {},
            "sent": {}
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "session_state": 3,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {}
        },
        "transport": {
          "local_address": "0.0.0.0",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 3,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{},\"sent\":{}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":3,\"admin_state\":1,\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{}},\"transport\":{\"local_address\":\"0.0.0.0\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": null,
    "route_present": false,
    "stable": true,
    "status": "COMPLETE"
  },
  "after_rib": {
    "additional_rib": {},
    "adj_in": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1",
        "adj-in",
        "203.0.113.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "203.0.113.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747190,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 2
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "203.0.113.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747190,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 2
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": false,
          "nlri": {
            "prefix": "203.0.113.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": "10.0.12.1",
      "prefix": "203.0.113.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"203.0.113.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"203.0.113.0/24\"},\"age\":1795747190,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":2,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "confirmation": {
      "additional_rib": {},
      "adj_in": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1",
          "adj-in",
          "203.0.113.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "203.0.113.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747190,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 2
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": false,
              "nlri": {
                "prefix": "203.0.113.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747190,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 2
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "203.0.113.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": "10.0.12.1",
        "prefix": "203.0.113.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"203.0.113.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"203.0.113.0/24\"},\"age\":1795747190,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":2,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "global_rib": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "rib",
          "203.0.113.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "203.0.113.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747190,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 2
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": true,
              "nlri": {
                "prefix": "203.0.113.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747190,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 2
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "203.0.113.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": null,
        "prefix": "203.0.113.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"203.0.113.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"203.0.113.0/24\"},\"age\":1795747190,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":2,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "neighbor": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1"
        ],
        "established": true,
        "neighbor": {
          "afi_safis": [
            {
              "add_paths": {
                "config": {}
              },
              "apply_policy": {
                "export_policy": {
                  "direction": 2
                },
                "import_policy": {
                  "direction": 1
                }
              },
              "config": {
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                }
              },
              "long_lived_graceful_restart": {
                "config": {},
                "state": {}
              },
              "mp_graceful_restart": {
                "config": {},
                "state": {}
              },
              "route_selection_options": {
                "config": {}
              },
              "route_target_membership": {
                "config": {}
              },
              "state": {
                "accepted": 1,
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                },
                "received": 1
              },
              "use_multiple_paths": {
                "config": {},
                "ebgp": {
                  "config": {}
                },
                "ibgp": {
                  "config": {}
                }
              }
            }
          ],
          "apply_policy": {
            "export_policy": {
              "direction": 2
            },
            "import_policy": {
              "direction": 1
            }
          },
          "bfd": {
            "desired_minimum_tx_interval": 1000000,
            "detection_multiplier": 3,
            "port": 3784,
            "required_minimum_receive": 1000000
          },
          "conf": {
            "local_asn": 65020,
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "type": 2
          },
          "ebgp_multihop": {},
          "graceful_restart": {},
          "route_reflector": {},
          "route_server": {},
          "state": {
            "admin_state": 1,
            "bfd_state": {
              "bfd_async": {}
            },
            "local_asn": 65020,
            "local_cap": [
              {
                "Cap": {
                  "RouteRefresh": {}
                }
              },
              {
                "Cap": {
                  "Fqdn": {
                    "host_name": "iceloging"
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedMessage": {}
                }
              },
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              },
              {
                "Cap": {
                  "FourOctetAsn": {
                    "asn": 65020
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedNexthop": {
                    "tuples": [
                      {
                        "nexthop_family": {
                          "afi": 2,
                          "safi": 1
                        },
                        "nlri_family": {
                          "afi": 1,
                          "safi": 1
                        }
                      }
                    ]
                  }
                }
              }
            ],
            "messages": {
              "received": {
                "keepalive": 1,
                "open": 1,
                "total": 3,
                "update": 1
              },
              "sent": {
                "keepalive": 1,
                "open": 1,
                "total": 2
              }
            },
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "queues": {},
            "remote_cap": [
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              }
            ],
            "router_id": "10.255.0.10",
            "session_state": 6,
            "type": 2
          },
          "timers": {
            "config": {
              "connect_retry": 120,
              "hold_time": 90,
              "idle_hold_time_after_reset": 30,
              "keepalive_interval": 30
            },
            "state": {
              "keepalive_interval": 30,
              "negotiated_hold_time": 90,
              "uptime": {
                "seconds": 1795747190
              }
            }
          },
          "transport": {
            "local_address": "10.0.12.2",
            "passive_mode": true
          },
          "ttl_security": {}
        },
        "returncode": 0,
        "session_state": 6,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747190}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
      },
      "pre_policy_route_present": true,
      "route_present": true,
      "status": "COMPLETE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "203.0.113.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "203.0.113.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747190,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 2
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "203.0.113.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747190,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 2
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": true,
          "nlri": {
            "prefix": "203.0.113.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": null,
      "prefix": "203.0.113.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"203.0.113.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"203.0.113.0/24\"},\"age\":1795747190,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":2,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": true,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "accepted": 1,
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              },
              "received": 1
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {
              "keepalive": 1,
              "open": 1,
              "total": 3,
              "update": 1
            },
            "sent": {
              "keepalive": 1,
              "open": 1,
              "total": 2
            }
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "remote_cap": [
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            }
          ],
          "router_id": "10.255.0.10",
          "session_state": 6,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {
            "keepalive_interval": 30,
            "negotiated_hold_time": 90,
            "uptime": {
              "seconds": 1795747190
            }
          }
        },
        "transport": {
          "local_address": "10.0.12.2",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 6,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747190}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": true,
    "route_present": true,
    "stable": true,
    "status": "COMPLETE"
  },
  "policy_evidence": {
    "queries": {
      "as_path_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "as-path"
        ],
        "data": [
          {
            "defined_type": 4,
            "list": [
              "^0$"
            ],
            "name": "X-import-T__accept-zero-only__as_path"
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":4,\"name\":\"X-import-T__accept-zero-only__as_path\",\"list\":[\"^0$\"]}]\n"
      },
      "definitions": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy"
        ],
        "data": [
          {
            "name": "X-export-N",
            "statements": [
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-export-N",
                    "type": 1
                  }
                },
                "name": "deny-P-EXPORT"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {},
                "name": "X-export-N__default"
              }
            ]
          },
          {
            "name": "X-import-T",
            "statements": [
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-import-T",
                    "type": 1
                  }
                },
                "name": "allow-P-ALLOW"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "as_path_set": {
                    "name": "X-import-T__accept-zero-only__as_path",
                    "type": 1
                  }
                },
                "name": "accept-zero-only"
              },
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {},
                "name": "X-import-T__default"
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]},{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}]\n"
      },
      "export_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "export"
        ],
        "data": {
          "default_action": 1,
          "direction": 2,
          "name": "global",
          "policies": [
            {
              "name": "X-export-N",
              "statements": [
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-export-N",
                      "type": 1
                    }
                  },
                  "name": "deny-P-EXPORT"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {},
                  "name": "X-export-N__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":2,\"policies\":[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]}],\"default_action\":1}\n"
      },
      "import_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "import"
        ],
        "data": {
          "default_action": 1,
          "direction": 1,
          "name": "global",
          "policies": [
            {
              "name": "X-import-T",
              "statements": [
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-import-T",
                      "type": 1
                    }
                  },
                  "name": "allow-P-ALLOW"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "as_path_set": {
                      "name": "X-import-T__accept-zero-only__as_path",
                      "type": 1
                    }
                  },
                  "name": "accept-zero-only"
                },
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {},
                  "name": "X-import-T__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":1,\"policies\":[{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}],\"default_action\":1}\n"
      },
      "prefix_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "prefix"
        ],
        "data": [
          {
            "defined_type": 1,
            "name": "X-export-N",
            "prefixes": [
              {
                "ip_prefix": "192.0.2.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          },
          {
            "defined_type": 1,
            "name": "X-import-T",
            "prefixes": [
              {
                "ip_prefix": "203.0.113.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":1,\"name\":\"X-export-N\",\"prefixes\":[{\"ip_prefix\":\"192.0.2.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]},{\"defined_type\":1,\"name\":\"X-import-T\",\"prefixes\":[{\"ip_prefix\":\"203.0.113.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]}]\n"
      }
    },
    "status": "COMPLETE"
  },
  "pcap": {
    "actual_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "7c26451e3a3e1f0cde59716011149766d9e010fda3c79e3d2b6201716cf9bc46"
    ],
    "checks": {
      "dut_open_as": true,
      "dut_open_id": true,
      "speaker_malformed_attributes": true,
      "speaker_malformed_nlri": true,
      "speaker_malformed_parse_errors": true,
      "speaker_open_as": true,
      "speaker_open_id": true,
      "speaker_sequence_bytes": true
    },
    "dut_open": {
      "bgp_identifier": "10.255.0.20",
      "capabilities": [
        {
          "code": 2,
          "value": ""
        },
        {
          "code": 73,
          "value": "09 69 63 65 6c 6f 67 69 6e 67 00"
        },
        {
          "code": 6,
          "value": ""
        },
        {
          "code": 1,
          "value": "00 01 00 01"
        },
        {
          "code": 65,
          "value": "00 00 fd fc"
        },
        {
          "code": 5,
          "value": "00 01 00 01 00 02"
        }
      ],
      "frame": "4",
      "hold_time": 90,
      "my_as": 65020,
      "optional_parameter_bytes": "02 25 02 00 49 0b 09 69 63 65 6c 6f 67 69 6e 67 00 06 00 01 04 00 01 00 01 41 04 00 00 fd fc 05 06 00 01 00 01 00 02",
      "optional_parameter_length": 39,
      "version": 4
    },
    "expected_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "7c26451e3a3e1f0cde59716011149766d9e010fda3c79e3d2b6201716cf9bc46"
    ],
    "expected_sequence_sha256": "c1b73934da55461fc29bc930512f814d0be6b0f20a86e38f2ea1e9152191f381",
    "pcap_sha256": "a98f92e961118471da34ba6a0a291b0814d3257085f12809cacadb9266db7fba",
    "replay_count": 1,
    "rows": [
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "4",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff00440104fdfc005a0aff00142702250200490b096963656c6f67696e6700060001040001000141040000fdfc0506000100010002",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "6",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001d0104fdf2005a0aff000a00",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "8",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "10",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "12",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff002d0200000012400101004002040201fdf24003040a000c0118cb0071",
        "tcp.stream": "0"
      }
    ],
    "sequence_sha256": "c1b73934da55461fc29bc930512f814d0be6b0f20a86e38f2ea1e9152191f381",
    "speaker_open": {
      "bgp_identifier": "10.255.0.10",
      "capabilities": [],
      "frame": "6",
      "hold_time": 90,
      "my_as": 65010,
      "optional_parameter_bytes": "",
      "optional_parameter_length": 0,
      "version": 4
    },
    "tcp_stream": "0",
    "update": {
      "attributes": [
        {
          "flags": 64,
          "type": 1,
          "value": "00"
        },
        {
          "flags": 64,
          "type": 2,
          "value": "02 01 fd f2"
        },
        {
          "flags": 64,
          "type": 3,
          "value": "0a 00 0c 01"
        }
      ],
      "complete": true,
      "errors": [],
      "frame": "12",
      "nlri_hex": "18 cb 00 71",
      "sha256": "7c26451e3a3e1f0cde59716011149766d9e010fda3c79e3d2b6201716cf9bc46"
    },
    "update_confirmed": true
  },
  "process_alive": true,
  "cleanup_alive": false,
  "cleanup_history": {
    "expected": 1,
    "observations": [
      {
        "additional_rib": {},
        "global_rib": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "global",
            "rib",
            "203.0.113.0/24",
            "-a",
            "ipv4"
          ],
          "destinations": {},
          "paths": [],
          "peer": null,
          "prefix": "203.0.113.0/24",
          "returncode": 0,
          "route_present": false,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{}\n"
        },
        "neighbor": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "neighbor",
            "10.0.12.1"
          ],
          "established": false,
          "neighbor": {
            "afi_safis": [
              {
                "add_paths": {
                  "config": {}
                },
                "apply_policy": {
                  "export_policy": {
                    "direction": 2
                  },
                  "import_policy": {
                    "direction": 1
                  }
                },
                "config": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "long_lived_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "mp_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "route_selection_options": {
                  "config": {}
                },
                "route_target_membership": {
                  "config": {}
                },
                "state": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "use_multiple_paths": {
                  "config": {},
                  "ebgp": {
                    "config": {}
                  },
                  "ibgp": {
                    "config": {}
                  }
                }
              }
            ],
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "bfd": {
              "desired_minimum_tx_interval": 1000000,
              "detection_multiplier": 3,
              "port": 3784,
              "required_minimum_receive": 1000000
            },
            "conf": {
              "local_asn": 65020,
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "type": 2
            },
            "ebgp_multihop": {},
            "graceful_restart": {},
            "route_reflector": {},
            "route_server": {},
            "state": {
              "admin_state": 1,
              "bfd_state": {
                "bfd_async": {}
              },
              "flops": 1,
              "local_asn": 65020,
              "local_cap": [
                {
                  "Cap": {
                    "RouteRefresh": {}
                  }
                },
                {
                  "Cap": {
                    "Fqdn": {
                      "host_name": "iceloging"
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedMessage": {}
                  }
                },
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                },
                {
                  "Cap": {
                    "FourOctetAsn": {
                      "asn": 65020
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedNexthop": {
                      "tuples": [
                        {
                          "nexthop_family": {
                            "afi": 2,
                            "safi": 1
                          },
                          "nlri_family": {
                            "afi": 1,
                            "safi": 1
                          }
                        }
                      ]
                    }
                  }
                }
              ],
              "messages": {
                "received": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 3,
                  "update": 1
                },
                "sent": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 2
                }
              },
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "queues": {},
              "remote_cap": [
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                }
              ],
              "router_id": "10.255.0.10",
              "session_state": 1,
              "type": 2
            },
            "timers": {
              "config": {
                "connect_retry": 120,
                "hold_time": 90,
                "idle_hold_time_after_reset": 30,
                "keepalive_interval": 30
              },
              "state": {
                "downtime": {
                  "seconds": 1795747193
                },
                "keepalive_interval": 30,
                "negotiated_hold_time": 90,
                "uptime": {
                  "seconds": 1795747190
                }
              }
            },
            "transport": {
              "local_address": "10.0.12.2",
              "passive_mode": true
            },
            "ttl_security": {}
          },
          "returncode": 0,
          "session_state": 1,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":1,\"admin_state\":1,\"flops\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747190},\"downtime\":{\"seconds\":1795747193}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
        },
        "status": "COMPLETE"
      }
    ],
    "path": "/home/loging/recrafted-bgp-topo-fuzz/build/t11-gobgp-aspath-allow-live/cleanup-history.jsonl",
    "status": "COMPLETE"
  }
}

findings/F002-gobgp-aspath-set-only/evidence/head/run-record.json
{
  "stack": {
    "sha256": "30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942",
    "version": "gobgpd version 4.11.0"
  },
  "oracle": {
    "actual": {
      "adj_in": true,
      "global_rib": true
    },
    "code": "IMPORT_ROUTE_DENIED_PRESENT",
    "evidence": [
      {
        "actual": {
          "adj_in": true,
          "global_rib": true
        },
        "expected": false,
        "prefix": "198.51.100.0/24"
      }
    ],
    "expected": false,
    "prefix": "198.51.100.0/24",
    "rule": "R1 import route-set",
    "verdict": "CONSTRAINT_VIOLATION"
  },
  "expected_import": {
    "198.51.100.0/24": false
  },
  "before_rib": {
    "additional_rib": {},
    "adj_in": {
      "reason": "injection session is not Established",
      "status": "NOT_APPLICABLE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {},
      "paths": [],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": false,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": false,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {},
            "sent": {}
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "session_state": 3,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {}
        },
        "transport": {
          "local_address": "0.0.0.0",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 3,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{},\"sent\":{}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":3,\"admin_state\":1,\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{}},\"transport\":{\"local_address\":\"0.0.0.0\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": null,
    "route_present": false,
    "stable": true,
    "status": "COMPLETE"
  },
  "after_rib": {
    "additional_rib": {},
    "adj_in": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1",
        "adj-in",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 1,
            "RemoteID": 0,
            "age": 1795747415,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-asn": 65010,
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 1,
          "RemoteID": 0,
          "age": 1795747415,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 1
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": false,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-asn": 65010,
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": "10.0.12.1",
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747415,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-asn\":65010,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":1}]}\n"
    },
    "confirmation": {
      "additional_rib": {},
      "adj_in": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1",
          "adj-in",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 1,
              "RemoteID": 0,
              "age": 1795747415,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 1
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": false,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-asn": 65010,
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 1,
            "RemoteID": 0,
            "age": 1795747415,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-asn": 65010,
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": "10.0.12.1",
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747415,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-asn\":65010,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":1}]}\n"
      },
      "global_rib": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "rib",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 1,
              "RemoteID": 0,
              "age": 1795747415,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 1
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": true,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-asn": 65010,
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 1,
            "RemoteID": 0,
            "age": 1795747415,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-asn": 65010,
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": null,
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747415,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-asn\":65010,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":1}]}\n"
      },
      "neighbor": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1"
        ],
        "established": true,
        "neighbor": {
          "afi_safis": [
            {
              "add_paths": {
                "config": {}
              },
              "apply_policy": {
                "export_policy": {
                  "direction": 2
                },
                "import_policy": {
                  "direction": 1
                }
              },
              "config": {
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                }
              },
              "long_lived_graceful_restart": {
                "config": {},
                "state": {}
              },
              "mp_graceful_restart": {
                "config": {},
                "state": {}
              },
              "route_selection_options": {
                "config": {}
              },
              "route_target_membership": {
                "config": {}
              },
              "state": {
                "accepted": 1,
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                },
                "received": 1
              },
              "use_multiple_paths": {
                "config": {},
                "ebgp": {
                  "config": {}
                },
                "ibgp": {
                  "config": {}
                }
              }
            }
          ],
          "apply_policy": {
            "export_policy": {
              "direction": 2
            },
            "import_policy": {
              "direction": 1
            }
          },
          "bfd": {
            "desired_minimum_tx_interval": 1000000,
            "detection_multiplier": 3,
            "port": 3784,
            "required_minimum_receive": 1000000
          },
          "conf": {
            "local_asn": 65020,
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "type": 2
          },
          "ebgp_multihop": {},
          "graceful_restart": {},
          "route_reflector": {},
          "route_server": {},
          "state": {
            "admin_state": 1,
            "bfd_state": {
              "bfd_async": {}
            },
            "local_asn": 65020,
            "local_cap": [
              {
                "Cap": {
                  "RouteRefresh": {}
                }
              },
              {
                "Cap": {
                  "Fqdn": {
                    "host_name": "iceloging"
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedMessage": {}
                }
              },
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              },
              {
                "Cap": {
                  "FourOctetAsn": {
                    "asn": 65020
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedNexthop": {
                    "tuples": [
                      {
                        "nexthop_family": {
                          "afi": 2,
                          "safi": 1
                        },
                        "nlri_family": {
                          "afi": 1,
                          "safi": 1
                        }
                      }
                    ]
                  }
                }
              }
            ],
            "messages": {
              "received": {
                "keepalive": 1,
                "open": 1,
                "total": 3,
                "update": 1
              },
              "sent": {
                "keepalive": 1,
                "open": 1,
                "total": 2
              }
            },
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "queues": {},
            "remote_cap": [
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              }
            ],
            "router_id": "10.255.0.10",
            "session_state": 6,
            "type": 2
          },
          "timers": {
            "config": {
              "connect_retry": 120,
              "hold_time": 90,
              "idle_hold_time_after_reset": 30,
              "keepalive_interval": 30
            },
            "state": {
              "keepalive_interval": 30,
              "negotiated_hold_time": 90,
              "uptime": {
                "seconds": 1795747415
              }
            }
          },
          "transport": {
            "local_address": "10.0.12.2",
            "passive_mode": true
          },
          "ttl_security": {}
        },
        "returncode": 0,
        "session_state": 6,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747415}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
      },
      "pre_policy_route_present": true,
      "route_present": true,
      "status": "COMPLETE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 1,
            "RemoteID": 0,
            "age": 1795747415,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-asn": 65010,
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 1,
          "RemoteID": 0,
          "age": 1795747415,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 1
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": true,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-asn": 65010,
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747415,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-asn\":65010,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":1}]}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": true,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "accepted": 1,
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              },
              "received": 1
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {
              "keepalive": 1,
              "open": 1,
              "total": 3,
              "update": 1
            },
            "sent": {
              "keepalive": 1,
              "open": 1,
              "total": 2
            }
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "remote_cap": [
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            }
          ],
          "router_id": "10.255.0.10",
          "session_state": 6,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {
            "keepalive_interval": 30,
            "negotiated_hold_time": 90,
            "uptime": {
              "seconds": 1795747415
            }
          }
        },
        "transport": {
          "local_address": "10.0.12.2",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 6,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747415}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": true,
    "route_present": true,
    "stable": true,
    "status": "COMPLETE"
  },
  "policy_evidence": {
    "queries": {
      "as_path_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "as-path"
        ],
        "data": [
          {
            "defined_type": 4,
            "list": [
              "^0$"
            ],
            "name": "X-import-T__accept-zero-only__as_path"
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":4,\"name\":\"X-import-T__accept-zero-only__as_path\",\"list\":[\"^0$\"]}]\n"
      },
      "definitions": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy"
        ],
        "data": [
          {
            "name": "X-export-N",
            "statements": [
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-export-N",
                    "type": 1
                  }
                },
                "name": "deny-P-EXPORT"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {},
                "name": "X-export-N__default"
              }
            ]
          },
          {
            "name": "X-import-T",
            "statements": [
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-import-T",
                    "type": 1
                  }
                },
                "name": "allow-P-ALLOW"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "as_path_set": {
                    "name": "X-import-T__accept-zero-only__as_path",
                    "type": 1
                  }
                },
                "name": "accept-zero-only"
              },
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {},
                "name": "X-import-T__default"
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]},{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}]\n"
      },
      "export_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "export"
        ],
        "data": {
          "default_action": 1,
          "direction": 2,
          "name": "global",
          "policies": [
            {
              "name": "X-export-N",
              "statements": [
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-export-N",
                      "type": 1
                    }
                  },
                  "name": "deny-P-EXPORT"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {},
                  "name": "X-export-N__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":2,\"policies\":[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]}],\"default_action\":1}\n"
      },
      "import_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "import"
        ],
        "data": {
          "default_action": 1,
          "direction": 1,
          "name": "global",
          "policies": [
            {
              "name": "X-import-T",
              "statements": [
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-import-T",
                      "type": 1
                    }
                  },
                  "name": "allow-P-ALLOW"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "as_path_set": {
                      "name": "X-import-T__accept-zero-only__as_path",
                      "type": 1
                    }
                  },
                  "name": "accept-zero-only"
                },
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {},
                  "name": "X-import-T__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":1,\"policies\":[{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}],\"default_action\":1}\n"
      },
      "prefix_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "prefix"
        ],
        "data": [
          {
            "defined_type": 1,
            "name": "X-export-N",
            "prefixes": [
              {
                "ip_prefix": "192.0.2.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          },
          {
            "defined_type": 1,
            "name": "X-import-T",
            "prefixes": [
              {
                "ip_prefix": "203.0.113.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":1,\"name\":\"X-export-N\",\"prefixes\":[{\"ip_prefix\":\"192.0.2.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]},{\"defined_type\":1,\"name\":\"X-import-T\",\"prefixes\":[{\"ip_prefix\":\"203.0.113.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]}]\n"
      }
    },
    "status": "COMPLETE"
  },
  "pcap": {
    "actual_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    ],
    "checks": {
      "dut_open_as": true,
      "dut_open_id": true,
      "speaker_malformed_attributes": true,
      "speaker_malformed_nlri": true,
      "speaker_malformed_parse_errors": true,
      "speaker_open_as": true,
      "speaker_open_id": true,
      "speaker_sequence_bytes": true
    },
    "dut_open": {
      "bgp_identifier": "10.255.0.20",
      "capabilities": [
        {
          "code": 2,
          "value": ""
        },
        {
          "code": 73,
          "value": "09 69 63 65 6c 6f 67 69 6e 67 00"
        },
        {
          "code": 6,
          "value": ""
        },
        {
          "code": 1,
          "value": "00 01 00 01"
        },
        {
          "code": 65,
          "value": "00 00 fd fc"
        },
        {
          "code": 5,
          "value": "00 01 00 01 00 02"
        }
      ],
      "frame": "4",
      "hold_time": 90,
      "my_as": 65020,
      "optional_parameter_bytes": "02 25 02 00 49 0b 09 69 63 65 6c 6f 67 69 6e 67 00 06 00 01 04 00 01 00 01 41 04 00 00 fd fc 05 06 00 01 00 01 00 02",
      "optional_parameter_length": 39,
      "version": 4
    },
    "expected_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    ],
    "expected_sequence_sha256": "618ea295dcffeeb52568d21cefe87059421733f293a01c6e56b6eabff8ca96fa",
    "pcap_sha256": "1b3eb3337ab48607ed016ca49f9f479c36a561c69d221823fc303e2a5c2abf45",
    "replay_count": 1,
    "rows": [
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "4",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff00440104fdfc005a0aff00142702250200490b096963656c6f67696e6700060001040001000141040000fdfc0506000100010002",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "6",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001d0104fdf2005a0aff000a00",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "8",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "10",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "12",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff002d0200000012400101004003040a000c014002040101fdf218c63364",
        "tcp.stream": "0"
      }
    ],
    "sequence_sha256": "618ea295dcffeeb52568d21cefe87059421733f293a01c6e56b6eabff8ca96fa",
    "speaker_open": {
      "bgp_identifier": "10.255.0.10",
      "capabilities": [],
      "frame": "6",
      "hold_time": 90,
      "my_as": 65010,
      "optional_parameter_bytes": "",
      "optional_parameter_length": 0,
      "version": 4
    },
    "tcp_stream": "0",
    "update": {
      "attributes": [
        {
          "flags": 64,
          "type": 1,
          "value": "00"
        },
        {
          "flags": 64,
          "type": 3,
          "value": "0a 00 0c 01"
        },
        {
          "flags": 64,
          "type": 2,
          "value": "01 01 fd f2"
        }
      ],
      "complete": true,
      "errors": [],
      "frame": "12",
      "nlri_hex": "18 c6 33 64",
      "sha256": "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    },
    "update_confirmed": true
  },
  "process_alive": true,
  "cleanup_alive": false,
  "cleanup_history": {
    "expected": 1,
    "observations": [
      {
        "additional_rib": {},
        "global_rib": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "global",
            "rib",
            "198.51.100.0/24",
            "-a",
            "ipv4"
          ],
          "destinations": {},
          "paths": [],
          "peer": null,
          "prefix": "198.51.100.0/24",
          "returncode": 0,
          "route_present": false,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{}\n"
        },
        "neighbor": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "neighbor",
            "10.0.12.1"
          ],
          "established": false,
          "neighbor": {
            "afi_safis": [
              {
                "add_paths": {
                  "config": {}
                },
                "apply_policy": {
                  "export_policy": {
                    "direction": 2
                  },
                  "import_policy": {
                    "direction": 1
                  }
                },
                "config": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "long_lived_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "mp_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "route_selection_options": {
                  "config": {}
                },
                "route_target_membership": {
                  "config": {}
                },
                "state": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "use_multiple_paths": {
                  "config": {},
                  "ebgp": {
                    "config": {}
                  },
                  "ibgp": {
                    "config": {}
                  }
                }
              }
            ],
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "bfd": {
              "desired_minimum_tx_interval": 1000000,
              "detection_multiplier": 3,
              "port": 3784,
              "required_minimum_receive": 1000000
            },
            "conf": {
              "local_asn": 65020,
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "type": 2
            },
            "ebgp_multihop": {},
            "graceful_restart": {},
            "route_reflector": {},
            "route_server": {},
            "state": {
              "admin_state": 1,
              "bfd_state": {
                "bfd_async": {}
              },
              "flops": 1,
              "local_asn": 65020,
              "local_cap": [
                {
                  "Cap": {
                    "RouteRefresh": {}
                  }
                },
                {
                  "Cap": {
                    "Fqdn": {
                      "host_name": "iceloging"
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedMessage": {}
                  }
                },
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                },
                {
                  "Cap": {
                    "FourOctetAsn": {
                      "asn": 65020
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedNexthop": {
                      "tuples": [
                        {
                          "nexthop_family": {
                            "afi": 2,
                            "safi": 1
                          },
                          "nlri_family": {
                            "afi": 1,
                            "safi": 1
                          }
                        }
                      ]
                    }
                  }
                }
              ],
              "messages": {
                "received": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 3,
                  "update": 1
                },
                "sent": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 2
                }
              },
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "queues": {},
              "remote_cap": [
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                }
              ],
              "router_id": "10.255.0.10",
              "session_state": 1,
              "type": 2
            },
            "timers": {
              "config": {
                "connect_retry": 120,
                "hold_time": 90,
                "idle_hold_time_after_reset": 30,
                "keepalive_interval": 30
              },
              "state": {
                "downtime": {
                  "seconds": 1795747418
                },
                "keepalive_interval": 30,
                "negotiated_hold_time": 90,
                "uptime": {
                  "seconds": 1795747415
                }
              }
            },
            "transport": {
              "local_address": "10.0.12.2",
              "passive_mode": true
            },
            "ttl_security": {}
          },
          "returncode": 0,
          "session_state": 1,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":1,\"admin_state\":1,\"flops\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747415},\"downtime\":{\"seconds\":1795747418}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
        },
        "status": "COMPLETE"
      }
    ],
    "path": "/home/loging/recrafted-bgp-topo-fuzz/build/t11-gobgp-main-aspath-set/cleanup-history.jsonl",
    "status": "COMPLETE"
  }
}

findings/F002-gobgp-aspath-set-only/evidence/release-repeat/run-record.json
{
  "stack": {
    "sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
    "version": "gobgpd version 4.11.0"
  },
  "oracle": {
    "actual": {
      "adj_in": true,
      "global_rib": true
    },
    "code": "IMPORT_ROUTE_DENIED_PRESENT",
    "evidence": [
      {
        "actual": {
          "adj_in": true,
          "global_rib": true
        },
        "expected": false,
        "prefix": "198.51.100.0/24"
      }
    ],
    "expected": false,
    "prefix": "198.51.100.0/24",
    "rule": "R1 import route-set",
    "verdict": "CONSTRAINT_VIOLATION"
  },
  "expected_import": {
    "198.51.100.0/24": false
  },
  "before_rib": {
    "additional_rib": {},
    "adj_in": {
      "reason": "injection session is not Established",
      "status": "NOT_APPLICABLE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {},
      "paths": [],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": false,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": false,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {},
            "sent": {}
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "session_state": 3,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {}
        },
        "transport": {
          "local_address": "0.0.0.0",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 3,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{},\"sent\":{}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":3,\"admin_state\":1,\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{}},\"transport\":{\"local_address\":\"0.0.0.0\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": null,
    "route_present": false,
    "stable": true,
    "status": "COMPLETE"
  },
  "after_rib": {
    "additional_rib": {},
    "adj_in": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1",
        "adj-in",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747509,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747509,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 1
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": false,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": "10.0.12.1",
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747509,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "confirmation": {
      "additional_rib": {},
      "adj_in": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1",
          "adj-in",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747509,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 1
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": false,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747509,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": "10.0.12.1",
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747509,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "global_rib": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "rib",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747509,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 1
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": true,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747509,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": null,
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747509,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "neighbor": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1"
        ],
        "established": true,
        "neighbor": {
          "afi_safis": [
            {
              "add_paths": {
                "config": {}
              },
              "apply_policy": {
                "export_policy": {
                  "direction": 2
                },
                "import_policy": {
                  "direction": 1
                }
              },
              "config": {
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                }
              },
              "long_lived_graceful_restart": {
                "config": {},
                "state": {}
              },
              "mp_graceful_restart": {
                "config": {},
                "state": {}
              },
              "route_selection_options": {
                "config": {}
              },
              "route_target_membership": {
                "config": {}
              },
              "state": {
                "accepted": 1,
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                },
                "received": 1
              },
              "use_multiple_paths": {
                "config": {},
                "ebgp": {
                  "config": {}
                },
                "ibgp": {
                  "config": {}
                }
              }
            }
          ],
          "apply_policy": {
            "export_policy": {
              "direction": 2
            },
            "import_policy": {
              "direction": 1
            }
          },
          "bfd": {
            "desired_minimum_tx_interval": 1000000,
            "detection_multiplier": 3,
            "port": 3784,
            "required_minimum_receive": 1000000
          },
          "conf": {
            "local_asn": 65020,
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "type": 2
          },
          "ebgp_multihop": {},
          "graceful_restart": {},
          "route_reflector": {},
          "route_server": {},
          "state": {
            "admin_state": 1,
            "bfd_state": {
              "bfd_async": {}
            },
            "local_asn": 65020,
            "local_cap": [
              {
                "Cap": {
                  "RouteRefresh": {}
                }
              },
              {
                "Cap": {
                  "Fqdn": {
                    "host_name": "iceloging"
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedMessage": {}
                }
              },
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              },
              {
                "Cap": {
                  "FourOctetAsn": {
                    "asn": 65020
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedNexthop": {
                    "tuples": [
                      {
                        "nexthop_family": {
                          "afi": 2,
                          "safi": 1
                        },
                        "nlri_family": {
                          "afi": 1,
                          "safi": 1
                        }
                      }
                    ]
                  }
                }
              }
            ],
            "messages": {
              "received": {
                "keepalive": 1,
                "open": 1,
                "total": 3,
                "update": 1
              },
              "sent": {
                "keepalive": 1,
                "open": 1,
                "total": 2
              }
            },
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "queues": {},
            "remote_cap": [
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              }
            ],
            "router_id": "10.255.0.10",
            "session_state": 6,
            "type": 2
          },
          "timers": {
            "config": {
              "connect_retry": 120,
              "hold_time": 90,
              "idle_hold_time_after_reset": 30,
              "keepalive_interval": 30
            },
            "state": {
              "keepalive_interval": 30,
              "negotiated_hold_time": 90,
              "uptime": {
                "seconds": 1795747509
              }
            }
          },
          "transport": {
            "local_address": "10.0.12.2",
            "passive_mode": true
          },
          "ttl_security": {}
        },
        "returncode": 0,
        "session_state": 6,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747509}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
      },
      "pre_policy_route_present": true,
      "route_present": true,
      "status": "COMPLETE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747509,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747509,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 1
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": true,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747509,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": true,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "accepted": 1,
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              },
              "received": 1
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {
              "keepalive": 1,
              "open": 1,
              "total": 3,
              "update": 1
            },
            "sent": {
              "keepalive": 1,
              "open": 1,
              "total": 2
            }
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "remote_cap": [
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            }
          ],
          "router_id": "10.255.0.10",
          "session_state": 6,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {
            "keepalive_interval": 30,
            "negotiated_hold_time": 90,
            "uptime": {
              "seconds": 1795747509
            }
          }
        },
        "transport": {
          "local_address": "10.0.12.2",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 6,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747509}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": true,
    "route_present": true,
    "stable": true,
    "status": "COMPLETE"
  },
  "policy_evidence": {
    "queries": {
      "as_path_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "as-path"
        ],
        "data": [
          {
            "defined_type": 4,
            "list": [
              "^0$"
            ],
            "name": "X-import-T__accept-zero-only__as_path"
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":4,\"name\":\"X-import-T__accept-zero-only__as_path\",\"list\":[\"^0$\"]}]\n"
      },
      "definitions": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy"
        ],
        "data": [
          {
            "name": "X-export-N",
            "statements": [
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-export-N",
                    "type": 1
                  }
                },
                "name": "deny-P-EXPORT"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {},
                "name": "X-export-N__default"
              }
            ]
          },
          {
            "name": "X-import-T",
            "statements": [
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-import-T",
                    "type": 1
                  }
                },
                "name": "allow-P-ALLOW"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "as_path_set": {
                    "name": "X-import-T__accept-zero-only__as_path",
                    "type": 1
                  }
                },
                "name": "accept-zero-only"
              },
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {},
                "name": "X-import-T__default"
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]},{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}]\n"
      },
      "export_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "export"
        ],
        "data": {
          "default_action": 1,
          "direction": 2,
          "name": "global",
          "policies": [
            {
              "name": "X-export-N",
              "statements": [
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-export-N",
                      "type": 1
                    }
                  },
                  "name": "deny-P-EXPORT"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {},
                  "name": "X-export-N__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":2,\"policies\":[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]}],\"default_action\":1}\n"
      },
      "import_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "import"
        ],
        "data": {
          "default_action": 1,
          "direction": 1,
          "name": "global",
          "policies": [
            {
              "name": "X-import-T",
              "statements": [
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-import-T",
                      "type": 1
                    }
                  },
                  "name": "allow-P-ALLOW"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "as_path_set": {
                      "name": "X-import-T__accept-zero-only__as_path",
                      "type": 1
                    }
                  },
                  "name": "accept-zero-only"
                },
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {},
                  "name": "X-import-T__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":1,\"policies\":[{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}],\"default_action\":1}\n"
      },
      "prefix_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "prefix"
        ],
        "data": [
          {
            "defined_type": 1,
            "name": "X-export-N",
            "prefixes": [
              {
                "ip_prefix": "192.0.2.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          },
          {
            "defined_type": 1,
            "name": "X-import-T",
            "prefixes": [
              {
                "ip_prefix": "203.0.113.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":1,\"name\":\"X-export-N\",\"prefixes\":[{\"ip_prefix\":\"192.0.2.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]},{\"defined_type\":1,\"name\":\"X-import-T\",\"prefixes\":[{\"ip_prefix\":\"203.0.113.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]}]\n"
      }
    },
    "status": "COMPLETE"
  },
  "pcap": {
    "actual_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    ],
    "checks": {
      "dut_open_as": true,
      "dut_open_id": true,
      "speaker_malformed_attributes": true,
      "speaker_malformed_nlri": true,
      "speaker_malformed_parse_errors": true,
      "speaker_open_as": true,
      "speaker_open_id": true,
      "speaker_sequence_bytes": true
    },
    "dut_open": {
      "bgp_identifier": "10.255.0.20",
      "capabilities": [
        {
          "code": 2,
          "value": ""
        },
        {
          "code": 73,
          "value": "09 69 63 65 6c 6f 67 69 6e 67 00"
        },
        {
          "code": 6,
          "value": ""
        },
        {
          "code": 1,
          "value": "00 01 00 01"
        },
        {
          "code": 65,
          "value": "00 00 fd fc"
        },
        {
          "code": 5,
          "value": "00 01 00 01 00 02"
        }
      ],
      "frame": "4",
      "hold_time": 90,
      "my_as": 65020,
      "optional_parameter_bytes": "02 25 02 00 49 0b 09 69 63 65 6c 6f 67 69 6e 67 00 06 00 01 04 00 01 00 01 41 04 00 00 fd fc 05 06 00 01 00 01 00 02",
      "optional_parameter_length": 39,
      "version": 4
    },
    "expected_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    ],
    "expected_sequence_sha256": "618ea295dcffeeb52568d21cefe87059421733f293a01c6e56b6eabff8ca96fa",
    "pcap_sha256": "af9d57db7f1b521be226ce7a5c78c8f5fe17504be9b7d7bcc36d6fe9c9f64668",
    "replay_count": 1,
    "rows": [
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "4",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff00440104fdfc005a0aff00142702250200490b096963656c6f67696e6700060001040001000141040000fdfc0506000100010002",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "6",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001d0104fdf2005a0aff000a00",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "8",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "10",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "12",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff002d0200000012400101004003040a000c014002040101fdf218c63364",
        "tcp.stream": "0"
      }
    ],
    "sequence_sha256": "618ea295dcffeeb52568d21cefe87059421733f293a01c6e56b6eabff8ca96fa",
    "speaker_open": {
      "bgp_identifier": "10.255.0.10",
      "capabilities": [],
      "frame": "6",
      "hold_time": 90,
      "my_as": 65010,
      "optional_parameter_bytes": "",
      "optional_parameter_length": 0,
      "version": 4
    },
    "tcp_stream": "0",
    "update": {
      "attributes": [
        {
          "flags": 64,
          "type": 1,
          "value": "00"
        },
        {
          "flags": 64,
          "type": 3,
          "value": "0a 00 0c 01"
        },
        {
          "flags": 64,
          "type": 2,
          "value": "01 01 fd f2"
        }
      ],
      "complete": true,
      "errors": [],
      "frame": "12",
      "nlri_hex": "18 c6 33 64",
      "sha256": "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    },
    "update_confirmed": true
  },
  "process_alive": true,
  "cleanup_alive": false,
  "cleanup_history": {
    "expected": 1,
    "observations": [
      {
        "additional_rib": {},
        "global_rib": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "global",
            "rib",
            "198.51.100.0/24",
            "-a",
            "ipv4"
          ],
          "destinations": {},
          "paths": [],
          "peer": null,
          "prefix": "198.51.100.0/24",
          "returncode": 0,
          "route_present": false,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{}\n"
        },
        "neighbor": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "neighbor",
            "10.0.12.1"
          ],
          "established": false,
          "neighbor": {
            "afi_safis": [
              {
                "add_paths": {
                  "config": {}
                },
                "apply_policy": {
                  "export_policy": {
                    "direction": 2
                  },
                  "import_policy": {
                    "direction": 1
                  }
                },
                "config": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "long_lived_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "mp_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "route_selection_options": {
                  "config": {}
                },
                "route_target_membership": {
                  "config": {}
                },
                "state": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "use_multiple_paths": {
                  "config": {},
                  "ebgp": {
                    "config": {}
                  },
                  "ibgp": {
                    "config": {}
                  }
                }
              }
            ],
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "bfd": {
              "desired_minimum_tx_interval": 1000000,
              "detection_multiplier": 3,
              "port": 3784,
              "required_minimum_receive": 1000000
            },
            "conf": {
              "local_asn": 65020,
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "type": 2
            },
            "ebgp_multihop": {},
            "graceful_restart": {},
            "route_reflector": {},
            "route_server": {},
            "state": {
              "admin_state": 1,
              "bfd_state": {
                "bfd_async": {}
              },
              "flops": 1,
              "local_asn": 65020,
              "local_cap": [
                {
                  "Cap": {
                    "RouteRefresh": {}
                  }
                },
                {
                  "Cap": {
                    "Fqdn": {
                      "host_name": "iceloging"
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedMessage": {}
                  }
                },
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                },
                {
                  "Cap": {
                    "FourOctetAsn": {
                      "asn": 65020
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedNexthop": {
                      "tuples": [
                        {
                          "nexthop_family": {
                            "afi": 2,
                            "safi": 1
                          },
                          "nlri_family": {
                            "afi": 1,
                            "safi": 1
                          }
                        }
                      ]
                    }
                  }
                }
              ],
              "messages": {
                "received": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 3,
                  "update": 1
                },
                "sent": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 2
                }
              },
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "queues": {},
              "remote_cap": [
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                }
              ],
              "router_id": "10.255.0.10",
              "session_state": 1,
              "type": 2
            },
            "timers": {
              "config": {
                "connect_retry": 120,
                "hold_time": 90,
                "idle_hold_time_after_reset": 30,
                "keepalive_interval": 30
              },
              "state": {
                "downtime": {
                  "seconds": 1795747512
                },
                "keepalive_interval": 30,
                "negotiated_hold_time": 90,
                "uptime": {
                  "seconds": 1795747509
                }
              }
            },
            "transport": {
              "local_address": "10.0.12.2",
              "passive_mode": true
            },
            "ttl_security": {}
          },
          "returncode": 0,
          "session_state": 1,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":1,\"admin_state\":1,\"flops\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747509},\"downtime\":{\"seconds\":1795747512}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
        },
        "status": "COMPLETE"
      }
    ],
    "path": "/home/loging/recrafted-bgp-topo-fuzz/build/t11-gobgp-aspath-set-repeat/cleanup-history.jsonl",
    "status": "COMPLETE"
  }
}

findings/F002-gobgp-aspath-set-only/evidence/release/run-record.json
{
  "stack": {
    "sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
    "version": "gobgpd version 4.11.0"
  },
  "oracle": {
    "actual": {
      "adj_in": true,
      "global_rib": true
    },
    "code": "IMPORT_ROUTE_DENIED_PRESENT",
    "evidence": [
      {
        "actual": {
          "adj_in": true,
          "global_rib": true
        },
        "expected": false,
        "prefix": "198.51.100.0/24"
      }
    ],
    "expected": false,
    "prefix": "198.51.100.0/24",
    "rule": "R1 import route-set",
    "verdict": "CONSTRAINT_VIOLATION"
  },
  "expected_import": {
    "198.51.100.0/24": false
  },
  "before_rib": {
    "additional_rib": {},
    "adj_in": {
      "reason": "injection session is not Established",
      "status": "NOT_APPLICABLE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {},
      "paths": [],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": false,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": false,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {},
            "sent": {}
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "session_state": 3,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {}
        },
        "transport": {
          "local_address": "0.0.0.0",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 3,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{},\"sent\":{}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":3,\"admin_state\":1,\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{}},\"transport\":{\"local_address\":\"0.0.0.0\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": null,
    "route_present": false,
    "stable": true,
    "status": "COMPLETE"
  },
  "after_rib": {
    "additional_rib": {},
    "adj_in": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1",
        "adj-in",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747154,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747154,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 1
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": false,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": "10.0.12.1",
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747154,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "confirmation": {
      "additional_rib": {},
      "adj_in": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1",
          "adj-in",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747154,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 1
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": false,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747154,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": "10.0.12.1",
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747154,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "global_rib": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "rib",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747154,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 1
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": true,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747154,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": null,
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747154,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "neighbor": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1"
        ],
        "established": true,
        "neighbor": {
          "afi_safis": [
            {
              "add_paths": {
                "config": {}
              },
              "apply_policy": {
                "export_policy": {
                  "direction": 2
                },
                "import_policy": {
                  "direction": 1
                }
              },
              "config": {
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                }
              },
              "long_lived_graceful_restart": {
                "config": {},
                "state": {}
              },
              "mp_graceful_restart": {
                "config": {},
                "state": {}
              },
              "route_selection_options": {
                "config": {}
              },
              "route_target_membership": {
                "config": {}
              },
              "state": {
                "accepted": 1,
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                },
                "received": 1
              },
              "use_multiple_paths": {
                "config": {},
                "ebgp": {
                  "config": {}
                },
                "ibgp": {
                  "config": {}
                }
              }
            }
          ],
          "apply_policy": {
            "export_policy": {
              "direction": 2
            },
            "import_policy": {
              "direction": 1
            }
          },
          "bfd": {
            "desired_minimum_tx_interval": 1000000,
            "detection_multiplier": 3,
            "port": 3784,
            "required_minimum_receive": 1000000
          },
          "conf": {
            "local_asn": 65020,
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "type": 2
          },
          "ebgp_multihop": {},
          "graceful_restart": {},
          "route_reflector": {},
          "route_server": {},
          "state": {
            "admin_state": 1,
            "bfd_state": {
              "bfd_async": {}
            },
            "local_asn": 65020,
            "local_cap": [
              {
                "Cap": {
                  "RouteRefresh": {}
                }
              },
              {
                "Cap": {
                  "Fqdn": {
                    "host_name": "iceloging"
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedMessage": {}
                }
              },
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              },
              {
                "Cap": {
                  "FourOctetAsn": {
                    "asn": 65020
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedNexthop": {
                    "tuples": [
                      {
                        "nexthop_family": {
                          "afi": 2,
                          "safi": 1
                        },
                        "nlri_family": {
                          "afi": 1,
                          "safi": 1
                        }
                      }
                    ]
                  }
                }
              }
            ],
            "messages": {
              "received": {
                "keepalive": 1,
                "open": 1,
                "total": 3,
                "update": 1
              },
              "sent": {
                "keepalive": 1,
                "open": 1,
                "total": 2
              }
            },
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "queues": {},
            "remote_cap": [
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              }
            ],
            "router_id": "10.255.0.10",
            "session_state": 6,
            "type": 2
          },
          "timers": {
            "config": {
              "connect_retry": 120,
              "hold_time": 90,
              "idle_hold_time_after_reset": 30,
              "keepalive_interval": 30
            },
            "state": {
              "keepalive_interval": 30,
              "negotiated_hold_time": 90,
              "uptime": {
                "seconds": 1795747154
              }
            }
          },
          "transport": {
            "local_address": "10.0.12.2",
            "passive_mode": true
          },
          "ttl_security": {}
        },
        "returncode": 0,
        "session_state": 6,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747154}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
      },
      "pre_policy_route_present": true,
      "route_present": true,
      "status": "COMPLETE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747154,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 1
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": true,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747154,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 1
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": true,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747154,\"best\":true,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":1,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": true,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "accepted": 1,
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              },
              "received": 1
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {
              "keepalive": 1,
              "open": 1,
              "total": 3,
              "update": 1
            },
            "sent": {
              "keepalive": 1,
              "open": 1,
              "total": 2
            }
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "remote_cap": [
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            }
          ],
          "router_id": "10.255.0.10",
          "session_state": 6,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {
            "keepalive_interval": 30,
            "negotiated_hold_time": 90,
            "uptime": {
              "seconds": 1795747154
            }
          }
        },
        "transport": {
          "local_address": "10.0.12.2",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 6,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747154}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": true,
    "route_present": true,
    "stable": true,
    "status": "COMPLETE"
  },
  "policy_evidence": {
    "queries": {
      "as_path_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "as-path"
        ],
        "data": [
          {
            "defined_type": 4,
            "list": [
              "^0$"
            ],
            "name": "X-import-T__accept-zero-only__as_path"
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":4,\"name\":\"X-import-T__accept-zero-only__as_path\",\"list\":[\"^0$\"]}]\n"
      },
      "definitions": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy"
        ],
        "data": [
          {
            "name": "X-export-N",
            "statements": [
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-export-N",
                    "type": 1
                  }
                },
                "name": "deny-P-EXPORT"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {},
                "name": "X-export-N__default"
              }
            ]
          },
          {
            "name": "X-import-T",
            "statements": [
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-import-T",
                    "type": 1
                  }
                },
                "name": "allow-P-ALLOW"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "as_path_set": {
                    "name": "X-import-T__accept-zero-only__as_path",
                    "type": 1
                  }
                },
                "name": "accept-zero-only"
              },
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {},
                "name": "X-import-T__default"
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]},{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}]\n"
      },
      "export_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "export"
        ],
        "data": {
          "default_action": 1,
          "direction": 2,
          "name": "global",
          "policies": [
            {
              "name": "X-export-N",
              "statements": [
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-export-N",
                      "type": 1
                    }
                  },
                  "name": "deny-P-EXPORT"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {},
                  "name": "X-export-N__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":2,\"policies\":[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]}],\"default_action\":1}\n"
      },
      "import_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "import"
        ],
        "data": {
          "default_action": 1,
          "direction": 1,
          "name": "global",
          "policies": [
            {
              "name": "X-import-T",
              "statements": [
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-import-T",
                      "type": 1
                    }
                  },
                  "name": "allow-P-ALLOW"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "as_path_set": {
                      "name": "X-import-T__accept-zero-only__as_path",
                      "type": 1
                    }
                  },
                  "name": "accept-zero-only"
                },
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {},
                  "name": "X-import-T__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":1,\"policies\":[{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}],\"default_action\":1}\n"
      },
      "prefix_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "prefix"
        ],
        "data": [
          {
            "defined_type": 1,
            "name": "X-export-N",
            "prefixes": [
              {
                "ip_prefix": "192.0.2.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          },
          {
            "defined_type": 1,
            "name": "X-import-T",
            "prefixes": [
              {
                "ip_prefix": "203.0.113.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":1,\"name\":\"X-export-N\",\"prefixes\":[{\"ip_prefix\":\"192.0.2.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]},{\"defined_type\":1,\"name\":\"X-import-T\",\"prefixes\":[{\"ip_prefix\":\"203.0.113.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]}]\n"
      }
    },
    "status": "COMPLETE"
  },
  "pcap": {
    "actual_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    ],
    "checks": {
      "dut_open_as": true,
      "dut_open_id": true,
      "speaker_malformed_attributes": true,
      "speaker_malformed_nlri": true,
      "speaker_malformed_parse_errors": true,
      "speaker_open_as": true,
      "speaker_open_id": true,
      "speaker_sequence_bytes": true
    },
    "dut_open": {
      "bgp_identifier": "10.255.0.20",
      "capabilities": [
        {
          "code": 2,
          "value": ""
        },
        {
          "code": 73,
          "value": "09 69 63 65 6c 6f 67 69 6e 67 00"
        },
        {
          "code": 6,
          "value": ""
        },
        {
          "code": 1,
          "value": "00 01 00 01"
        },
        {
          "code": 65,
          "value": "00 00 fd fc"
        },
        {
          "code": 5,
          "value": "00 01 00 01 00 02"
        }
      ],
      "frame": "4",
      "hold_time": 90,
      "my_as": 65020,
      "optional_parameter_bytes": "02 25 02 00 49 0b 09 69 63 65 6c 6f 67 69 6e 67 00 06 00 01 04 00 01 00 01 41 04 00 00 fd fc 05 06 00 01 00 01 00 02",
      "optional_parameter_length": 39,
      "version": 4
    },
    "expected_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    ],
    "expected_sequence_sha256": "618ea295dcffeeb52568d21cefe87059421733f293a01c6e56b6eabff8ca96fa",
    "pcap_sha256": "20334b8f7c07157c51aa3008b7ff6f40cae1d98091246c10a5f02560024029b6",
    "replay_count": 1,
    "rows": [
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "4",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff00440104fdfc005a0aff00142702250200490b096963656c6f67696e6700060001040001000141040000fdfc0506000100010002",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "6",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001d0104fdf2005a0aff000a00",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "8",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "10",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "12",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff002d0200000012400101004003040a000c014002040101fdf218c63364",
        "tcp.stream": "0"
      }
    ],
    "sequence_sha256": "618ea295dcffeeb52568d21cefe87059421733f293a01c6e56b6eabff8ca96fa",
    "speaker_open": {
      "bgp_identifier": "10.255.0.10",
      "capabilities": [],
      "frame": "6",
      "hold_time": 90,
      "my_as": 65010,
      "optional_parameter_bytes": "",
      "optional_parameter_length": 0,
      "version": 4
    },
    "tcp_stream": "0",
    "update": {
      "attributes": [
        {
          "flags": 64,
          "type": 1,
          "value": "00"
        },
        {
          "flags": 64,
          "type": 3,
          "value": "0a 00 0c 01"
        },
        {
          "flags": 64,
          "type": 2,
          "value": "01 01 fd f2"
        }
      ],
      "complete": true,
      "errors": [],
      "frame": "12",
      "nlri_hex": "18 c6 33 64",
      "sha256": "2a86ac4c3a3f92501248fd6421b2b4c978395b1dd746c44bad2acbc60c1761af"
    },
    "update_confirmed": true
  },
  "process_alive": true,
  "cleanup_alive": false,
  "cleanup_history": {
    "expected": 1,
    "observations": [
      {
        "additional_rib": {},
        "global_rib": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "global",
            "rib",
            "198.51.100.0/24",
            "-a",
            "ipv4"
          ],
          "destinations": {},
          "paths": [],
          "peer": null,
          "prefix": "198.51.100.0/24",
          "returncode": 0,
          "route_present": false,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{}\n"
        },
        "neighbor": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "neighbor",
            "10.0.12.1"
          ],
          "established": false,
          "neighbor": {
            "afi_safis": [
              {
                "add_paths": {
                  "config": {}
                },
                "apply_policy": {
                  "export_policy": {
                    "direction": 2
                  },
                  "import_policy": {
                    "direction": 1
                  }
                },
                "config": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "long_lived_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "mp_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "route_selection_options": {
                  "config": {}
                },
                "route_target_membership": {
                  "config": {}
                },
                "state": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "use_multiple_paths": {
                  "config": {},
                  "ebgp": {
                    "config": {}
                  },
                  "ibgp": {
                    "config": {}
                  }
                }
              }
            ],
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "bfd": {
              "desired_minimum_tx_interval": 1000000,
              "detection_multiplier": 3,
              "port": 3784,
              "required_minimum_receive": 1000000
            },
            "conf": {
              "local_asn": 65020,
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "type": 2
            },
            "ebgp_multihop": {},
            "graceful_restart": {},
            "route_reflector": {},
            "route_server": {},
            "state": {
              "admin_state": 1,
              "bfd_state": {
                "bfd_async": {}
              },
              "flops": 1,
              "local_asn": 65020,
              "local_cap": [
                {
                  "Cap": {
                    "RouteRefresh": {}
                  }
                },
                {
                  "Cap": {
                    "Fqdn": {
                      "host_name": "iceloging"
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedMessage": {}
                  }
                },
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                },
                {
                  "Cap": {
                    "FourOctetAsn": {
                      "asn": 65020
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedNexthop": {
                      "tuples": [
                        {
                          "nexthop_family": {
                            "afi": 2,
                            "safi": 1
                          },
                          "nlri_family": {
                            "afi": 1,
                            "safi": 1
                          }
                        }
                      ]
                    }
                  }
                }
              ],
              "messages": {
                "received": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 3,
                  "update": 1
                },
                "sent": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 2
                }
              },
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "queues": {},
              "remote_cap": [
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                }
              ],
              "router_id": "10.255.0.10",
              "session_state": 1,
              "type": 2
            },
            "timers": {
              "config": {
                "connect_retry": 120,
                "hold_time": 90,
                "idle_hold_time_after_reset": 30,
                "keepalive_interval": 30
              },
              "state": {
                "downtime": {
                  "seconds": 1795747157
                },
                "keepalive_interval": 30,
                "negotiated_hold_time": 90,
                "uptime": {
                  "seconds": 1795747154
                }
              }
            },
            "transport": {
              "local_address": "10.0.12.2",
              "passive_mode": true
            },
            "ttl_security": {}
          },
          "returncode": 0,
          "session_state": 1,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":1,\"admin_state\":1,\"flops\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747154},\"downtime\":{\"seconds\":1795747157}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
        },
        "status": "COMPLETE"
      }
    ],
    "path": "/home/loging/recrafted-bgp-topo-fuzz/build/t11-gobgp-aspath-set-live-v2/cleanup-history.jsonl",
    "status": "COMPLETE"
  }
}

findings/F002-gobgp-aspath-set-only/evidence/sequence/run-record.json
{
  "stack": {
    "sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
    "version": "gobgpd version 4.11.0"
  },
  "oracle": {
    "code": null,
    "evidence": [
      {
        "actual": {
          "adj_in": true,
          "global_rib": false
        },
        "expected": false,
        "prefix": "198.51.100.0/24"
      }
    ],
    "rule": "R1 import route-set",
    "verdict": "NO_VIOLATION",
    "witnesses": [
      "import.deny"
    ]
  },
  "expected_import": {
    "198.51.100.0/24": false
  },
  "before_rib": {
    "additional_rib": {},
    "adj_in": {
      "reason": "injection session is not Established",
      "status": "NOT_APPLICABLE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {},
      "paths": [],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": false,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": false,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {},
            "sent": {}
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "session_state": 3,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {}
        },
        "transport": {
          "local_address": "0.0.0.0",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 3,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{},\"sent\":{}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":3,\"admin_state\":1,\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{}},\"transport\":{\"local_address\":\"0.0.0.0\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": null,
    "route_present": false,
    "stable": true,
    "status": "COMPLETE"
  },
  "after_rib": {
    "additional_rib": {},
    "adj_in": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1",
        "adj-in",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {
        "198.51.100.0/24": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747186,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 2
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ]
      },
      "paths": [
        {
          "Family": 0,
          "LocalID": 0,
          "RemoteID": 0,
          "age": 1795747186,
          "attrs": [
            {
              "type": 1,
              "value": 0
            },
            {
              "as_paths": [
                {
                  "asns": [
                    65010
                  ],
                  "num": 1,
                  "segment_type": 2
                }
              ],
              "type": 2
            },
            {
              "nexthop": "10.0.12.1",
              "type": 3
            }
          ],
          "best": false,
          "nlri": {
            "prefix": "198.51.100.0/24"
          },
          "peer-address": "10.0.12.1",
          "peer-id": "10.255.0.10",
          "stale": false
        }
      ],
      "peer": "10.0.12.1",
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": true,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747186,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":2,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
    },
    "confirmation": {
      "additional_rib": {},
      "adj_in": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1",
          "adj-in",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {
          "198.51.100.0/24": [
            {
              "Family": 0,
              "LocalID": 0,
              "RemoteID": 0,
              "age": 1795747186,
              "attrs": [
                {
                  "type": 1,
                  "value": 0
                },
                {
                  "as_paths": [
                    {
                      "asns": [
                        65010
                      ],
                      "num": 1,
                      "segment_type": 2
                    }
                  ],
                  "type": 2
                },
                {
                  "nexthop": "10.0.12.1",
                  "type": 3
                }
              ],
              "best": false,
              "nlri": {
                "prefix": "198.51.100.0/24"
              },
              "peer-address": "10.0.12.1",
              "peer-id": "10.255.0.10",
              "stale": false
            }
          ]
        },
        "paths": [
          {
            "Family": 0,
            "LocalID": 0,
            "RemoteID": 0,
            "age": 1795747186,
            "attrs": [
              {
                "type": 1,
                "value": 0
              },
              {
                "as_paths": [
                  {
                    "asns": [
                      65010
                    ],
                    "num": 1,
                    "segment_type": 2
                  }
                ],
                "type": 2
              },
              {
                "nexthop": "10.0.12.1",
                "type": 3
              }
            ],
            "best": false,
            "nlri": {
              "prefix": "198.51.100.0/24"
            },
            "peer-address": "10.0.12.1",
            "peer-id": "10.255.0.10",
            "stale": false
          }
        ],
        "peer": "10.0.12.1",
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": true,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"198.51.100.0/24\":[{\"Family\":0,\"nlri\":{\"prefix\":\"198.51.100.0/24\"},\"age\":1795747186,\"best\":false,\"attrs\":[{\"type\":1,\"value\":0},{\"type\":2,\"as_paths\":[{\"segment_type\":2,\"num\":1,\"asns\":[65010]}]},{\"type\":3,\"nexthop\":\"10.0.12.1\"}],\"stale\":false,\"peer-id\":\"10.255.0.10\",\"peer-address\":\"10.0.12.1\",\"RemoteID\":0,\"LocalID\":0}]}\n"
      },
      "global_rib": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "rib",
          "198.51.100.0/24",
          "-a",
          "ipv4"
        ],
        "destinations": {},
        "paths": [],
        "peer": null,
        "prefix": "198.51.100.0/24",
        "returncode": 0,
        "route_present": false,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{}\n"
      },
      "neighbor": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "neighbor",
          "10.0.12.1"
        ],
        "established": true,
        "neighbor": {
          "afi_safis": [
            {
              "add_paths": {
                "config": {}
              },
              "apply_policy": {
                "export_policy": {
                  "direction": 2
                },
                "import_policy": {
                  "direction": 1
                }
              },
              "config": {
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                }
              },
              "long_lived_graceful_restart": {
                "config": {},
                "state": {}
              },
              "mp_graceful_restart": {
                "config": {},
                "state": {}
              },
              "route_selection_options": {
                "config": {}
              },
              "route_target_membership": {
                "config": {}
              },
              "state": {
                "accepted": 1,
                "enabled": true,
                "family": {
                  "afi": 1,
                  "safi": 1
                },
                "received": 1
              },
              "use_multiple_paths": {
                "config": {},
                "ebgp": {
                  "config": {}
                },
                "ibgp": {
                  "config": {}
                }
              }
            }
          ],
          "apply_policy": {
            "export_policy": {
              "direction": 2
            },
            "import_policy": {
              "direction": 1
            }
          },
          "bfd": {
            "desired_minimum_tx_interval": 1000000,
            "detection_multiplier": 3,
            "port": 3784,
            "required_minimum_receive": 1000000
          },
          "conf": {
            "local_asn": 65020,
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "type": 2
          },
          "ebgp_multihop": {},
          "graceful_restart": {},
          "route_reflector": {},
          "route_server": {},
          "state": {
            "admin_state": 1,
            "bfd_state": {
              "bfd_async": {}
            },
            "local_asn": 65020,
            "local_cap": [
              {
                "Cap": {
                  "RouteRefresh": {}
                }
              },
              {
                "Cap": {
                  "Fqdn": {
                    "host_name": "iceloging"
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedMessage": {}
                }
              },
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              },
              {
                "Cap": {
                  "FourOctetAsn": {
                    "asn": 65020
                  }
                }
              },
              {
                "Cap": {
                  "ExtendedNexthop": {
                    "tuples": [
                      {
                        "nexthop_family": {
                          "afi": 2,
                          "safi": 1
                        },
                        "nlri_family": {
                          "afi": 1,
                          "safi": 1
                        }
                      }
                    ]
                  }
                }
              }
            ],
            "messages": {
              "received": {
                "keepalive": 1,
                "open": 1,
                "total": 3,
                "update": 1
              },
              "sent": {
                "keepalive": 1,
                "open": 1,
                "total": 2
              }
            },
            "neighbor_address": "10.0.12.1",
            "peer_asn": 65010,
            "queues": {},
            "remote_cap": [
              {
                "Cap": {
                  "MultiProtocol": {
                    "family": {
                      "afi": 1,
                      "safi": 1
                    }
                  }
                }
              }
            ],
            "router_id": "10.255.0.10",
            "session_state": 6,
            "type": 2
          },
          "timers": {
            "config": {
              "connect_retry": 120,
              "hold_time": 90,
              "idle_hold_time_after_reset": 30,
              "keepalive_interval": 30
            },
            "state": {
              "keepalive_interval": 30,
              "negotiated_hold_time": 90,
              "uptime": {
                "seconds": 1795747185
              }
            }
          },
          "transport": {
            "local_address": "10.0.12.2",
            "passive_mode": true
          },
          "ttl_security": {}
        },
        "returncode": 0,
        "session_state": 6,
        "status": "COMPLETE",
        "stderr": "",
        "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747185}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
      },
      "pre_policy_route_present": true,
      "route_present": false,
      "status": "COMPLETE"
    },
    "global_rib": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "global",
        "rib",
        "198.51.100.0/24",
        "-a",
        "ipv4"
      ],
      "destinations": {},
      "paths": [],
      "peer": null,
      "prefix": "198.51.100.0/24",
      "returncode": 0,
      "route_present": false,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{}\n"
    },
    "neighbor": {
      "command": [
        "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
        "--target",
        "unix:gobgp.sock",
        "-j",
        "neighbor",
        "10.0.12.1"
      ],
      "established": true,
      "neighbor": {
        "afi_safis": [
          {
            "add_paths": {
              "config": {}
            },
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "config": {
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              }
            },
            "long_lived_graceful_restart": {
              "config": {},
              "state": {}
            },
            "mp_graceful_restart": {
              "config": {},
              "state": {}
            },
            "route_selection_options": {
              "config": {}
            },
            "route_target_membership": {
              "config": {}
            },
            "state": {
              "accepted": 1,
              "enabled": true,
              "family": {
                "afi": 1,
                "safi": 1
              },
              "received": 1
            },
            "use_multiple_paths": {
              "config": {},
              "ebgp": {
                "config": {}
              },
              "ibgp": {
                "config": {}
              }
            }
          }
        ],
        "apply_policy": {
          "export_policy": {
            "direction": 2
          },
          "import_policy": {
            "direction": 1
          }
        },
        "bfd": {
          "desired_minimum_tx_interval": 1000000,
          "detection_multiplier": 3,
          "port": 3784,
          "required_minimum_receive": 1000000
        },
        "conf": {
          "local_asn": 65020,
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "type": 2
        },
        "ebgp_multihop": {},
        "graceful_restart": {},
        "route_reflector": {},
        "route_server": {},
        "state": {
          "admin_state": 1,
          "bfd_state": {
            "bfd_async": {}
          },
          "local_asn": 65020,
          "local_cap": [
            {
              "Cap": {
                "RouteRefresh": {}
              }
            },
            {
              "Cap": {
                "Fqdn": {
                  "host_name": "iceloging"
                }
              }
            },
            {
              "Cap": {
                "ExtendedMessage": {}
              }
            },
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            },
            {
              "Cap": {
                "FourOctetAsn": {
                  "asn": 65020
                }
              }
            },
            {
              "Cap": {
                "ExtendedNexthop": {
                  "tuples": [
                    {
                      "nexthop_family": {
                        "afi": 2,
                        "safi": 1
                      },
                      "nlri_family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  ]
                }
              }
            }
          ],
          "messages": {
            "received": {
              "keepalive": 1,
              "open": 1,
              "total": 3,
              "update": 1
            },
            "sent": {
              "keepalive": 1,
              "open": 1,
              "total": 2
            }
          },
          "neighbor_address": "10.0.12.1",
          "peer_asn": 65010,
          "queues": {},
          "remote_cap": [
            {
              "Cap": {
                "MultiProtocol": {
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                }
              }
            }
          ],
          "router_id": "10.255.0.10",
          "session_state": 6,
          "type": 2
        },
        "timers": {
          "config": {
            "connect_retry": 120,
            "hold_time": 90,
            "idle_hold_time_after_reset": 30,
            "keepalive_interval": 30
          },
          "state": {
            "keepalive_interval": 30,
            "negotiated_hold_time": 90,
            "uptime": {
              "seconds": 1795747185
            }
          }
        },
        "transport": {
          "local_address": "10.0.12.2",
          "passive_mode": true
        },
        "ttl_security": {}
      },
      "returncode": 0,
      "session_state": 6,
      "status": "COMPLETE",
      "stderr": "",
      "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":6,\"admin_state\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747185}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true,\"received\":1,\"accepted\":1},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
    },
    "pre_policy_route_present": true,
    "route_present": false,
    "stable": true,
    "status": "COMPLETE"
  },
  "policy_evidence": {
    "queries": {
      "as_path_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "as-path"
        ],
        "data": [
          {
            "defined_type": 4,
            "list": [
              "^0$"
            ],
            "name": "X-import-T__accept-zero-only__as_path"
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":4,\"name\":\"X-import-T__accept-zero-only__as_path\",\"list\":[\"^0$\"]}]\n"
      },
      "definitions": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy"
        ],
        "data": [
          {
            "name": "X-export-N",
            "statements": [
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-export-N",
                    "type": 1
                  }
                },
                "name": "deny-P-EXPORT"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {},
                "name": "X-export-N__default"
              }
            ]
          },
          {
            "name": "X-import-T",
            "statements": [
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "prefix_set": {
                    "name": "X-import-T",
                    "type": 1
                  }
                },
                "name": "allow-P-ALLOW"
              },
              {
                "actions": {
                  "route_action": 1
                },
                "conditions": {
                  "as_path_set": {
                    "name": "X-import-T__accept-zero-only__as_path",
                    "type": 1
                  }
                },
                "name": "accept-zero-only"
              },
              {
                "actions": {
                  "route_action": 2
                },
                "conditions": {},
                "name": "X-import-T__default"
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]},{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}]\n"
      },
      "export_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "export"
        ],
        "data": {
          "default_action": 1,
          "direction": 2,
          "name": "global",
          "policies": [
            {
              "name": "X-export-N",
              "statements": [
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-export-N",
                      "type": 1
                    }
                  },
                  "name": "deny-P-EXPORT"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {},
                  "name": "X-export-N__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":2,\"policies\":[{\"name\":\"X-export-N\",\"statements\":[{\"name\":\"deny-P-EXPORT\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-export-N\"}},\"actions\":{\"route_action\":2}},{\"name\":\"X-export-N__default\",\"conditions\":{},\"actions\":{\"route_action\":1}}]}],\"default_action\":1}\n"
      },
      "import_assignment": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "global",
          "policy",
          "import"
        ],
        "data": {
          "default_action": 1,
          "direction": 1,
          "name": "global",
          "policies": [
            {
              "name": "X-import-T",
              "statements": [
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "prefix_set": {
                      "name": "X-import-T",
                      "type": 1
                    }
                  },
                  "name": "allow-P-ALLOW"
                },
                {
                  "actions": {
                    "route_action": 1
                  },
                  "conditions": {
                    "as_path_set": {
                      "name": "X-import-T__accept-zero-only__as_path",
                      "type": 1
                    }
                  },
                  "name": "accept-zero-only"
                },
                {
                  "actions": {
                    "route_action": 2
                  },
                  "conditions": {},
                  "name": "X-import-T__default"
                }
              ]
            }
          ]
        },
        "returncode": 0,
        "stderr": "",
        "stdout": "{\"name\":\"global\",\"direction\":1,\"policies\":[{\"name\":\"X-import-T\",\"statements\":[{\"name\":\"allow-P-ALLOW\",\"conditions\":{\"prefix_set\":{\"type\":1,\"name\":\"X-import-T\"}},\"actions\":{\"route_action\":1}},{\"name\":\"accept-zero-only\",\"conditions\":{\"as_path_set\":{\"type\":1,\"name\":\"X-import-T__accept-zero-only__as_path\"}},\"actions\":{\"route_action\":1}},{\"name\":\"X-import-T__default\",\"conditions\":{},\"actions\":{\"route_action\":2}}]}],\"default_action\":1}\n"
      },
      "prefix_sets": {
        "command": [
          "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
          "--target",
          "unix:gobgp.sock",
          "-j",
          "policy",
          "prefix"
        ],
        "data": [
          {
            "defined_type": 1,
            "name": "X-export-N",
            "prefixes": [
              {
                "ip_prefix": "192.0.2.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          },
          {
            "defined_type": 1,
            "name": "X-import-T",
            "prefixes": [
              {
                "ip_prefix": "203.0.113.0/24",
                "mask_length_max": 24,
                "mask_length_min": 24
              }
            ]
          }
        ],
        "returncode": 0,
        "stderr": "",
        "stdout": "[{\"defined_type\":1,\"name\":\"X-export-N\",\"prefixes\":[{\"ip_prefix\":\"192.0.2.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]},{\"defined_type\":1,\"name\":\"X-import-T\",\"prefixes\":[{\"ip_prefix\":\"203.0.113.0/24\",\"mask_length_min\":24,\"mask_length_max\":24}]}]\n"
      }
    },
    "status": "COMPLETE"
  },
  "pcap": {
    "actual_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "9438efff11fe3596f58e6bc9ad9d1f40373c0547a06eb0c2c352c3aa0985d312"
    ],
    "checks": {
      "dut_open_as": true,
      "dut_open_id": true,
      "speaker_malformed_attributes": true,
      "speaker_malformed_nlri": true,
      "speaker_malformed_parse_errors": true,
      "speaker_open_as": true,
      "speaker_open_id": true,
      "speaker_sequence_bytes": true
    },
    "dut_open": {
      "bgp_identifier": "10.255.0.20",
      "capabilities": [
        {
          "code": 2,
          "value": ""
        },
        {
          "code": 73,
          "value": "09 69 63 65 6c 6f 67 69 6e 67 00"
        },
        {
          "code": 6,
          "value": ""
        },
        {
          "code": 1,
          "value": "00 01 00 01"
        },
        {
          "code": 65,
          "value": "00 00 fd fc"
        },
        {
          "code": 5,
          "value": "00 01 00 01 00 02"
        }
      ],
      "frame": "4",
      "hold_time": 90,
      "my_as": 65020,
      "optional_parameter_bytes": "02 25 02 00 49 0b 09 69 63 65 6c 6f 67 69 6e 67 00 06 00 01 04 00 01 00 01 41 04 00 00 fd fc 05 06 00 01 00 01 00 02",
      "optional_parameter_length": 39,
      "version": 4
    },
    "expected_packet_hashes": [
      "ac2ada1daee0f9d03759a9f9fd982ba5340a486c1dd543672c5bd89563fc3917",
      "bdd86dabb355d0ba54dfad1043129ac6a1115749648beafce2b60163d828d46a",
      "9438efff11fe3596f58e6bc9ad9d1f40373c0547a06eb0c2c352c3aa0985d312"
    ],
    "expected_sequence_sha256": "d2b0d06c9de26c3098935469b6ffba3e37152554af509d34dd5e1a4d7a016f73",
    "pcap_sha256": "ade8ca3b0eea909fe6504bac52243c61ab7ad3ce0d47c3720305d806fa122038",
    "replay_count": 1,
    "rows": [
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "4",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff00440104fdfc005a0aff00142702250200490b096963656c6f67696e6700060001040001000141040000fdfc0506000100010002",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "6",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001d0104fdf2005a0aff000a00",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "8",
        "ip.dst": "10.0.12.1",
        "ip.src": "10.0.12.2",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "10",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff001304",
        "tcp.stream": "0"
      },
      {
        "bgp.notify.major_error": "",
        "bgp.notify.minor_error_update": "",
        "frame.number": "12",
        "ip.dst": "10.0.12.2",
        "ip.src": "10.0.12.1",
        "tcp.payload": "ffffffffffffffffffffffffffffffff002d0200000012400101004002040201fdf24003040a000c0118c63364",
        "tcp.stream": "0"
      }
    ],
    "sequence_sha256": "d2b0d06c9de26c3098935469b6ffba3e37152554af509d34dd5e1a4d7a016f73",
    "speaker_open": {
      "bgp_identifier": "10.255.0.10",
      "capabilities": [],
      "frame": "6",
      "hold_time": 90,
      "my_as": 65010,
      "optional_parameter_bytes": "",
      "optional_parameter_length": 0,
      "version": 4
    },
    "tcp_stream": "0",
    "update": {
      "attributes": [
        {
          "flags": 64,
          "type": 1,
          "value": "00"
        },
        {
          "flags": 64,
          "type": 2,
          "value": "02 01 fd f2"
        },
        {
          "flags": 64,
          "type": 3,
          "value": "0a 00 0c 01"
        }
      ],
      "complete": true,
      "errors": [],
      "frame": "12",
      "nlri_hex": "18 c6 33 64",
      "sha256": "9438efff11fe3596f58e6bc9ad9d1f40373c0547a06eb0c2c352c3aa0985d312"
    },
    "update_confirmed": true
  },
  "process_alive": true,
  "cleanup_alive": false,
  "cleanup_history": {
    "expected": 1,
    "observations": [
      {
        "additional_rib": {},
        "global_rib": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "global",
            "rib",
            "198.51.100.0/24",
            "-a",
            "ipv4"
          ],
          "destinations": {},
          "paths": [],
          "peer": null,
          "prefix": "198.51.100.0/24",
          "returncode": 0,
          "route_present": false,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{}\n"
        },
        "neighbor": {
          "command": [
            "/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-v4.11.0-cli",
            "--target",
            "unix:gobgp.sock",
            "-j",
            "neighbor",
            "10.0.12.1"
          ],
          "established": false,
          "neighbor": {
            "afi_safis": [
              {
                "add_paths": {
                  "config": {}
                },
                "apply_policy": {
                  "export_policy": {
                    "direction": 2
                  },
                  "import_policy": {
                    "direction": 1
                  }
                },
                "config": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "long_lived_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "mp_graceful_restart": {
                  "config": {},
                  "state": {}
                },
                "route_selection_options": {
                  "config": {}
                },
                "route_target_membership": {
                  "config": {}
                },
                "state": {
                  "enabled": true,
                  "family": {
                    "afi": 1,
                    "safi": 1
                  }
                },
                "use_multiple_paths": {
                  "config": {},
                  "ebgp": {
                    "config": {}
                  },
                  "ibgp": {
                    "config": {}
                  }
                }
              }
            ],
            "apply_policy": {
              "export_policy": {
                "direction": 2
              },
              "import_policy": {
                "direction": 1
              }
            },
            "bfd": {
              "desired_minimum_tx_interval": 1000000,
              "detection_multiplier": 3,
              "port": 3784,
              "required_minimum_receive": 1000000
            },
            "conf": {
              "local_asn": 65020,
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "type": 2
            },
            "ebgp_multihop": {},
            "graceful_restart": {},
            "route_reflector": {},
            "route_server": {},
            "state": {
              "admin_state": 1,
              "bfd_state": {
                "bfd_async": {}
              },
              "flops": 1,
              "local_asn": 65020,
              "local_cap": [
                {
                  "Cap": {
                    "RouteRefresh": {}
                  }
                },
                {
                  "Cap": {
                    "Fqdn": {
                      "host_name": "iceloging"
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedMessage": {}
                  }
                },
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                },
                {
                  "Cap": {
                    "FourOctetAsn": {
                      "asn": 65020
                    }
                  }
                },
                {
                  "Cap": {
                    "ExtendedNexthop": {
                      "tuples": [
                        {
                          "nexthop_family": {
                            "afi": 2,
                            "safi": 1
                          },
                          "nlri_family": {
                            "afi": 1,
                            "safi": 1
                          }
                        }
                      ]
                    }
                  }
                }
              ],
              "messages": {
                "received": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 3,
                  "update": 1
                },
                "sent": {
                  "keepalive": 1,
                  "open": 1,
                  "total": 2
                }
              },
              "neighbor_address": "10.0.12.1",
              "peer_asn": 65010,
              "queues": {},
              "remote_cap": [
                {
                  "Cap": {
                    "MultiProtocol": {
                      "family": {
                        "afi": 1,
                        "safi": 1
                      }
                    }
                  }
                }
              ],
              "router_id": "10.255.0.10",
              "session_state": 1,
              "type": 2
            },
            "timers": {
              "config": {
                "connect_retry": 120,
                "hold_time": 90,
                "idle_hold_time_after_reset": 30,
                "keepalive_interval": 30
              },
              "state": {
                "downtime": {
                  "seconds": 1795747188
                },
                "keepalive_interval": 30,
                "negotiated_hold_time": 90,
                "uptime": {
                  "seconds": 1795747185
                }
              }
            },
            "transport": {
              "local_address": "10.0.12.2",
              "passive_mode": true
            },
            "ttl_security": {}
          },
          "returncode": 0,
          "session_state": 1,
          "status": "COMPLETE",
          "stderr": "",
          "stdout": "{\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"conf\":{\"local_asn\":65020,\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2},\"ebgp_multihop\":{},\"route_reflector\":{},\"state\":{\"local_asn\":65020,\"messages\":{\"received\":{\"update\":1,\"open\":1,\"keepalive\":1,\"total\":3},\"sent\":{\"open\":1,\"keepalive\":1,\"total\":2}},\"neighbor_address\":\"10.0.12.1\",\"peer_asn\":65010,\"type\":2,\"queues\":{},\"session_state\":1,\"admin_state\":1,\"flops\":1,\"remote_cap\":[{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}}],\"local_cap\":[{\"Cap\":{\"RouteRefresh\":{}}},{\"Cap\":{\"Fqdn\":{\"host_name\":\"iceloging\"}}},{\"Cap\":{\"ExtendedMessage\":{}}},{\"Cap\":{\"MultiProtocol\":{\"family\":{\"afi\":1,\"safi\":1}}}},{\"Cap\":{\"FourOctetAsn\":{\"asn\":65020}}},{\"Cap\":{\"ExtendedNexthop\":{\"tuples\":[{\"nlri_family\":{\"afi\":1,\"safi\":1},\"nexthop_family\":{\"afi\":2,\"safi\":1}}]}}}],\"router_id\":\"10.255.0.10\",\"bfd_state\":{\"bfd_async\":{}}},\"timers\":{\"config\":{\"connect_retry\":120,\"hold_time\":90,\"keepalive_interval\":30,\"idle_hold_time_after_reset\":30},\"state\":{\"keepalive_interval\":30,\"negotiated_hold_time\":90,\"uptime\":{\"seconds\":1795747185},\"downtime\":{\"seconds\":1795747188}}},\"transport\":{\"local_address\":\"10.0.12.2\",\"passive_mode\":true},\"route_server\":{},\"graceful_restart\":{},\"afi_safis\":[{\"mp_graceful_restart\":{\"config\":{},\"state\":{}},\"config\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"state\":{\"family\":{\"afi\":1,\"safi\":1},\"enabled\":true},\"apply_policy\":{\"export_policy\":{\"direction\":2},\"import_policy\":{\"direction\":1}},\"route_selection_options\":{\"config\":{}},\"use_multiple_paths\":{\"config\":{},\"ebgp\":{\"config\":{}},\"ibgp\":{\"config\":{}}},\"route_target_membership\":{\"config\":{}},\"long_lived_graceful_restart\":{\"config\":{},\"state\":{}},\"add_paths\":{\"config\":{}}}],\"ttl_security\":{},\"bfd\":{\"port\":3784,\"desired_minimum_tx_interval\":1000000,\"required_minimum_receive\":1000000,\"detection_multiplier\":3}}\n"
        },
        "status": "COMPLETE"
      }
    ],
    "path": "/home/loging/recrafted-bgp-topo-fuzz/build/t11-gobgp-aspath-sequence-live/cleanup-history.jsonl",
    "status": "COMPLETE"
  }
}

codex
The source confirms the placeholder path into the ONLY fast matcher. I’m checking the frozen records and identity separately, including what the controls do and do not establish.
exec
/usr/bin/bash -lc "rg -n -A 45 -B 15 'GetAsSeqList\\(|singleAsPathMatch' build/gobgp-main/internal/pkg/table/policy.go | tail -120" in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
2264-}
2265-
2266-func (c *AsPathCondition) Set() DefinedSet {
2267-	return c.set
2268-}
2269-
2270-func (c *AsPathCondition) Option() MatchOption {
2271-	return c.option
2272-}
2273-
2274-func (c *AsPathCondition) Evaluate(path *Path, _ *PolicyOptions) bool {
2275-	if len(c.set.singleList) > 0 {
2276:		aspath := path.GetAsSeqList()
2277-		var segments []bgp.AsPathParamInterface
2278-		if a := path.GetAsPath(); a != nil {
2279-			segments = a.Value
2280-		}
2281-		for _, m := range c.set.singleList {
2282-			result := m.Match(aspath, segments)
2283-			if c.option == MATCH_OPTION_ALL && !result {
2284-				return false
2285-			}
2286-			if c.option == MATCH_OPTION_ANY && result {
2287-				return true
2288-			}
2289-			if c.option == MATCH_OPTION_INVERT && result {
2290-				return false
2291-			}
2292-		}
2293-	}
2294-	if len(c.set.list) > 0 {
2295-		aspath := path.GetAsString()
2296-		for _, r := range c.set.list {
2297-			result := r.MatchString(aspath)
2298-			if c.option == MATCH_OPTION_ALL && !result {
2299-				return false
2300-			}
2301-			if c.option == MATCH_OPTION_ANY && result {
2302-				return true
2303-			}
2304-			if c.option == MATCH_OPTION_INVERT && result {
2305-				return false
2306-			}
2307-		}
2308-	}
2309-	if c.option == MATCH_OPTION_ANY {
2310-		return false
2311-	}
2312-	return true
2313-}
2314-
2315-func (c *AsPathCondition) Name() string { return c.set.name }
2316-
2317-func NewAsPathCondition(c oc.MatchAsPathSet) (*AsPathCondition, error) {
2318-	if c.AsPathSet == "" {
2319-		return nil, nil
2320-	}
2321-	o, err := NewMatchOption(c.MatchSetOptions)
--
3448-}
3449-
3450-type AsPathPrependAction struct {
3451-	asn         uint32
3452-	useLeftMost bool
3453-	repeat      uint8
3454-}
3455-
3456-func (a *AsPathPrependAction) Type() ActionType {
3457-	return ACTION_AS_PATH_PREPEND
3458-}
3459-
3460-func (a *AsPathPrependAction) Apply(path *Path, option *PolicyOptions) (*Path, error) {
3461-	var asn uint32
3462-	if a.useLeftMost {
3463:		aspath := path.GetAsSeqList()
3464-		if len(aspath) == 0 {
3465-			return path, nil
3466-		}
3467-		asn = aspath[0]
3468-		if asn == 0 {
3469-			return path, nil
3470-		}
3471-	} else {
3472-		asn = a.asn
3473-	}
3474-
3475-	confed := option != nil && option.Info != nil && option.Info.Confederation
3476-	path.PrependAsn(asn, a.repeat, confed)
3477-
3478-	return path, nil
3479-}
3480-
3481-func (a *AsPathPrependAction) ToConfig() *oc.SetAsPathPrepend {
3482-	return &oc.SetAsPathPrepend{
3483-		RepeatN: a.repeat,
3484-		As: func() string {
3485-			if a.useLeftMost {
3486-				return "last-as"
3487-			}
3488-			return fmt.Sprintf("%d", a.asn)
3489-		}(),
3490-	}
3491-}
3492-
3493-func (a *AsPathPrependAction) String() string {
3494-	c := a.ToConfig()
3495-	return fmt.Sprintf("prepend %s %d times", c.As, c.RepeatN)
3496-}
3497-
3498-func (a *AsPathPrependAction) MarshalJSON() ([]byte, error) {
3499-	return json.Marshal(a.ToConfig())
3500-}
3501-
3502-// NewAsPathPrependAction creates AsPathPrependAction object.
3503-// If ASN cannot be parsed, nil will be returned.
3504-func NewAsPathPrependAction(action oc.SetAsPathPrepend) (*AsPathPrependAction, error) {
3505-	a := &AsPathPrependAction{
3506-		repeat: action.RepeatN,
3507-	}
3508-	switch action.As {

exec
/usr/bin/bash -lc "for f in findings/F002-gobgp-aspath-set-only/evidence/*/run-record.json; do jq -c '{file: input_filename, stack, verdict:.oracle.verdict, expected_import, before_status:.before_rib.status, after_status:.after_rib.status, stable:.after_rib.stable, received:.after_rib.adj_in.paths|length, accepted:.after_rib.global_rib.paths|length, peer_received:.after_rib.adj_in.paths[0][\"peer-address\"], peer_accepted:.after_rib.global_rib.paths[0][\"peer-address\"]}' \""'$f"; done' in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 0ms:
{"file":"findings/F002-gobgp-aspath-set-only/evidence/allow/run-record.json","stack":{"sha256":"1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975","version":"gobgpd version 4.11.0"},"verdict":"NO_VIOLATION","expected_import":{"203.0.113.0/24":true},"before_status":"COMPLETE","after_status":"COMPLETE","stable":true,"received":1,"accepted":1,"peer_received":"10.0.12.1","peer_accepted":"10.0.12.1"}
{"file":"findings/F002-gobgp-aspath-set-only/evidence/head/run-record.json","stack":{"sha256":"30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942","version":"gobgpd version 4.11.0"},"verdict":"CONSTRAINT_VIOLATION","expected_import":{"198.51.100.0/24":false},"before_status":"COMPLETE","after_status":"COMPLETE","stable":true,"received":1,"accepted":1,"peer_received":"10.0.12.1","peer_accepted":"10.0.12.1"}
{"file":"findings/F002-gobgp-aspath-set-only/evidence/release-repeat/run-record.json","stack":{"sha256":"1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975","version":"gobgpd version 4.11.0"},"verdict":"CONSTRAINT_VIOLATION","expected_import":{"198.51.100.0/24":false},"before_status":"COMPLETE","after_status":"COMPLETE","stable":true,"received":1,"accepted":1,"peer_received":"10.0.12.1","peer_accepted":"10.0.12.1"}
{"file":"findings/F002-gobgp-aspath-set-only/evidence/release/run-record.json","stack":{"sha256":"1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975","version":"gobgpd version 4.11.0"},"verdict":"CONSTRAINT_VIOLATION","expected_import":{"198.51.100.0/24":false},"before_status":"COMPLETE","after_status":"COMPLETE","stable":true,"received":1,"accepted":1,"peer_received":"10.0.12.1","peer_accepted":"10.0.12.1"}
{"file":"findings/F002-gobgp-aspath-set-only/evidence/sequence/run-record.json","stack":{"sha256":"1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975","version":"gobgpd version 4.11.0"},"verdict":"NO_VIOLATION","expected_import":{"198.51.100.0/24":false},"before_status":"COMPLETE","after_status":"COMPLETE","stable":true,"received":1,"accepted":0,"peer_received":"10.0.12.1","peer_accepted":null}

exec
/usr/bin/bash -lc 'sha256sum build/gobgp-main-bin build/gobgp-v4.11.0-bin; cat build/gobgp-main/.git/HEAD' in /home/loging/recrafted-bgp-topo-fuzz
exec
/usr/bin/bash -lc 'PYTHONDONTWRITEBYTECODE=1 python3 findings/F002-gobgp-aspath-set-only/verify_evidence.py' in /home/loging/recrafted-bgp-topo-fuzz
 succeeded in 117ms:
30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942  build/gobgp-main-bin
1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975  build/gobgp-v4.11.0-bin
ref: refs/heads/master

 succeeded in 781ms:
{
  "evidence_root": "/home/loging/recrafted-bgp-topo-fuzz/findings/F002-gobgp-aspath-set-only/evidence",
  "groups": [
    {
      "actual_import": true,
      "as_path_text": "{65010}",
      "bgpd_sha256": "30a2b61c126934b1194a5b56aa2059241d4caad9545d37df343e2fe49b8e3942",
      "expected_import": false,
      "label": "head",
      "verdict": "CONSTRAINT_VIOLATION"
    },
    {
      "actual_import": true,
      "as_path_text": "{65010}",
      "bgpd_sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
      "expected_import": false,
      "label": "release",
      "verdict": "CONSTRAINT_VIOLATION"
    },
    {
      "actual_import": true,
      "as_path_text": "{65010}",
      "bgpd_sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
      "expected_import": false,
      "label": "release-repeat",
      "verdict": "CONSTRAINT_VIOLATION"
    },
    {
      "actual_import": false,
      "as_path_text": "65010",
      "bgpd_sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
      "expected_import": false,
      "label": "sequence",
      "verdict": "NO_VIOLATION"
    },
    {
      "actual_import": true,
      "as_path_text": "65010",
      "bgpd_sha256": "1bb5a33e47867da16bd8b4d3c5ee581b4bbf69c195878f189e47f04f1abf7975",
      "expected_import": true,
      "label": "allow",
      "verdict": "NO_VIOLATION"
    }
  ],
  "scope": "import-policy bypass in local namespaces; no external-live or FIB claim",
  "status": "PASS"
}

codex
**The finding’s core conclusion is supported.** The recorded legal `AS_SET{65010}` has text `{65010}`, which does not match `^0$`; given the recorded policy order, the route should reach the default reject. The three positive records instead show it in the global RIB.

The source explains that result. [GetAsSeqList](/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main/internal/pkg/table/path.go:943) represents the non-sequence segment as `[0]`. The `^0$` expression is compiled into ONLY mode, whose [fast matcher](/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main/internal/pkg/table/policy.go:829) accepts that one-element placeholder as if it were ASN 0. The captured AS_PATH bytes contain ASN 65010, not ASN 0.

The controls have narrower but useful interpretations:

- The release sequence control receives `AS_SEQUENCE[65010]` and rejects it, supporting the expected default-reject behavior for a nonmatching path.
- The release allow-prefix control accepts its route, showing that the earlier prefix permit works. It does not test the AS_SET matcher.
- Both controls use the release binary; they are not separate current-HEAD controls. The release repeat shows the positive behavior again, not a fixed-version comparison.

The five recorded binary hashes agree with [source-identity.json](/home/loging/recrafted-bgp-topo-fuzz/findings/F002-gobgp-aspath-set-only/source-identity.json), and the two local daemon binaries match those hashes. The version string alone does not distinguish them: both identify as 4.11.0. The identity file records HEAD commit `d8432482aa237573e845a47bafcf13dc62249964` and release commit `53ceb78fe284018ce83a92f3039198f0a86dc823`; the hash check does not independently prove either binary’s build provenance.

Treating this as **one placeholder-matching finding** is appropriate. The recorded reproduction establishes ONLY behavior; LEFT_MOST and ORIGIN have related source branches but are not separately established by these runs. The stated public-commit boundary is also appropriate: `f22b5dd3fc1af617a93b7440cc4a6fd7ce585fd9` concerns INCLUDE, while this record concerns ONLY on the recorded current HEAD.

I ran [verify_evidence.py](/home/loging/recrafted-bgp-topo-fuzz/findings/F002-gobgp-aspath-set-only/verify_evidence.py) against the frozen evidence; it returned **PASS** for all five groups. No daemon was run, no files were edited, and no browsing was performed. The evidence remains limited to the recorded local, configuration-gated import behavior; it does not establish FIB or external deployment impact.
hook: Stop
hook: Stop
hook: Stop Failed
hook: Stop Failed
tokens used
35,993
**The finding’s core conclusion is supported.** The recorded legal `AS_SET{65010}` has text `{65010}`, which does not match `^0$`; given the recorded policy order, the route should reach the default reject. The three positive records instead show it in the global RIB.

The source explains that result. [GetAsSeqList](/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main/internal/pkg/table/path.go:943) represents the non-sequence segment as `[0]`. The `^0$` expression is compiled into ONLY mode, whose [fast matcher](/home/loging/recrafted-bgp-topo-fuzz/build/gobgp-main/internal/pkg/table/policy.go:829) accepts that one-element placeholder as if it were ASN 0. The captured AS_PATH bytes contain ASN 65010, not ASN 0.

The controls have narrower but useful interpretations:

- The release sequence control receives `AS_SEQUENCE[65010]` and rejects it, supporting the expected default-reject behavior for a nonmatching path.
- The release allow-prefix control accepts its route, showing that the earlier prefix permit works. It does not test the AS_SET matcher.
- Both controls use the release binary; they are not separate current-HEAD controls. The release repeat shows the positive behavior again, not a fixed-version comparison.

The five recorded binary hashes agree with [source-identity.json](/home/loging/recrafted-bgp-topo-fuzz/findings/F002-gobgp-aspath-set-only/source-identity.json), and the two local daemon binaries match those hashes. The version string alone does not distinguish them: both identify as 4.11.0. The identity file records HEAD commit `d8432482aa237573e845a47bafcf13dc62249964` and release commit `53ceb78fe284018ce83a92f3039198f0a86dc823`; the hash check does not independently prove either binary’s build provenance.

Treating this as **one placeholder-matching finding** is appropriate. The recorded reproduction establishes ONLY behavior; LEFT_MOST and ORIGIN have related source branches but are not separately established by these runs. The stated public-commit boundary is also appropriate: `f22b5dd3fc1af617a93b7440cc4a6fd7ce585fd9` concerns INCLUDE, while this record concerns ONLY on the recorded current HEAD.

I ran [verify_evidence.py](/home/loging/recrafted-bgp-topo-fuzz/findings/F002-gobgp-aspath-set-only/verify_evidence.py) against the frozen evidence; it returned **PASS** for all five groups. No daemon was run, no files were edited, and no browsing was performed. The evidence remains limited to the recorded local, configuration-gated import behavior; it does not establish FIB or external deployment impact.
