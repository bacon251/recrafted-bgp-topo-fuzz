# 实验发现索引

每个目录独立保存拓扑、实际配置、输入/模板、中间文件、原始证据、复现脚本和核验器。分类严格区分本地语义缺陷、管理面 bug-only 与外部安全问题；尚未声称全球首创。

六案的反向成因分析、配置/模板/Oracle 改进及“发现漏洞→补通用能力→发现新漏洞”的闭环见 [漏洞反向分析驱动的实验方法](../todo/08-bug-driven-fuzzing-method.md)。该文档区分已接入能力与 PENDING 设计，不把 finding 专用场景冒充通用生成器。扩展前后的具体判定范围和基础属性修改方式见 [Oracle 与模板指南](../todo/09-oracle-template-guide.md)。

| ID | 协议栈 | 缺陷 | 范围 | 入口 |
|---|---|---|---|---|
| F001 | GoBGP 当前 HEAD | AS 0 prepend 生成并传播保留 AS | runtime-confirmed，config-gated | [说明](F001-gobgp-as0-prepend/README.md) |
| F002 | GoBGP 当前 HEAD / v4.11.0 | AS_SET 占位 0 导致 ONLY 过滤误匹配 | runtime-confirmed，import 约束绕过 | [说明](F002-gobgp-aspath-set-only/README.md) |
| ~~F003~~ | GoBGP 历史快照 | 结构化 AddPath 管理面记录 | **已排除：用户明确不认可 gRPC 管理权限问题，不计漏洞** | [历史记录](F003-gobgp-structured-zero-aspath/README.md) |

| F004 | FRR master `8444060a` | 聚合 route-map 重扫与撤销后残留 community | runtime-confirmed，固定多阶段重放 | [说明](F004-frr-aggregate-community-rescan/README.md) |
| F005 | FRR master `8444060a` | 普通 peer 的 set 引用 community-list 更新后仍保留旧属性 | runtime-confirmed，主框架双 replay | [说明](F005-frr-community-list-update/README.md) |
| F006 | GoBGP master `d8432482` | 无关 EC REMOVE 错误删除全部 non-transitive EC | runtime-confirmed，两次独立重放与无动作对照 | [说明](F006-gobgp-ext-community-remove/README.md) |
| F007 | FRR master `8444060a` | eBGP ORIGINATOR_ID 绕过显式 treat-as-withdraw | runtime-confirmed，双 replay 与同输入无配置对照 | [说明](F007-frr-path-attribute-withdraw/README.md) |

F004/F005/F007 已在 FRR master `8444060ab1c69bd9627b2a665a704c41b1e60d27` 复验。GoBGP F001/F002/F006 对应 master `d8432482aa237573e845a47bafcf13dc62249964`。每个栈均有三个独立的 runtime-confirmed 候选；公开查重是有限范围，不等同于全球首创证明。历史复现、工具错误和同一根因的变体不按新漏洞计数。
