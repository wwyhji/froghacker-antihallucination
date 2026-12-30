# antihallucination-oss 文件清单与剥离说明

> 生成日期：2026-10-26（2026-12-30 同步自 `tools/antihallucination/` 最新版）
> 来源仓库：`D:\froghacker`（蛙客 v5.2+，主仓库为专有软件）

## 一、开源内容（本仓库）

| 文件 | 能力 | 来源 |
|------|------|------|
| `antihallucination/__init__.py` | 四层抗幻觉体系（生成式约束 / 判别式代数 / 信息守恒 / 双向乘积衰减） + `HallucinationGuard` 编排 | `tools/antihallucination/__init__.py` |
| `antihallucination/fact_gate.py` | 第⑤层 FactGate（原子断言提取 → 证据绑定 → 确定性裁决 → 分级门控；含 `source_text` 原文硬匹配 provider 与语义蕴含兜底） | `tools/antihallucination/fact_gate.py` |
| `antihallucination/selfcheck.py` | 第⑥层 SelfCheckGPT 采样一致性幻觉估计（采样 N 次 → 断言跨样本支持率 → 实测幻觉率，可喂给第④层 `measured_*_rate`） | `tools/antihallucination/selfcheck.py` |
| `antihallucination/truth_fixed_point.py` | 真值自指：克里普克最小不动点（元层真值断言只引用已裁决对象层，单调升至不动点） | `tools/antihallucination/truth_fixed_point.py` |

## 二、剥离内容（**不在**本仓库，平台耦合 / 专利）

| 位置 | 剥离内容 | 原因 |
|------|---------|------|
| `fact_gate.py` `_provider_kb` | KB 知识库证据源（`tools.kb.store`） | 平台 KB 存储依赖 |
| `fact_gate.py` `_provider_cve` | CVE 数据库证据源（`tools.vuln_dispatch`） | 平台漏洞调度依赖 |
| `fact_gate.py` `_provider_verdict_port` | 裁决口账本证据源（`tools.verdict_port`） | 平台账本依赖 |
| `fact_gate.py` `_extract_structures` | 攻击链结构断言提取（lazy import `math_bridge`） | 依赖主仓库数学引擎桥 |
| `__init__.py` `math_bridge` import | 反幻觉 × 数学引擎桥接（攻击链 → Petri 网不变量裁决） | 专利04 数学引擎 |
| `fact_gate.py` 2 处 | `tools.swallow_trap` | 平台错误记录 → 标准库 `logging` |
| `__init__.py` 末尾 | `tools.core.cli_registry` CLI 注册入口 | 平台 CLI 架构 |

## 三、改写说明

1. 删除 `_provider_kb` + `_provider_cve` + `_provider_verdict_port`（平台特定证据源）。
2. `default_providers` 保留 4 个纯标准库 provider：`source_text`（证据原文硬匹配）/ `tool_stdout`（工具输出）/ `file_content`（文件内容）/ `math_verify`（注入的确定性结果）。
3. `_ROUTING` 里 cve/version 缺 provider 时 `EvidenceBinder.bind` 自动跳过（`if not fn: continue`），不报错。
4. 用户可用 `register_provider("kb_entry", my_fn)` 接入自己的数据源——剥离不损失扩展性。
5. `swallow_trap` → `logging`；删除 CLI 注册入口，保留 `if __name__ == "__main__"`。
6. `selfcheck.py` / `truth_fixed_point.py` 仅改 import 路径（`tools.antihallucination.*` → 相对导入），逻辑原样。

## 四、与专利04 的关系

本仓库**不引用任何数学引擎**（`_provider_math` 是读取 context 注入的已算结果，非 import 数学引擎；
`math_bridge` 已整体剥离），与专利04 零交集。专利保留声明见 NOTICE。
