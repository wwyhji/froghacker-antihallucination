# FrogHacker Antihallucination 🧠

<div align="center">

**算法抗幻觉（开源版）** — 六层确定性验证 · FactGate 事实断言裁决 · SelfCheckGPT 采样一致性

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](./pyproject.toml)
[![零依赖](https://img.shields.io/badge/依赖-纯标准库-important.svg)]()
[![Release](https://img.shields.io/badge/release-v0.2.0-blue.svg)](https://github.com/wwyhji/froghacker-antihallucination/releases)

响应时代号召，开源蛙客网络安全分析自动化平台的**算法抗幻觉模块**。

</div>

## English

**Algorithmic anti-hallucination for LLM outputs — deterministic, zero-dependency Python.**

No second LLM is called to check the first. Structural and algorithmic layers shrink the probability that a factual-looking claim is wrong:

| Layer | File | What it does |
|-------|------|--------------|
| ① Generative constraints | `__init__.py` | Structured templates shrink the LLM output space |
| ② Discriminant algebra | `__init__.py` | Pure algorithm verification `(inputs, output) -> bool` |
| ③ Information conservation | `__init__.py` | Output information ≤ source information |
| ④ Bidirectional product decay | `__init__.py` | P(false convergence) = P(A wrong) × P(B compatibly wrong) |
| ⑤ FactGate | `fact_gate.py` | Split output into atomic claims → bind external evidence → deterministic verdict (verified / contradicted / unverifiable) → graded gating |
| ⑥ SelfCheckGPT | `selfcheck.py` | Sample N times → per-claim cross-sample support → measured hallucination rate, fed back into layer ④ |

Plus `truth_fixed_point.py`: a Kripke least-fixed-point for meta-level truth statements (only grounded object-level verdicts can support meta claims; self-reference stays unverifiable).

```bash
git clone https://github.com/wwyhji/froghacker-antihallucination.git
cd froghacker-antihallucination
python -c "import antihallucination as a; print(a.SelfCheckGPT().evaluate(['漏洞 CVE-2021-44228 影响 Log4j 2.x', 'CVE-2021-44228 是 Log4Shell 漏洞']).summary())"
```

Apache-2.0. Patent-pending mathematical engines are intentionally out of scope (see [NOTICE](./NOTICE)).

## 这是什么

蛙客（FrogHacker）的安全分析输出**不靠 LLM 可靠性，靠确定性算法验证**。本仓库开源其中的抗幻觉核心：

> **LLM 输出里以事实身份呈现的断言 ⊆ 已验证断言集** —— 这是结构保证，不是概率保证。

| 组件 | 作用 |
|------|------|
| 四层体系（`__init__.py`） | ①生成式约束 ②判别式代数 ③信息守恒 ④双向乘积衰减，逐层收缩系统错误概率 |
| FactGate（`fact_gate.py`） | 第⑤层：LLM 输出拆原子断言 → 绑外部证据 → 确定性裁决 → 分级门控 |
| SelfCheckGPT（`selfcheck.py`） | 第⑥层：采样 N 次 → 断言跨样本一致性 → 实测幻觉率（可喂给第④层替换启发式概率） |
| TruthFixedPoint（`truth_fixed_point.py`） | 真值自指：克里普克最小不动点，元层真值句只引用已裁决对象层 |

核心公式：

```
P(系统输出错误) ≤ min(生成式不完备, 判别式遗漏, 信息守恒误判, 双向汇合假匹配)
```

## 🗺️ 蛙客开源仓库导航

蛙客平台按能力拆为五个独立仓库，本仓库是其中的**算法抗幻觉模块**：

| 仓库 | 定位 |
|------|------|
| [froghacker-defense](https://github.com/wwyhji/froghacker-defense) | 防御端（蓝队）：检测规则 / 蜜罐 / IDS / 防火墙 / 加固 |
| [froghacker-reveng](https://github.com/wwyhji/froghacker-reveng) | 逆向关联追踪引擎：APK 逆向找 key |
| [froghacker-ant-swarm](https://github.com/wwyhji/froghacker-ant-swarm) | 蚁群协作调度底座：多 Agent 任务分配 |
| **[froghacker-antihallucination](https://github.com/wwyhji/froghacker-antihallucination)** | 算法抗幻觉：确定性验证 + 事实断言裁决（本仓库） |
| [froghacker-audit](https://github.com/wwyhji/froghacker-audit) | 代码静态安全审计：regex + AST 污点 |

## ✨ 特性

- **四层确定性验证** — 结构化模板 / 纯算法判别 / 信息守恒安全阀 / 乘积衰减，全部无 LLM 参与
- **FactGate 断言裁决** — 输出拆成原子断言，逐条裁决 `verified / contradicted / unverifiable`
- **分级门控** — fact/observation 无证据即删除，conclusion 降级标注「未验证假设」，action 保留标注
- **可插拔证据源** — 内置 3 个纯标准库 provider，`register_provider()` 接入自己的数据源
- **零依赖** — 纯 Python 标准库（re / hashlib / math / dataclasses）

## 🚀 快速上手

### 四层抗幻觉

```python
from antihallucination import HallucinationGuard

guard = HallucinationGuard()
verdict = guard.evaluate(
    output="flag{abc}",
    inputs={"pattern": "flag"},
    expected_type="flag",
    operation="grep",
)
print(verdict.risk_level.value)   # safe / low / medium / high / critical
print(verdict.reason)             # 哪一层触发警告
```

### FactGate 事实断言裁决

```python
from antihallucination import FactGate

fg = FactGate(domain="web")
report = fg.gate(
    "Apache 2.4.49 存在路径穿越漏洞。",
    context={"report_text": "Apache 2.4.49 存在路径穿越漏洞。"}  # 工具实测输出
)
for v in report.claims:
    print(v.claim.subject, "→", v.status)   # verified / contradicted / unverifiable
print(report.filtered_output)               # 门控后的干净输出
```

### 自定义证据源

```python
from antihallucination import register_provider, Evidence

def my_kb_provider(claim, context):
    # 接入你自己的知识库 / CVE 数据库 / 任意数据源
    if claim.subject in my_db:
        return Evidence("kb_entry", my_db[claim.subject], "my_kb", True)
    return None

register_provider("kb_entry", my_kb_provider)
```

## 🏗️ 架构

```
LLM 输出文本
  → ClaimExtractor  拆原子断言 + 分类（fact/observation/conclusion/action）
  → EvidenceBinder  按类型路由 provider 取外部证据（tool_stdout/file_content/math_verify/自定义）
  → FactVerifier    确定性裁决（硬匹配，不经过 LLM）
  → Gate            分级门控 → 干净输出 + GateReport
```

## 📁 目录结构

```
froghacker-antihallucination/
├── LICENSE               Apache-2.0
├── NOTICE                专利保留声明
├── MANIFEST.md           文件清单与剥离说明
├── pyproject.toml        打包配置
└── antihallucination/
    ├── __init__.py           四层抗幻觉体系
    ├── fact_gate.py          FactGate 事实断言裁决（第⑤层）
    ├── selfcheck.py          SelfCheckGPT 采样一致性幻觉估计（第⑥层）
    └── truth_fixed_point.py  真值自指：克里普克最小不动点
```

## 🛡️ 专利保护与开源边界

本仓库**不引用任何数学引擎**，与专利04「知识库结构自检」零交集。为明确起见，专利保留声明见 [NOTICE](./NOTICE)。

## 📄 许可证

Apache License 2.0，© 2026 FrogHacker (wwyhji)。专利保留声明见 [NOTICE](./NOTICE)。
