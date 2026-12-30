"""第⑥层：采样一致性幻觉估计 (SelfCheckGPT 蛙客版)。

把④层「双向乘积衰减」里拍的幻觉率，换成实测的采样一致性幻觉率。

SelfCheckGPT 学术算法：
    采样 N 次（temperature 扰动）
      → 每个采样提取原子断言（复用 fact_gate.ClaimExtractor 正则锚点，确定性）
      → 每条断言判断是否被其他 N-1 个采样支持（LLM 双向蕴含 / 硬匹配兜底）
      → 幻觉率 = 不被支持的断言数 / 总断言数
      → 喂给④层 check_bidirectional_convergence 的 measured_*_rate

设计原则（继承 fact_gate）：
    确定性优先 —— 提取用正则（不引入新幻觉源），无 entail_fn 时裁决用硬匹配；
    LLM 蕴含可插拔 —— entail_fn 由调用方注入，本模块零第三方依赖（不 import 后端）。

用法：
    from antihallucination.selfcheck import SelfCheckGPT, make_entail_fn

    # 无后端（硬匹配兜底）
    rate = SelfCheckGPT().evaluate(responses).hallucination_rate

    # 有后端（LLM 双向蕴含）
    entail = make_entail_fn(backend)
    rate = SelfCheckGPT(entail_fn=entail).evaluate(responses).hallucination_rate
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional

from .fact_gate import Claim, ClaimExtractor, _hard_match

# (statement, context) -> True(支持) / False(不支持) / None(无法确定)
EntailFn = Callable[[str, str], Optional[bool]]


# ── Data models ──────────────────────────────────────────────────────

@dataclass
class SampleClaims:
    """单个采样的断言集合。"""
    response: str = ""
    claims: List[Claim] = field(default_factory=list)


@dataclass
class SelfCheckResult:
    """采样一致性幻觉估计结果。"""
    samples: List[SampleClaims] = field(default_factory=list)
    total_claims: int = 0
    supported: int = 0            # 被其他采样支持的断言数
    unsupported: int = 0          # 不被支持（含无法确定）的断言数
    hallucination_rate: float = 0.0   # 0.0~1.0，可直接喂给④层
    per_sample_supported: List[int] = field(default_factory=list)  # 每个采样的 supported 数

    @property
    def per_sample_rates(self) -> List[float]:
        """每个采样各自的幻觉率（无断言的采样计 0.0）。"""
        out = []
        for s, sup in zip(self.samples, self.per_sample_supported):
            n = len(s.claims)
            out.append((n - sup) / n if n else 0.0)
        return out

    def to_dict(self) -> dict:
        return {
            "samples": len(self.samples),
            "total_claims": self.total_claims,
            "supported": self.supported,
            "unsupported": self.unsupported,
            "hallucination_rate": round(self.hallucination_rate, 4),
            "per_sample_rates": [round(r, 4) for r in self.per_sample_rates],
        }

    def summary(self) -> str:
        return (
            f"SelfCheck[{len(self.samples)} samples] "
            f"{self.supported}/{self.total_claims} supported | "
            f"hallucination_rate={self.hallucination_rate:.3f}"
        )


# ── Entailment prompt（LLM 双向蕴含）──────────────────────────────────

_ENTAIL_PROMPT = """判断下面的陈述是否被给定上下文所支持（蕴含）。

上下文（模型的其他采样输出，彼此独立）：
{context}

陈述：
{statement}

请仅回答以下三者之一：
[支持] — 上下文明确支持该陈述
[不支持] — 上下文与该陈述矛盾
[无法确定] — 上下文不足以判断
"""


def _parse_entail(verdict: str) -> Optional[bool]:
    """解析 LLM 蕴含裁决 → True / False / None。"""
    v = (verdict or "").strip()
    if not v:
        return None
    if "无法确定" in v or "不确定" in v or "n/a" in v.lower() or "unknown" in v.lower():
        return None
    if "不支持" in v or "矛盾" in v or "否" in v or v.lower().startswith("no"):
        return False
    if "支持" in v or "是" in v or v.lower().startswith("yes") or v.lower().startswith("true"):
        return True
    return None


def make_entail_fn(backend, max_context_chars: int = 4000) -> EntailFn:
    """把任意 LLM backend 包装成 entail_fn。

    backend 需提供 .chat(messages) → str 或 __call__(prompt) → str。
    """
    chat = getattr(backend, "chat", None)
    call = getattr(backend, "__call__", None)

    def entail_fn(statement: str, context: str) -> Optional[bool]:
        prompt = _ENTAIL_PROMPT.format(
            context=context[:max_context_chars],
            statement=statement[:500],
        )
        try:
            if chat is not None:
                verdict = chat([{"role": "user", "content": prompt}])
            elif call is not None:
                verdict = call(prompt)
            else:
                return None
        except Exception:
            return None
        return _parse_entail(verdict if isinstance(verdict, str) else str(verdict))

    return entail_fn


# ── SelfCheckGPT ─────────────────────────────────────────────────────

class SelfCheckGPT:
    """采样一致性幻觉估计器（SelfCheckGPT 蛙客版）。

    提取用 ClaimExtractor（确定性正则），蕴含判断用注入的 entail_fn
    （LLM 双向蕴含）；无 entail_fn 时回退到断言级硬匹配（零模型依赖）。
    """

    def __init__(
        self,
        entail_fn: Optional[EntailFn] = None,
        extractor: Optional[ClaimExtractor] = None,
    ):
        self.entail_fn = entail_fn
        self.extractor = extractor or ClaimExtractor()

    # ── Main API ──

    def evaluate(self, responses: List[str]) -> SelfCheckResult:
        """对 N 个采样做一致性幻觉估计。

        Args:
            responses: 同一 prompt 的 N 次采样输出（N >= 2 才有意义）。

        Returns:
            SelfCheckResult，其中 hallucination_rate 可直接喂给④层。
        """
        if not responses:
            return SelfCheckResult()

        samples = [SampleClaims(r, self._extract(r)) for r in responses]
        total_claims = sum(len(s.claims) for s in samples)
        if total_claims == 0:
            return SelfCheckResult(samples=samples, total_claims=0)

        supported = 0
        per_sample_supported: List[int] = []
        for i, sample in enumerate(samples):
            others = [responses[j] for j in range(len(responses)) if j != i]
            context = "\n".join(others)
            sup_i = 0
            for claim in sample.claims:
                if self._judge(claim, context) is True:
                    supported += 1
                    sup_i += 1
            per_sample_supported.append(sup_i)

        unsupported = total_claims - supported
        rate = unsupported / total_claims
        return SelfCheckResult(
            samples=samples,
            total_claims=total_claims,
            supported=supported,
            unsupported=unsupported,
            hallucination_rate=rate,
            per_sample_supported=per_sample_supported,
        )

    # ── Internal ──

    def _extract(self, response: str) -> List[Claim]:
        try:
            return self.extractor.extract(response)
        except Exception:
            return []

    def _judge(self, claim: Claim, context: str) -> Optional[bool]:
        """判断单条断言是否被上下文支持。

        优先 entail_fn（LLM 双向蕴含），失败/未注入则回退硬匹配。
        """
        if self.entail_fn is not None:
            try:
                return self.entail_fn(claim.text, context)
            except Exception:
                pass
        return _hard_match(claim, context)


def selfcheck_hallucination_rate(
    responses: List[str],
    entail_fn: Optional[EntailFn] = None,
) -> float:
    """便捷入口：直接返回幻觉率（0.0~1.0）。"""
    return SelfCheckGPT(entail_fn=entail_fn).evaluate(responses).hallucination_rate


def sample_and_estimate(
    backend,
    messages: List[dict],
    n: int = 5,
    entail_fn: Optional[EntailFn] = None,
    base_temperature: float = 0.5,
) -> SelfCheckResult:
    """采样 N 次并估算幻觉率 —— 从 backend 到幻觉率的完整闭环。

    Args:
        backend: LLM backend，需提供 .chat(messages) → str。
        messages: 消息列表（同一 prompt）。
        n: 采样次数（2~7）。
        entail_fn: 蕴含判断函数；None 则用硬匹配兜底。
        base_temperature: 起始采样温度（逐样本微降以增加多样性）。

    Returns:
        SelfCheckResult，hallucination_rate 可直接喂给④层 measured_*_rate。
    """
    n = max(2, min(n, 7))
    responses: List[str] = []
    orig_temp = getattr(backend, "temperature", 0.1)
    step = max(0.03, (base_temperature - 0.1) / max(1, n - 1))

    for i in range(n):
        try:
            setattr(backend, "temperature", max(0.1, base_temperature - i * step))
            responses.append(backend.chat(messages))
        except Exception:
            continue
        finally:
            setattr(backend, "temperature", orig_temp)

    return SelfCheckGPT(entail_fn=entail_fn).evaluate(responses)


__all__ = [
    "SampleClaims", "SelfCheckResult", "SelfCheckGPT",
    "EntailFn", "make_entail_fn", "selfcheck_hallucination_rate",
    "sample_and_estimate",
]
