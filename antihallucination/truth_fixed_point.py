"""真理的自我指涉：克里普克最小不动点。

对象层裁决来自 FactGate（外部锚点）。元层句子只许引用已经算完的裁决，
并且只能从 unverifiable 升到 verified / contradicted，不能来回翻转。

    V₀              = 外部锚点裁决
    Vₙ₊₁(「φ 为真」) = Vₙ(φ)
    Vₙ₊₁(「φ 为假」) = 对调 Vₙ(φ) 的 verified / contradicted
    直到 Vₙ₊₁ = Vₙ

本句自指、互引成环、或引用的对象层仍无证据，停在 unverifiable（无地面）。
元层结果不写回 GateReport，因此不进入信息素的 hallucination_rate。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from .fact_gate import (
    ClaimExtractor, Evidence, GateReport, _split_sentences,
)

# 较长的否定词放前面，避免「不成立」被更短的词截断。
_FALSE_MARKERS = ("已被证伪", "已证伪", "被证伪", "不成立", "是假的", "为假", "为伪")
_TRUE_MARKERS = ("已被验证", "已验证", "已被证实", "已证实", "是真的", "为真")
_SELF = re.compile(r"本句|此句|这句话|该句|本断言")
_PREV = re.compile(r"上一句|上一条")
_QUOTE = re.compile(r"「([^」]{1,80})」")


@dataclass
class MetaClaim:
    """一句谈论真值的元断言。target 只指向更低的一层。"""

    id: str
    text: str
    polarity: str          # "true"：断言目标为真；"false"：断言目标为假
    target: str            # self / missing / subject:<锚点> / meta:<id>
    stage: Optional[int] = None


@dataclass
class MetaVerdict:
    claim: MetaClaim
    status: str = "unverifiable"
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "id": self.claim.id,
            "text": self.claim.text,
            "polarity": self.claim.polarity,
            "target": self.claim.target,
            "stage": self.claim.stage,
            "status": self.status,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class TruthFixedPoint:
    """最小不动点。对象层原样保留，元层是另一次裁决。"""

    object_report: Optional[GateReport] = None
    meta: List[MetaVerdict] = field(default_factory=list)
    iterations: int = 0
    ungrounded: List[str] = field(default_factory=list)

    @property
    def grounded_hallucination_rate(self) -> Optional[float]:
        """已落地的元断言里，被证伪的比例。无地面的不计入。"""
        judged = [v for v in self.meta if v.status != "unverifiable"]
        if not judged:
            return None
        contradicted = sum(1 for v in judged if v.status == "contradicted")
        return contradicted / len(judged)

    def to_dict(self) -> dict:
        rate = self.grounded_hallucination_rate
        return {
            "iterations": self.iterations,
            "ungrounded": list(self.ungrounded),
            "grounded_hallucination_rate": None if rate is None else round(rate, 4),
            "meta": [v.to_dict() for v in self.meta],
        }

    def summary(self) -> str:
        rate = self.grounded_hallucination_rate
        rate_s = "none" if rate is None else f"{rate:.2f}"
        return (
            f"TruthFixedPoint iterations={self.iterations} "
            f"meta={len(self.meta)} ungrounded={len(self.ungrounded)} "
            f"grounded_rate={rate_s}"
        )


def _first_at(sentence: str, words: tuple) -> Optional[int]:
    found = [sentence.find(w) for w in words if w in sentence]
    return min(found) if found else None


def _polarity(sentence: str) -> Optional[str]:
    false_at = _first_at(sentence, _FALSE_MARKERS)
    true_at = _first_at(sentence, _TRUE_MARKERS)
    if false_at is None and true_at is None:
        return None
    if false_at is None:
        return "true"
    if true_at is None:
        return "false"
    return "false" if false_at <= true_at else "true"


def _subject_target(text: str) -> Optional[str]:
    claims = ClaimExtractor().extract(text)
    if not claims:
        return None
    return f"subject:{claims[0].subject}"


def extract_meta_claims(text: str) -> List[MetaClaim]:
    """从文本抽出谈论真值的句子。没有真值词的句子留在对象层。"""
    if not text:
        return []
    raw: List[tuple] = []
    for _s, _e, sentence in _split_sentences(text):
        polarity = _polarity(sentence)
        if polarity is None:
            continue
        if _SELF.search(sentence):
            raw.append((sentence, polarity, "self"))
        elif _PREV.search(sentence):
            raw.append((sentence, polarity, "prev"))
        else:
            quoted = _QUOTE.search(sentence)
            if quoted:
                raw.append((sentence, polarity, ("quote", quoted.group(1))))
            else:
                subject = _subject_target(sentence)
                raw.append((sentence, polarity, ("subject", subject) if subject else "missing"))

    claims: List[MetaClaim] = []
    for i, (sentence, polarity, ref) in enumerate(raw):
        mid = f"m{i}"
        if ref == "self" or ref == "missing":
            target = ref
        elif ref == "prev":
            target = f"meta:m{i - 1}" if i else "missing"
        elif isinstance(ref, tuple) and ref[0] == "quote":
            fragment = ref[1]
            other = next(
                (f"meta:m{j}" for j, (sent, _p, _r) in enumerate(raw)
                 if j != i and fragment in sent),
                None,
            )
            target = other or _subject_target(fragment) or "missing"
        else:
            target = ref[1] or "missing"
        claims.append(MetaClaim(mid, sentence, polarity, target))
    return claims


def _object_status(report: Optional[GateReport]) -> dict:
    """同一锚点多条对象断言：证伪优先于证实，都没有则无证据。"""
    buckets: dict = {}
    if report is None:
        return buckets
    for verdict in report.claims:
        subject = (verdict.claim.subject or "").lower()
        if not subject:
            continue
        buckets.setdefault(subject, []).append(verdict.status)
    out = {}
    for subject, statuses in buckets.items():
        if "contradicted" in statuses:
            out[subject] = "contradicted"
        elif "verified" in statuses:
            out[subject] = "verified"
        else:
            out[subject] = "unverifiable"
    return out


def _flip(status: str) -> str:
    if status == "verified":
        return "contradicted"
    if status == "contradicted":
        return "verified"
    return "unverifiable"


def _lookup(claim: MetaClaim, status: dict, objects: dict) -> str:
    """只读更低层。指向自己、缺目标、或目标仍无地面 → unverifiable。"""
    target = claim.target
    if target in ("self", "missing", f"meta:{claim.id}"):
        return "unverifiable"
    if target.startswith("subject:"):
        return objects.get(target[len("subject:"):].lower(), "unverifiable")
    if target.startswith("meta:"):
        return status.get(target[len("meta:"):], "unverifiable")
    return "unverifiable"


def _stage_of(claim: MetaClaim, claims: dict, status: dict, stack: set) -> Optional[int]:
    if status.get(claim.id) == "unverifiable":
        return None
    if claim.id in stack:
        return None
    target = claim.target
    if target.startswith("subject:"):
        return 1
    if target.startswith("meta:"):
        inner = claims.get(target[len("meta:"):])
        if inner is None:
            return None
        depth = _stage_of(inner, claims, status, stack | {claim.id})
        return None if depth is None else depth + 1
    return None


def settle(report: Optional[GateReport], metas: List[MetaClaim]) -> TruthFixedPoint:
    """从对象层裁决单调上升到最小不动点。"""
    objects = _object_status(report)
    status = {m.id: "unverifiable" for m in metas}
    iterations = 0
    if metas:
        for _ in range(len(metas) + 1):
            iterations += 1
            changed = False
            for claim in metas:
                if status[claim.id] != "unverifiable":
                    continue
                depended = _lookup(claim, status, objects)
                if depended == "unverifiable":
                    continue
                landed = depended if claim.polarity == "true" else _flip(depended)
                if landed == "unverifiable":
                    continue
                status[claim.id] = landed
                changed = True
            if not changed:
                break

    by_id = {m.id: m for m in metas}
    verdicts: List[MetaVerdict] = []
    for claim in metas:
        landed = status[claim.id]
        claim.stage = _stage_of(claim, by_id, status, set())
        evidence: List[Evidence] = []
        if landed != "unverifiable":
            evidence.append(Evidence(
                "truth_stage", claim.target, claim.target, landed == "verified",
            ))
        verdicts.append(MetaVerdict(claim, landed, evidence))

    return TruthFixedPoint(
        object_report=report,
        meta=verdicts,
        iterations=iterations,
        ungrounded=[m.id for m in metas if status[m.id] == "unverifiable"],
    )


def truth_fixed_point(text: str, report: Optional[GateReport] = None) -> TruthFixedPoint:
    """文本里的真值句 + 对象层 GateReport → 最小不动点。"""
    return settle(report, extract_meta_claims(text))


__all__ = [
    "MetaClaim", "MetaVerdict", "TruthFixedPoint",
    "extract_meta_claims", "settle", "truth_fixed_point",
]
