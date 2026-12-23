from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime

WEIGHTS = {
    "payment_history": 0.35,
    "utilization": 0.30,
    "credit_age": 0.15,
    "credit_mix": 0.10,
    "new_credit": 0.10,
}

MODEL_NAME = "LAB-SCORE-1.0"


@dataclass(frozen=True)
class TradelineInput:
    account_type: str
    opened_on: date
    closed_on: date | None
    credit_limit: float
    current_balance: float
    status: str
    payment_status: str
    payment_statuses: tuple[str, ...]


@dataclass(frozen=True)
class InquiryInput:
    inquiry_type: str
    inquired_on: date


@dataclass(frozen=True)
class FactorResult:
    name: str
    weight: float
    score: float
    rating: str
    detail: str


@dataclass(frozen=True)
class ScoreResult:
    score: int
    band: str
    factors: tuple[FactorResult, ...]
    model: str = MODEL_NAME


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _rating(score: float) -> str:
    if score >= 90:
        return "excellent"
    if score >= 75:
        return "good"
    if score >= 60:
        return "fair"
    if score >= 40:
        return "poor"
    return "very_poor"


def _years_between(start: date, end: date) -> float:
    return max((end - start).days / 365.25, 0.0)


def payment_history_score(tradelines: Iterable[TradelineInput]) -> tuple[float, str]:
    items = list(tradelines)
    if not items:
        return 45.0, "No tradelines on file; thin-file payment history is scored conservatively."

    periods = 0
    penalty = 0.0
    collections = 0
    for tradeline in items:
        if tradeline.account_type == "collection" or tradeline.status == "collection":
            collections += 1
        statuses = tradeline.payment_statuses or (tradeline.payment_status,)
        for status in statuses:
            periods += 1
            if status == "late_30":
                penalty += 6
            elif status == "late_60":
                penalty += 12
            elif status == "late_90":
                penalty += 22
            elif status in {"charge_off", "collection"}:
                penalty += 34

    penalty += collections * 18
    if periods == 0:
        raw = 70.0 - collections * 18
    else:
        raw = 100.0 - (penalty / periods) * 8.0
    score = _clamp(raw, 0.0, 100.0)
    detail = (
        f"{periods} reported payment periods, {collections} collection accounts, "
        f"penalty units {penalty:.0f}."
    )
    return score, detail


def utilization_score(tradelines: Iterable[TradelineInput]) -> tuple[float, str]:
    revolving = [
        item
        for item in tradelines
        if item.account_type == "credit_card" and item.status == "open" and item.credit_limit > 0
    ]
    if not revolving:
        return 72.0, "No open revolving accounts with limits; utilization is treated as moderate."

    limit_total = sum(item.credit_limit for item in revolving)
    balance_total = sum(max(item.current_balance, 0.0) for item in revolving)
    utilization = balance_total / limit_total if limit_total else 1.0
    if utilization <= 0.09:
        score = 100.0
    elif utilization <= 0.29:
        score = 86.0
    elif utilization <= 0.49:
        score = 66.0
    elif utilization <= 0.74:
        score = 42.0
    elif utilization <= 0.99:
        score = 22.0
    else:
        score = 8.0
    detail = (
        f"Revolving utilization is {utilization:.1%} "
        f"(${balance_total:,.0f} of ${limit_total:,.0f} across {len(revolving)} cards)."
    )
    return score, detail


def credit_age_score(tradelines: Iterable[TradelineInput], as_of: date) -> tuple[float, str]:
    items = list(tradelines)
    if not items:
        return 18.0, "No account history is available to measure credit age."

    ages = [_years_between(item.opened_on, item.closed_on or as_of) for item in items]
    oldest = max(ages)
    average = sum(ages) / len(ages)
    oldest_score = _clamp((oldest / 10.0) * 100.0, 0.0, 100.0)
    average_score = _clamp((average / 7.0) * 100.0, 0.0, 100.0)
    score = 0.6 * oldest_score + 0.4 * average_score
    detail = f"Oldest account is {oldest:.1f} years; average age is {average:.1f} years."
    return score, detail


def credit_mix_score(tradelines: Iterable[TradelineInput]) -> tuple[float, str]:
    types = {item.account_type for item in tradelines if item.account_type != "collection"}
    mapping = {0: 18.0, 1: 48.0, 2: 72.0, 3: 90.0}
    score = mapping.get(len(types), 100.0)
    label = ", ".join(sorted(types)) if types else "none"
    return score, f"Credit mix includes {len(types)} account types: {label}."


def new_credit_score(
    inquiries: Iterable[InquiryInput],
    tradelines: Iterable[TradelineInput],
    as_of: date,
) -> tuple[float, str]:
    hard = [
        item
        for item in inquiries
        if item.inquiry_type == "hard" and (as_of - item.inquired_on).days <= 730
    ]
    recent_accounts = [
        item for item in tradelines if (as_of - item.opened_on).days <= 365
    ]
    score = _clamp(100.0 - len(hard) * 9.0 - len(recent_accounts) * 6.0, 0.0, 100.0)
    detail = (
        f"{len(hard)} hard inquiries in 24 months and "
        f"{len(recent_accounts)} accounts opened in the last 12 months."
    )
    return score, detail


def score_band(score: int) -> str:
    if score >= 800:
        return "exceptional"
    if score >= 740:
        return "very_good"
    if score >= 670:
        return "good"
    if score >= 580:
        return "fair"
    return "poor"


def calculate_score(
    tradelines: Iterable[TradelineInput],
    inquiries: Iterable[InquiryInput],
    as_of: date | None = None,
) -> ScoreResult:
    as_of = as_of or date.today()
    tradeline_list = list(tradelines)
    inquiry_list = list(inquiries)

    payment, payment_detail = payment_history_score(tradeline_list)
    utilization, utilization_detail = utilization_score(tradeline_list)
    age, age_detail = credit_age_score(tradeline_list, as_of)
    mix, mix_detail = credit_mix_score(tradeline_list)
    new_credit, new_credit_detail = new_credit_score(inquiry_list, tradeline_list, as_of)

    raw_factors = (
        ("payment_history", payment, payment_detail),
        ("utilization", utilization, utilization_detail),
        ("credit_age", age, age_detail),
        ("credit_mix", mix, mix_detail),
        ("new_credit", new_credit, new_credit_detail),
    )
    factors = tuple(
        FactorResult(
            name=name,
            weight=WEIGHTS[name],
            score=round(value, 2),
            rating=_rating(value),
            detail=detail,
        )
        for name, value, detail in raw_factors
    )
    weighted = sum(factor.score * factor.weight for factor in factors)
    score = int(round(_clamp(300 + weighted * 5.5, 300, 850)))
    return ScoreResult(score=score, band=score_band(score), factors=factors)


def utcnow() -> datetime:
    return datetime.utcnow()
