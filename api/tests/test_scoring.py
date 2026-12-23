from datetime import date

from app.scoring import InquiryInput, TradelineInput, calculate_score

AS_OF = date(2026, 12, 1)


def _card(**overrides) -> TradelineInput:
    data = dict(
        account_type="credit_card",
        opened_on=date(2016, 1, 1),
        closed_on=None,
        credit_limit=10000,
        current_balance=800,
        status="open",
        payment_status="current",
        payment_statuses=tuple(["current"] * 18),
    )
    data.update(overrides)
    return TradelineInput(**data)


def test_score_is_deterministic_and_in_range():
    tradelines = [
        _card(),
        TradelineInput(
            account_type="mortgage",
            opened_on=date(2014, 6, 1),
            closed_on=None,
            credit_limit=240000,
            current_balance=160000,
            status="open",
            payment_status="current",
            payment_statuses=tuple(["current"] * 18),
        ),
        TradelineInput(
            account_type="auto_loan",
            opened_on=date(2020, 3, 1),
            closed_on=None,
            credit_limit=22000,
            current_balance=9000,
            status="open",
            payment_status="current",
            payment_statuses=tuple(["current"] * 18),
        ),
    ]
    inquiries = [InquiryInput(inquiry_type="soft", inquired_on=date(2026, 11, 1))]
    first = calculate_score(tradelines, inquiries, as_of=AS_OF)
    second = calculate_score(tradelines, inquiries, as_of=AS_OF)
    assert first.score == second.score
    assert 300 <= first.score <= 850
    assert first.score >= 740
    assert {factor.name for factor in first.factors} == {
        "payment_history",
        "utilization",
        "credit_age",
        "credit_mix",
        "new_credit",
    }
    assert abs(sum(factor.weight for factor in first.factors) - 1.0) < 1e-9


def test_poor_history_scores_lower_than_clean_file():
    clean = calculate_score([_card()], [], as_of=AS_OF)
    dirty = calculate_score(
        [
            _card(
                current_balance=9800,
                payment_status="late_90",
                payment_statuses=tuple(["late_90"] * 6 + ["late_60"] * 6 + ["current"] * 6),
            ),
            TradelineInput(
                account_type="collection",
                opened_on=date(2025, 1, 1),
                closed_on=None,
                credit_limit=0,
                current_balance=2400,
                status="collection",
                payment_status="collection",
                payment_statuses=tuple(["collection"] * 12),
            ),
        ],
        [InquiryInput(inquiry_type="hard", inquired_on=date(2026, 10, 1)) for _ in range(6)],
        as_of=AS_OF,
    )
    assert dirty.score < clean.score
    assert dirty.score >= 300
    assert clean.score <= 850


def test_thin_file_stays_inside_model_bounds():
    result = calculate_score([], [], as_of=AS_OF)
    assert 300 <= result.score <= 850
    assert result.band in {"poor", "fair", "good", "very_good", "exceptional"}
