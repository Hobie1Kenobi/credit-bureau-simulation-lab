from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    display_name: str
    consumer_id: int | None = None
    lab_mode: str
    expires_in: int | None = None


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    display_name: str
    consumer_id: int | None = None


class ConsumerSummary(BaseModel):
    id: int
    public_id: str
    first_name: str
    last_name: str
    ssn: str
    date_of_birth: date
    email: str
    phone: str
    address_line: str
    city: str
    state: str
    postal_code: str
    credit_tier: str


class ConsumerUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str | None = None
    phone: str | None = None
    address_line: str | None = None
    city: str | None = None
    state: str | None = None
    postal_code: str | None = None


class PaymentOut(BaseModel):
    period: str
    status: str


class TradelineOut(BaseModel):
    id: int
    furnisher_name: str
    account_type: str
    account_mask: str
    opened_on: date
    closed_on: date | None
    credit_limit: float
    current_balance: float
    monthly_payment: float
    status: str
    payment_status: str
    payments: list[PaymentOut] = Field(default_factory=list)


class InquiryOut(BaseModel):
    id: int
    inquirer_name: str
    inquiry_type: str
    purpose: str
    inquired_on: date


class FactorBreakdown(BaseModel):
    name: str
    weight: float
    score: float
    rating: str
    detail: str


class ScoreOut(BaseModel):
    consumer_id: int
    public_id: str
    score: int
    band: str
    model: str
    factors: list[FactorBreakdown]
    calculated_at: datetime


class DisputeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consumer_id: int | None = None
    tradeline_id: int | None = None
    reason: str = Field(min_length=8, max_length=2000)


class DisputeUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    resolution_note: str | None = None


class DisputeOut(BaseModel):
    id: int
    consumer_id: int
    tradeline_id: int | None
    submitted_by: str
    reason: str
    status: str
    resolution_note: str | None
    created_at: datetime
    updated_at: datetime


class ReportOut(BaseModel):
    consumer: ConsumerSummary
    score: ScoreOut
    tradelines: list[TradelineOut]
    inquiries: list[InquiryOut]
    disputes: list[DisputeOut]
    lab_mode: str
    synthetic_notice: str = (
        "SYNTHETIC LAB DATA ONLY. Identifiers use reserved invalid 900-xx-xxxx SSNs, "
        "example.test emails, and 555-01xx phone numbers."
    )


class TradelineCreate(BaseModel):
    consumer_id: int
    furnisher_name: str
    account_type: str
    credit_limit: float = 0
    current_balance: float = 0
    monthly_payment: float = 0


class LabStatus(BaseModel):
    service: str
    status: str
    lab_mode: str
    hardened: bool
    synthetic_only: bool = True
    consumer_count: int
    open_disputes: int


class WebhookCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str
    event_type: str = "tradeline.updated"


class WebhookValidate(BaseModel):
    target_url: str


class AuditLogOut(BaseModel):
    id: int
    timestamp: datetime
    request_id: str
    event_type: str
    actor: str | None
    role: str | None
    client_ip: str | None
    endpoint: str | None
    outcome: str
    detail: str | None
