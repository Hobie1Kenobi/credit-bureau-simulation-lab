from datetime import date, datetime

from sqlalchemy import Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32), index=True)
    display_name: Mapped[str] = mapped_column(String(128))
    consumer_id: Mapped[int | None] = mapped_column(ForeignKey("consumers.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    consumer: Mapped["Consumer | None"] = relationship(back_populates="user")


class Consumer(Base):
    __tablename__ = "consumers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    first_name: Mapped[str] = mapped_column(String(64))
    last_name: Mapped[str] = mapped_column(String(64))
    ssn: Mapped[str] = mapped_column(String(11), unique=True, index=True)
    date_of_birth: Mapped[date] = mapped_column(Date)
    email: Mapped[str] = mapped_column(String(128))
    phone: Mapped[str] = mapped_column(String(32))
    address_line: Mapped[str] = mapped_column(String(128))
    city: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(2))
    postal_code: Mapped[str] = mapped_column(String(10))
    credit_tier: Mapped[str] = mapped_column(String(32), index=True)
    internal_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_flag: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    user: Mapped[User | None] = relationship(back_populates="consumer")
    tradelines: Mapped[list["Tradeline"]] = relationship(back_populates="consumer")
    inquiries: Mapped[list["Inquiry"]] = relationship(back_populates="consumer")
    disputes: Mapped[list["Dispute"]] = relationship(back_populates="consumer")


class Tradeline(Base):
    __tablename__ = "tradelines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    consumer_id: Mapped[int] = mapped_column(ForeignKey("consumers.id"), index=True)
    furnisher_name: Mapped[str] = mapped_column(String(128))
    account_type: Mapped[str] = mapped_column(String(32), index=True)
    account_mask: Mapped[str] = mapped_column(String(32))
    opened_on: Mapped[date] = mapped_column(Date)
    closed_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    credit_limit: Mapped[float] = mapped_column(Float, default=0)
    current_balance: Mapped[float] = mapped_column(Float, default=0)
    monthly_payment: Mapped[float] = mapped_column(Float, default=0)
    status: Mapped[str] = mapped_column(String(32), default="open")
    payment_status: Mapped[str] = mapped_column(String(32), default="current")

    consumer: Mapped[Consumer] = relationship(back_populates="tradelines")
    payments: Mapped[list["PaymentHistory"]] = relationship(back_populates="tradeline")


class PaymentHistory(Base):
    __tablename__ = "payment_history"
    __table_args__ = (UniqueConstraint("tradeline_id", "period", name="uq_tradeline_period"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tradeline_id: Mapped[int] = mapped_column(ForeignKey("tradelines.id"), index=True)
    period: Mapped[str] = mapped_column(String(7))
    status: Mapped[str] = mapped_column(String(32))

    tradeline: Mapped[Tradeline] = relationship(back_populates="payments")


class Inquiry(Base):
    __tablename__ = "inquiries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    consumer_id: Mapped[int] = mapped_column(ForeignKey("consumers.id"), index=True)
    inquirer_name: Mapped[str] = mapped_column(String(128))
    inquiry_type: Mapped[str] = mapped_column(String(16))
    purpose: Mapped[str] = mapped_column(String(64))
    inquired_on: Mapped[date] = mapped_column(Date)

    consumer: Mapped[Consumer] = relationship(back_populates="inquiries")


class Dispute(Base):
    __tablename__ = "disputes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    consumer_id: Mapped[int] = mapped_column(ForeignKey("consumers.id"), index=True)
    tradeline_id: Mapped[int | None] = mapped_column(ForeignKey("tradelines.id"), nullable=True)
    submitted_by: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="submitted", index=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    internal_assignee: Mapped[str | None] = mapped_column(String(64), nullable=True)
    bureau_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    consumer: Mapped[Consumer] = relationship(back_populates="disputes")
    tradeline: Mapped[Tradeline | None] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    endpoint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), index=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    jti: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revoked_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Webhook(Base):
    __tablename__ = "webhooks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_username: Mapped[str] = mapped_column(String(64), index=True)
    target_url: Mapped[str] = mapped_column(String(512))
    event_type: Mapped[str] = mapped_column(String(64), default="tradeline.updated")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
