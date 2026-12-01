"""SQLAlchemy tables: TrafficLogs, SecurityAlerts, DetectionResults, ModelMetrics."""
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class TrafficLog(Base):
    __tablename__ = "TrafficLogs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=True, index=True)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=True)
    src_port: Mapped[int] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(10), nullable=True)
    flow_duration_us: Mapped[float] = mapped_column(Float, default=0.0)
    fwd_packets: Mapped[int] = mapped_column(Integer, default=0)
    bwd_packets: Mapped[int] = mapped_column(Integer, default=0)
    total_bytes: Mapped[float] = mapped_column(Float, default=0.0)


class DetectionResult(Base):
    __tablename__ = "DetectionResults"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    traffic_log_id: Mapped[int] = mapped_column(ForeignKey("TrafficLogs.id"), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    is_malicious: Mapped[bool] = mapped_column(Boolean)
    malicious_probability: Mapped[float] = mapped_column(Float)
    attack_category: Mapped[str] = mapped_column(String(32))
    model_version: Mapped[str] = mapped_column(String(64), default="")


class SecurityAlert(Base):
    __tablename__ = "SecurityAlerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    traffic_log_id: Mapped[int] = mapped_column(ForeignKey("TrafficLogs.id"), index=True)
    src_ip: Mapped[str] = mapped_column(String(45), nullable=True, index=True)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=True)
    protocol: Mapped[str] = mapped_column(String(10), nullable=True)
    attack_category: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    message: Mapped[str] = mapped_column(Text, default="")


class ModelMetric(Base):
    __tablename__ = "ModelMetrics"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    dataset: Mapped[str] = mapped_column(String(64))
    task: Mapped[str] = mapped_column(String(16))          # "binary" | "multiclass"
    model_name: Mapped[str] = mapped_column(String(64))
    accuracy: Mapped[float] = mapped_column(Float, nullable=True)
    precision: Mapped[float] = mapped_column(Float, nullable=True)
    recall: Mapped[float] = mapped_column(Float, nullable=True)
    f1: Mapped[float] = mapped_column(Float, nullable=True)
    roc_auc: Mapped[float] = mapped_column(Float, nullable=True)
    confusion_matrix: Mapped[str] = mapped_column(Text, default="[]")  # JSON
    is_selected: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str] = mapped_column(Text, default="{}")             # JSON
