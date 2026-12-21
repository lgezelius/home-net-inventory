from sqlalchemy import String, Integer, DateTime, ForeignKey, UniqueConstraint, func, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from .db import Base
from datetime import datetime

class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mac: Mapped[str | None] = mapped_column(String, index=True)      # stable identity when available
    vendor: Mapped[str | None] = mapped_column(String, nullable=True)
    ip: Mapped[str | None] = mapped_column(String, index=True)
    hostname: Mapped[str | None] = mapped_column(String, nullable=True)
    device_name: Mapped[str | None] = mapped_column(String, nullable=True)    # model-like name (e.g., "Google Home Mini")
    friendly_name: Mapped[str | None] = mapped_column(String, nullable=True)  # user-friendly name (e.g., "Dawn's Study Speaker")
    display_name: Mapped[str | None] = mapped_column(String, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Set explicitly by the scanner when the device is seen. No onupdate: other row changes
    # (e.g. data cleanups) must not make a device look recently seen.
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    # Last-known mDNS identity/type signals (best-effort, derived during scans).
    # These are stored on Device (not Observation) to avoid duplicating large blobs per scan.
    mdns_name: Mapped[str | None] = mapped_column(String, nullable=True)
    mdns_service_types: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    mdns_instances: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    mdns_txt: Mapped[dict[str, str] | None] = mapped_column(JSON, nullable=True)
    mdns_srv: Mapped[list[dict[str, object]] | None] = mapped_column(JSON, nullable=True)  # SRV targets/ports per instance
    googlecast_info: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)  # from /setup/eureka_info

    # What answers on well-known management ports (see app/fingerprint.py), refreshed daily.
    fingerprint: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    fingerprinted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Device ids you said are not the same device (merge suggestions you dismissed).
    not_same_as: Mapped[list[int] | None] = mapped_column(JSON, nullable=True)

    # Network interfaces of a device merged from several records (e.g. a TV's Ethernet and
    # Wi-Fi). Empty for most devices: then `mac` is the only interface.
    interfaces: Mapped[list["Interface"]] = relationship(
        back_populates="device", cascade="all, delete-orphan", order_by="Interface.id"
    )

    __table_args__ = (
        UniqueConstraint("mac", name="uq_devices_mac"),
    )


class Interface(Base):
    """One MAC address of a merged device, with what was last seen on it."""

    __tablename__ = "interfaces"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    mac: Mapped[str] = mapped_column(String, unique=True)
    vendor: Mapped[str | None] = mapped_column(String, nullable=True)
    ip: Mapped[str | None] = mapped_column(String, nullable=True)
    hostname: Mapped[str | None] = mapped_column(String, nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    device: Mapped[Device] = relationship(back_populates="interfaces")
