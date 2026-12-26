"""Encrypted offline POS vault with Dual-Password RBAC, idempotent WAL recovery, quarantine fallback,
dual-book GST invoicing, 62-minute play sessions with extension slips, and returning-customer loyalty."""

from __future__ import annotations

import copy
import json
import os
import re
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Protocol

from .crypto import (
    DEFAULT_PBKDF2_ITERATIONS,
    MIN_CASHIER_PASSWORD_LENGTH,
    MIN_OWNER_PASSWORD_LENGTH,
    VaultCryptoError,
    create_auth_envelope,
    decrypt_json_envelope,
    encrypt_json_envelope,
    generate_dek,
    hash_password,
    rotate_envelope_password,
    unwrap_auth_envelope,
    verify_owner_envelope,
    verify_password,
)

VAULT_STORAGE_KEY = "vaultpos_encrypted_vault_v1"
SESSIONS_STORAGE_KEY = "vaultpos_live_sessions_v1"
CUSTOMERS_STORAGE_KEY = "vaultpos_customers_v1"
CONFIG_STORAGE_KEY = "vaultpos_park_config_v2"
SEQ_STORAGE_KEY = "vaultpos_receipt_seq_v1"
GST_SEQ_STORAGE_KEY = "vaultpos_gst_seq_v1"
PENDING_COMMIT_STORAGE_KEY = "vaultpos_pending_commit_v1"
AUTH_ENVELOPE_STORAGE_KEY = "vaultpos_auth_envelope_v1"
ARCHIVE_INDEX_KEY = "vaultpos_archive_index_v1"
ARCHIVE_PREFIX = "vaultpos_archive_"
QUARANTINE_PREFIX = "vaultpos_quarantine_v1_"

DEFAULT_SESSION_MINUTES = 62  # 60m play + 2m counter transition buffer
DEFAULT_BUSINESS_DAY_CUTOFF_HOUR = 4
SUPPORTED_PAYMENT_MODES = ("CASH", "UPI / DESK", "UPI / QR", "SPLIT")

DEFAULT_TAX_CATALOG: dict[str, tuple[str, int, str]] = {
    "admission": ("999691", 18, "SAC"),
    "game": ("999694", 18, "SAC"),
    "socks": ("6115", 5, "HSN"),
    "extension": ("999691", 18, "SAC"),
    "extra": ("999691", 18, "SAC"),
}

_MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
_DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_PHONE_DIGITS_RE = re.compile(r"\D+")


class VaultAuthError(ValueError):
    """Raised when vault initialization or credential verification fails."""


class VaultPermissionError(VaultAuthError):
    """Raised when a Cashier-role credential attempts an Owner-only operation."""


class VaultReadOnlyError(RuntimeError):
    """Raised when write operations are attempted while the vault is in read-only quarantine fallback."""


class StorageBackend(Protocol):
    """Abstract key-value storage backend for local persistence."""

    def get(self, key: str) -> Any:
        ...

    def set(self, key: str, value: Any) -> None:
        ...

    def delete(self, key: str) -> None:
        ...

    def keys(self) -> list[str]:
        ...


class MemoryStorage:
    """In-memory key-value storage backend (deep-copied for isolation)."""

    def __init__(self, initial: dict[str, Any] | None = None) -> None:
        self._data: dict[str, Any] = copy.deepcopy(initial) if initial else {}

    def get(self, key: str) -> Any:
        return copy.deepcopy(self._data.get(key))

    def set(self, key: str, value: Any) -> None:
        self._data[key] = copy.deepcopy(value)

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def keys(self) -> list[str]:
        return sorted(self._data.keys())


class JsonFileStorage:
    """Atomic single-file JSON key-value store with `fsync` + `os.replace()` and `0o600` POSIX permissions."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultCryptoError(f"Storage file {self.path} is unreadable JSON") from exc
        if not isinstance(data, dict):
            raise VaultCryptoError(f"Storage file {self.path} must contain a JSON object")
        return data

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(f".{self.path.name}.tmp.{os.getpid()}")
        payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, self.path)

    def get(self, key: str) -> Any:
        return copy.deepcopy(self._load().get(key))

    def set(self, key: str, value: Any) -> None:
        data = self._load()
        data[key] = copy.deepcopy(value)
        self._save(data)

    def delete(self, key: str) -> None:
        data = self._load()
        if key in data:
            del data[key]
            self._save(data)

    def keys(self) -> list[str]:
        return sorted(self._load().keys())


def _to_paise(amount_inr: int | float | str | Decimal) -> int:
    quantized = Decimal(str(amount_inr)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return int(quantized * 100)


def _round_to_rupee_paise(paise: int) -> int:
    """Round an integer paise value to the nearest whole rupee (half-up)."""
    rupees = (Decimal(paise) / Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(rupees) * 100


def _format_inr(paise: int) -> str:
    return f"{Decimal(paise) / Decimal(100):.2f}"


def normalize_phone(raw_phone: str) -> str:
    """Normalize an Indian 10-digit mobile number (stripping formatting and leading +91/0)."""
    digits = _PHONE_DIGITS_RE.sub("", str(raw_phone or ""))
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits if len(digits) == 10 else ""


def business_date_key(ts: datetime, cutoff_hour: int = DEFAULT_BUSINESS_DAY_CUTOFF_HOUR) -> str:
    """Return `YYYY-MM-DD` business day accounting for late-night cutoff (default 04:00 AM)."""
    effective = ts - timedelta(days=1) if ts.hour < cutoff_hour else ts
    return effective.strftime("%Y-%m-%d")


def format_gst_invoice_no(date_key: str, seq: int) -> str:
    """Format daily Rule 46 GST invoice serial `VPG-DDMMYY-001`."""
    match = _DATE_RE.match(date_key)
    if not match:
        raise ValueError(f"Invalid business date key: {date_key!r}")
    yyyy, mm, dd = match.groups()
    stamp = f"{dd}{mm}{yyyy[2:]}"
    return f"VPG-{stamp}-{max(1, int(seq)):03d}"


def is_gst_receipt_no(receipt_no: str) -> bool:
    return bool(re.match(r"^VPG(?:/|-)", str(receipt_no or "").strip()))


def _infer_item_category(item: dict[str, Any]) -> str:
    explicit = str(item.get("category") or "").strip().lower()
    if explicit in DEFAULT_TAX_CATALOG:
        return explicit
    name = str(item.get("name") or "").lower()
    if "sock" in name:
        return "socks"
    if any(tok in name for tok in ("racing", "massage", "hockey", "hammer", "arcade", "game")):
        return "game"
    if "ext" in name or "extra time" in name:
        return "extension"
    if any(tok in name for tok in ("trampoline", "soft play", "softplay", "pass", "entry", "admission", "jumper", "ticket")):
        return "admission"
    return "extra"


def _compute_inclusive_gst_slabs(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute multi-rate all-inclusive GST back-calculation with balanced per-slab CGST/SGST."""
    by_rate: dict[int, int] = {}
    for item in items:
        rate = int(item.get("gst_rate", 18))
        by_rate[rate] = by_rate.get(rate, 0) + int(item["net_line_paise"])

    slabs: list[dict[str, Any]] = []
    total_taxable_paise = 0
    total_cgst_paise = 0
    total_sgst_paise = 0

    for rate in sorted(by_rate.keys()):
        gross_paise = by_rate[rate]
        if rate <= 0 or gross_paise <= 0:
            taxable_paise = gross_paise
            cgst_paise = 0
            sgst_paise = 0
        else:
            # All-inclusive back-calculation: taxable = gross / (1 + rate/100)
            taxable_dec = (Decimal(gross_paise) * Decimal(100) / Decimal(100 + rate)).quantize(
                Decimal("1"), rounding=ROUND_HALF_UP
            )
            taxable_paise = int(taxable_dec)
            total_tax_paise = gross_paise - taxable_paise
            cgst_paise = total_tax_paise // 2
            sgst_paise = total_tax_paise - cgst_paise
        total_taxable_paise += taxable_paise
        total_cgst_paise += cgst_paise
        total_sgst_paise += sgst_paise
        slabs.append(
            {
                "rate": rate,
                "half_rate": rate / 2 if rate % 2 else rate // 2,
                "gross_amount": _format_inr(gross_paise),
                "taxable_value": _format_inr(taxable_paise),
                "cgst_amount": _format_inr(cgst_paise),
                "sgst_amount": _format_inr(sgst_paise),
                "total_tax": _format_inr(cgst_paise + sgst_paise),
                "gross_paise": gross_paise,
                "taxable_paise": taxable_paise,
                "cgst_paise": cgst_paise,
                "sgst_paise": sgst_paise,
            }
        )

    return {
        "taxable_value": _format_inr(total_taxable_paise),
        "cgst_total": _format_inr(total_cgst_paise),
        "sgst_total": _format_inr(total_sgst_paise),
        "tax_total": _format_inr(total_cgst_paise + total_sgst_paise),
        "taxable_paise": total_taxable_paise,
        "cgst_paise": total_cgst_paise,
        "sgst_paise": total_sgst_paise,
        "slabs": slabs,
    }


class VaultStore:
    """Offline encrypted POS vault with Dual-Password RBAC, WAL crash recovery, quarantine fallback,
    dual-book GST invoicing, 62-minute play sessions with extension slips, and persistent loyalty."""

    def __init__(
        self,
        storage: StorageBackend | None = None,
        *,
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> None:
        self.storage: StorageBackend = storage if storage is not None else MemoryStorage()
        self.iterations = iterations
        self.read_only = False
        self.quarantine_reason: str | None = None
        self.last_quarantine_key: str | None = None

    def is_initialized(self) -> bool:
        config = self.storage.get(CONFIG_STORAGE_KEY)
        has_env = isinstance(self.storage.get(AUTH_ENVELOPE_STORAGE_KEY), dict)
        return isinstance(config, dict) and (isinstance(config.get("auth"), dict) or has_env)

    def has_dual_rbac(self) -> bool:
        return isinstance(self.storage.get(AUTH_ENVELOPE_STORAGE_KEY), dict)

    def _require_writable(self) -> None:
        if self.read_only:
            raise VaultReadOnlyError(
                f"Vault is locked in read-only recovery mode ({self.quarantine_reason or 'corrupted state'}). "
                f"Restore from backup first (quarantine: {self.last_quarantine_key})."
            )

    def authenticate(self, password: str) -> tuple[str, str, dict[str, Any]]:
        """Authenticate an Owner or Cashier password and return `(role, dek_secret, config)`."""
        config = self.storage.get(CONFIG_STORAGE_KEY)
        if not isinstance(config, dict):
            raise VaultAuthError("Vault has not been initialized")

        env = self.storage.get(AUTH_ENVELOPE_STORAGE_KEY)
        if env is not None:
            try:
                role, dek = unwrap_auth_envelope(env, password)
                return role, dek, config
            except VaultCryptoError as exc:
                raise VaultAuthError("Invalid owner or cashier password") from exc

        # Legacy single-password mode (v0.2.0 compatibility)
        if not isinstance(config.get("auth"), dict):
            raise VaultAuthError("Vault has not been initialized")
        if not verify_password(password, config["auth"]):
            raise VaultAuthError("Invalid owner password")
        return "owner", password, config

    def _require_role(self, password: str, *, owner_only: bool = False) -> tuple[str, str, dict[str, Any]]:
        role, secret, config = self.authenticate(password)
        if owner_only and role != "owner":
            raise VaultPermissionError("Owner password required for this operation (Cashier role is counter-only)")
        return role, secret, config

    def _next_quarantine_key(self) -> str:
        ts_ms = int(time.time() * 1000)
        candidate = f"{QUARANTINE_PREFIX}{ts_ms}"
        existing = set(self.storage.keys())
        while candidate in existing:
            ts_ms += 1
            candidate = f"{QUARANTINE_PREFIX}{ts_ms}"
        return candidate

    def _quarantine(self, reason: str, corrupted_keys: list[str]) -> str:
        snapshot = {key: self.storage.get(key) for key in corrupted_keys}
        q_key = self._next_quarantine_key()
        self.storage.set(
            q_key,
            {
                "schema": "VAULTPOS_QUARANTINE_V1",
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
                "reason": reason,
                "corrupted_keys": corrupted_keys,
                "snapshot": snapshot,
            },
        )
        self.read_only = True
        self.quarantine_reason = reason
        self.last_quarantine_key = q_key
        return q_key

    def _encrypt_slot(self, slot_key: str, payload: Any, secret: str) -> None:
        envelope = encrypt_json_envelope(
            payload,
            secret,
            aad=slot_key.encode("utf-8"),
            iterations=self.iterations,
        )
        self.storage.set(slot_key, envelope)

    def _decrypt_slot(self, slot_key: str, secret: str) -> Any:
        raw = self.storage.get(slot_key)
        if raw is None:
            raise VaultCryptoError(f"Missing required encrypted storage slot: {slot_key}")
        try:
            return decrypt_json_envelope(raw, secret, aad=slot_key.encode("utf-8"))
        except VaultCryptoError:
            raise
        except Exception as exc:  # pragma: no cover - defensive guard
            raise VaultCryptoError(f"Corrupted storage slot {slot_key}: {exc}") from exc

    def _load_customers_internal(self, secret: str) -> dict[str, dict[str, Any]]:
        if self.storage.get(CUSTOMERS_STORAGE_KEY) is None:
            return {}
        data = self._decrypt_slot(CUSTOMERS_STORAGE_KEY, secret)
        if not isinstance(data, dict) or not isinstance(data.get("customers"), dict):
            raise VaultCryptoError("Customer database structure invalid")
        return dict(data["customers"])

    def initialize(
        self,
        owner_password: str,
        *,
        cashier_password: str | None = None,
        park_name: str = "VaultPOS Terminal",
        upi_vpa: str = "merchant@upi",
        gstin: str = "",
        gst_enabled: bool = False,
        business_day_cutoff_hour: int = DEFAULT_BUSINESS_DAY_CUTOFF_HOUR,
        return_tier1_days: int = 7,
        return_tier1_percent: int = 15,
        return_tier2_days: int = 30,
        return_tier2_percent: int = 10,
    ) -> dict[str, Any]:
        """Initialize Owner/Cashier RBAC credentials and empty AES-256-GCM encrypted slots."""
        if len(owner_password) < MIN_OWNER_PASSWORD_LENGTH:
            raise VaultAuthError(f"Owner password must be at least {MIN_OWNER_PASSWORD_LENGTH} characters")

        if cashier_password is not None:
            if len(cashier_password) < MIN_CASHIER_PASSWORD_LENGTH:
                raise VaultAuthError(f"Cashier password must be at least {MIN_CASHIER_PASSWORD_LENGTH} characters")
            if cashier_password == owner_password:
                raise VaultAuthError("Cashier password must be different from the Owner password")
            dek = generate_dek()
            auth_env = create_auth_envelope(
                dek,
                owner_password,
                cashier_password,
                iterations=self.iterations,
            )
            self.storage.set(AUTH_ENVELOPE_STORAGE_KEY, auth_env)
            slot_secret = dek
            rbac_enabled = True
        else:
            self.storage.delete(AUTH_ENVELOPE_STORAGE_KEY)
            slot_secret = owner_password
            rbac_enabled = False

        config = {
            "schema": "VAULTPOS_CONFIG_V3",
            "park_name": park_name.strip() or "VaultPOS Terminal",
            "upi_vpa": upi_vpa.strip() or "merchant@upi",
            "currency": "INR",
            "gstin": gstin.strip().upper(),
            "gst_enabled": bool(gst_enabled),
            "business_day_cutoff_hour": max(0, min(12, int(business_day_cutoff_hour))),
            "session_duration_minutes": DEFAULT_SESSION_MINUTES,
            "return_tier1_days": max(1, int(return_tier1_days)),
            "return_tier1_percent": max(0, min(100, int(return_tier1_percent))),
            "return_tier2_days": max(int(return_tier1_days), int(return_tier2_days)),
            "return_tier2_percent": max(0, min(100, int(return_tier2_percent))),
            "rbac_enabled": rbac_enabled,
            "auth": hash_password(owner_password, iterations=self.iterations),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self.storage.set(CONFIG_STORAGE_KEY, config)
        self.storage.set(SEQ_STORAGE_KEY, {"last_date": "", "seq": 0})
        self.storage.set(GST_SEQ_STORAGE_KEY, {"date_key": "", "seq": 0})
        self.storage.set(ARCHIVE_INDEX_KEY, [])
        self.storage.delete(PENDING_COMMIT_STORAGE_KEY)
        self._encrypt_slot(VAULT_STORAGE_KEY, {"receipts": []}, slot_secret)
        self._encrypt_slot(SESSIONS_STORAGE_KEY, {"sessions": []}, slot_secret)
        self._encrypt_slot(CUSTOMERS_STORAGE_KEY, {"customers": {}}, slot_secret)
        self.read_only = False
        self.quarantine_reason = None
        self.last_quarantine_key = None
        return self.get_public_config()

    def rotate_password(self, owner_password: str, role: str, new_password: str) -> dict[str, Any]:
        """Independently rotate `'owner'` or `'cashier'` password via envelope key re-wrapping (Owner-only)."""
        _, _, config = self._require_role(owner_password, owner_only=True)
        self._require_writable()
        env = self.storage.get(AUTH_ENVELOPE_STORAGE_KEY)
        if env is None:
            raise VaultAuthError("Dual-password envelope is not enabled on this vault; initialize with cashier_password")
        try:
            rotated = rotate_envelope_password(env, owner_password, role, new_password, iterations=self.iterations)
        except VaultCryptoError as exc:
            raise VaultAuthError(str(exc)) from exc
        self.storage.set(AUTH_ENVELOPE_STORAGE_KEY, rotated)
        if role == "owner":
            config["auth"] = hash_password(new_password, iterations=self.iterations)
            self.storage.set(CONFIG_STORAGE_KEY, config)
        return {"status": "rotated", "role": role}

    def get_public_config(self) -> dict[str, Any]:
        """Return non-secret store configuration without exposing password hashes."""
        config = self.storage.get(CONFIG_STORAGE_KEY)
        if not isinstance(config, dict):
            return {}
        return {k: v for k, v in config.items() if k != "auth"}

    def unlock(self, password: str) -> dict[str, Any]:
        """Verify Owner/Cashier credentials, replay any valid pending WAL commit, and audit encrypted slots.

        If any active encrypted slot fails GCM authentication or structural checks, automatically
        quarantines damaged blobs under `vaultpos_quarantine_v1_<unix_ms>` and locks read-only.
        """
        role, secret, _ = self._require_role(password, owner_only=False)
        pending_status = self.recover_pending_commit(password)

        corrupted: list[str] = []
        vault_data: dict[str, Any] | None = None
        sessions_data: dict[str, Any] | None = None
        customers_data: dict[str, dict[str, Any]] = {}

        try:
            vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
            if not isinstance(vault_data, dict) or not isinstance(vault_data.get("receipts"), list):
                raise VaultCryptoError("Ledger structure invalid")
        except VaultCryptoError:
            corrupted.append(VAULT_STORAGE_KEY)

        try:
            sessions_data = self._decrypt_slot(SESSIONS_STORAGE_KEY, secret)
            if not isinstance(sessions_data, dict) or not isinstance(sessions_data.get("sessions"), list):
                raise VaultCryptoError("Sessions structure invalid")
        except VaultCryptoError:
            corrupted.append(SESSIONS_STORAGE_KEY)

        if self.storage.get(CUSTOMERS_STORAGE_KEY) is not None:
            try:
                customers_data = self._load_customers_internal(secret)
            except VaultCryptoError:
                corrupted.append(CUSTOMERS_STORAGE_KEY)

        if corrupted:
            q_key = self._quarantine("Vault integrity verification failed on startup", corrupted)
            return {
                "status": "quarantined_read_only",
                "role": role,
                "read_only": True,
                "quarantine_key": q_key,
                "corrupted_keys": corrupted,
                "pending_recovery": pending_status,
            }

        return {
            "status": "ok",
            "role": role,
            "read_only": self.read_only,
            "receipt_count": len(vault_data["receipts"]),
            "active_sessions": sum(1 for s in sessions_data["sessions"] if s.get("active")),
            "customer_count": len(customers_data),
            "pending_recovery": pending_status,
        }

    def recover_pending_commit(self, password: str) -> str:
        """Idempotently replay an interrupted WAL commit or quarantine corrupted journal entries."""
        _, secret, _ = self._require_role(password, owner_only=False)
        if self.storage.get(PENDING_COMMIT_STORAGE_KEY) is None:
            return "none"

        try:
            pending = self._decrypt_slot(PENDING_COMMIT_STORAGE_KEY, secret)
            receipt = pending["receipt"]
            seq_state = pending.get("seq_state")
            gst_seq_state = pending.get("gst_seq_state")
            customer_update = pending.get("customer_update")
            vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
        except Exception:
            self._quarantine(
                "Corrupted pending commit journal detected during crash recovery",
                [PENDING_COMMIT_STORAGE_KEY],
            )
            self.storage.delete(PENDING_COMMIT_STORAGE_KEY)
            return "quarantined"

        existing_ids = {item.get("receipt_no") for item in vault_data["receipts"]}
        if receipt.get("receipt_no") not in existing_ids:
            vault_data["receipts"].append(receipt)
            self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)
        if customer_update and customer_update.get("phone"):
            customers = self._load_customers_internal(secret)
            customers[customer_update["phone"]] = customer_update
            self._encrypt_slot(CUSTOMERS_STORAGE_KEY, {"customers": customers}, secret)
        if seq_state is not None:
            self.storage.set(SEQ_STORAGE_KEY, seq_state)
        if gst_seq_state is not None:
            self.storage.set(GST_SEQ_STORAGE_KEY, gst_seq_state)
        self.storage.delete(PENDING_COMMIT_STORAGE_KEY)
        return "replayed"

    def _compute_next_non_gst_seq(self, now: datetime) -> tuple[str, dict[str, Any]]:
        date_str = now.strftime("%y%m%d")
        current = self.storage.get(SEQ_STORAGE_KEY) or {"last_date": "", "seq": 0}
        next_num = int(current.get("seq", 0)) + 1 if current.get("last_date") == date_str else 1
        receipt_no = f"VP-{date_str}-{next_num:04d}"
        return receipt_no, {"last_date": date_str, "seq": next_num}

    def _compute_next_gst_seq(
        self,
        biz_date: str,
        existing_receipts: list[dict[str, Any]],
    ) -> tuple[str, dict[str, Any]]:
        current = self.storage.get(GST_SEQ_STORAGE_KEY) or {"date_key": "", "seq": 0}
        next_num = int(current.get("seq", 0)) + 1 if current.get("date_key") == biz_date else 1
        used = {r.get("receipt_no") for r in existing_receipts}
        while format_gst_invoice_no(biz_date, next_num) in used:
            next_num += 1
        return format_gst_invoice_no(biz_date, next_num), {"date_key": biz_date, "seq": next_num}

    def evaluate_return_discount(
        self,
        password: str,
        raw_phone: str,
        *,
        today: str | date | datetime | None = None,
    ) -> dict[str, Any]:
        """Evaluate returning-customer loyalty eligibility (1–7d: 15% OFF, 8–30d: 10% OFF on admissions)."""
        _, secret, config = self._require_role(password, owner_only=False)
        phone = normalize_phone(raw_phone)
        if today is None:
            today_str = business_date_key(datetime.now(timezone.utc), config.get("business_day_cutoff_hour", 4))
        elif isinstance(today, datetime):
            today_str = business_date_key(today, config.get("business_day_cutoff_hour", 4))
        elif isinstance(today, date):
            today_str = today.strftime("%Y-%m-%d")
        else:
            today_str = str(today)

        t1_days = int(config.get("return_tier1_days", 7))
        t1_pct = int(config.get("return_tier1_percent", 15))
        t2_days = max(t1_days, int(config.get("return_tier2_days", 30)))
        t2_pct = int(config.get("return_tier2_percent", 10))

        customers = self._load_customers_internal(secret)
        cust = customers.get(phone) if phone else None
        if not phone or not cust or not cust.get("last_visit_date"):
            return {
                "eligible": False,
                "is_known": False,
                "phone": phone,
                "days_since": None,
                "percent": 0,
                "tier": "NEW",
                "source": "NONE",
                "customer": None,
            }

        d_last = date.fromisoformat(cust["last_visit_date"])
        d_today = date.fromisoformat(today_str)
        days_since = (d_today - d_last).days

        if days_since <= 0:
            return {
                "eligible": False,
                "is_known": True,
                "phone": phone,
                "days_since": days_since,
                "percent": 0,
                "tier": "SAME_DAY",
                "source": "NONE",
                "customer": cust,
            }
        if days_since <= t1_days and t1_pct > 0:
            return {
                "eligible": True,
                "is_known": True,
                "phone": phone,
                "days_since": days_since,
                "percent": t1_pct,
                "tier": "RETURN_7D",
                "source": "RETURN_7D",
                "customer": cust,
            }
        if days_since <= t2_days and t2_pct > 0:
            return {
                "eligible": True,
                "is_known": True,
                "phone": phone,
                "days_since": days_since,
                "percent": t2_pct,
                "tier": "RETURN_30D",
                "source": "RETURN_30D",
                "customer": cust,
            }
        return {
            "eligible": False,
            "is_known": True,
            "phone": phone,
            "days_since": days_since,
            "percent": 0,
            "tier": "EXPIRED",
            "source": "NONE",
            "customer": cust,
        }

    def record_sale(
        self,
        password: str,
        *,
        items: list[dict[str, Any]],
        payment_mode: str = "CASH",
        cash_tendered: float | str | Decimal | None = None,
        split_cash: float | str | Decimal | None = None,
        payment_reference: str = "",
        customer_name: str = "Walk-in Guest",
        customer_phone: str = "",
        gst_invoice: bool | None = None,
        manual_discount_percent: int = 0,
        discount_reason: str = "",
        apply_loyalty: bool = True,
        void_loyalty: bool = False,
        auto_start_session: bool = False,
        band_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Validate payment invariants, compute loyalty/GST slabs, commit via 4-step WAL, and optionally start a 62m session."""
        _, secret, config = self._require_role(password, owner_only=False)
        self._require_writable()

        if payment_mode not in SUPPORTED_PAYMENT_MODES:
            raise ValueError(f"Unsupported payment mode {payment_mode!r}; expected one of {SUPPORTED_PAYMENT_MODES}")
        if not items:
            raise ValueError("Cannot record a sale with zero line items")

        timestamp = now if now is not None else datetime.now(timezone.utc)
        cutoff_hour = int(config.get("business_day_cutoff_hour", DEFAULT_BUSINESS_DAY_CUTOFF_HOUR))
        biz_date = business_date_key(timestamp, cutoff_hour=cutoff_hour)
        use_gst = bool(config.get("gst_enabled", False)) if gst_invoice is None else bool(gst_invoice)

        normalized_items: list[dict[str, Any]] = []
        subtotal_paise = 0
        admissions_paise = 0
        admissions_qty = 0

        for item in items:
            qty = int(item.get("qty", 1))
            if qty <= 0:
                raise ValueError("Item quantity must be positive")
            unit_paise = _to_paise(item["unit_price"])
            if unit_paise < 0:
                raise ValueError("Unit price cannot be negative")
            line_paise = qty * unit_paise
            category = _infer_item_category(item)
            default_hsn, default_rate, code_prefix = DEFAULT_TAX_CATALOG[category]
            hsn_sac = str(item.get("hsn_sac") or default_hsn)
            gst_rate = int(item.get("gst_rate", default_rate))

            subtotal_paise += line_paise
            if category == "admission":
                admissions_paise += line_paise
                admissions_qty += qty

            normalized_items.append(
                {
                    "name": str(item["name"]),
                    "category": category,
                    "qty": qty,
                    "unit_price": _format_inr(unit_paise),
                    "line_total": _format_inr(line_paise),
                    "line_paise": line_paise,
                    "net_line_paise": line_paise,
                    "hsn_sac": hsn_sac,
                    "code_prefix": code_prefix,
                    "gst_rate": gst_rate,
                }
            )

        # Evaluate loyalty return discount (admissions only, rounded to nearest Rs. 1)
        clean_phone = normalize_phone(customer_phone)
        discount_percent = 0
        discount_source = "NONE"
        resolved_reason = discount_reason.strip()
        discount_paise = 0

        if apply_loyalty and not void_loyalty and clean_phone and manual_discount_percent <= 0 and admissions_paise > 0:
            loyalty = self.evaluate_return_discount(password, clean_phone, today=biz_date)
            if loyalty["eligible"]:
                discount_percent = int(loyalty["percent"])
                discount_source = str(loyalty["source"])
                resolved_reason = f"Returning customer ({loyalty['days_since']}d ago)"
                raw_disc = int((Decimal(admissions_paise) * Decimal(discount_percent) / Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
                discount_paise = _round_to_rupee_paise(raw_disc)
                # Distribute admission discount proportionally across admission lines for accurate GST slabs
                rem = discount_paise
                adm_items = [it for it in normalized_items if it["category"] == "admission"]
                for idx, it in enumerate(adm_items):
                    if idx == len(adm_items) - 1:
                        share = min(rem, it["line_paise"])
                    else:
                        share = min(rem, int(round(discount_paise * it["line_paise"] / max(1, admissions_paise))))
                    it["net_line_paise"] = max(0, it["line_paise"] - share)
                    rem -= share
        elif manual_discount_percent > 0:
            discount_percent = max(0, min(100, int(manual_discount_percent)))
            discount_source = "MANUAL"
            raw_disc = int((Decimal(subtotal_paise) * Decimal(discount_percent) / Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
            discount_paise = _round_to_rupee_paise(raw_disc)
            rem = discount_paise
            for idx, it in enumerate(normalized_items):
                if idx == len(normalized_items) - 1:
                    share = min(rem, it["line_paise"])
                else:
                    share = min(rem, int(round(discount_paise * it["line_paise"] / max(1, subtotal_paise))))
                it["net_line_paise"] = max(0, it["line_paise"] - share)
                rem -= share

        total_paise = max(0, subtotal_paise - discount_paise)

        # Payment validation & breakdown
        split_cash_paise = 0
        split_upi_paise = 0
        if payment_mode == "CASH":
            if cash_tendered is None:
                raise ValueError("Cash received must be at least the grand total")
            tendered_paise = _to_paise(cash_tendered)
            if tendered_paise < total_paise:
                raise ValueError("Cash received must be at least the grand total")
            change_paise = tendered_paise - total_paise
            split_cash_paise = total_paise
        elif payment_mode == "SPLIT":
            if split_cash is None:
                raise ValueError("split_cash is required for SPLIT payment mode")
            split_cash_paise = _to_paise(split_cash)
            if split_cash_paise < 0 or split_cash_paise > total_paise:
                raise ValueError("split_cash must be between 0 and the grand total")
            split_upi_paise = total_paise - split_cash_paise
            if cash_tendered is not None:
                tendered_paise = _to_paise(cash_tendered)
                if tendered_paise < split_cash_paise:
                    raise ValueError("Cash received must be at least the cash portion of the split")
                change_paise = tendered_paise - split_cash_paise
            else:
                tendered_paise = split_cash_paise
                change_paise = 0
        else:
            tendered_paise = total_paise
            change_paise = 0
            split_upi_paise = total_paise

        vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
        seq_state: dict[str, Any] | None = None
        gst_seq_state: dict[str, Any] | None = None
        if use_gst:
            receipt_no, gst_seq_state = self._compute_next_gst_seq(biz_date, vault_data["receipts"])
        else:
            receipt_no, seq_state = self._compute_next_non_gst_seq(timestamp)

        gst_summary = _compute_inclusive_gst_slabs(normalized_items) if use_gst else None
        # Strip internal paise helper keys from serialized items
        serialized_items = [
            {
                "name": it["name"],
                "category": it["category"],
                "qty": it["qty"],
                "unit_price": it["unit_price"],
                "line_total": it["line_total"],
                "hsn_sac": it["hsn_sac"],
                "code_prefix": it["code_prefix"],
                "gst_rate": it["gst_rate"],
            }
            for it in normalized_items
        ]

        receipt: dict[str, Any] = {
            "receipt_no": receipt_no,
            "event_type": "SALE",
            "tax_ledger": "gst" if use_gst else "non_gst",
            "business_date": biz_date,
            "created_at": timestamp.isoformat(),
            "month": biz_date[:7],
            "park_name": config.get("park_name", "VaultPOS Terminal"),
            "gstin": config.get("gstin", "") if use_gst else "",
            "upi_vpa": config.get("upi_vpa", "merchant@upi"),
            "customer_name": customer_name.strip() or "Walk-in Guest",
            "customer_phone": clean_phone,
            "items": serialized_items,
            "subtotal_amount": _format_inr(subtotal_paise),
            "discount_percent": discount_percent,
            "discount_amount": _format_inr(discount_paise),
            "discount_source": discount_source,
            "discount_reason": resolved_reason,
            "total_amount": _format_inr(total_paise),
            "payment_mode": payment_mode,
            "cash_paid": _format_inr(split_cash_paise),
            "upi_paid": _format_inr(split_upi_paise),
            "cash_tendered": _format_inr(tendered_paise),
            "change_due": _format_inr(change_paise),
            "payment_reference": payment_reference.strip(),
        }
        if gst_summary is not None:
            receipt["gst"] = {
                "taxable_value": gst_summary["taxable_value"],
                "cgst_total": gst_summary["cgst_total"],
                "sgst_total": gst_summary["sgst_total"],
                "tax_total": gst_summary["tax_total"],
                "slabs": [
                    {
                        "rate": s["rate"],
                        "half_rate": s["half_rate"],
                        "gross_amount": s["gross_amount"],
                        "taxable_value": s["taxable_value"],
                        "cgst_amount": s["cgst_amount"],
                        "sgst_amount": s["sgst_amount"],
                        "total_tax": s["total_tax"],
                    }
                    for s in gst_summary["slabs"]
                ],
            }

        # Prepare persistent Customer DB upsert (survives receipt deletions)
        customer_update: dict[str, Any] | None = None
        if clean_phone:
            customers = self._load_customers_internal(secret)
            prev = customers.get(clean_phone) or {}
            prev_spend_paise = _to_paise(prev.get("total_spend", "0.00"))
            customer_update = {
                "phone": clean_phone,
                "name": receipt["customer_name"] if receipt["customer_name"] != "Walk-in Guest" else prev.get("name", "Walk-in Guest"),
                "first_visit_date": prev.get("first_visit_date") or biz_date,
                "last_visit_date": max(prev.get("last_visit_date", ""), biz_date),
                "visit_count": int(prev.get("visit_count", 0)) + 1,
                "total_admissions": int(prev.get("total_admissions", 0)) + admissions_qty,
                "total_spend": _format_inr(prev_spend_paise + total_paise),
            }

        # 4-step idempotent durable commit via encrypted pending WAL slot
        self._encrypt_slot(
            PENDING_COMMIT_STORAGE_KEY,
            {
                "receipt": receipt,
                "seq_state": seq_state,
                "gst_seq_state": gst_seq_state,
                "customer_update": customer_update,
            },
            secret,
        )
        vault_data["receipts"].append(receipt)
        self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)
        if customer_update is not None:
            customers = self._load_customers_internal(secret)
            customers[clean_phone] = customer_update
            self._encrypt_slot(CUSTOMERS_STORAGE_KEY, {"customers": customers}, secret)
        if seq_state is not None:
            self.storage.set(SEQ_STORAGE_KEY, seq_state)
        if gst_seq_state is not None:
            self.storage.set(GST_SEQ_STORAGE_KEY, gst_seq_state)
        self.storage.delete(PENDING_COMMIT_STORAGE_KEY)

        # Auto-start 62-minute play session strictly for admissions (timer-free arcade games/socks skipped)
        if auto_start_session and admissions_qty > 0:
            session_band = band_id or receipt_no
            self.start_session(
                password,
                band_id=session_band,
                guest_name=receipt["customer_name"],
                duration_minutes=int(config.get("session_duration_minutes", DEFAULT_SESSION_MINUTES)),
                receipt_no=receipt_no,
                started_at=timestamp,
            )

        return receipt

    def void_receipt(
        self,
        password: str,
        receipt_no: str,
        reason: str,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Append an immutable negative `VOID` audit entry referencing an existing `SALE`."""
        _, secret, config = self._require_role(password, owner_only=False)
        self._require_writable()
        if not reason.strip():
            raise ValueError("Void reason is required for audit compliance")

        vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
        target = next(
            (r for r in vault_data["receipts"] if r.get("receipt_no") == receipt_no and r.get("event_type", "SALE") == "SALE"),
            None,
        )
        if target is None:
            raise KeyError(f"Original SALE receipt {receipt_no!r} not found")

        timestamp = now if now is not None else datetime.now(timezone.utc)
        cutoff_hour = int(config.get("business_day_cutoff_hour", DEFAULT_BUSINESS_DAY_CUTOFF_HOUR))
        biz_date = business_date_key(timestamp, cutoff_hour=cutoff_hour)

        neg_total = -_to_paise(target["total_amount"])
        neg_cash = -_to_paise(target.get("cash_paid", target["total_amount"] if target.get("payment_mode") == "CASH" else "0.00"))
        neg_upi = -_to_paise(target.get("upi_paid", "0.00" if target.get("payment_mode") == "CASH" else target["total_amount"]))

        void_entry = {
            "receipt_no": f"{receipt_no}-VOID",
            "voids_receipt_no": receipt_no,
            "event_type": "VOID",
            "tax_ledger": target.get("tax_ledger", "non_gst"),
            "business_date": biz_date,
            "created_at": timestamp.isoformat(),
            "month": biz_date[:7],
            "park_name": target.get("park_name", config.get("park_name", "VaultPOS Terminal")),
            "gstin": target.get("gstin", ""),
            "customer_name": target.get("customer_name", "Walk-in Guest"),
            "customer_phone": target.get("customer_phone", ""),
            "items": [],
            "subtotal_amount": _format_inr(neg_total),
            "discount_percent": 0,
            "discount_amount": "0.00",
            "discount_source": "NONE",
            "discount_reason": reason.strip(),
            "total_amount": _format_inr(neg_total),
            "payment_mode": target.get("payment_mode", "CASH"),
            "cash_paid": _format_inr(neg_cash),
            "upi_paid": _format_inr(neg_upi),
            "cash_tendered": "0.00",
            "change_due": "0.00",
            "payment_reference": "",
        }
        vault_data["receipts"].append(void_entry)
        self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)
        return void_entry

    def delete_receipt(
        self,
        owner_password: str,
        receipt_no: str,
        *,
        stop_linked_session: bool = True,
    ) -> dict[str, Any]:
        """Delete a single receipt (Owner-only), preserving Customer DB and rewinding latest daily GST serial."""
        _, secret, _ = self._require_role(owner_password, owner_only=True)
        self._require_writable()

        vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
        removed: dict[str, Any] | None = None
        kept: list[dict[str, Any]] = []
        for rec in vault_data["receipts"]:
            if removed is None and rec.get("receipt_no") == receipt_no:
                removed = rec
            else:
                kept.append(rec)
        if removed is None:
            raise KeyError(f"Receipt {receipt_no!r} not found")

        vault_data["receipts"] = kept
        self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)

        # Automatic daily GST serial rewind when deleting the latest GST invoice of the day
        rewound_to: int | None = None
        if removed.get("tax_ledger") == "gst" or is_gst_receipt_no(receipt_no):
            biz_date = removed.get("business_date") or str(removed.get("created_at", ""))[:10]
            if _DATE_RE.match(biz_date):
                yyyy, mm, dd = _DATE_RE.match(biz_date).groups()  # type: ignore[union-attr]
                stamp = f"{dd}{mm}{yyyy[2:]}"
                pat = re.compile(rf"^VPG-{stamp}-(\d+)(?:-|$)")
                max_remaining = 0
                for rec in kept:
                    m = pat.match(str(rec.get("receipt_no") or ""))
                    if m:
                        max_remaining = max(max_remaining, int(m.group(1)))
                gst_seq = self.storage.get(GST_SEQ_STORAGE_KEY) or {"date_key": biz_date, "seq": 0}
                if gst_seq.get("date_key") == biz_date:
                    self.storage.set(GST_SEQ_STORAGE_KEY, {"date_key": biz_date, "seq": max_remaining})
                    rewound_to = max_remaining + 1

        session_closed = False
        if stop_linked_session:
            sessions_data = self._decrypt_slot(SESSIONS_STORAGE_KEY, secret)
            changed = False
            for s in sessions_data["sessions"]:
                if s.get("active") and (s.get("receipt_no") == receipt_no or s.get("band_id") == receipt_no):
                    s["active"] = False
                    s["ended_at"] = datetime.now(timezone.utc).isoformat()
                    changed = True
                    session_closed = True
            if changed:
                self._encrypt_slot(SESSIONS_STORAGE_KEY, sessions_data, secret)

        return {
            "deleted": True,
            "receipt_no": receipt_no,
            "session_closed": session_closed,
            "next_gst_seq": rewound_to,
        }

    def start_session(
        self,
        password: str,
        *,
        band_id: str,
        guest_name: str,
        duration_minutes: int = DEFAULT_SESSION_MINUTES,
        receipt_no: str | None = None,
        started_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Start an encrypted timed play session (default 62 minutes) in `vaultpos_live_sessions_v1`."""
        _, secret, _ = self._require_role(password, owner_only=False)
        self._require_writable()
        if duration_minutes <= 0:
            raise ValueError("Session duration must be positive")
        ts = started_at if started_at is not None else datetime.now(timezone.utc)
        sessions_data = self._decrypt_slot(SESSIONS_STORAGE_KEY, secret)
        if any(s["band_id"] == band_id and s["active"] for s in sessions_data["sessions"]):
            raise ValueError(f"Band {band_id!r} already has an active session")
        entry = {
            "band_id": band_id,
            "receipt_no": receipt_no or band_id,
            "guest_name": guest_name,
            "duration_minutes": int(duration_minutes),
            "extension_count": 0,
            "started_at": ts.isoformat(),
            "ends_at": (ts + timedelta(minutes=int(duration_minutes))).isoformat(),
            "active": True,
        }
        sessions_data["sessions"].append(entry)
        self._encrypt_slot(SESSIONS_STORAGE_KEY, sessions_data, secret)
        return entry

    def extend_session(
        self,
        password: str,
        band_id: str,
        *,
        extra_minutes: int = 15,
        extension_price: float | str | Decimal | None = None,
        payment_mode: str = "CASH",
        cash_tendered: float | str | Decimal | None = None,
        payment_reference: str = "",
        gst_invoice: bool | None = None,
        now: datetime | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Extend an active 62m play session (`+15m` / `+30m`) and log an encrypted `-EXT` extension slip."""
        _, secret, config = self._require_role(password, owner_only=False)
        self._require_writable()
        if extra_minutes not in (15, 30) and extra_minutes <= 0:
            raise ValueError("Extension duration must be positive")

        sessions_data = self._decrypt_slot(SESSIONS_STORAGE_KEY, secret)
        session = next((s for s in sessions_data["sessions"] if s["band_id"] == band_id and s.get("active")), None)
        if session is None:
            raise KeyError(f"No active session found for band {band_id!r}")

        # Default extension pricing: +15m => Rs. 100, +30m => Rs. 200
        if extension_price is None:
            price = Decimal("100.00") if extra_minutes <= 15 else Decimal("200.00")
        else:
            price = Decimal(str(extension_price))

        effective_mode = "CASH" if payment_mode == "SPLIT" else payment_mode
        if effective_mode not in ("CASH", "UPI / DESK", "UPI / QR"):
            raise ValueError(f"Unsupported extension payment mode: {payment_mode!r}")

        ts = now if now is not None else datetime.now(timezone.utc)
        cutoff_hour = int(config.get("business_day_cutoff_hour", DEFAULT_BUSINESS_DAY_CUTOFF_HOUR))
        biz_date = business_date_key(ts, cutoff_hour=cutoff_hour)
        use_gst = bool(config.get("gst_enabled", False)) if gst_invoice is None else bool(gst_invoice)

        ext_idx = int(session.get("extension_count", 0)) + 1
        base_no = str(session.get("receipt_no") or band_id)
        ext_receipt_no = f"{base_no}-EXT" if ext_idx == 1 else f"{base_no}-EXT-{ext_idx}"

        total_paise = _to_paise(price)
        if effective_mode == "CASH":
            tendered_paise = _to_paise(cash_tendered if cash_tendered is not None else price)
            if tendered_paise < total_paise:
                raise ValueError("Cash received must be at least the extension total")
            change_paise = tendered_paise - total_paise
            cash_paid_paise, upi_paid_paise = total_paise, 0
        else:
            tendered_paise, change_paise = total_paise, 0
            cash_paid_paise, upi_paid_paise = 0, total_paise

        ext_item = {
            "name": f"Extra Time (+{extra_minutes} Mins)",
            "category": "extension",
            "qty": 1,
            "unit_price": _format_inr(total_paise),
            "line_total": _format_inr(total_paise),
            "line_paise": total_paise,
            "net_line_paise": total_paise,
            "hsn_sac": "999691",
            "code_prefix": "SAC",
            "gst_rate": 18,
        }
        gst_summary = _compute_inclusive_gst_slabs([ext_item]) if use_gst else None

        ext_receipt: dict[str, Any] = {
            "receipt_no": ext_receipt_no,
            "parent_receipt_no": base_no,
            "event_type": "EXTENSION",
            "tax_ledger": "gst" if use_gst else "non_gst",
            "business_date": biz_date,
            "created_at": ts.isoformat(),
            "month": biz_date[:7],
            "park_name": config.get("park_name", "VaultPOS Terminal"),
            "gstin": config.get("gstin", "") if use_gst else "",
            "upi_vpa": config.get("upi_vpa", "merchant@upi"),
            "customer_name": session["guest_name"],
            "customer_phone": "",
            "items": [
                {
                    "name": ext_item["name"],
                    "category": "extension",
                    "qty": 1,
                    "unit_price": ext_item["unit_price"],
                    "line_total": ext_item["line_total"],
                    "hsn_sac": "999691",
                    "code_prefix": "SAC",
                    "gst_rate": 18,
                }
            ],
            "subtotal_amount": _format_inr(total_paise),
            "discount_percent": 0,
            "discount_amount": "0.00",
            "discount_source": "NONE",
            "discount_reason": "",
            "total_amount": _format_inr(total_paise),
            "payment_mode": effective_mode,
            "cash_paid": _format_inr(cash_paid_paise),
            "upi_paid": _format_inr(upi_paid_paise),
            "cash_tendered": _format_inr(tendered_paise),
            "change_due": _format_inr(change_paise),
            "payment_reference": payment_reference.strip(),
        }
        if gst_summary is not None:
            ext_receipt["gst"] = {
                "taxable_value": gst_summary["taxable_value"],
                "cgst_total": gst_summary["cgst_total"],
                "sgst_total": gst_summary["sgst_total"],
                "tax_total": gst_summary["tax_total"],
                "slabs": [
                    {
                        "rate": s["rate"],
                        "half_rate": s["half_rate"],
                        "gross_amount": s["gross_amount"],
                        "taxable_value": s["taxable_value"],
                        "cgst_amount": s["cgst_amount"],
                        "sgst_amount": s["sgst_amount"],
                        "total_tax": s["total_tax"],
                    }
                    for s in gst_summary["slabs"]
                ],
            }

        # Update session timer & commit extension slip via WAL
        session["duration_minutes"] = int(session.get("duration_minutes", DEFAULT_SESSION_MINUTES)) + int(extra_minutes)
        session["extension_count"] = ext_idx
        started_dt = datetime.fromisoformat(session["started_at"])
        session["ends_at"] = (started_dt + timedelta(minutes=session["duration_minutes"])).isoformat()

        self._encrypt_slot(PENDING_COMMIT_STORAGE_KEY, {"receipt": ext_receipt}, secret)
        vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
        vault_data["receipts"].append(ext_receipt)
        self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)
        self._encrypt_slot(SESSIONS_STORAGE_KEY, sessions_data, secret)
        self.storage.delete(PENDING_COMMIT_STORAGE_KEY)
        return session, ext_receipt

    def close_session(self, password: str, band_id: str) -> dict[str, Any]:
        """Mark an encrypted timed session inactive."""
        _, secret, _ = self._require_role(password, owner_only=False)
        self._require_writable()
        sessions_data = self._decrypt_slot(SESSIONS_STORAGE_KEY, secret)
        for session in sessions_data["sessions"]:
            if session["band_id"] == band_id and session["active"]:
                session["active"] = False
                session["ended_at"] = datetime.now(timezone.utc).isoformat()
                self._encrypt_slot(SESSIONS_STORAGE_KEY, sessions_data, secret)
                return session
        raise KeyError(f"No active session found for band {band_id!r}")

    def list_receipts(self, owner_password: str, *, ledger: str | None = None) -> list[dict[str, Any]]:
        """Decrypt and return ledger receipts (Owner-only when dual RBAC is active)."""
        _, secret, _ = self._require_role(owner_password, owner_only=True)
        receipts = list(self._decrypt_slot(VAULT_STORAGE_KEY, secret)["receipts"])
        if ledger in ("gst", "non_gst"):
            return [r for r in receipts if r.get("tax_ledger", "non_gst") == ledger]
        return receipts

    def list_customers(self, owner_password: str) -> dict[str, dict[str, Any]]:
        """Decrypt and return the persistent returning-customer loyalty database (Owner-only)."""
        _, secret, _ = self._require_role(owner_password, owner_only=True)
        return self._load_customers_internal(secret)

    def list_sessions(self, password: str, *, active_only: bool = False) -> list[dict[str, Any]]:
        """Decrypt and return session timer entries (accessible by Cashier and Owner)."""
        _, secret, _ = self._require_role(password, owner_only=False)
        sessions = self._decrypt_slot(SESSIONS_STORAGE_KEY, secret)["sessions"]
        return [s for s in sessions if not active_only or s.get("active")]

    def archive_month(self, owner_password: str, year_month: str) -> dict[str, Any]:
        """Move receipts matching `YYYY-MM` into an encrypted monthly archive partition (Owner-only)."""
        _, secret, _ = self._require_role(owner_password, owner_only=True)
        self._require_writable()
        if not _MONTH_RE.match(year_month):
            raise ValueError(f"Invalid archive month {year_month!r}; expected YYYY-MM")

        vault_data = self._decrypt_slot(VAULT_STORAGE_KEY, secret)
        to_archive = [r for r in vault_data["receipts"] if r.get("month") == year_month]
        remaining = [r for r in vault_data["receipts"] if r.get("month") != year_month]

        archive_key = f"{ARCHIVE_PREFIX}{year_month}"
        prior_archive = {"month": year_month, "receipts": []}
        if self.storage.get(archive_key) is not None:
            prior_archive = self._decrypt_slot(archive_key, secret)

        existing_nos = {r.get("receipt_no") for r in prior_archive["receipts"]}
        for rec in to_archive:
            if rec.get("receipt_no") not in existing_nos:
                prior_archive["receipts"].append(rec)

        self._encrypt_slot(archive_key, prior_archive, secret)
        vault_data["receipts"] = remaining
        self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)

        index = list(self.storage.get(ARCHIVE_INDEX_KEY) or [])
        if year_month not in index:
            index.append(year_month)
            index.sort()
            self.storage.set(ARCHIVE_INDEX_KEY, index)

        return {
            "archive_key": archive_key,
            "archived_count": len(to_archive),
            "remaining_active": len(remaining),
            "total_in_archive": len(prior_archive["receipts"]),
        }

    def read_monthly_archive(self, owner_password: str, year_month: str) -> list[dict[str, Any]]:
        """Decrypt receipts from a previously archived `YYYY-MM` partition (Owner-only)."""
        _, secret, _ = self._require_role(owner_password, owner_only=True)
        archive_key = f"{ARCHIVE_PREFIX}{year_month}"
        data = self._decrypt_slot(archive_key, secret)
        return list(data["receipts"])

    def export_backup(self, owner_password: str) -> dict[str, Any]:
        """Export an Owner-encrypted `ENC_BACKUP_V2` snapshot covering ledger, sessions, customers, and config."""
        _, secret, config = self._require_role(owner_password, owner_only=True)
        self._require_writable()
        payload = {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "public_config": {k: v for k, v in config.items() if k != "auth"},
            "seq_state": self.storage.get(SEQ_STORAGE_KEY),
            "gst_seq_state": self.storage.get(GST_SEQ_STORAGE_KEY),
            "archive_index": self.storage.get(ARCHIVE_INDEX_KEY) or [],
            "vault": self._decrypt_slot(VAULT_STORAGE_KEY, secret),
            "sessions": self._decrypt_slot(SESSIONS_STORAGE_KEY, secret),
            "customers": {"customers": self._load_customers_internal(secret)},
        }
        return encrypt_json_envelope(
            payload,
            owner_password,
            aad=b"vaultpos_backup_v2",
            iterations=self.iterations,
        )

    def restore_backup(self, envelope: dict[str, Any], owner_password: str) -> dict[str, Any]:
        """Verify and restore an `ENC_BACKUP_V2` backup (Owner-only), clearing read-only quarantine fallback."""
        _, secret, _ = self._require_role(owner_password, owner_only=True)
        payload = decrypt_json_envelope(envelope, owner_password, aad=b"vaultpos_backup_v2")
        vault_data = payload["vault"]
        sessions_data = payload["sessions"]
        customers_data = payload.get("customers", {"customers": {}})
        seq_state = payload["seq_state"]
        gst_seq_state = payload.get("gst_seq_state", {"date_key": "", "seq": 0})

        self._encrypt_slot(VAULT_STORAGE_KEY, vault_data, secret)
        self._encrypt_slot(SESSIONS_STORAGE_KEY, sessions_data, secret)
        self._encrypt_slot(CUSTOMERS_STORAGE_KEY, customers_data, secret)
        self.storage.set(SEQ_STORAGE_KEY, seq_state)
        self.storage.set(GST_SEQ_STORAGE_KEY, gst_seq_state)
        self.storage.set(ARCHIVE_INDEX_KEY, payload.get("archive_index", []))
        self.storage.delete(PENDING_COMMIT_STORAGE_KEY)

        self.read_only = False
        self.quarantine_reason = None
        return {
            "status": "restored",
            "read_only": False,
            "receipt_count": len(vault_data["receipts"]),
            "active_sessions": sum(1 for s in sessions_data["sessions"] if s.get("active")),
            "customer_count": len(customers_data.get("customers", {})),
        }

    def list_quarantines(self) -> list[dict[str, Any]]:
        """Return quarantine metadata entries ordered from oldest to newest."""
        items: list[dict[str, Any]] = []
        for key in self.storage.keys():
            if key.startswith(QUARANTINE_PREFIX):
                entry = self.storage.get(key) or {}
                items.append(
                    {
                        "key": key,
                        "quarantined_at": entry.get("quarantined_at"),
                        "reason": entry.get("reason"),
                        "corrupted_keys": entry.get("corrupted_keys", []),
                    }
                )
        return items
