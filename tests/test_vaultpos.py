"""Comprehensive automated unit tests for VaultPOS v0.4.3:
- NIST SP 800-38D AES-256-GCM & PBKDF2-SHA256 (50k) cryptography
- Dual-Password Envelope RBAC (Owner vs Cashier separation + independent password rotation)
- 4-step idempotent WAL crash recovery & read-only corruption quarantine
- Dual-book GST-compliant invoicing (daily Rule 46 VPG-DDMMYY-001 serials, rewind, multi-rate HSN/SAC tax slabs)
- Live 62-minute play-session timers (admissions-only) with +15m / +30m extension slips (-EXT)
- Persistent returning-customer loyalty engine (1-7d 15% / 8-30d 10% on admissions, surviving deletion, voidable)
- Zero-dependency OOXML (.xlsx) Owner 4-sheet & Zero-PII 2-sheet CA GST reporting + formula neutralization
- Offline dynamic UPI QR URIs, ISO/IEC 16388 Code 39 barcodes, 80mm ESC/POS packets, and CLI end-to-end
"""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from vaultpos.cli import main as cli_main
from vaultpos.crypto import (
    AUTH_ENVELOPE_SCHEMA_V1,
    BACKUP_SCHEMA_V2,
    DEFAULT_PBKDF2_ITERATIONS,
    VaultCryptoError,
    aes256_gcm_decrypt,
    aes256_gcm_encrypt,
    create_auth_envelope,
    decrypt_json_envelope,
    derive_key,
    encrypt_json_envelope,
    generate_dek,
    hash_password,
    rotate_envelope_password,
    unwrap_auth_envelope,
    verify_owner_envelope,
    verify_password,
)
from vaultpos.receipt import (
    _CODE39_PATTERNS,
    build_escpos_receipt,
    build_upi_uri,
    encode_code39_modules,
    format_thermal_receipt,
)
from vaultpos.reports import (
    build_ca_gst_report_xlsx,
    build_owner_report_xlsx,
    neutralize_formula_text,
)
from vaultpos.vault import (
    CONFIG_STORAGE_KEY,
    CUSTOMERS_STORAGE_KEY,
    DEFAULT_SESSION_MINUTES,
    PENDING_COMMIT_STORAGE_KEY,
    QUARANTINE_PREFIX,
    SEQ_STORAGE_KEY,
    SESSIONS_STORAGE_KEY,
    VAULT_STORAGE_KEY,
    JsonFileStorage,
    MemoryStorage,
    VaultAuthError,
    VaultPermissionError,
    VaultReadOnlyError,
    VaultStore,
    business_date_key,
    format_gst_invoice_no,
)

OWNER_PASS = "VaultPOS#2026!"
CASHIER_PASS = "Shift#01"
FAST_ITERS = 10_000  # Minimum threshold for fast workflow tests; crypto tests explicitly verify 50,000


def _read_xlsx_sheets(xlsx_bytes: bytes) -> dict[str, list[list[str]]]:
    """Independent OOXML .xlsx parser using stdlib zipfile + ElementTree."""
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(io.BytesIO(xlsx_bytes), "r") as zf:
        wb = ET.fromstring(zf.read("xl/workbook.xml"))
        sheet_names = [el.attrib["name"] for el in wb.findall(".//m:sheets/m:sheet", ns)]
        result: dict[str, list[list[str]]] = {}
        for idx, name in enumerate(sheet_names, start=1):
            ws = ET.fromstring(zf.read(f"xl/worksheets/sheet{idx}.xml"))
            rows: list[list[str]] = []
            for row_el in ws.findall(".//m:sheetData/m:row", ns):
                vals: list[str] = []
                for c_el in row_el.findall("m:c", ns):
                    t_el = c_el.find("m:is/m:t", ns)
                    v_el = c_el.find("m:v", ns)
                    if t_el is not None:
                        vals.append(t_el.text or "")
                    elif v_el is not None:
                        vals.append(v_el.text or "")
                    else:
                        vals.append("")
                rows.append(vals)
            result[name] = rows
        return result


class CryptoTests(unittest.TestCase):
    """Verify NIST SP 800-38D AES-256-GCM vectors, PBKDF2-SHA256 (50k), tamper detection, and RBAC envelopes."""

    def test_nist_sp800_38d_aes256_gcm_vectors(self) -> None:
        vectors = [
            (
                bytes.fromhex("00" * 32),
                bytes.fromhex("00" * 12),
                b"",
                b"",
                b"",
                bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b"),
            ),
            (
                bytes.fromhex("00" * 32),
                bytes.fromhex("00" * 12),
                bytes.fromhex("00" * 16),
                b"",
                bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"),
                bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919"),
            ),
            (
                bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"),
                bytes.fromhex("cafebabefacedbaddecaf888"),
                bytes.fromhex(
                    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
                ),
                bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
                bytes.fromhex(
                    "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                    "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                ),
                bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b"),
            ),
        ]
        for key, nonce, pt, aad, expected_ct, expected_tag in vectors:
            ct, tag = aes256_gcm_encrypt(key, nonce, pt, aad=aad)
            self.assertEqual(ct, expected_ct)
            self.assertEqual(tag, expected_tag)
            self.assertEqual(aes256_gcm_decrypt(key, nonce, ct, tag, aad=aad), pt)

    def test_tamper_in_ciphertext_tag_or_aad_raises_value_error(self) -> None:
        key = derive_key(OWNER_PASS, b"0123456789abcdef", iterations=DEFAULT_PBKDF2_ITERATIONS)
        nonce = b"123456789012"
        aad = b"vaultpos_slot_aad"
        ct, tag = aes256_gcm_encrypt(key, nonce, b'{"total":"250.00"}', aad=aad)

        bad_ct = bytes([ct[0] ^ 0x01]) + ct[1:]
        with self.assertRaises(ValueError):
            aes256_gcm_decrypt(key, nonce, bad_ct, tag, aad=aad)

        bad_tag = bytes([tag[0] ^ 0x80]) + tag[1:]
        with self.assertRaises(ValueError):
            aes256_gcm_decrypt(key, nonce, ct, bad_tag, aad=aad)

        with self.assertRaises(ValueError):
            aes256_gcm_decrypt(key, nonce, ct, tag, aad=b"wrong_aad")

    def test_pbkdf2_50k_salted_password_and_envelope_roundtrip(self) -> None:
        record = hash_password(OWNER_PASS)
        self.assertEqual(record["kdf"], "PBKDF2-SHA256")
        self.assertEqual(record["iterations"], 50_000)
        self.assertTrue(verify_password(OWNER_PASS, record))
        self.assertFalse(verify_password("WrongPassword!", record))

        envelope = encrypt_json_envelope({"ok": True, "count": 3}, OWNER_PASS, aad=b"test_aad")
        self.assertEqual(envelope["schema"], BACKUP_SCHEMA_V2)
        self.assertEqual(envelope["iterations"], 50_000)
        self.assertEqual(decrypt_json_envelope(envelope, OWNER_PASS, aad=b"test_aad"), {"ok": True, "count": 3})

        with self.assertRaises(VaultCryptoError):
            decrypt_json_envelope(envelope, "WrongPassword!", aad=b"test_aad")

    def test_dual_password_auth_envelope_wrapping_and_independent_rotation(self) -> None:
        dek = generate_dek()
        with self.assertRaises(VaultCryptoError):
            create_auth_envelope(dek, OWNER_PASS, OWNER_PASS, iterations=FAST_ITERS)

        env = create_auth_envelope(dek, OWNER_PASS, CASHIER_PASS, iterations=FAST_ITERS)
        self.assertEqual(env["schema"], AUTH_ENVELOPE_SCHEMA_V1)
        self.assertEqual(unwrap_auth_envelope(env, OWNER_PASS), ("owner", dek))
        self.assertEqual(unwrap_auth_envelope(env, CASHIER_PASS), ("cashier", dek))
        self.assertTrue(verify_owner_envelope(env, OWNER_PASS))
        self.assertFalse(verify_owner_envelope(env, CASHIER_PASS))

        # Rotate Cashier password independently -> DEK unchanged, Owner password untouched
        rotated_cash = rotate_envelope_password(env, OWNER_PASS, "cashier", "Shift#02", iterations=FAST_ITERS)
        self.assertEqual(unwrap_auth_envelope(rotated_cash, "Shift#02"), ("cashier", dek))
        self.assertEqual(unwrap_auth_envelope(rotated_cash, OWNER_PASS), ("owner", dek))
        with self.assertRaises(VaultCryptoError):
            unwrap_auth_envelope(rotated_cash, CASHIER_PASS)

        # Rotate Owner password independently -> DEK unchanged, Cashier password untouched
        rotated_owner = rotate_envelope_password(rotated_cash, OWNER_PASS, "owner", "NewOwner#2027!", iterations=FAST_ITERS)
        self.assertEqual(unwrap_auth_envelope(rotated_owner, "NewOwner#2027!"), ("owner", dek))
        self.assertEqual(unwrap_auth_envelope(rotated_owner, "Shift#02"), ("cashier", dek))
        self.assertFalse(verify_owner_envelope(rotated_owner, OWNER_PASS))
        self.assertTrue(verify_owner_envelope(rotated_owner, "NewOwner#2027!"))


class VaultWorkflowTests(unittest.TestCase):
    """Verify RBAC, WAL crash recovery, quarantine, dual-book GST, 62m sessions + extensions, and loyalty."""

    def test_sale_session_and_cash_guardrails(self) -> None:
        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        with self.assertRaises(VaultAuthError):
            store.initialize("short")

        store.initialize(OWNER_PASS, park_name="Summit Arcade", upi_vpa="summit@ybl")
        dt = datetime(2026, 11, 14, 10, 30, tzinfo=timezone.utc)

        with self.assertRaisesRegex(ValueError, "Cash received must be at least"):
            store.record_sale(
                OWNER_PASS,
                items=[{"name": "All-Day Pass", "qty": 2, "unit_price": "250.00"}],
                payment_mode="CASH",
                cash_tendered="400.00",
                now=dt,
            )

        receipt = store.record_sale(
            OWNER_PASS,
            items=[{"name": "All-Day Pass", "qty": 2, "unit_price": "250.00"}],
            payment_mode="CASH",
            cash_tendered="600.00",
            customer_name="Aarav",
            now=dt,
        )
        self.assertEqual(receipt["receipt_no"], "VP-261114-0001")
        self.assertEqual(receipt["total_amount"], "500.00")
        self.assertEqual(receipt["change_due"], "100.00")

        session = store.start_session(OWNER_PASS, band_id="B-101", guest_name="Aarav", started_at=dt)
        self.assertTrue(session["active"])
        self.assertEqual(session["duration_minutes"], DEFAULT_SESSION_MINUTES)
        self.assertEqual(len(store.list_sessions(OWNER_PASS, active_only=True)), 1)
        closed = store.close_session(OWNER_PASS, "B-101")
        self.assertFalse(closed["active"])
        self.assertEqual(len(store.list_sessions(OWNER_PASS, active_only=True)), 0)

    def test_owner_cashier_rbac_enforces_least_privilege_and_rotates_cleanly(self) -> None:
        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        cfg = store.initialize(OWNER_PASS, cashier_password=CASHIER_PASS, park_name="Summit Arena")
        self.assertTrue(cfg["rbac_enabled"])
        self.assertTrue(store.has_dual_rbac())

        # Cashier unlocks counter billing & 62m session timers
        unlock_cashier = store.unlock(CASHIER_PASS)
        self.assertEqual(unlock_cashier["role"], "cashier")
        dt = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
        sale = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Trampoline Park (1 Hr)", "qty": 1, "unit_price": "500.00"}],
            payment_mode="CASH",
            cash_tendered="500.00",
            customer_name="Riya",
            customer_phone="9876543210",
            auto_start_session=True,
            now=dt,
        )
        self.assertEqual(len(store.list_sessions(CASHIER_PASS, active_only=True)), 1)

        # Cashier MUST be denied all Owner-only operations (reports, Excel, delete, archive, backup, rotation)
        with self.assertRaises(VaultPermissionError):
            store.list_receipts(CASHIER_PASS)
        with self.assertRaises(VaultPermissionError):
            store.list_customers(CASHIER_PASS)
        with self.assertRaises(VaultPermissionError):
            store.delete_receipt(CASHIER_PASS, sale["receipt_no"])
        with self.assertRaises(VaultPermissionError):
            store.archive_month(CASHIER_PASS, "2026-12")
        with self.assertRaises(VaultPermissionError):
            store.export_backup(CASHIER_PASS)
        with self.assertRaises(VaultPermissionError):
            store.rotate_password(CASHIER_PASS, "cashier", "Hacked#99")
        with self.assertRaises(VaultPermissionError):
            build_owner_report_xlsx(store, CASHIER_PASS)
        with self.assertRaises(VaultPermissionError):
            build_ca_gst_report_xlsx(store, CASHIER_PASS)

        # Owner accesses full ledger & rotates Cashier password without losing historical data
        self.assertEqual(len(store.list_receipts(OWNER_PASS)), 1)
        store.rotate_password(OWNER_PASS, "cashier", "Shift#02")
        with self.assertRaises(VaultAuthError):
            store.unlock(CASHIER_PASS)
        self.assertEqual(store.unlock("Shift#02")["role"], "cashier")
        self.assertEqual(len(store.list_receipts(OWNER_PASS)), 1)

    def test_idempotent_wal_pending_commit_replay_prevents_double_billing(self) -> None:
        storage = MemoryStorage()
        store = VaultStore(storage, iterations=FAST_ITERS)
        store.initialize(OWNER_PASS)
        pending_receipt = {
            "receipt_no": "VP-261114-0001",
            "event_type": "SALE",
            "tax_ledger": "non_gst",
            "business_date": "2026-11-14",
            "created_at": "2026-11-14T11:00:00+00:00",
            "month": "2026-11",
            "park_name": "VaultPOS Terminal",
            "upi_vpa": "merchant@upi",
            "customer_name": "Interrupted Guest",
            "customer_phone": "",
            "items": [{"name": "1 Hr Entry", "qty": 1, "unit_price": "300.00", "line_total": "300.00"}],
            "total_amount": "300.00",
            "payment_mode": "UPI / QR",
            "cash_paid": "0.00",
            "upi_paid": "300.00",
            "cash_tendered": "300.00",
            "change_due": "0.00",
            "payment_reference": "UTR998877",
        }
        store._encrypt_slot(
            PENDING_COMMIT_STORAGE_KEY,
            {"receipt": pending_receipt, "seq_state": {"last_date": "261114", "seq": 1}},
            OWNER_PASS,
        )

        # First startup replays the interrupted commit cleanly
        status = store.unlock(OWNER_PASS)
        self.assertEqual(status["status"], "ok")
        self.assertEqual(status["pending_recovery"], "replayed")
        self.assertIsNone(storage.get(PENDING_COMMIT_STORAGE_KEY))
        self.assertEqual(len(store.list_receipts(OWNER_PASS)), 1)
        self.assertEqual(storage.get(SEQ_STORAGE_KEY), {"last_date": "261114", "seq": 1})

        # Simulate power cut AFTER vault write (Step 2) but BEFORE pending_commit delete (Step 4):
        # Replaying the SAME pending journal must be strictly idempotent (zero duplicate billing!)
        store._encrypt_slot(
            PENDING_COMMIT_STORAGE_KEY,
            {"receipt": pending_receipt, "seq_state": {"last_date": "261114", "seq": 1}},
            OWNER_PASS,
        )
        status2 = store.unlock(OWNER_PASS)
        self.assertEqual(status2["pending_recovery"], "replayed")
        self.assertEqual(len(store.list_receipts(OWNER_PASS)), 1)

    def test_corruption_triggers_quarantine_readonly_and_verified_restore_recovers(self) -> None:
        storage = MemoryStorage()
        store = VaultStore(storage, iterations=FAST_ITERS)
        store.initialize(OWNER_PASS, cashier_password=CASHIER_PASS)
        store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Entry Ticket", "qty": 1, "unit_price": "400.00"}],
            payment_mode="UPI / DESK",
            now=datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc),
        )
        backup = store.export_backup(OWNER_PASS)

        corrupted = storage.get(VAULT_STORAGE_KEY)
        corrupted["ciphertext"] = "AAAA" + corrupted["ciphertext"][4:]
        storage.set(VAULT_STORAGE_KEY, corrupted)

        unlock_res = store.unlock(OWNER_PASS)
        self.assertEqual(unlock_res["status"], "quarantined_read_only")
        self.assertTrue(unlock_res["read_only"])
        self.assertTrue(unlock_res["quarantine_key"].startswith(QUARANTINE_PREFIX))
        self.assertIn(VAULT_STORAGE_KEY, unlock_res["corrupted_keys"])
        self.assertEqual(len(store.list_quarantines()), 1)
        self.assertIsNotNone(storage.get(CONFIG_STORAGE_KEY))
        self.assertIsNotNone(storage.get(SESSIONS_STORAGE_KEY))

        with self.assertRaises(VaultReadOnlyError):
            store.record_sale(
                CASHIER_PASS,
                items=[{"name": "Blocked Ticket", "qty": 1, "unit_price": "100.00"}],
                payment_mode="CASH",
                cash_tendered="100.00",
            )

        restored = store.restore_backup(backup, OWNER_PASS)
        self.assertEqual(restored["status"], "restored")
        self.assertFalse(restored["read_only"])
        self.assertEqual(restored["receipt_count"], 1)
        self.assertEqual(len(store.list_receipts(OWNER_PASS)), 1)

    def test_dual_book_gst_daily_rule46_serials_rewind_and_multirate_slabs(self) -> None:
        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        store.initialize(OWNER_PASS, cashier_password=CASHIER_PASS, gstin="08AABCV1234A1Z5", gst_enabled=True)

        # Business-day cutoff: 03:30 AM maps to previous business day (2026-12-09)
        early_dt = datetime(2026, 12, 10, 3, 30, tzinfo=timezone.utc)
        self.assertEqual(business_date_key(early_dt, cutoff_hour=4), "2026-12-09")
        self.assertEqual(format_gst_invoice_no("2026-12-10", 1), "VPG-101226-001")

        day_dt = datetime(2026, 12, 10, 14, 0, tzinfo=timezone.utc)
        # Mixed multi-rate invoice: 18% Admission (SAC 999691) + 5% Fresh Grip Socks (HSN 6115)
        inv1 = store.record_sale(
            CASHIER_PASS,
            items=[
                {"name": "Trampoline Park (1 Hr)", "category": "admission", "qty": 1, "unit_price": "500.00"},
                {"name": "Fresh Grip Socks", "category": "socks", "qty": 2, "unit_price": "50.00"},
            ],
            payment_mode="SPLIT",
            split_cash="250.00",
            cash_tendered="300.00",
            now=day_dt,
        )
        self.assertEqual(inv1["receipt_no"], "VPG-101226-001")
        self.assertEqual(inv1["tax_ledger"], "gst")
        self.assertEqual(inv1["cash_paid"], "250.00")
        self.assertEqual(inv1["upi_paid"], "350.00")
        self.assertEqual(inv1["change_due"], "50.00")
        slabs = {s["rate"]: s for s in inv1["gst"]["slabs"]}
        self.assertEqual(set(slabs.keys()), {5, 18})
        # Balanced GST invariant: taxable + cgst + sgst == gross for every slab
        for slab in slabs.values():
            from decimal import Decimal

            self.assertEqual(
                Decimal(slab["taxable_value"]) + Decimal(slab["cgst_amount"]) + Decimal(slab["sgst_amount"]),
                Decimal(slab["gross_amount"]),
            )

        inv2 = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Air Hockey (300s)", "category": "game", "qty": 1, "unit_price": "149.00"}],
            payment_mode="UPI / DESK",
            now=day_dt,
        )
        inv3 = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Fresh Grip Socks", "category": "socks", "qty": 1, "unit_price": "49.00"}],
            payment_mode="CASH",
            cash_tendered="50.00",
            now=day_dt,
        )
        self.assertEqual(inv2["receipt_no"], "VPG-101226-002")
        self.assertEqual(inv3["receipt_no"], "VPG-101226-003")

        # Deleting LATEST invoice (#003) rewinds next serial to #003
        del3 = store.delete_receipt(OWNER_PASS, "VPG-101226-003")
        self.assertEqual(del3["next_gst_seq"], 3)
        reissued3 = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Fresh Grip Socks", "category": "socks", "qty": 1, "unit_price": "49.00"}],
            payment_mode="CASH",
            cash_tendered="50.00",
            now=day_dt,
        )
        self.assertEqual(reissued3["receipt_no"], "VPG-101226-003")

        # Deleting MIDDLE invoice (#002) while #003 exists keeps next serial at #004 (zero collision)
        del2 = store.delete_receipt(OWNER_PASS, "VPG-101226-002")
        self.assertEqual(del2["next_gst_seq"], 4)
        inv4 = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Hammer Game", "category": "game", "qty": 1, "unit_price": "99.00"}],
            payment_mode="UPI / QR",
            now=day_dt,
        )
        self.assertEqual(inv4["receipt_no"], "VPG-101226-004")

        # Next business day resets daily serial cleanly back to #001
        next_day = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        inv_next = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Soft Play (1 Hr)", "category": "admission", "qty": 1, "unit_price": "400.00"}],
            payment_mode="CASH",
            cash_tendered="400.00",
            now=next_day,
        )
        self.assertEqual(inv_next["receipt_no"], "VPG-111226-001")

    def test_62_minute_session_timers_admissions_only_and_extension_slips(self) -> None:
        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        store.initialize(OWNER_PASS, cashier_password=CASHIER_PASS)
        dt = datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc)

        # Arcade game + socks MUST stay timer-free even when auto_start_session=True
        store.record_sale(
            CASHIER_PASS,
            items=[
                {"name": "Car Racing", "category": "game", "qty": 1, "unit_price": "149.00"},
                {"name": "Fresh Grip Socks", "category": "socks", "qty": 1, "unit_price": "49.00"},
            ],
            payment_mode="CASH",
            cash_tendered="200.00",
            auto_start_session=True,
            now=dt,
        )
        self.assertEqual(len(store.list_sessions(CASHIER_PASS, active_only=True)), 0)

        # Admission auto-starts a 62-minute timer (60m + 2m buffer)
        adm = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Trampoline Park (1 Hr)", "category": "admission", "qty": 2, "unit_price": "500.00"}],
            payment_mode="CASH",
            cash_tendered="1000.00",
            customer_name="Kabir",
            auto_start_session=True,
            now=dt,
        )
        active = store.list_sessions(CASHIER_PASS, active_only=True)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["duration_minutes"], 62)

        # +15m extension slip (-EXT) and +30m second extension (-EXT-2)
        sess1, ext1 = store.extend_session(
            CASHIER_PASS,
            adm["receipt_no"],
            extra_minutes=15,
            payment_mode="UPI / QR",
            payment_reference="UTR112233",
            now=dt,
        )
        self.assertEqual(sess1["duration_minutes"], 77)
        self.assertEqual(ext1["receipt_no"], f"{adm['receipt_no']}-EXT")
        self.assertEqual(ext1["total_amount"], "100.00")

        sess2, ext2 = store.extend_session(
            CASHIER_PASS,
            adm["receipt_no"],
            extra_minutes=30,
            payment_mode="SPLIT",  # SPLIT safely falls back to CASH for extensions
            now=dt,
        )
        self.assertEqual(sess2["duration_minutes"], 107)
        self.assertEqual(ext2["receipt_no"], f"{adm['receipt_no']}-EXT-2")
        self.assertEqual(ext2["payment_mode"], "CASH")
        self.assertEqual(ext2["total_amount"], "200.00")

    def test_persistent_returning_customer_loyalty_tiers_survive_deletion_and_void_override(self) -> None:
        storage = MemoryStorage()
        store = VaultStore(storage, iterations=FAST_ITERS)
        store.initialize(OWNER_PASS, cashier_password=CASHIER_PASS)
        phone = "+91 98112-23344"

        day0 = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
        first = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Trampoline Park (1 Hr)", "category": "admission", "qty": 1, "unit_price": "500.00"}],
            payment_mode="CASH",
            cash_tendered="500.00",
            customer_name="Ananya",
            customer_phone=phone,
            now=day0,
        )
        self.assertEqual(first["discount_percent"], 0)
        self.assertIsNotNone(storage.get(CUSTOMERS_STORAGE_KEY))

        # Delete the original receipt -> persistent Customer DB MUST survive!
        store.delete_receipt(OWNER_PASS, first["receipt_no"])
        self.assertEqual(len(store.list_receipts(OWNER_PASS)), 0)
        self.assertIn("9811223344", store.list_customers(OWNER_PASS))

        # Day 0 same-day repeat -> 0% (SAME_DAY)
        self.assertEqual(store.evaluate_return_discount(CASHIER_PASS, phone, today="2026-12-01")["tier"], "SAME_DAY")

        # Day 4 return (within 1-7 days) -> 15% OFF admissions ONLY (games untouched!), rounded to nearest Rs. 1
        # Trampoline Rs. 499 -> 15% = 74.85 -> rounds to Rs. 75 discount -> Rs. 424 + Car Racing Rs. 149 = Rs. 573
        day4 = datetime(2026, 12, 5, 11, 0, tzinfo=timezone.utc)
        ret7 = store.record_sale(
            CASHIER_PASS,
            items=[
                {"name": "Trampoline Park (1 Hr)", "category": "admission", "qty": 1, "unit_price": "499.00"},
                {"name": "Car Racing", "category": "game", "qty": 1, "unit_price": "149.00"},
            ],
            payment_mode="UPI / DESK",
            customer_name="Ananya",
            customer_phone=phone,
            now=day4,
        )
        self.assertEqual(ret7["discount_source"], "RETURN_7D")
        self.assertEqual(ret7["discount_percent"], 15)
        self.assertEqual(ret7["discount_amount"], "75.00")
        self.assertEqual(ret7["total_amount"], "573.00")

        # Day 19 return (14 days after Dec 5 => within 8-30 days) -> 10% OFF admissions
        day19 = datetime(2026, 12, 19, 11, 0, tzinfo=timezone.utc)
        eval30 = store.evaluate_return_discount(CASHIER_PASS, phone, today=day19)
        self.assertEqual(eval30["tier"], "RETURN_30D")
        self.assertEqual(eval30["percent"], 10)

        # Unverified phone override (`void_loyalty=True`) suppresses return discount cleanly
        voided = store.record_sale(
            CASHIER_PASS,
            items=[{"name": "Soft Play (1 Hr)", "category": "admission", "qty": 1, "unit_price": "400.00"}],
            payment_mode="CASH",
            cash_tendered="400.00",
            customer_phone=phone,
            void_loyalty=True,
            now=day19,
        )
        self.assertEqual(voided["discount_source"], "NONE")
        self.assertEqual(voided["total_amount"], "400.00")

        # Day 55 (36 days after Dec 19 => outside 30-day window) -> EXPIRED (0%)
        eval_exp = store.evaluate_return_discount(CASHIER_PASS, phone, today="2027-01-24")
        self.assertEqual(eval_exp["tier"], "EXPIRED")
        self.assertEqual(eval_exp["percent"], 0)

    def test_monthly_vault_archiving_and_void_audit(self) -> None:
        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        store.initialize(OWNER_PASS)
        r1 = store.record_sale(
            OWNER_PASS,
            items=[{"name": "Oct Pass", "qty": 1, "unit_price": "250.00"}],
            payment_mode="UPI / QR",
            now=datetime(2026, 10, 29, 9, 0, tzinfo=timezone.utc),
        )
        r2 = store.record_sale(
            OWNER_PASS,
            items=[{"name": "Nov Pass", "qty": 1, "unit_price": "350.00"}],
            payment_mode="CASH",
            cash_tendered="500.00",
            now=datetime(2026, 11, 14, 9, 0, tzinfo=timezone.utc),
        )
        void_rec = store.void_receipt(OWNER_PASS, r2["receipt_no"], "Customer changed ticket tier", now=datetime(2026, 11, 14, 9, 5, tzinfo=timezone.utc))
        self.assertEqual(void_rec["event_type"], "VOID")
        self.assertEqual(void_rec["total_amount"], "-350.00")

        result = store.archive_month(OWNER_PASS, "2026-10")
        self.assertEqual(result["archived_count"], 1)
        self.assertEqual(result["remaining_active"], 2)
        archived = store.read_monthly_archive(OWNER_PASS, "2026-10")
        self.assertEqual(len(archived), 1)
        self.assertEqual(archived[0]["receipt_no"], r1["receipt_no"])


class ReportsReceiptAndCliTests(unittest.TestCase):
    """Verify Owner/CA Excel OOXML exports, formula neutralization, UPI QR, Code 39, ESC/POS, and CLI."""

    def test_formula_neutralization_and_owner_and_zero_pii_ca_gst_xlsx_reports(self) -> None:
        for payload in ("=1+1", "+cmd|calc", "-2+3", "@SUM(A1)", "\t=HYPERLINK", "\r=1", "  =1+1"):
            self.assertTrue(neutralize_formula_text(payload).startswith("'"), f"Must neutralize {payload!r}")
        self.assertEqual(neutralize_formula_text("Normal Guest"), "Normal Guest")

        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        store.initialize(OWNER_PASS, cashier_password=CASHIER_PASS, park_name="Summit Arena", gstin="08AABCV1234A1Z5", gst_enabled=True)
        dt = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
        store.record_sale(
            CASHIER_PASS,
            items=[
                {"name": "Trampoline Park (1 Hr)", "category": "admission", "qty": 1, "unit_price": "500.00"},
                {"name": "Fresh Grip Socks", "category": "socks", "qty": 1, "unit_price": "50.00"},
            ],
            payment_mode="UPI / QR",
            customer_name="=EVIL_GUEST",
            customer_phone="9876501234",
            now=dt,
        )

        # Owner 4-sheet report
        owner_xlsx = build_owner_report_xlsx(store, OWNER_PASS)
        owner_sheets = _read_xlsx_sheets(owner_xlsx)
        self.assertEqual(list(owner_sheets.keys()), ["Summary", "Day-by-Day", "Receipts", "Customers"])
        # Formula payload neutralized in Receipts & Customers sheets
        self.assertEqual(owner_sheets["Receipts"][1][4], "'=EVIL_GUEST")
        self.assertEqual(owner_sheets["Customers"][1][0], "9876501234")

        # Zero-PII 2-sheet CA GST report: MUST NOT contain customer name or phone anywhere in XML!
        ca_xlsx = build_ca_gst_report_xlsx(store, OWNER_PASS, month="2026-12")
        ca_sheets = _read_xlsx_sheets(ca_xlsx)
        self.assertEqual(list(ca_sheets.keys()), ["GST Invoices", "Monthly Bank Deposit Summary"])
        self.assertEqual(ca_sheets["GST Invoices"][1][0], "VPG-101226-001")
        with zipfile.ZipFile(io.BytesIO(ca_xlsx), "r") as zf:
            all_xml = "".join(zf.read(name).decode("utf-8", errors="ignore") for name in zf.namelist())
        self.assertNotIn("EVIL_GUEST", all_xml)
        self.assertNotIn("9876501234", all_xml)

    def test_code39_table_invariants_and_module_encoding(self) -> None:
        self.assertEqual(len(_CODE39_PATTERNS), 44)
        for ch, pat in _CODE39_PATTERNS.items():
            self.assertEqual(len(pat), 9, f"Pattern length mismatch for {ch!r}")
            self.assertEqual(pat.count("w"), 3, f"Code 39 must have 3 wide elements for {ch!r}")

        modules = encode_code39_modules("VPG-101226-001", wide_ratio=3)
        self.assertEqual(len(modules), 16 * 15 + 15)
        self.assertTrue(all(bit in (0, 1) for bit in modules))
        self.assertEqual(modules[0], 1)
        self.assertEqual(modules[-1], 1)

    def test_upi_qr_uri_gst_receipt_and_80mm_thermal_escpos(self) -> None:
        uri = build_upi_uri("desk@okicici", "500.00", "VPG-101226-001", payee_name="Summit Arcade")
        self.assertEqual(uri, "upi://pay?pa=desk@okicici&pn=Summit%20Arcade&cu=INR&am=500.00&tr=VPG-101226-001")

        store = VaultStore(MemoryStorage(), iterations=FAST_ITERS)
        store.initialize(OWNER_PASS, park_name="Summit Arcade", upi_vpa="desk@okicici", gstin="08AABCV1234A1Z5", gst_enabled=True)
        receipt = store.record_sale(
            OWNER_PASS,
            items=[{"name": "Trampoline 60m", "category": "admission", "qty": 2, "unit_price": "250.00"}],
            payment_mode="UPI / QR",
            now=datetime(2026, 12, 10, 14, 22, tzinfo=timezone.utc),
        )
        layout = format_thermal_receipt(receipt)
        self.assertIn("TAX INVOICE", layout)
        self.assertIn("GSTIN: 08AABCV1234A1Z5", layout)
        self.assertIn("CGST @ 9%", layout)
        self.assertIn("SGST @ 9%", layout)
        self.assertIn("VPG-101226-001", layout)
        self.assertIn(uri, layout)
        self.assertTrue(all(len(line) <= 42 or line.startswith("UPI QR") for line in layout.splitlines()))

        raw_escpos = build_escpos_receipt(receipt)
        self.assertTrue(raw_escpos.startswith(b"\x1b@"))
        self.assertIn(uri.encode("ascii"), raw_escpos)
        self.assertIn(b"\x1dk\x04VPG-101226-001\x00", raw_escpos)
        self.assertTrue(raw_escpos.endswith(b"\x1dV\x42\x00"))

    def test_cli_end_to_end_json_file_storage_rbac_gst_extension_and_excel(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store_path = str(Path(tmpdir) / "pos_vault.json")
            backup_path = str(Path(tmpdir) / "backup.json")
            owner_xlsx = str(Path(tmpdir) / "owner_report.xlsx")
            ca_xlsx = str(Path(tmpdir) / "ca_gst_report.xlsx")
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                self.assertEqual(
                    cli_main(
                        [
                            "--store",
                            store_path,
                            "init",
                            "--gstin",
                            "08AABCV1234A1Z5",
                            "--gst",
                            "--password",
                            OWNER_PASS,
                            "--cashier-password",
                            CASHIER_PASS,
                        ]
                    ),
                    0,
                )
                # Cashier records GST admission sale with 62m auto-timer & phone loyalty tracking
                self.assertEqual(
                    cli_main(
                        [
                            "--store",
                            store_path,
                            "sale",
                            "--item",
                            "Trampoline Park (1 Hr)",
                            "--category",
                            "admission",
                            "--qty",
                            "2",
                            "--price",
                            "500.00",
                            "--mode",
                            "CASH",
                            "--tendered",
                            "1000.00",
                            "--phone",
                            "9876543210",
                            "--auto-timer",
                            "--password",
                            CASHIER_PASS,
                        ]
                    ),
                    0,
                )
                # Cashier extends the 62m session by +15m
                store_obj = VaultStore(JsonFileStorage(store_path))
                band_id = store_obj.list_sessions(CASHIER_PASS, active_only=True)[0]["band_id"]
                self.assertEqual(
                    cli_main(
                        [
                            "--store",
                            store_path,
                            "extend",
                            "--band-id",
                            band_id,
                            "--minutes",
                            "15",
                            "--mode",
                            "UPI / DESK",
                            "--password",
                            CASHIER_PASS,
                        ]
                    ),
                    0,
                )
                self.assertEqual(cli_main(["--store", store_path, "loyalty", "9876543210", "--password", CASHIER_PASS]), 0)
                self.assertEqual(cli_main(["--store", store_path, "status", "--password", OWNER_PASS]), 0)
                self.assertEqual(cli_main(["--store", store_path, "export-excel", owner_xlsx, "--type", "owner", "--password", OWNER_PASS]), 0)
                self.assertEqual(cli_main(["--store", store_path, "export-excel", ca_xlsx, "--type", "ca-gst", "--password", OWNER_PASS]), 0)
                self.assertEqual(cli_main(["--store", store_path, "backup", backup_path, "--password", OWNER_PASS]), 0)

            output = stdout_buf.getvalue()
            self.assertIn("VPG-", output)
            self.assertIn("80mm Session Extension Slip", output)
            self.assertIn("Wrote owner Excel workbook", output)
            self.assertIn("Wrote ca-gst Excel workbook", output)
            self.assertIn("Wrote ENC_BACKUP_V2 backup", output)
            self.assertTrue(os.path.exists(backup_path))
            self.assertTrue(os.path.exists(owner_xlsx))
            self.assertTrue(os.path.exists(ca_xlsx))
            # Verify 0o600 permissions on POSIX store file
            if os.name == "posix":
                self.assertEqual(os.stat(store_path).st_mode & 0o777, 0o600)
            self.assertEqual(len(VaultStore(JsonFileStorage(store_path)).list_receipts(OWNER_PASS)), 2)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
