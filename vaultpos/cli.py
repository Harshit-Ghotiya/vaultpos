"""Command-line interface for operating and auditing a local encrypted VaultPOS ledger."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Sequence

from .receipt import format_thermal_receipt
from .reports import export_ca_gst_xlsx, export_owner_xlsx
from .vault import JsonFileStorage, VaultStore


def _get_password(arg_password: str | None, prompt: str = "Password: ") -> str:
    if arg_password is not None:
        return arg_password
    return getpass.getpass(prompt)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultpos", description="Offline-first encrypted POS vault CLI")
    parser.add_argument(
        "--store",
        default="vaultpos_store.json",
        help="Path to the encrypted local JSON vault file (default: vaultpos_store.json)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize an encrypted POS vault (optionally with Owner/Cashier RBAC)")
    p_init.add_argument("--park-name", default="VaultPOS Terminal")
    p_init.add_argument("--upi-vpa", default="merchant@upi")
    p_init.add_argument("--gstin", default="")
    p_init.add_argument("--gst", action="store_true", help="Enable GST Tax Invoicing by default")
    p_init.add_argument("--password", default=None, help="Owner password (min 8 chars)")
    p_init.add_argument("--cashier-password", default=None, help="Optional Cashier password (min 6 chars) for RBAC")

    p_sale = sub.add_parser("sale", help="Record an encrypted sale and print 80mm thermal receipt")
    p_sale.add_argument("--item", required=True, help="Item label")
    p_sale.add_argument("--category", default="", choices=["", "admission", "game", "socks", "extension", "extra"])
    p_sale.add_argument("--qty", type=int, default=1)
    p_sale.add_argument("--price", required=True, help="Unit price in INR (e.g. 500.00)")
    p_sale.add_argument("--mode", default="CASH", choices=["CASH", "UPI / DESK", "UPI / QR", "SPLIT"])
    p_sale.add_argument("--tendered", default=None, help="Cash tendered in INR (required for CASH)")
    p_sale.add_argument("--split-cash", default=None, help="Cash portion in INR (required for SPLIT)")
    p_sale.add_argument("--guest", default="Walk-in Guest")
    p_sale.add_argument("--phone", default="", help="Optional 10-digit customer mobile for loyalty tracking")
    p_sale.add_argument("--gst", action="store_true", help="Issue a daily sequential GST Tax Invoice (VPG-DDMMYY-###)")
    p_sale.add_argument("--void-loyalty", action="store_true", help="Skip returning-customer loyalty discount")
    p_sale.add_argument("--auto-timer", action="store_true", help="Auto-start a 62-minute play session for admissions")
    p_sale.add_argument("--password", default=None, help="Cashier or Owner password")

    p_ext = sub.add_parser("extend", help="Extend an active 62-minute session (+15m / +30m) and print extension slip")
    p_ext.add_argument("--band-id", required=True, help="Active session band/receipt ID")
    p_ext.add_argument("--minutes", type=int, default=15, choices=[15, 30])
    p_ext.add_argument("--price", default=None, help="Override extension price in INR")
    p_ext.add_argument("--mode", default="CASH", choices=["CASH", "UPI / DESK", "UPI / QR"])
    p_ext.add_argument("--tendered", default=None)
    p_ext.add_argument("--password", default=None, help="Cashier or Owner password")

    p_loyalty = sub.add_parser("loyalty", help="Check returning-customer loyalty discount eligibility")
    p_loyalty.add_argument("phone", help="10-digit customer phone number")
    p_loyalty.add_argument("--password", default=None)

    p_status = sub.add_parser("status", help="Unlock, replay WAL if present, and report ledger/quarantine status")
    p_status.add_argument("--password", default=None)

    p_rotate = sub.add_parser("rotate-password", help="Rotate Owner or Cashier password independently (Owner-only)")
    p_rotate.add_argument("--role", required=True, choices=["owner", "cashier"])
    p_rotate.add_argument("--new-password", required=True)
    p_rotate.add_argument("--password", default=None, help="Current Owner password")

    p_excel = sub.add_parser("export-excel", help="Export Owner 4-sheet or Zero-PII CA GST 2-sheet .xlsx report (Owner-only)")
    p_excel.add_argument("out_path", help="Destination .xlsx path")
    p_excel.add_argument("--type", dest="report_type", default="owner", choices=["owner", "ca-gst"])
    p_excel.add_argument("--month", default=None, help="Optional YYYY-MM filter for CA GST report")
    p_excel.add_argument("--password", default=None, help="Owner password")

    p_archive = sub.add_parser("archive", help="Move a YYYY-MM slice of receipts to monthly archive (Owner-only)")
    p_archive.add_argument("month", help="Target month in YYYY-MM format")
    p_archive.add_argument("--password", default=None)

    p_backup = sub.add_parser("backup", help="Export an encrypted ENC_BACKUP_V2 snapshot (Owner-only)")
    p_backup.add_argument("out_path", help="Destination backup JSON path")
    p_backup.add_argument("--password", default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    store = VaultStore(JsonFileStorage(Path(args.store)))

    if args.command == "init":
        pwd = _get_password(args.password, "Owner password: ")
        cfg = store.initialize(
            pwd,
            cashier_password=args.cashier_password,
            park_name=args.park_name,
            upi_vpa=args.upi_vpa,
            gstin=args.gstin,
            gst_enabled=args.gst,
        )
        print(json.dumps({"status": "initialized", "config": cfg}, indent=2))
        return 0

    if args.command == "sale":
        pwd = _get_password(args.password)
        item: dict[str, object] = {"name": args.item, "qty": args.qty, "unit_price": args.price}
        if args.category:
            item["category"] = args.category
        receipt = store.record_sale(
            pwd,
            items=[item],
            payment_mode=args.mode,
            cash_tendered=args.tendered,
            split_cash=args.split_cash,
            customer_name=args.guest,
            customer_phone=args.phone,
            gst_invoice=True if args.gst else None,
            void_loyalty=args.void_loyalty,
            auto_start_session=args.auto_timer,
        )
        print(format_thermal_receipt(receipt))
        return 0

    if args.command == "extend":
        pwd = _get_password(args.password)
        _, slip = store.extend_session(
            pwd,
            args.band_id,
            extra_minutes=args.minutes,
            extension_price=args.price,
            payment_mode=args.mode,
            cash_tendered=args.tendered,
        )
        print(format_thermal_receipt(slip))
        return 0

    if args.command == "loyalty":
        pwd = _get_password(args.password)
        res = store.evaluate_return_discount(pwd, args.phone)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "status":
        pwd = _get_password(args.password)
        info = store.unlock(pwd)
        info["quarantines"] = store.list_quarantines()
        print(json.dumps(info, indent=2))
        return 0

    if args.command == "rotate-password":
        pwd = _get_password(args.password, "Current Owner password: ")
        res = store.rotate_password(pwd, args.role, args.new_password)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "export-excel":
        pwd = _get_password(args.password, "Owner password: ")
        if args.report_type == "ca-gst":
            out = export_ca_gst_xlsx(store, pwd, args.out_path, month=args.month)
        else:
            out = export_owner_xlsx(store, pwd, args.out_path)
        print(f"Wrote {args.report_type} Excel workbook to {out}")
        return 0

    if args.command == "archive":
        pwd = _get_password(args.password, "Owner password: ")
        res = store.archive_month(pwd, args.month)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "backup":
        pwd = _get_password(args.password, "Owner password: ")
        envelope = store.export_backup(pwd)
        Path(args.out_path).write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote ENC_BACKUP_V2 backup to {args.out_path}")
        return 0

    return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
