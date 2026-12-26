"""Zero-dependency OOXML (.xlsx) report generator for Owner 4-sheet & Zero-PII 2-sheet CA GST workbooks."""

from __future__ import annotations

import io
import os
import zipfile
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from .vault import VaultStore


def neutralize_formula_text(value: Any) -> str:
    """Prevent spreadsheet formula injection (`=`, `+`, `-`, `@`, `\\t`, `\\r`, or leading whitespace + trigger)."""
    text = str(value if value is not None else "")
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in ("=", "+", "-", "@", "\t", "\r") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        return "'" + text
    return text


def _col_letter(idx_1based: int) -> str:
    chars: list[str] = []
    n = idx_1based
    while n > 0:
        n, rem = divmod(n - 1, 26)
        chars.append(chr(65 + rem))
    return "".join(reversed(chars))


def _build_worksheet_xml(rows: list[list[Any]], col_widths: list[int] | None = None) -> str:
    cols_xml = ""
    if col_widths:
        cols_xml = "<cols>" + "".join(
            f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
            for i, w in enumerate(col_widths, start=1)
        ) + "</cols>"

    row_parts: list[str] = []
    for r_idx, row in enumerate(rows, start=1):
        cell_parts: list[str] = []
        for c_idx, cell in enumerate(row, start=1):
            ref = f"{_col_letter(c_idx)}{r_idx}"
            style = 0
            force_text = False
            raw_val = cell
            if isinstance(cell, dict):
                raw_val = cell.get("v", "")
                style = int(cell.get("s", 0))
                force_text = bool(cell.get("force_text", False))

            if not force_text and isinstance(raw_val, (int, float, Decimal)) and not isinstance(raw_val, bool):
                cell_parts.append(f'<c r="{ref}" s="{style}"><v>{raw_val}</v></c>')
            else:
                safe = escape(neutralize_formula_text(raw_val))
                cell_parts.append(f'<c r="{ref}" s="{style}" t="inlineStr"><is><t>{safe}</t></is></c>')
        row_parts.append(f'<row r="{r_idx}">{"".join(cell_parts)}</row>')

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{cols_xml}<sheetData>{''.join(row_parts)}</sheetData></worksheet>"
    )


def _assemble_xlsx_bytes(sheets: list[tuple[str, list[list[Any]], list[int]]]) -> bytes:
    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<numFmts count="1"><numFmt numFmtId="164" formatCode="#,##0.00"/></numFmts>'
        '<fonts count="3">'
        '<font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FF065F46"/><name val="Calibri"/></font>'
        "</fonts>"
        '<fills count="4">'
        '<fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FF1E293B"/><bgColor indexed="64"/></patternFill></fill>'
        '<fill><patternFill patternType="solid"><fgColor rgb="FFD1FAE5"/><bgColor indexed="64"/></patternFill></fill>'
        "</fills>"
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="5">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
        '<xf numFmtId="0" fontId="2" fillId="3" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
        '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
        '<xf numFmtId="164" fontId="2" fillId="3" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1"/>'
        "</cellXfs>"
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        "</styleSheet>"
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        + "".join(
            f'<Override PartName="/xl/worksheets/sheet{idx}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            for idx in range(1, len(sheets) + 1)
        )
        + "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets>"
        + "".join(
            f'<sheet name="{escape(name[:31])}" sheetId="{idx}" r:id="rId{idx}"/>'
            for idx, (name, _, _) in enumerate(sheets, start=1)
        )
        + "</sheets></workbook>"
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(
            f'<Relationship Id="rId{idx}" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
            for idx in range(1, len(sheets) + 1)
        )
        + f'<Relationship Id="rId{len(sheets) + 1}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        zf.writestr("xl/styles.xml", styles_xml)
        for idx, (_, rows, widths) in enumerate(sheets, start=1):
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", _build_worksheet_xml(rows, widths))
    return buf.getvalue()


def _dec(val: Any) -> Decimal:
    return Decimal(str(val or "0.00"))


def _hdr(text: str) -> dict[str, Any]:
    return {"v": text, "s": 1}


def _cur(val: Decimal) -> dict[str, Any]:
    return {"v": float(val), "s": 3}


def _bold_cur(val: Decimal) -> dict[str, Any]:
    return {"v": float(val), "s": 4}


def build_owner_report_xlsx(
    store: VaultStore,
    owner_password: str,
    *,
    start_date: str | None = None,
    end_date: str | None = None,
) -> bytes:
    """Build a 4-sheet Owner Excel workbook (`Summary`, `Day-by-Day`, `Receipts`, `Customers`). Owner-only."""
    receipts = store.list_receipts(owner_password)
    customers = store.list_customers(owner_password)
    cfg = store.get_public_config()

    filtered = []
    for rec in receipts:
        bdate = rec.get("business_date") or str(rec.get("created_at", ""))[:10]
        if start_date and bdate < start_date:
            continue
        if end_date and bdate > end_date:
            continue
        filtered.append(rec)

    net_rev = sum((_dec(r.get("total_amount")) for r in filtered), Decimal("0.00"))
    cash_rev = sum((_dec(r.get("cash_paid")) for r in filtered), Decimal("0.00"))
    upi_rev = sum((_dec(r.get("upi_paid")) for r in filtered), Decimal("0.00"))
    disc_total = sum((_dec(r.get("discount_amount")) for r in filtered), Decimal("0.00"))
    loyalty_count = sum(1 for r in filtered if r.get("discount_source") in ("RETURN_7D", "RETURN_30D"))
    void_count = sum(1 for r in filtered if r.get("event_type") == "VOID")
    ext_count = sum(1 for r in filtered if r.get("event_type") == "EXTENSION")
    sale_count = sum(1 for r in filtered if r.get("event_type", "SALE") == "SALE")

    summary_rows: list[list[Any]] = [
        [{"v": f"{cfg.get('park_name', 'VaultPOS')} — OWNER SALES REPORT", "s": 2}, "", ""],
        [_hdr("Metric"), _hdr("Count"), _hdr("Amount (INR)")],
        ["Sales Count", sale_count, _bold_cur(net_rev)],
        ["Cash Collected", "", _cur(cash_rev)],
        ["UPI Collected", "", _cur(upi_rev)],
        ["Discounts Given", "", _cur(disc_total)],
        ["Returning-Customer Loyalty Discounts", loyalty_count, ""],
        ["Session Extension Slips (-EXT)", ext_count, ""],
        ["Void Audit Entries", void_count, ""],
        ["Persistent Customer Profiles", len(customers), ""],
    ]

    by_day: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in filtered:
        bdate = rec.get("business_date") or str(rec.get("created_at", ""))[:10]
        by_day[bdate].append(rec)

    day_rows: list[list[Any]] = [
        [_hdr("Business Date"), _hdr("Events"), _hdr("Cash (INR)"), _hdr("UPI (INR)"), _hdr("Discounts"), _hdr("Net Revenue")]
    ]
    for bdate in sorted(by_day.keys()):
        recs = by_day[bdate]
        day_rows.append(
            [
                bdate,
                len(recs),
                _cur(sum((_dec(r.get("cash_paid")) for r in recs), Decimal("0.00"))),
                _cur(sum((_dec(r.get("upi_paid")) for r in recs), Decimal("0.00"))),
                _cur(sum((_dec(r.get("discount_amount")) for r in recs), Decimal("0.00"))),
                _bold_cur(sum((_dec(r.get("total_amount")) for r in recs), Decimal("0.00"))),
            ]
        )
    day_rows.append([{"v": "TOTAL", "s": 2}, len(filtered), _bold_cur(cash_rev), _bold_cur(upi_rev), _bold_cur(disc_total), _bold_cur(net_rev)])

    receipt_rows: list[list[Any]] = [
        [
            _hdr("Date"),
            _hdr("Receipt No"),
            _hdr("Ledger"),
            _hdr("Event"),
            _hdr("Customer"),
            _hdr("Phone"),
            _hdr("Items"),
            _hdr("Discount Source"),
            _hdr("Discount (INR)"),
            _hdr("Payment Mode"),
            _hdr("Cash Paid"),
            _hdr("UPI Paid"),
            _hdr("Total (INR)"),
        ]
    ]
    for r in filtered:
        items_desc = ", ".join(f"{it['qty']}x {it['name']}" for it in r.get("items", []))
        receipt_rows.append(
            [
                r.get("business_date") or str(r.get("created_at", ""))[:10],
                r.get("receipt_no", ""),
                r.get("tax_ledger", "non_gst").upper(),
                r.get("event_type", "SALE"),
                r.get("customer_name", ""),
                {"v": r.get("customer_phone", ""), "force_text": True},
                items_desc,
                r.get("discount_source", "NONE"),
                _cur(_dec(r.get("discount_amount"))),
                r.get("payment_mode", ""),
                _cur(_dec(r.get("cash_paid"))),
                _cur(_dec(r.get("upi_paid"))),
                _bold_cur(_dec(r.get("total_amount"))),
            ]
        )

    customer_rows: list[list[Any]] = [
        [_hdr("Phone"), _hdr("Customer Name"), _hdr("First Visit"), _hdr("Last Visit"), _hdr("Visits"), _hdr("Admissions"), _hdr("Total Spend (INR)")]
    ]
    for phone in sorted(customers.keys()):
        c = customers[phone]
        customer_rows.append(
            [
                {"v": phone, "force_text": True},
                c.get("name", ""),
                c.get("first_visit_date", ""),
                c.get("last_visit_date", ""),
                int(c.get("visit_count", 0)),
                int(c.get("total_admissions", 0)),
                _cur(_dec(c.get("total_spend"))),
            ]
        )

    return _assemble_xlsx_bytes(
        [
            ("Summary", summary_rows, [36, 12, 18]),
            ("Day-by-Day", day_rows, [14, 10, 14, 14, 14, 16]),
            ("Receipts", receipt_rows, [12, 18, 10, 11, 20, 14, 30, 15, 14, 14, 13, 13, 14]),
            ("Customers", customer_rows, [15, 22, 13, 13, 10, 12, 18]),
        ]
    )


def build_ca_gst_report_xlsx(
    store: VaultStore,
    owner_password: str,
    *,
    month: str | None = None,
) -> bytes:
    """Build a Zero-PII 2-sheet Chartered Accountant GST `.xlsx` (`GST Invoices` + `Monthly Bank Deposit Summary`).

    Intentionally excludes all customer names and phone numbers for privacy-by-design tax filing.
    """
    gst_receipts = store.list_receipts(owner_password, ledger="gst")
    if month:
        gst_receipts = [r for r in gst_receipts if r.get("month") == month]

    cfg = store.get_public_config()

    invoice_rows: list[list[Any]] = [
        [
            _hdr("Invoice No"),
            _hdr("Business Date"),
            _hdr("Event"),
            _hdr("GSTIN"),
            _hdr("HSN/SAC Codes"),
            _hdr("Taxable Value"),
            _hdr("CGST"),
            _hdr("SGST"),
            _hdr("Total GST"),
            _hdr("Invoice Total"),
            _hdr("Payment Mode"),
            _hdr("Cash Paid"),
            _hdr("UPI / Bank"),
        ]
    ]

    slab_totals: dict[int, dict[str, Decimal]] = defaultdict(
        lambda: {"taxable": Decimal("0.00"), "cgst": Decimal("0.00"), "sgst": Decimal("0.00"), "gross": Decimal("0.00")}
    )
    total_taxable = Decimal("0.00")
    total_cgst = Decimal("0.00")
    total_sgst = Decimal("0.00")
    total_gross = Decimal("0.00")
    total_cash = Decimal("0.00")
    total_upi = Decimal("0.00")

    for r in gst_receipts:
        gst = r.get("gst") or {}
        taxable = _dec(gst.get("taxable_value", r.get("total_amount")))
        cgst = _dec(gst.get("cgst_total", "0.00"))
        sgst = _dec(gst.get("sgst_total", "0.00"))
        gross = _dec(r.get("total_amount"))
        cash_p = _dec(r.get("cash_paid"))
        upi_p = _dec(r.get("upi_paid"))

        hsn_list = sorted({f"{it.get('code_prefix', 'SAC')} {it.get('hsn_sac')} ({it.get('gst_rate')}%)" for it in r.get("items", []) if it.get("hsn_sac")})
        invoice_rows.append(
            [
                r.get("receipt_no", ""),
                r.get("business_date") or str(r.get("created_at", ""))[:10],
                r.get("event_type", "SALE"),
                r.get("gstin") or cfg.get("gstin", ""),
                ", ".join(hsn_list),
                _cur(taxable),
                _cur(cgst),
                _cur(sgst),
                _cur(cgst + sgst),
                _bold_cur(gross),
                r.get("payment_mode", ""),
                _cur(cash_p),
                _cur(upi_p),
            ]
        )

        total_taxable += taxable
        total_cgst += cgst
        total_sgst += sgst
        total_gross += gross
        total_cash += cash_p
        total_upi += upi_p

        for slab in gst.get("slabs", []):
            rate = int(slab["rate"])
            slab_totals[rate]["taxable"] += _dec(slab["taxable_value"])
            slab_totals[rate]["cgst"] += _dec(slab["cgst_amount"])
            slab_totals[rate]["sgst"] += _dec(slab["sgst_amount"])
            slab_totals[rate]["gross"] += _dec(slab["gross_amount"])

    summary_rows: list[list[Any]] = [
        [{"v": f"{cfg.get('park_name', 'VaultPOS')} — CA GST & BANK SUMMARY (ZERO PII)", "s": 2}, "", "", "", ""],
        ["GSTIN", cfg.get("gstin", ""), "Period", month or "ALL", ""],
        ["", "", "", "", ""],
        [_hdr("GST Slab"), _hdr("Taxable Value"), _hdr("CGST"), _hdr("SGST"), _hdr("Gross Total")],
    ]
    for rate in sorted(slab_totals.keys()):
        st = slab_totals[rate]
        summary_rows.append([f"{rate}% GST", _cur(st["taxable"]), _cur(st["cgst"]), _cur(st["sgst"]), _bold_cur(st["gross"])])
    summary_rows.append(
        [{"v": "TOTAL GST TURNOVER", "s": 2}, _bold_cur(total_taxable), _bold_cur(total_cgst), _bold_cur(total_sgst), _bold_cur(total_gross)]
    )
    summary_rows.append(["", "", "", "", ""])
    summary_rows.append([_hdr("Settlement Channel"), _hdr("Amount (INR)"), "", "", ""])
    summary_rows.append(["UPI / Bank Deposits", _bold_cur(total_upi), "", "", ""])
    summary_rows.append(["Cash Collection", _cur(total_cash), "", "", ""])
    summary_rows.append(["Invoice Count", len(gst_receipts), "", "", ""])

    return _assemble_xlsx_bytes(
        [
            ("GST Invoices", invoice_rows, [18, 13, 11, 18, 28, 14, 12, 12, 13, 14, 13, 13, 13]),
            ("Monthly Bank Deposit Summary", summary_rows, [26, 16, 14, 14, 16]),
        ]
    )


def _atomic_write_bytes(path: str | Path, content: bytes) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
    with open(tmp, "wb") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, dest)
    return dest


def export_owner_xlsx(
    store: VaultStore,
    owner_password: str,
    out_path: str | Path,
    *,
    start_date: str | None = None,
    end_date: str | None = None,
) -> Path:
    """Write the 4-sheet Owner Excel report atomically to disk."""
    data = build_owner_report_xlsx(store, owner_password, start_date=start_date, end_date=end_date)
    return _atomic_write_bytes(out_path, data)


def export_ca_gst_xlsx(
    store: VaultStore,
    owner_password: str,
    out_path: str | Path,
    *,
    month: str | None = None,
) -> Path:
    """Write the Zero-PII 2-sheet CA GST Excel report atomically to disk."""
    data = build_ca_gst_report_xlsx(store, owner_password, month=month)
    return _atomic_write_bytes(out_path, data)
