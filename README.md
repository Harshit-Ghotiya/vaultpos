# VaultPOS

[![CI](https://github.com/Harshit-Ghotiya/vaultpos/actions/workflows/ci.yml/badge.svg)](https://github.com/Harshit-Ghotiya/vaultpos/actions/workflows/ci.yml)

Offline-first encrypted Point-of-Sale application and zero-dependency Python vault CLI built for commercial counters where internet drops cannot stall billing.

Originally built and deployed for a live commercial entertainment venue (FunZuno), processing **₹10L+ (₹1M+) in counter transactions in under a month** on 80mm thermal hardware (`TVS RP 3200 Lite`) with no backend server or cloud payment APIs. This repository is the sanitized public release without venue-specific branding or customer records.

## Architecture

- **Encrypted local storage & idempotent WAL** (`vaultpos/crypto.py`, `vaultpos/vault.py`): PBKDF2-HMAC-SHA256 (`50,000` iterations, 16-byte salt) and NIST SP 800-38D AES-256-GCM with slot-key AAD binding. Every mutation writes an encrypted `vaultpos_pending_commit_v1` entry before updating the main ledger and clears it afterward; startup replay deduplicates by `receipt_no` so a power cut mid-commit never double-bills. Disk writes use temporary files + `fsync` + `os.replace()` (`0o600` permissions on POSIX).
- **Read-only corruption quarantine:** If decryption, GCM tag verification, or schema version checks fail on startup, the raw damaged blob is copied under `vaultpos_quarantine_v1_*` and the vault locks read-only so subsequent writes cannot overwrite recoverable data.
- **Owner / Cashier RBAC:** An `AUTH_ENV_V1` envelope wraps a random 256-bit DEK independently under Owner (`>=8` chars) and Cashier (`>=6` chars) passwords. Cashiers can bill and manage active timers; Owners unlock reports, Excel exports, receipt deletion, backups, and independent password rotation without re-encrypting historical ledgers.
- **Offline dynamic UPI QR & 80mm thermal receipts** (`vaultpos/receipt.py`, `VaultPOS_POS.html`): Encodes merchant VPA, exact payable total, and invoice ID into `upi://pay` URIs rendered via an in-app ISO/IEC 18004 Byte-mode QR encoder (v1–v10, ECC-L) alongside ISO/IEC 16388 Code 39 barcodes (`*ID*`) for 72mm printable / 80mm roll receipts and ESC/POS byte streams.
- **Dual-book GST invoicing:** Separate Non-GST (`#VP-001`) and daily sequential Rule 46 GST Tax Invoice (`#VPG-DDMMYY-001`) ledgers with a 04:00 AM business-day cutoff, automatic latest-invoice serial rewind on deletion, whole-rupee rounding, and multi-rate all-inclusive GST back-calculation (`SAC 999691/999694 @ 18%`, `HSN 6115 @ 5%`).
- **62-minute play sessions & returning-customer loyalty:** Admissions auto-start 62-minute timers (`60m + 2m` buffer) with `+15m` / `+30m` extension slips (`-EXT`), while arcade games and socks stay timer-free. Customer phones persist in a separate encrypted store (`vaultpos_customers_v1`) that survives receipt deletion and drives configurable return discounts (**15% OFF** in 1–7 days, **10% OFF** in 8–30 days on admissions, rounded to ₹1, with 1-click unverified void/re-apply).
- **Offline Excel reporting** (`vaultpos/reports.py`, `VaultPOS_POS.html`): The browser app writes native AES-256-CBC password-protected 4-sheet `.xlsx` reports (MS-OFFCRYPTO Agile Encryption in OLE2 CFB v3) and unencrypted Zero-PII 2-sheet CA GST `.xlsx` workbooks (`GST Invoices` + `Monthly Bank Deposit Summary`). The Python package generates matching OOXML `.xlsx` workbooks using only the standard library, neutralizing spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

## Repository Layout

```text
VaultPOS_POS.html              Single-file offline POS browser runtime
Start_VaultPOS_POS.bat         Windows Edge --kiosk-printing launcher (80mm roll)
vaultpos/
  crypto.py                    AES-256-GCM (pure Python + optional native), PBKDF2-SHA256, AUTH_ENV_V1
  vault.py                     RBAC, 4-step WAL recovery, quarantine, dual-book GST, 62m sessions, loyalty
  receipt.py                   UPI QR URI builder, Code 39 encoder, 80mm thermal text & ESC/POS packets
  reports.py                   Zero-dependency OOXML .xlsx exports (Owner 4-sheet & Zero-PII CA GST)
  cli.py                       Command-line interface for counter operations, exports, and backups
tests/
  pos-static.test.mjs          31 Node tests (DOM/JS, ISO QR + jsQR, Code 39, MS-OFFCRYPTO .xlsx, GST, RBAC)
  test_vaultpos.py             16 Python tests (NIST GCM vectors, RBAC, WAL idempotency, GST rewind, OOXML)
  fixtures/qr-reference-matrices.json
tools/lint.mjs                 Static HTML/JS reference and hygiene check
```

## Quick Start

### Browser POS
Open `VaultPOS_POS.html` directly in Chrome or Microsoft Edge. On Windows with an 80mm thermal printer set as default (`80mm Roll`, `0mm` margins), run `Start_VaultPOS_POS.bat` for silent kiosk printing.

### Python CLI
Requires Python 3.10+ (no runtime dependencies):

```bash
# Initialize vault with Owner/Cashier RBAC and GST enabled
python3 -m vaultpos.cli --store pos_store.json init \
  --park-name "Summit Arena" --upi-vpa "desk@okicici" \
  --gstin "08AABCV1234A1Z5" --gst \
  --password "OwnerSecret#2026" --cashier-password "Shift#01"

# Record a GST sale with loyalty phone and 62m auto-timer (Cashier role)
python3 -m vaultpos.cli --store pos_store.json sale \
  --item "Trampoline Park (1 Hr)" --category admission --qty 2 --price 500.00 \
  --mode CASH --tendered 1000.00 --guest "Aarav" --phone "9876543210" \
  --auto-timer --password "Shift#01"

# Issue a +15m extension slip (-EXT)
python3 -m vaultpos.cli --store pos_store.json extend \
  --band-id "VPG-261226-001" --minutes 15 --mode "UPI / DESK" --password "Shift#01"

# Export Owner 4-sheet and Zero-PII CA GST 2-sheet Excel reports (Owner role)
python3 -m vaultpos.cli --store pos_store.json export-excel owner_report.xlsx --type owner --password "OwnerSecret#2026"
python3 -m vaultpos.cli --store pos_store.json export-excel ca_gst_report.xlsx --type ca-gst --password "OwnerSecret#2026"
```

### Tests

```bash
# Node lint + 31 POS tests (Node >= 20)
npm ci
npm run check

# Python byte-compile + 16 unit tests (Python >= 3.10)
python3 -m compileall -q vaultpos tests
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
