# VaultPOS

[![CI](https://github.com/Harshit-Ghotiya/vaultpos/actions/workflows/ci.yml/badge.svg)](https://github.com/Harshit-Ghotiya/vaultpos/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v0.4.3-0F766E)](#quick-start--verification)
[![Cipher: AES-256-GCM](https://img.shields.io/badge/Cipher-AES--256--GCM-0F766E)](#security--cryptographic-architecture)
[![KDF: PBKDF2-SHA256](https://img.shields.io/badge/KDF-PBKDF2--SHA256%20(50k)-1D4ED8)](#security--cryptographic-architecture)
[![Zero Dependencies](https://img.shields.io/badge/Runtime-Zero%20Dependencies%20%C2%B7%20100%25%20Offline-16A34A)](#production-impact)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155)](LICENSE)

**Offline-first AES-256-GCM encrypted Point-of-Sale (POS) application, dual-book GST invoicing engine, 62-minute play-session manager, returning-customer loyalty engine, and companion zero-dependency Python vault CLI.**

> *Sanitized open-source release of the production commercial POS deployed at FunZuno, with all private venue branding, customer data, and credentials removed.*

---

## Production Impact

Engineered and deployed for a live commercial entertainment venue to replace fragile manual billing with an air-gapped, crash-resilient counter system. In live production operation, VaultPOS processed **₹10L+ (₹1M+) in counter transactions in under a month** with **zero server, cloud payment-gateway, or internet dependency**, printing directly to 80mm thermal roll hardware (`TVS RP 3200 Lite` / `POS-80`).

---

## System & Crash-Recovery Architecture

```mermaid
flowchart TD
    U["Operator Unlock (Owner or Cashier Password)"] --> ENV["AUTH_ENV_V1 Envelope Unwrap (PBKDF2-SHA256 50k)"]
    ENV -->|"Owner Role"| O["Full Access: Billing, Reports, GST, .xlsx Exports, Delete, Password Rotation"]
    ENV -->|"Cashier Role"| C["Least-Privilege Counter: Billing, Loyalty, 62m Timers & Extensions"]

    C & O --> RO{"Read-Only Quarantine Active?"}
    RO -- "Yes" --> BLK["Reject Mutation (VaultReadOnlyError)"]
    RO -- "No" --> INV["Validate Payment Invariants (Cash / UPI Desk / UPI QR / Split) + Loyalty + GST Slabs"]
    INV --> WAL1["Step 1: Encrypt Write-Ahead Pending Commit (vaultpos_pending_commit_v1)"]
    WAL1 --> WAL2["Step 2: Atomic Commit to Encrypted Vault + Persistent Customer DB"]
    WAL2 --> WAL3["Step 3: Advance Daily GST / Receipt Sequence"]
    WAL3 --> WAL4["Step 4: Clear Pending Commit -> 80mm Thermal Receipt (UPI QR + Code 39) & 62m Timer"]

    BOOT["Startup Recovery"] --> REC["Idempotent WAL Replay (deduplicate by receipt_no)"]
    REC --> CHK{"AES-256-GCM Tag & Schema Valid?"}
    CHK -- "Valid" --> READY["Terminal Operational"]
    CHK -- "Corrupt / Tampered" --> QUAR["Snapshot Damaged Blobs -> vaultpos_quarantine_v1_* & Lock Read-Only"]
```

---

## Key Engineering Capabilities & Code Map

| Capability | Implementation Details | Standalone POS App | Python Vault & CLI |
| :--- | :--- | :--- | :--- |
| **Offline Dynamic UPI QR & Code 39 Receipts** | In-house ISO/IEC 18004 Byte-mode QR encoder (v1–v10, Reed-Solomon ECC-L, 8-mask penalty evaluation) embedding merchant VPA, exact total, and invoice ID into `upi://pay` URIs alongside ISO/IEC 16388 Code 39 barcodes (`*ID*`) for 80mm (`72mm` printable) thermal rolls & native ESC/POS bytes. | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/receipt.py`](vaultpos/receipt.py) |
| **Crash-Resilient AES-256-GCM Storage & Idempotent WAL** | PBKDF2-HMAC-SHA256 (`50,000` iters, 16-byte salt) + NIST SP 800-38D AES-256-GCM with AAD slot binding. 4-step write-ahead pending-commit journal replayed idempotently on startup (`receipt_no` deduplication prevents double-billing on mid-commit power loss). Atomic `tmp` + `fsync` + `os.replace()` (`0o600` POSIX perms). | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/crypto.py`](vaultpos/crypto.py), [`vaultpos/vault.py`](vaultpos/vault.py) |
| **Automatic Read-Only Corruption Quarantine** | Any GCM tag failure, truncated blob, or newer-schema skew copies raw corrupted storage to `vaultpos_quarantine_v1_*` and locks mutations in read-only mode so recoverable history is never overwritten. Lifted only by verified `ENC_BACKUP_V2` restore. | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/vault.py`](vaultpos/vault.py) |
| **Owner / Cashier Dual-Password RBAC** | `AUTH_ENV_V1` envelope wraps a random 256-bit DEK independently under Owner (`>=8` chars) and Cashier (`>=6` chars) passwords. Cashiers unlock daily billing and timers only; Owners unlock reports, Excel exports, deletions, settings, backups, and independent password rotation without re-encrypting historical ledgers. | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/crypto.py`](vaultpos/crypto.py), [`vaultpos/vault.py`](vaultpos/vault.py) |
| **Dual-Book GST-Compliant Invoicing** | Separate Non-GST (`#VP-001`) and Rule 46 GST Tax Invoice (`#VPG-DDMMYY-001`) ledgers with 04:00 AM business-day cutoffs, automatic serial rewind when deleting the latest daily invoice (without colliding on middle deletes), whole-rupee rounding, and multi-rate all-inclusive GST back-calculation (`SAC 999691/999694 @ 18%`, `HSN 6115 @ 5%`). | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/vault.py`](vaultpos/vault.py), [`vaultpos/receipt.py`](vaultpos/receipt.py) |
| **Live 62-Minute Session Timers & Extension Slips** | Admissions automatically start 62-minute play timers (`60m + 2m` counter buffer) with audible expiry alerts and `+15m` / `+30m` extension billing slips (`-EXT`), while Arcade Games and Fresh Grip Socks stay timer-free. Supports `Save Only (F8)` and 4 payment modes (`Cash`, `UPI on Desk`, `Print UPI QR`, `Split Cash+UPI`). | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/vault.py`](vaultpos/vault.py), [`vaultpos/cli.py`](vaultpos/cli.py) |
| **Persistent Returning-Customer Loyalty Engine** | Encrypted customer store (`vaultpos_customers_v1`) decoupled from receipt retention so loyalty history survives deletions and day purges. Automatically applies **15% OFF (1–7 days)** and **10% OFF (8–30 days)** strictly to admissions rounded to ₹1, with 1-click **Void Discount (Unverified)** / **Re-Apply**. | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/vault.py`](vaultpos/vault.py) |
| **Automated Owner & Zero-PII CA Excel Reporting** | Browser runtime generates native offline **AES-256-CBC password-protected 4-sheet `.xlsx`** workbooks (MS-OFFCRYPTO §2.3.4 Agile Encryption in OLE2 CFB v3) plus unencrypted **Zero-PII 2-sheet CA GST `.xlsx`** (`GST Invoices` + `Monthly Bank Deposit Summary`). Companion Python engine mirrors both OOXML workbooks with spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`). | [`VaultPOS_POS.html`](VaultPOS_POS.html) | [`vaultpos/reports.py`](vaultpos/reports.py) |

---

## Security & Cryptographic Architecture

| Layer | Design | Verification / Invariant |
| :--- | :--- | :--- |
| **Key Derivation** | `PBKDF2-HMAC-SHA256`, `50,000` iterations, `16`-byte CSPRNG salt | Unique salt & 12-byte GCM nonce generated per encryption |
| **Authenticated Encryption** | NIST SP 800-38D `AES-256-GCM` with 128-bit tags | Verified against official NIST SP 800-38D KAT vectors; slot-key AAD prevents cross-slot swapping |
| **RBAC Key Envelope (`AUTH_ENV_V1`)** | Random 256-bit DEK wrapped separately under Owner & Cashier keys + Owner verifier | Independent role rotation without re-encrypting historical ledgers; exponential auth lockout backoff |
| **Crash Recovery (WAL)** | Encrypted `vaultpos_pending_commit_v1` written prior to main ledger mutation | Startup replay deduplicates by `receipt_no` (strictly idempotent across mid-commit power cuts) |
| **Corruption Quarantine** | Raw blob snapshot copied to `vaultpos_quarantine_v1_*` | Locks terminal into read-only mode; prevents silent overwrites of damaged ciphertext |
| **Excel Encryption & Hygiene** | MS-OFFCRYPTO §2.3.4 AES-256-CBC (100k SHA-512 spins) in OLE2 CFB v3 | Decrypted & verified by independent Node OLE2/MS-OFFCRYPTO verifier; formula payloads neutralized |
| **Privacy-by-Design CA GST Export** | Dedicated 2-sheet CA GST `.xlsx` pipeline | Automated test asserts zero customer names or phone numbers appear anywhere in workbook XML |

---

## Project Layout

```text
vaultpos/
├── VaultPOS_POS.html                  # Zero-dependency single-file offline POS runtime (v0.4.3)
├── Start_VaultPOS_POS.bat             # Windows Edge --kiosk-printing silent 80mm launcher
├── vaultpos/                          # Companion zero-dependency Python 3.10+ vault & CLI
│   ├── __init__.py
│   ├── crypto.py                      # Pure-Python NIST AES-256-GCM, PBKDF2 (50k), AUTH_ENV_V1 RBAC
│   ├── vault.py                       # Idempotent WAL, quarantine, dual-book GST, 62m timers, loyalty
│   ├── receipt.py                     # UPI QR URI, ISO Code 39 encoder, 80mm thermal & ESC/POS bytes
│   ├── reports.py                     # Zero-dependency OOXML .xlsx (Owner 4-sheet & Zero-PII CA GST)
│   └── cli.py                         # Full CLI for init, sale, extend, loyalty, rotate, Excel & backup
├── tests/
│   ├── pos-static.test.mjs            # 31 Node tests: crypto, ISO QR + jsQR, Code 39, MS-OFFCRYPTO .xlsx, GST, RBAC, loyalty
│   ├── test_vaultpos.py               # 16 Python tests: NIST KATs, RBAC, WAL idempotency, GST rewind, 62m timers, OOXML
│   └── fixtures/
│       └── qr-reference-matrices.json # ISO/IEC 18004 v1-v10 & UPI payload reference matrices
├── tools/
│   ├── lint.mjs                       # Static DOM/ID/action/version/leak hygiene linter
│   ├── build-release.mjs              # Deterministic offline release ZIP + manifest builder
│   └── serve.mjs                      # Local dev preview server with path denylist
├── .github/workflows/ci.yml           # Dual-runtime CI (Node 20/22 + Python 3.10/3.12/3.13)
├── pyproject.toml
├── package.json
├── VERSION.txt
└── LICENSE
```

---

## Quick Start & Verification

### 1. Run the Offline Browser POS
1. Open [`VaultPOS_POS.html`](VaultPOS_POS.html) directly in Microsoft Edge or Chrome (macOS / Linux / Windows) — zero server or internet required.
2. On Windows counter PCs with an 80mm thermal printer (`TVS RP 3200 Lite` / `POS-80`, `80mm Roll`, `0mm` margins) set as default, double-click [`Start_VaultPOS_POS.bat`](Start_VaultPOS_POS.bat) for 1-click `--kiosk-printing`.

### 2. Run the Full Automated Verification Suites (47 Tests)
```bash
# Node static linter + 31 POS / Crypto / ISO QR / MS-OFFCRYPTO .xlsx tests (Node >= 20)
npm ci
npm run check

# Zero-dependency Python cryptographic, RBAC, WAL, GST, loyalty, Excel & CLI suite (Python >= 3.10)
python3 -m compileall -q vaultpos tests
python3 -m unittest discover -s tests -v
```

### 3. Companion Python CLI Walkthrough
```bash
# Initialize an encrypted vault with Owner/Cashier RBAC and GST Tax Invoicing enabled
python3 -m vaultpos.cli --store pos_store.json init \
  --park-name "Summit Arena" --upi-vpa "desk@okicici" \
  --gstin "08AABCV1234A1Z5" --gst \
  --password "OwnerSecret#2026" --cashier-password "Shift#01"

# Cashier records a GST admission sale (VPG-DDMMYY-001), tracks loyalty phone & starts a 62m timer
python3 -m vaultpos.cli --store pos_store.json sale \
  --item "Trampoline Park (1 Hr)" --category admission --qty 2 --price 500.00 \
  --mode CASH --tendered 1000.00 --guest "Aarav" --phone "9876543210" \
  --auto-timer --password "Shift#01"

# Cashier extends active session by +15 minutes (issues -EXT thermal extension slip)
python3 -m vaultpos.cli --store pos_store.json extend \
  --band-id "VPG-261226-001" --minutes 15 --mode "UPI / DESK" --password "Shift#01"

# Owner exports 4-sheet Owner workbook & Zero-PII 2-sheet CA GST Excel report
python3 -m vaultpos.cli --store pos_store.json export-excel owner_report.xlsx --type owner --password "OwnerSecret#2026"
python3 -m vaultpos.cli --store pos_store.json export-excel ca_gst_report.xlsx --type ca-gst --password "OwnerSecret#2026"

# Owner exports an authenticated ENC_BACKUP_V2 snapshot
python3 -m vaultpos.cli --store pos_store.json backup vaultpos_backup.json --password "OwnerSecret#2026"
```

---

## License

Released under the [MIT License](LICENSE).
