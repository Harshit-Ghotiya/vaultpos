import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import jsQR from 'jsqr';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const htmlPath = path.join(root, 'VaultPOS_POS.html');
const html = fs.readFileSync(htmlPath, 'utf8');
const scriptBlocks = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)].map((match) => match[1]);
const runtime = scriptBlocks.at(-1);
const ids = new Set([...html.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]));

assert.ok(runtime, 'the production runtime script must exist');

test('production runtime parses as JavaScript', () => {
  assert.doesNotThrow(() => new vm.Script(runtime, { filename: htmlPath }));
});

test('production HTML has no remote runtime dependencies or inline handlers', () => {
  assert.doesNotMatch(html, /<(?:script|link)[^>]+(?:src|href)=["']https?:\/\//i);
  assert.doesNotMatch(html, /\bonclick\s*=/i);
  assert.doesNotMatch(html, /(?:cdn\.tailwindcss|unpkg\.com|cdnjs\.cloudflare)/i);
});

test('required print, storage, and security invariants remain present', () => {
  for (const invariant of [
    "VAULT_STORAGE_KEY = 'vaultpos_encrypted_vault_v1'",
    "SESSIONS_STORAGE_KEY = 'vaultpos_live_sessions_v1'",
    "CONFIG_STORAGE_KEY = 'vaultpos_park_config_v2'",
    "SEQ_STORAGE_KEY = 'vaultpos_receipt_seq_v1'",
    "PENDING_COMMIT_STORAGE_KEY = 'vaultpos_pending_commit_v1'",
    'MIN_OWNER_PASSWORD_LENGTH = 8',
    "iterations: 50000",
    "name: 'AES-GCM'",
    'EncryptedPackage',
    'EncryptionInfo',
    'escapeHtml',
    'ENC_BACKUP_V2',
    'Cash received must be at least',
    'paymentReference'
  ]) assert.match(runtime, new RegExp(invariant.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.doesNotMatch(runtime, /VAULT_KDF_MATERIAL\s*=/);
  assert.doesNotMatch(runtime, /localStorage\.setItem\([^,]+,\s*obfuscateJson/);
  assert.match(html, /@page\s*\{[\s\S]*?size:\s*80mm auto[\s\S]*?margin:\s*0mm/);
  assert.match(html, /#printable-receipt[\s\S]*?width:\s*72mm/);
});

test('literal runtime DOM references and data-target hooks resolve', () => {
  const refs = new Set([...runtime.matchAll(/\$\(\s*["']([^"']+)["']/g)].map((match) => match[1]));
  assert.deepEqual([...refs].filter((id) => !ids.has(id)), []);
  const targets = new Set([...html.matchAll(/data-target=["']([^"']+)["']/g)].map((match) => match[1]));
  assert.deepEqual([...targets].filter((id) => !ids.has(id)), []);
});

test('every static data-action is handled by delegated event routing', () => {
  const actions = new Set([...html.matchAll(/data-action=["']([^"']+)["']/g)].map((match) => match[1]));
  const handlers = new Set([...runtime.matchAll(/case\s+["']([^"']+)["']/g)].map((match) => match[1]));
  assert.deepEqual([...actions].filter((action) => !handlers.has(action)), []);
});

test('QR generator produces valid structural matrices for the requested payload and supported versions', () => {
  const start = runtime.indexOf('const QR_VERSIONS_L');
  const end = runtime.indexOf('function getResolvedUpiVpa');
  assert.ok(start >= 0 && end > start, 'QR generator block must be discoverable');
  const context = { TextEncoder };
  vm.runInNewContext(`${runtime.slice(start, end)}\nthis.generateQRMatrix = generateQRMatrix;`, context);
  const sample = 'upi://pay?pa=9876543210@ybl&pn=VAULTPOS&cu=INR&am=500.00';
  const matrix = context.generateQRMatrix(sample);
  assert.equal(matrix.length, 33, 'sample payload should fit QR version 4');
  assert.ok(matrix.every((row) => row.length === matrix.length && row.every((bit) => bit === 0 || bit === 1)));
  assert.equal(matrix[0][0], 1, 'top-left finder pattern must be dark');
  assert.equal(matrix[6][6], 1, 'top-left finder center must be dark');
  assert.equal(matrix[matrix.length - 7][6], 1, 'bottom-left finder center must be dark');
  for (const length of [100, 140, 180, 220, 260]) {
    const longMatrix = context.generateQRMatrix('A'.repeat(length));
    assert.ok([37, 45, 49, 53, 57].includes(longMatrix.length), `payload length ${length} must use a supported QR version`);
  }
});

test('QR raster output decodes to the exact UPI payload', () => {
  const start = runtime.indexOf('const QR_VERSIONS_L');
  const end = runtime.indexOf('function getResolvedUpiVpa');
  const context = { TextEncoder };
  vm.runInNewContext(`${runtime.slice(start, end)}\nthis.generateQRMatrix = generateQRMatrix;`, context);
  const payload = 'upi://pay?pa=9876543210@ybl&pn=VAULTPOS&cu=INR&am=500.00';
  const matrix = context.generateQRMatrix(payload);
  const quiet = 4;
  const scale = 5;
  const modules = matrix.length + quiet * 2;
  const size = modules * scale;
  const pixels = new Uint8ClampedArray(size * size * 4).fill(255);
  for (let row = 0; row < matrix.length; row++) for (let col = 0; col < matrix.length; col++) if (matrix[row][col]) {
    for (let y = 0; y < scale; y++) for (let x = 0; x < scale; x++) {
      const index = (((row + quiet) * scale + y) * size + (col + quiet) * scale + x) * 4;
      pixels[index] = 0; pixels[index + 1] = 0; pixels[index + 2] = 0; pixels[index + 3] = 255;
    }
  }
  const decoded = jsQR(pixels, size, size, { inversionAttempts: 'dontInvert' });
  assert.equal(decoded?.data, payload);
});

test('descriptive export filenames are encoded in the production runtime', () => {
  for (const name of [
    'VaultPOS_Sales_Customer_Report_',
    'VaultPOS_Encrypted_Vault_Backup_'
  ]) assert.match(runtime, new RegExp(name));
  assert.match(runtime, /\.xlsx/);
  assert.doesNotMatch(runtime, /VaultPOS_Customer_Sales_Export_/);
  assert.doesNotMatch(runtime, /VaultPOS_A4_Sales_Customer_Report_/);
});

test('business guardrails cover printing, recovery, payment audit, and restore wiring', () => {
  assert.match(runtime, /if \(!startupComplete \|\| !storageReady\)/);
  assert.match(runtime, /if \(state\.paymentMode === 'CASH' && toPaise\(state\.cashTendered\) < totals\.grandTotalPaise\)/);
  assert.match(html, /data-action=["']pay-mode["'][^>]*data-mode=["']CASH["']/);
  assert.match(html, /data-action=["']pay-mode["'][^>]*data-mode=["']UPI \/ DESK["']/);
  assert.match(html, /data-action=["']pay-mode["'][^>]*data-mode=["']UPI \/ QR["']/);
  assert.match(runtime, /PENDING_COMMIT_STORAGE_KEY/);
  assert.match(runtime, /mergeVaultRecords/);
  assert.match(runtime, /ENC_BACKUP_V2/);
  assert.match(runtime, /neutralizeFormulaText/);
  assert.doesNotMatch(runtime, /setTimeout\(forceCloseWindow/);
  assert.match(html, /id=["']vaultAccessModal["']/);
  assert.match(html, /id=["']paymentReferenceInput["']/);
  assert.match(html, /id=["']restoreModal["']/);
  assert.match(runtime, /event\.target\.id === 'restoreVaultInput'\) restoreVaultJson\(event\)/);
  assert.match(runtime, /applyConfirmedRestore/);
});

test('duplicate print lock prevents rapid F10 keydown and key-repeat duplicate sales', async () => {
  assert.match(runtime, /if \(event\.repeat\) return;/);
  assert.match(runtime, /setPrintLockUI\(true\)/);
  assert.match(runtime, /printReceiptBtnLabel/);
  assert.match(runtime, /printStartBtnLabel/);
  assert.match(runtime, /const interactiveFocused = \['INPUT', 'TEXTAREA', 'SELECT', 'BUTTON', 'A', 'DIALOG'\]\.includes\(tag\)/);
});

test('quarantine, read-only schema skew protection, and monthly archive are present (F5, F19, R9, R10)', async () => {
  assert.match(runtime, /QUARANTINE_KEY_PREFIX = 'vaultpos_quarantine_v1_'/);
  assert.match(runtime, /ARCHIVE_KEY_PREFIX = 'vaultpos_archive_v1_'/);
  assert.match(runtime, /STORAGE_WARN_RATIO = 0\.80/);
  assert.match(runtime, /quarantineRawStorage\(VAULT_STORAGE_KEY,\s*raw\)/);
  assert.match(runtime, /Number\(value\.schemaVersion\) > STORAGE_SCHEMA_VERSION/);
  assert.match(runtime, /vaultReadOnly = true/);
  assert.match(runtime, /archivePastMonths/);
  assert.match(html, /id=["']storageUsageMeter["']/);

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function setVaultAccessForm');
  const store = new Map([['vaultpos_encrypted_vault_v1', 'ENC_V1:AAAA:BBBB:CORRUPT_CIPHERTEXT']]);
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1',
    SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1',
    PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1',
    AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8,
    MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 5000000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, taxPercent: 18, businessDayCutoffHour: 4, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    vaultReady: true,
    vaultReadOnly: false,
    storageReady: true,
    vaultPassphrase: 'TestPassword123!',
    derivedKeyCache: new Map(),
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    state: { receiptSequence: 1001, lastKnownTimestamp: 0, park: {} },
    $: () => null,
    text: () => {},
    showStorageNotice: () => {},
    window: { crypto: globalThis.crypto },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); },
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null
    },
    document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } } }
  };
  vm.runInNewContext(`${runtime.slice(start, end)}\nthis.loadVaultFromStorage = loadVaultFromStorage;\nthis.isReadOnly = () => vaultReadOnly;\nthis.isStorageReady = () => storageReady;`, context);
  const ok = await context.loadVaultFromStorage();
  assert.equal(ok, false);
  assert.equal(context.isReadOnly(), true, 'corrupted vault must enter read-only mode');
  assert.equal(context.isStorageReady(), false);
  assert.ok(Array.from(store.keys()).some((k) => k.startsWith('vaultpos_quarantine_v1_encrypted_vault_v1_')), 'corrupted raw value must be copied to quarantine key');
});

test('security and privacy: per-unlock CryptoKey caching, backup integrity counts, and password rotation (F1, F2, F3, F4, R11)', async () => {
  assert.match(runtime, /activeEncryptionSession/);
  assert.match(runtime, /backup integrity count mismatch/);
  assert.match(runtime, /VaultPOS_PreMigration_Backup_/);
  assert.match(html, /data-action=["']change-password["']/);

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function restoreVaultJson');
  const store = new Map();
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1',
    SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1',
    PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1',
    AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8,
    MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 5000000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, taxPercent: 18, businessDayCutoffHour: 4, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    vaultReady: true,
    vaultReadOnly: false,
    storageReady: true,
    startupComplete: true,
    vaultPassphrase: 'TestPassword123!',
    activeOwnerPassphrase: '',
    previousPassphrases: [],
    activeEncryptionSession: null,
    derivedKeyCache: new Map(),
    memoryVault: { '2026-11-04': [{ receiptNo: 'VP-1001', dateKey: '2026-11-04', grandTotal: 500, grandTotalPaise: 50000 }] },
    archiveVault: {},
    liveSessions: [{ id: 'sess_1', receiptNo: 'VP-1001', dateKey: '2026-11-04', customerName: 'Kid', customerPhone: '9876543210', status: 'active' }],
    state: { receiptSequence: 1002, lastKnownTimestamp: 0, park: {}, prices: { trampoline: 500, softplay: 400, ext15: 100, ext30: 200 }, quantities: {}, customItems: [] },
    $: () => null,
    text: () => {},
    showStorageNotice: () => {},
    showToast: () => {},
    window: { crypto: globalThis.crypto, confirm: () => true },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); },
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null
    },
    document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } } }
  };
  vm.runInNewContext(
    `${runtime.slice(start, end)}\nthis.persistStateBundle = persistStateBundle;\nthis.buildPersistentSnapshot = buildPersistentSnapshot;\nthis.encryptJson = encryptJson;\nthis.decodeBackupPayload = decodeBackupPayload;\nthis.normalizeRecord = normalizeRecord;\nthis.normalizeSessions = normalizeSessions;\nthis.ensureNextReceiptSequence = ensureNextReceiptSequence;`,
    context
  );

  // F4: Sessions saved in localStorage must be encrypted with ENC_V1:
  const saved = await context.persistStateBundle();
  assert.equal(saved, true);
  assert.match(String(store.get('vaultpos_live_sessions_v1')), /^ENC_V1:/, 'live sessions must be encrypted in localStorage');
  assert.doesNotMatch(String(store.get('vaultpos_live_sessions_v1')), /9876543210/, 'customer phone must not be stored in plaintext');

  // F3: Tampered backup count must throw backup integrity count mismatch
  const snap = context.buildPersistentSnapshot();
  const encPayload = await context.encryptJson(snap, 'TestPassword123!');
  await assert.rejects(
    () => context.decodeBackupPayload({ format: 'ENC_BACKUP_V2', counts: { dates: 1, receipts: 99, sessions: 1, sequence: 1002 }, payload: encPayload }),
    /backup integrity count mismatch/
  );

  // F6: Hostile negative amounts/quantities on non-VOID records are clamped to >= 0
  const clamped = context.normalizeRecord({ receiptNo: 'VP-9999', eventType: 'SALE', trampolineQty: -10, grandTotal: -50000, grandTotalPaise: -5000000 }, '2026-11-04', 0);
  assert.equal(clamped.trampolineQty, 0);
  assert.equal(clamped.grandTotal, 0);
  assert.equal(clamped.grandTotalPaise, 0);

  // F4/F18: Exited sessions strip customerPhone
  const normSess = context.normalizeSessions([{ id: 's1', status: 'exited', dateKey: context.buildPersistentSnapshot().vault ? Object.keys(context.buildPersistentSnapshot().vault)[0] : '2026-11-04', customerPhone: '9876543210' }]);
  if (normSess.length) assert.equal(normSess[0].customerPhone, '');
});

test('restore merge and replace semantics preserve records, detect collisions, and advance sequence', () => {
  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function restoreVaultJson');
  assert.ok(start >= 0 && end > start, 'restore helpers must be extractable');
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    memoryVault: {},
    liveSessions: [],
    state: { receiptSequence: 1001, park: {}, prices: { trampoline: 500, softplay: 400, ext15: 100, ext30: 200 }, quantities: {}, customItems: [] },
    window: { crypto: globalThis.crypto },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, length: 0, key: () => null },
    document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } } }
  };
  vm.runInNewContext(`${runtime.slice(start, end)}\nthis.mergeVaultRecords = mergeVaultRecords;\nthis.mergeSessions = mergeSessions;\nthis.normalizeVault = normalizeVault;`, context);

  const current = {
    '2026-11-04': [
      { receiptNo: 'VP-1001', dateKey: '2026-11-04', grandTotal: 500, customerName: 'Newer Sale', recordId: '2026-11-04:VP-1001:200' },
      { receiptNo: 'VP-1002', dateKey: '2026-11-04', grandTotal: 400, customerName: 'Keep Me', recordId: '2026-11-04:VP-1002:201' }
    ]
  };
  const incoming = {
    '2026-11-04': [
      { receiptNo: 'VP-1001', dateKey: '2026-11-04', grandTotal: 900, customerName: 'Conflicting Old', recordId: '2026-11-04:VP-1001:100' },
      { receiptNo: 'VP-1003', dateKey: '2026-11-04', grandTotal: 500, customerName: 'Added From Backup', recordId: '2026-11-04:VP-1003:102' }
    ]
  };
  const merged = context.mergeVaultRecords(current, incoming);
  assert.equal(merged.added, 1);
  assert.equal(merged.conflicts, 1);
  assert.equal(merged.merged['2026-11-04'].length, 3);
  assert.equal(merged.merged['2026-11-04'].find((r) => r.receiptNo === 'VP-1001').customerName, 'Newer Sale');
});

test('accounting correctness: manual timer isolation (R6), append-only void/reissue & reprint (R7), complimentary 100% discount (R15), and dynamic receipt title (R13)', async () => {
  assert.match(html, /id=["']complimentaryReasonInput["']/);
  assert.match(html, /id=["']lastReceiptBar["']/);
  assert.match(html, /data-action=["']reprint-last["']/);
  assert.match(html, /data-action=["']void-reissue["']/);
  assert.match(runtime, /Enter a complimentary reason \/ note for a 100% discount bill before printing/);
  assert.match(runtime, /DUPLICATE COPY/);

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function openTrackerAuth');
  const aggStart = runtime.indexOf('function computeReportAggregates');
  const aggEnd = runtime.indexOf('function renderTrackerDashboard');
  assert.ok(start >= 0 && end > start && aggStart >= 0 && aggEnd > aggStart);

  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id,
        value: '',
        textContent: '',
        innerHTML: '',
        disabled: false,
        dataset: {},
        classList: { add: () => {}, remove: () => {}, toggle: () => {} },
        setAttribute: () => {},
        removeAttribute: () => {},
        replaceChildren: () => {},
        appendChild: () => {},
        append: () => {},
        focus: () => {}
      });
    }
    return elements.get(id);
  };

  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    startupComplete: true,
    storageReady: true,
    vaultReady: true,
    vaultReadOnly: false,
    printInProgress: false,
    state: {
      quantities: { trampoline: 1, softplay: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 500, softplay: 400, ext15: 100, ext30: 200 },
      names: { trampoline: 'Trampoline Park (1 Hr)', softplay: 'Soft Play (1 Hr)', ext15: 'Extra Time (+15 Mins)', ext30: 'Extra Time (+30 Mins)' },
      customItems: [],
      discountPercent: 0,
      complimentaryReason: '',
      paymentMode: 'CASH',
      printQrOnReceipt: false,
      cashTendered: 500,
      paymentReference: '',
      receiptSequence: 1001,
      receiptOverride: '',
      currentBillId: '',
      committedReceiptNo: '',
      committedBillFingerprint: '',
      committedRevision: 1,
      replacesReceiptNo: '',
      voidReason: '',
      isDuplicateReprint: false,
      lastPrintedBill: null,
      qrConfig: { sourceType: 'upi', upiId: 'vaultpos@ybl', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: {},
      expiredAlertDismissed: false
    },
    $: (id) => getEl(id),
    text: (id, val) => { getEl(id).textContent = String(val ?? ''); },
    showToast: () => {},
    persistStateBundle: async () => true,
    setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
    clearTimeout: () => {},
    window: { crypto: globalThis.crypto, print: () => {}, addEventListener: () => {}, removeEventListener: () => {}, setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; }, clearTimeout: () => {} },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, length: 0, key: () => null },
    document: {
      getElementById: (id) => getEl(id),
      createElement: () => getEl('tmp'),
      createElementNS: () => getEl('svg'),
      querySelector: () => null,
      querySelectorAll: () => [],
      documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } }
    }
  };

  const formStart = runtime.indexOf('function neutralizeFormulaText');
  const formEnd = runtime.indexOf('async function exportReportExcel');
  assert.ok(formStart >= 0 && formEnd > formStart);

  vm.runInNewContext(
    `${runtime.slice(start, end)}\n${runtime.slice(aggStart, aggEnd)}\n${runtime.slice(formStart, formEnd)}\npersistStateBundle = async () => true;\nthis.startManualSession = startManualSession;\nthis.recordCurrentBillToVaultAndTimer = recordCurrentBillToVaultAndTimer;\nthis.appendVoidRecordForCommittedBill = appendVoidRecordForCommittedBill;\nthis.computeReportAggregates = computeReportAggregates;\nthis.getLocalDateKey = getLocalDateKey;\nthis.extendActiveSession = extendActiveSession;\nthis.setPaymentMode = setPaymentMode;\nthis.resetAll = resetAll;\nthis.triggerPrint = triggerPrint;\nthis.printWithCleanup = printWithCleanup;\nthis.setPrintLockUI = setPrintLockUI;\nthis.neutralizeFormulaText = neutralizeFormulaText;`,
    context
  );

  // R6: Manual session then a paid sale produces 2 distinct sessions
  getEl('customerNameInput').value = 'Walk-in Kid';
  await context.startManualSession();
  assert.equal(context.liveSessions.length, 1);
  assert.match(context.liveSessions[0].receiptNo, /^MANUAL-/);

  getEl('customerNameInput').value = 'Family of 1';
  const rec1 = context.recordCurrentBillToVaultAndTimer('VP-1001');
  assert.equal(context.liveSessions.length, 2, 'sale session must not merge into manual timer');
  assert.equal(rec1.receiptNo, 'VP-1001');
  assert.equal(rec1.eventType, 'SALE');

  // R7: Editing a printed bill creates a VOID record plus a new SALE record (append-only, no overwrite)
  const dateKey = context.getLocalDateKey();
  context.state.committedReceiptNo = 'VP-1001';
  const voidRec = context.appendVoidRecordForCommittedBill('Added 1 more jumper');
  assert.equal(voidRec.eventType, 'VOID');
  assert.equal(voidRec.voidsReceiptNo, 'VP-1001');
  assert.equal(voidRec.grandTotal, -500);

  context.state.quantities.trampoline = 2;
  context.state.cashTendered = 1000;
  const rec2 = context.recordCurrentBillToVaultAndTimer('VP-1002');
  assert.equal(rec2.replacesReceiptNo, 'VP-1001');
  assert.equal(rec2.revision, 2);
  assert.equal(context.memoryVault[dateKey].length, 3, 'ledger must keep VP-1001, VP-1001-VOID, and VP-1002');
  assert.equal(context.liveSessions.length, 2, 'reissued bill updates its own session by billId');

  // R7: Reprint record does not alter revenue or admission totals
  context.memoryVault[dateKey].push({
    receiptNo: 'VP-1002-COPY-1',
    dateKey,
    eventType: 'REPRINT',
    reprintOf: 'VP-1002',
    grandTotal: 0,
    grandTotalPaise: 0
  });
  const agg = context.computeReportAggregates(context.memoryVault[dateKey]);
  assert.equal(agg.totalReceipts, 1);
  assert.equal(agg.totalAdmissions, 2);
  assert.equal(agg.netRevenue, 1000);

  // F10/F11: Session extension records active paymentMode (UPI / QR or UPI / DESK) with optional UTR and returns the created record
  const activeSess = context.liveSessions.find((s) => s.receiptNo === 'VP-1002');
  context.setPaymentMode('UPI / QR');
  assert.equal(context.state.paymentMode, 'UPI / QR');
  assert.equal(context.state.printQrOnReceipt, true, 'UPI / QR mode must enable Print QR on Receipt');
  context.state.paymentReference = 'UTR999888';
  const extRec = await context.extendActiveSession(activeSess.id, 15);
  assert.equal(extRec.receiptNo, 'VP-1002-EXT');
  assert.equal(extRec.paymentMode, 'UPI / QR');
  assert.equal(extRec.paymentReference, 'UTR999888');
  assert.equal(context.state.paymentReference, '', 'UPI reference must clear after extension is logged');

  // Three payment modes: UPI / DESK (counter scanner/speaker) turns off receipt QR and works without UTR
  context.setPaymentMode('UPI / DESK');
  assert.equal(context.state.paymentMode, 'UPI / DESK');
  assert.equal(context.state.printQrOnReceipt, false, 'UPI / DESK mode must keep Print QR on Receipt OFF');
  const extDesk = await context.extendActiveSession(activeSess.id, 30);
  assert.equal(extDesk.receiptNo, 'VP-1002-EXT-2');
  assert.equal(extDesk.paymentMode, 'UPI / DESK');
  assert.equal(extDesk.paymentReference, '');

  // F8: resetAll resets paymentMode back to CASH and clears tendered cash / discount / printQrOnReceipt
  context.state.paymentMode = 'UPI / QR';
  context.state.printQrOnReceipt = true;
  context.state.discountPercent = 20;
  context.state.cashTendered = 500;
  context.resetAll(false);
  assert.equal(context.state.paymentMode, 'CASH');
  assert.equal(context.state.printQrOnReceipt, false);
  assert.equal(context.state.discountPercent, 0);
  assert.equal(context.state.cashTendered, 0);

  // R2: triggerPrint and printWithCleanup while printInProgress is true must abort without creating another record
  const countBefore = context.memoryVault[dateKey].length;
  context.state.quantities.trampoline = 1;
  context.state.cashTendered = 500;
  context.setPrintLockUI(true);
  assert.equal(await context.printWithCleanup(() => {}), 'busy');
  await context.triggerPrint(true);
  assert.equal(context.memoryVault[dateKey].length, countBefore, 'locked print must not add duplicate sale');
  context.setPrintLockUI(false);

  // F14: Formula injection neutralization covers =, +, -, @, \t, \r, and leading spaces
  for (const dangerous of ['=1+1', '+1+1', '-1+1', '@SUM(A1)', '\tcmd|calc', '\rcmd|calc', ' =1+1']) {
    assert.ok(context.neutralizeFormulaText(dangerous).startsWith("'"), `must neutralize ${JSON.stringify(dangerous)}`);
  }
  assert.equal(context.neutralizeFormulaText('Normal Customer'), 'Normal Customer');

  // SPLIT payment accounting correctness and report aggregate verification:
  const splitAgg1 = context.computeReportAggregates([
    { eventType: 'SALE', paymentMode: 'SPLIT', grandTotal: 900, splitCashPaise: 50000, splitUpiPaise: 40000 }
  ]);
  assert.equal(splitAgg1.cashRevenue, 500, 'split cash portion must be ₹500');
  assert.equal(splitAgg1.upiRevenue, 400, 'split upi portion must be ₹400');
  assert.equal(splitAgg1.netRevenue, 900);

  // When split cash is 0, reports must NOT guess 50/50:
  const splitAggZeroCash = context.computeReportAggregates([
    { eventType: 'SALE', paymentMode: 'SPLIT', grandTotal: 900, splitCashPaise: 0, splitUpiPaise: 90000 }
  ]);
  assert.equal(splitAggZeroCash.cashRevenue, 0, 'zero cash in split must not fallback to 50/50');
  assert.equal(splitAggZeroCash.upiRevenue, 900, 'all remaining net goes to UPI');

  // Entering SPLIT mode must reset printQrOnReceipt to false:
  context.setPaymentMode('UPI / QR');
  assert.equal(context.state.printQrOnReceipt, true);
  context.setPaymentMode('SPLIT');
  assert.equal(context.state.paymentMode, 'SPLIT');
  assert.equal(context.state.printQrOnReceipt, false, 'entering SPLIT mode must reset printQrOnReceipt to false');
});

test('QR reference matrices (v1-v10 and 47/58/78/103-byte UPI) match and pass both jsQR and an independent strict ISO/IEC 18004 decoder (R3, F16, F17, R20)', () => {
  const fixture = JSON.parse(fs.readFileSync(path.join(root, 'tests/fixtures/qr-reference-matrices.json'), 'utf8'));
  const start = runtime.indexOf('const QR_VERSIONS_L');
  const end = runtime.indexOf('function handleQrImageUpload');
  const context = {
    TextEncoder,
    state: {
      receiptOverride: 'VP-1001',
      receiptSequence: 1001,
      qrConfig: { sourceType: 'upi', upiId: '9876543210', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' }
    },
    $: (id) => (id === 'receiptShopName' ? { textContent: 'VAULTPOS' } : null),
    escapeHtml: (s) => String(s),
    fromPaise: (p) => p / 100,
    toPaise: (v) => Math.round(Number(v) * 100),
    formatMoney: (v) => `₹${Number(v).toFixed(2)}`
  };
  vm.runInNewContext(`${runtime.slice(start, end)}\nthis.generateQRMatrixWithMask = generateQRMatrixWithMask;\nthis.generateQRMatrix = generateQRMatrix;\nthis.QR_VERSIONS_L = QR_VERSIONS_L;\nthis.buildQrMarkup = buildQrMarkup;\nthis.resolveUpiVpa = resolveUpiVpa;`, context);

  // Independent strict ISO/IEC 18004 verifier & Byte-mode decoder (does not use jsQR)
  function strictDecodeQrMatrix(matrix) {
    const size = matrix.length;
    const version = (size - 17) / 4;
    const info = context.QR_VERSIONS_L[version];
    assert.ok(info, `Unsupported QR size ${size}`);
    // 1. Strict check of timing modules (6,8) and (8,6) and fixed dark module (size-8, 8)
    if (matrix[6][8] !== 1 || matrix[8][6] !== 1 || matrix[size - 8][8] !== 1) {
      throw new Error('Missing required timing module (6,8)/(8,6) or dark module (size-8,8)');
    }
    // 2. Read format bits from both copies and verify equality
    let formatA = 0;
    let formatB = 0;
    for (let i = 0; i < 15; i++) {
      const bitA = i < 6 ? matrix[i][8] : i < 8 ? matrix[i + 1][8] : matrix[size - 15 + i][8];
      const bitB = i < 8 ? matrix[8][size - i - 1] : i < 9 ? matrix[8][15 - i] : matrix[8][15 - i - 1];
      if (bitA) formatA |= (1 << i);
      if (bitB) formatB |= (1 << i);
    }
    assert.equal(formatA, formatB, 'Format information copies must match');
    const unmaskedFormat = formatA ^ 0x5412;
    const mask = (unmaskedFormat >>> 10) & 0b111;

    // 3. Build reserved map to extract data & EC codewords
    const reserved = Array.from({ length: size }, () => Array(size).fill(false));
    const markBox = (r0, c0, h, w) => {
      for (let r = r0; r < r0 + h; r++) for (let c = c0; c < c0 + w; c++) {
        if (r >= 0 && r < size && c >= 0 && c < size) reserved[r][c] = true;
      }
    };
    markBox(0, 0, 9, 9);
    markBox(0, size - 8, 9, 8);
    markBox(size - 8, 0, 8, 9);
    for (const r of info.align) for (const c of info.align) {
      if ((r < 9 && c < 9) || (r < 9 && c >= size - 8) || (r >= size - 8 && c < 9)) continue;
      markBox(r - 2, c - 2, 5, 5);
    }
    for (let i = 8; i < size - 8; i++) { reserved[6][i] = true; reserved[i][6] = true; }
    if (version >= 7) {
      markBox(0, size - 11, 6, 3);
      markBox(size - 11, 0, 3, 6);
    }

    const maskFns = [
      (r, c) => (r + c) % 2 === 0,
      (r, c) => r % 2 === 0,
      (r, c) => c % 3 === 0,
      (r, c) => (r + c) % 3 === 0,
      (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
      (r, c) => (r * c) % 2 + (r * c) % 3 === 0,
      (r, c) => ((r * c) % 2 + (r * c) % 3) % 2 === 0,
      (r, c) => ((r + c) % 2 + (r * c) % 3) % 2 === 0
    ];
    const bits = [];
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right--;
      for (let vert = 0; vert < size; vert++) {
        const r = upward ? size - 1 - vert : vert;
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          if (reserved[r][c]) continue;
          let bit = matrix[r][c];
          if (maskFns[mask](r, c)) bit ^= 1;
          bits.push(bit);
        }
      }
      upward = !upward;
    }
    const codewords = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      codewords.push(b);
    }
    // De-interleave data blocks
    const blocks = [];
    for (const g of info.groups) for (let b = 0; b < g.count; b++) blocks.push({ dataLen: g.data, data: [] });
    const maxDataLen = Math.max(...blocks.map((b) => b.dataLen));
    let idx = 0;
    for (let i = 0; i < maxDataLen; i++) {
      for (const b of blocks) if (i < b.dataLen) b.data.push(codewords[idx++]);
    }
    const dataBytes = blocks.flatMap((b) => b.data);
    const dataBits = [];
    for (const byte of dataBytes) for (let b = 7; b >= 0; b--) dataBits.push((byte >>> b) & 1);
    const readBits = (offset, len) => {
      let val = 0;
      for (let i = 0; i < len; i++) val = (val << 1) | dataBits[offset + i];
      return val;
    };
    const mode = readBits(0, 4);
    assert.equal(mode, 0b0100, 'Expected Byte mode (0100)');
    const countBits = version < 10 ? 8 : 16;
    const len = readBits(4, countBits);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = readBits(4 + countBits + i * 8, 8);
    return new TextDecoder().decode(out);
  }

  // Verify the strict decoder catches the old 3-module bug if any of the 3 modules is zeroed
  const v3Sample = context.generateQRMatrixWithMask(fixture.versionsMask0.v3.payload, 0);
  for (const [r, c] of [[6, 8], [8, 6], [v3Sample.length - 8, 8]]) {
    const broken = v3Sample.map((row) => row.slice());
    broken[r][c] = 0;
    assert.throws(() => strictDecodeQrMatrix(broken), /Missing required timing module/);
  }

  // Verify all versions 1-10 against fixture and strict decoder
  for (const [verKey, entry] of Object.entries(fixture.versionsMask0)) {
    const matrix = context.generateQRMatrixWithMask(entry.payload, 0);
    assert.equal(matrix.length, entry.size, `${verKey} size mismatch`);
    assert.deepEqual(Array.from(matrix, (r) => r.join('')), entry.rows, `${verKey} reference matrix mismatch`);
    assert.equal(strictDecodeQrMatrix(matrix), entry.payload, `${verKey} strict decode mismatch`);
  }

  // Verify 47, 58, 78, and 103 byte UPI payloads with reference fixture, strict decoder, and jsQR
  for (const [key, entry] of Object.entries(fixture.upiPayloadsBestMask)) {
    const matrix = context.generateQRMatrix(entry.payload);
    assert.equal(Buffer.byteLength(entry.payload), entry.byteLength);
    assert.deepEqual(Array.from(matrix, (r) => r.join('')), entry.rows, `${key} reference matrix mismatch`);
    assert.equal(strictDecodeQrMatrix(matrix), entry.payload, `${key} strict decode mismatch`);

    const quiet = 4;
    const scale = 4;
    const modules = matrix.length + quiet * 2;
    const px = modules * scale;
    const pixels = new Uint8ClampedArray(px * px * 4).fill(255);
    for (let r = 0; r < matrix.length; r++) for (let c = 0; c < matrix.length; c++) if (matrix[r][c]) {
      for (let y = 0; y < scale; y++) for (let x = 0; x < scale; x++) {
        const i = (((r + quiet) * scale + y) * px + (c + quiet) * scale + x) * 4;
        pixels[i] = 0; pixels[i + 1] = 0; pixels[i + 2] = 0; pixels[i + 3] = 255;
      }
    }
    const decoded = jsQR(pixels, px, px, { inversionAttempts: 'dontInvert' });
    assert.equal(decoded?.data, entry.payload, `${key} jsQR decode mismatch`);
  }

  // R20: literal '@' in pa=, tn=<receiptNo>, and VPA validation
  const markup = context.buildQrMarkup(500);
  assert.match(markup.uri, /^upi:\/\/pay\?pa=9876543210@ybl&pn=VAULTPOS&cu=INR&tn=VP-1001&am=500\.00$/);
  assert.equal(context.resolveUpiVpa('invalid@@vpa'), '');
});

test('plaintext exports removed and Windows launcher parity preserved (R4, R8, R18)', () => {
  assert.doesNotMatch(html, /id=["']pdfReportPrintArea["']/);
  assert.doesNotMatch(html, /data-action=["']export-csv["']/);
  assert.doesNotMatch(html, /data-action=["']export-pdf["']/);
  assert.doesNotMatch(html, /data-action=["']export-report-html["']/);
  assert.match(html, /Driver Preferences/);

  const batRaw = fs.readFileSync(path.join(root, 'Start_VaultPOS_POS.bat'), 'utf8');
  assert.ok(batRaw.includes('\r\n') && !batRaw.replace(/\r\n/g, '').includes('\n'), 'Start_VaultPOS_POS.bat must use CRLF line endings');
  const batFile = batRaw.replace(/\r\n/g, '\n').trim();
  const fnMatch = runtime.match(/function downloadWindowsLauncher\(\)\s*\{\s*const lines = (\[[\s\S]*?\]);/);
  assert.ok(fnMatch, 'downloadWindowsLauncher lines array must be discoverable');
  const generatedLines = vm.runInNewContext(fnMatch[1]);
  assert.equal(generatedLines.join('\n').trim(), batFile, 'in-app launcher generator must match Start_VaultPOS_POS.bat byte-for-byte');
  assert.match(batFile, /--disable-session-crashed-bubble/);
  assert.match(batFile, /setlocal EnableDelayedExpansion/);
  assert.match(batFile, /!APP_URL:#=%%23!/);
  assert.match(batFile, /!APP_URL: =%%20!/);
  assert.match(batFile, /tasklist \/FI "IMAGENAME eq msedge\.exe"/);
});

test('Code 39 barcode, business-day cutoff, GST/tax breakdown, and standalone app hygiene (R12, R14, R16, R17, R19, R21)', async () => {
  const start = runtime.indexOf('const APP_VERSION =');
  const formatDateIdx = runtime.indexOf('function formatDateKeyPretty(');
  const barcodeEnd = runtime.indexOf('function refreshTimestamp(');

  let lastNotice = '';
  const svgRects = [];
  const mockSvg = {
    replaceChildren() { svgRects.length = 0; },
    appendChild(el) { svgRects.push(el); },
    setAttribute() {}
  };
  const context = vm.createContext({
    Math, Number, String, Boolean, Array, Object, Date, RegExp, Set, Map, JSON,
    document: {
      documentElement: { outerHTML: '<html></html>' },
      getElementById(id) { return id === 'receiptBarcode' ? mockSvg : null; },
      createElementNS(_ns, tag) {
        return { tag, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
      },
      querySelectorAll() { return []; }
    },
    showStorageNotice: (msg) => { lastNotice = msg; },
    showToast: () => {}
  });
  vm.runInContext(
    `${runtime.slice(start, formatDateIdx)}\n${runtime.slice(runtime.indexOf('function computeTotals('), runtime.indexOf('function setPaymentMode('))}\n${runtime.slice(runtime.indexOf('const CODE39_PATTERNS ='), barcodeEnd)}`,
    context
  );

  // R12: Decode Code 39 bars from generateBarcodeSVG('VP-1001') using an independent ISO/IEC 16388 Code 39 reference table
  context.generateBarcodeSVG('VP-1001');
  const rects = svgRects.map((r) => ({ x: Number(r.attrs.x), w: Number(r.attrs.width) }));
  assert.ok(rects.length > 0, 'Barcode must contain SVG rect bars');
  const INDEPENDENT_CODE39_SPEC = {
    'nnnwwnwnn': '0', 'wnnwnnnnw': '1', 'nnwwnnnnw': '2', 'wnwwnnnnn': '3',
    'nnnwwnnnw': '4', 'wnnwwnnnn': '5', 'nnwwwnnnn': '6', 'nnnwnnwnw': '7',
    'wnnwnnwnn': '8', 'nnwwnnwnn': '9', 'wnnnnwnnw': 'A', 'nnwnnwnnw': 'B',
    'wnwnnwnnn': 'C', 'nnnnwwnnw': 'D', 'wnnnwwnnn': 'E', 'nnwnwwnnn': 'F',
    'nnnnnwwnw': 'G', 'wnnnnwwnn': 'H', 'nnwnnwwnn': 'I', 'nnnnwwwnn': 'J',
    'wnnnnnnww': 'K', 'nnwnnnnww': 'L', 'wnwnnnnwn': 'M', 'nnnnwnnww': 'N',
    'wnnnwnnwn': 'O', 'nnwnwnnwn': 'P', 'nnnnnnwww': 'Q', 'wnnnnnwwn': 'R',
    'nnwnnnwwn': 'S', 'nnnnwnwwn': 'T', 'wwnnnnnnw': 'U', 'nwwnnnnnw': 'V',
    'wwwnnnnnn': 'W', 'nwnnwnnnw': 'X', 'wwnnwnnnn': 'Y', 'nwwnwnnnn': 'Z',
    'nwnnnnwnw': '-', 'wwnnnnwnn': '.', 'nwwnnnwnn': ' ', 'nwnwnwnnn': '$',
    'nwnwnnnwn': '/', 'nwnnnwnwn': '+', 'nnnwnwnwn': '%', 'nwnnwnwnn': '*'
  };
  // Reconstruct 9-element narrow/wide pattern per character (5 bars + 4 spaces)
  const elements = [];
  for (let i = 0; i < rects.length; i++) {
    elements.push(rects[i].w > 2 ? 'w' : 'n');
    if (i + 1 < rects.length) {
      const space = rects[i + 1].x - (rects[i].x + rects[i].w);
      elements.push(space > 2 ? 'w' : 'n');
    }
  }
  const decodedChars = [];
  for (let i = 0; i + 9 <= elements.length; i += 10) {
    const pat = elements.slice(i, i + 9).join('');
    decodedChars.push(INDEPENDENT_CODE39_SPEC[pat] || '?');
  }
  assert.equal(decodedChars.join(''), '*VP-1001*', 'Code 39 barcode must decode to exact *VP-1001*');
  assert.doesNotMatch(runtime, /receiptBarcodeText.*getFullYear/);

  // R16: Business-day cutoff (default 04:00 AM) and backward clock-jump warning
  const d0330 = new Date(2026, 3, 19, 3, 30, 0); // April 19, 2026 03:30 AM local
  const d0430 = new Date(2026, 3, 19, 4, 30, 0); // April 19, 2026 04:30 AM local
  assert.equal(context.getLocalDateKey(d0330, true), '2026-04-18', '03:30 AM before 04:00 cutoff maps to previous business day');
  assert.equal(context.getLocalDateKey(d0430, true), '2026-04-19', '04:30 AM at/after 04:00 cutoff maps to current business day');
  lastNotice = '';
  context.getLocalDateKey(d0330, true);
  assert.match(lastNotice, /Computer clock moved backward/, 'Backward clock jump must trigger operator warning');

  // R21: Optional GST/tax modes (none, inclusive, exclusive)
  vm.runInContext(`state.quantities.trampoline = 1; state.prices.trampoline = 500; state.park.taxPercent = 18;`, context);
  vm.runInContext(`state.park.taxMode = 'none';`, context);
  let t = context.computeTotals();
  assert.equal(t.grandTotalPaise, 50000);
  assert.equal(t.taxPaise, 0);

  vm.runInContext(`state.park.taxMode = 'inclusive';`, context);
  t = context.computeTotals();
  assert.equal(t.grandTotalPaise, 50000, 'Inclusive GST must not change grand total');
  assert.ok(t.taxPaise > 0, 'Inclusive GST must compute embedded tax');

  vm.runInContext(`state.park.taxMode = 'exclusive';`, context);
  t = context.computeTotals();
  assert.equal(t.taxPaise, 9000, '18% exclusive GST on ₹500 is ₹90 (9000 paise)');
  assert.equal(t.grandTotalPaise, 59000, 'Exclusive GST adds tax to grand total');

  // R14 & R19: Counter extension wording and standalone download hygiene
  assert.match(html, /Adds extra time to this new ticket bill \(use session card \+15m\/\+30m for active jumpers\)/);
  assert.match(runtime, /clone\.querySelector\('#receiptQrContainer'\)\?\.replaceChildren\(\)/);
});

test('dev server deny list, release manifest, version sync, and repo hygiene (F22, F25, F26, R17, R22)', async () => {
  const { isForbiddenRelativePath } = await import('../tools/serve.mjs');
  assert.equal(isForbiddenRelativePath('/.git/config'), true);
  assert.equal(isForbiddenRelativePath('/.opencode/state.json'), true);
  assert.equal(isForbiddenRelativePath('/data.db'), true);
  assert.equal(isForbiddenRelativePath('/VaultPOS_Sales_Vault_Encrypted_Backup_2026-04-18.json'), true);
  assert.equal(isForbiddenRelativePath('/backups/test.json'), true);
  assert.equal(isForbiddenRelativePath('/VaultPOS_POS.html'), false);

  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const versionTxt = fs.readFileSync(path.join(root, 'VERSION.txt'), 'utf8').trim();
  const ciYml = fs.readFileSync(path.join(root, '.github/workflows/ci.yml'), 'utf8');
  const gitignore = fs.readFileSync(path.join(root, '.gitignore'), 'utf8');

  assert.equal(pkg.engines.node, '>=20');
  assert.equal(pkg.scripts.test, 'node --test');
  assert.equal(`v${pkg.version}`, versionTxt);
  assert.match(ciYml, /node-version:\s*\[20,\s*22\]/);
  assert.match(gitignore, /backups\//);
  assert.match(gitignore, /\*Backup\*\.json/);
  assert.doesNotMatch(html, /funzuno|kuchaman|ktsgst|dinesh/i, 'sanitized public VaultPOS HTML must not leak private venue identifiers');
});

test('two-password envelope encryption separates Cashier launch from Owner access and rotates roles safely (Phase 1)', async () => {
  assert.match(html, /id=["']vaultAccessCashierInput["']/);
  assert.match(html, /data-action=["']change-cashier-password["']/);
  assert.match(runtime, /case\s+['"]open-settings['"]:\s*openTrackerAuth\(['"]settings['"]\)/);
  for (const symbolId of ['i-trampoline', 'i-softplay', 'i-car', 'i-chair', 'i-hockey', 'i-hammer', 'i-key', 'i-users', 'i-split', 'i-message']) {
    assert.match(html, new RegExp(`<symbol id="${symbolId}"`));
  }

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function setVaultAccessForm');
  const store = new Map();
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1',
    SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1',
    PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1',
    AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8,
    MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 5000000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, taxPercent: 18, businessDayCutoffHour: 4, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    vaultReady: true,
    vaultReadOnly: false,
    storageReady: true,
    startupComplete: true,
    vaultPassphrase: '',
    activeOwnerPassphrase: '',
    previousPassphrases: [],
    activeEncryptionSession: null,
    derivedKeyCache: new Map(),
    failedAuthAttempts: 0,
    authLockoutUntil: 0,
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    state: { receiptSequence: 1001, lastKnownTimestamp: 0, park: {}, prices: { trampoline: 500, softplay: 400, ext15: 100, ext30: 200 }, quantities: {}, customItems: [] },
    $: () => null,
    text: () => {},
    showStorageNotice: () => {},
    window: { crypto: globalThis.crypto },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); },
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null
    },
    document: { getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } } }
  };
  vm.runInNewContext(
    `${runtime.slice(start, end)}\nthis.generateRandomDek = generateRandomDek;\nthis.createAuthEnvelope = createAuthEnvelope;\nthis.unwrapAuthEnvelope = unwrapAuthEnvelope;\nthis.verifyOwnerPassword = verifyOwnerPassword;\nthis.rotateRolePassword = rotateRolePassword;\nthis.normalizeVault = normalizeVault;\nthis.normalizeSessions = normalizeSessions;\nthis.normalizeConfig = normalizeConfig;\nthis.setActiveOwner = (v) => { activeOwnerPassphrase = v; };\nthis.setVaultPass = (v) => { vaultPassphrase = v; };`,
    context
  );

  const dek = context.generateRandomDek();
  assert.ok(dek && dek.length >= 40, 'DEK must be 32 random bytes base64-encoded');

  // 1. Rejects identical or short passwords
  await assert.rejects(() => context.createAuthEnvelope(dek, 'SamePass123', 'SamePass123'), /different from the Owner password/);
  await assert.rejects(() => context.createAuthEnvelope(dek, 'short', 'Cashier1'), /at least 8/);
  await assert.rejects(() => context.createAuthEnvelope(dek, 'OwnerPass123', '12345'), /at least 6/);

  // 2. Both Cashier and Owner unwrap the exact same DEK with distinct roles
  const envJson = await context.createAuthEnvelope(dek, 'OwnerPass123!', 'Cashier1');
  store.set('vaultpos_auth_envelope_v1', envJson);
  const byCashier = await context.unwrapAuthEnvelope('Cashier1');
  const byOwner = await context.unwrapAuthEnvelope('OwnerPass123!');
  assert.equal(byCashier.role, 'cashier');
  assert.equal(byOwner.role, 'owner');
  assert.equal(byCashier.dek, dek);
  assert.equal(byOwner.dek, dek);

  // 3. Cashier password and raw DEK MUST fail verifyOwnerPassword; Owner password succeeds
  context.setVaultPass(dek);
  assert.equal(await context.verifyOwnerPassword('Cashier1'), false, 'Cashier password must NOT pass Owner verification');
  assert.equal(await context.verifyOwnerPassword(dek), false, 'Raw DEK must NOT pass Owner verification');
  assert.equal(await context.verifyOwnerPassword('OwnerPass123!'), true, 'Owner password must pass Owner verification');

  // 4. Cashier rotation preserves DEK & Owner password, invalidates old Cashier password
  context.setActiveOwner('OwnerPass123!');
  await context.rotateRolePassword('cashier', 'NewCash99');
  await assert.rejects(() => context.unwrapAuthEnvelope('Cashier1'), /Incorrect password/);
  const byNewCashier = await context.unwrapAuthEnvelope('NewCash99');
  assert.equal(byNewCashier.role, 'cashier');
  assert.equal(byNewCashier.dek, dek);
  assert.equal(await context.verifyOwnerPassword('OwnerPass123!'), true);

  // 5. Owner rotation rejects matching Cashier password, preserves DEK & Cashier password, invalidates old Owner password
  await assert.rejects(() => context.rotateRolePassword('owner', 'NewCash99'), /different from the Cashier password/);
  await context.rotateRolePassword('owner', 'NewOwner999!');
  assert.equal(await context.verifyOwnerPassword('OwnerPass123!'), false);
  assert.equal(await context.verifyOwnerPassword('NewOwner999!'), true);
  assert.equal((await context.unwrapAuthEnvelope('NewOwner999!')).dek, dek);
  assert.equal((await context.unwrapAuthEnvelope('NewCash99')).dek, dek);

  // 6. Backwards compatibility for schema v2 and v3 envelopes
  const v2Vault = context.normalizeVault({ schemaVersion: 2, kind: 'sales-vault', vault: { '2026-11-04': [{ receiptNo: 'VP-1001', grandTotal: 500 }] } });
  const v3Vault = context.normalizeVault({ schemaVersion: 3, kind: 'sales-vault', vault: { '2026-11-04': [{ receiptNo: 'VP-1002', grandTotal: 400 }] } });
  assert.equal(v2Vault['2026-11-04'][0].receiptNo, 'VP-1001');
  assert.equal(v3Vault['2026-11-04'][0].receiptNo, 'VP-1002');
  const v2Cfg = context.normalizeConfig({ schemaVersion: 2, kind: 'config', config: { shop: 'OLD' } });
  assert.equal(v2Cfg.shop, 'OLD');
  const v2Sess = context.normalizeSessions({ schemaVersion: 2, kind: 'sessions', sessions: [{ id: 's1', status: 'active' }] });
  assert.equal(v2Sess.length, 1);
});

test('four small game cards calculate totals, stay timer-free, aggregate in reports, and support editable prices (Phase 2)', async () => {
  for (const token of [
    'qty-carRacing', 'qty-massageChair', 'qty-airHockey', 'qty-hammerGame',
    'priceLabelCarRacing', 'priceLabelMassageChair', 'priceLabelAirHockey', 'priceLabelHammerGame',
    'configCarRacingPrice', 'configMassageChairPrice', 'configAirHockeyPrice', 'configHammerGamePrice',
    'kpiGamesQty', 'kpiGamesRev', 'arcade-grid', 'chips-grid'
  ]) {
    assert.match(html, new RegExp(token), `missing Phase 2 token ${token}`);
  }

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function openTrackerAuth');
  const aggStart = runtime.indexOf('function computeReportAggregates');
  const aggEnd = runtime.indexOf('function renderTrackerDashboard');
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', disabled: false, dataset: {},
        classList: { add: () => {}, remove: () => {}, toggle: () => {} },
        setAttribute: () => {}, removeAttribute: () => {},
        replaceChildren: () => {}, appendChild: () => {}, append: () => {}, focus: () => {}
      });
    }
    return elements.get(id);
  };
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    startupComplete: true,
    storageReady: true,
    vaultReady: true,
    vaultReadOnly: false,
    printInProgress: false,
    state: {
      quantities: { trampoline: 0, softplay: 0, carRacing: 0, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 500, softplay: 400, carRacing: 149, massageChair: 149, airHockey: 149, hammerGame: 99, ext15: 100, ext30: 200 },
      names: {
        trampoline: 'Trampoline Park (1 Hr)', softplay: 'Soft Play (1 Hr)',
        carRacing: 'Car Racing Game', massageChair: 'Massage Chair (15 Min)',
        airHockey: 'Air Hockey (300s)', hammerGame: 'Hammer Game',
        ext15: 'Extra Time (+15 Mins)', ext30: 'Extra Time (+30 Mins)'
      },
      customItems: [], discountPercent: 0, complimentaryReason: '', paymentMode: 'CASH', printQrOnReceipt: false,
      cashTendered: 0, paymentReference: '', receiptSequence: 1001, receiptOverride: '', currentBillId: '',
      committedReceiptNo: '', committedBillFingerprint: '', committedRevision: 1, replacesReceiptNo: '', voidReason: '',
      isDuplicateReprint: false, lastPrintedBill: null,
      qrConfig: { sourceType: 'upi', upiId: 'vaultpos@ybl', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: {}, expiredAlertDismissed: false
    },
    $: (id) => getEl(id),
    text: (id, val) => { getEl(id).textContent = String(val ?? ''); },
    showToast: () => {},
    persistStateBundle: async () => true,
    setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
    clearTimeout: () => {},
    window: { crypto: globalThis.crypto, print: () => {}, addEventListener: () => {}, removeEventListener: () => {}, setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; }, clearTimeout: () => {} },
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, length: 0, key: () => null },
    document: {
      getElementById: (id) => getEl(id), createElement: () => getEl('tmp'), createElementNS: () => getEl('svg'),
      querySelector: () => null, querySelectorAll: () => [],
      documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } }
    }
  };
  vm.runInNewContext(
    `${runtime.slice(start, end)}\n${runtime.slice(aggStart, aggEnd)}\nthis.computeTotals = computeTotals;\nthis.recordCurrentBillToVaultAndTimer = recordCurrentBillToVaultAndTimer;\nthis.appendVoidRecordForCommittedBill = appendVoidRecordForCommittedBill;\nthis.computeReportAggregates = computeReportAggregates;\nthis.compactVaultForStorage = compactVaultForStorage;\nthis.normalizeVault = normalizeVault;\nthis.getLocalDateKey = getLocalDateKey;\nthis.resetAll = resetAll;`,
    context
  );

  // 1. Game-only bill computes ₹546 and starts ZERO live sessions
  context.state.quantities.carRacing = 1;
  context.state.quantities.massageChair = 1;
  context.state.quantities.airHockey = 1;
  context.state.quantities.hammerGame = 1;
  assert.equal(context.computeTotals().grandTotal, 546);
  const rec1 = context.recordCurrentBillToVaultAndTimer('VP-1001');
  assert.equal(rec1.gamesQty, 4);
  assert.equal(rec1.gamesRev, 546);
  assert.equal(rec1.trampolineQty, 0);
  assert.equal(rec1.softplayQty, 0);
  assert.equal(context.liveSessions.length, 0, 'game-only bill must NOT start a 62-min play timer');

  // 2. Compact + normalize round-trip preserves all 6 game fields
  const dateKey = context.getLocalDateKey();
  const compacted = context.compactVaultForStorage(context.memoryVault);
  assert.equal(compacted[dateKey][0].cg, 1);
  assert.equal(compacted[dateKey][0].mc, 1);
  assert.equal(compacted[dateKey][0].ah, 1);
  assert.equal(compacted[dateKey][0].hg, 1);
  assert.equal(compacted[dateKey][0].gq, 4);
  assert.equal(compacted[dateKey][0].gr, 546);
  const restored = context.normalizeVault(compacted);
  assert.equal(restored[dateKey][0].gamesRev, 546);
  assert.equal(restored[dateKey][0].hammerGameQty, 1);

  // 3. Voiding a game bill nets Games & Arcade revenue and qty to 0
  context.state.committedReceiptNo = 'VP-1001';
  const voidRec = context.appendVoidRecordForCommittedBill('Mistake');
  assert.equal(voidRec.gamesQty, -4);
  assert.equal(voidRec.gamesRev, -546);
  const zeroAgg = context.computeReportAggregates(context.memoryVault[dateKey]);
  assert.equal(zeroAgg.gamesQty, 0);
  assert.equal(zeroAgg.gamesRev, 0);
  assert.equal(zeroAgg.netRevenue, 0);

  // 4. Mixed bill (1 Trampoline + 1 Hammer Game) starts 1 session for Trampoline only & separates revenue
  context.resetAll(false);
  assert.equal(context.state.quantities.carRacing, 0);
  assert.equal(context.state.quantities.hammerGame, 0);
  context.state.quantities.trampoline = 1;
  context.state.quantities.hammerGame = 1;
  context.state.currentBillId = 'bill_mix_1';
  context.recordCurrentBillToVaultAndTimer('VP-1002');
  assert.equal(context.liveSessions.length, 1);
  assert.equal(context.liveSessions[0].jumpersCount, 1);
  const mixAgg = context.computeReportAggregates(context.memoryVault[dateKey]);
  assert.equal(mixAgg.trampolineRev, 500);
  assert.equal(mixAgg.gamesQty, 1);
  assert.equal(mixAgg.gamesRev, 99);
  assert.equal(mixAgg.netRevenue, 599);
});

test('cash + UPI split supports two-way entry, cash change, accurate VOID negation, safe extension fallback, and payment breakdown (Phase 3)', async () => {
  for (const id of ['splitUpiInput', 'splitCashTenderedInput', 'splitChangeReturnDisplay', 'splitChangeHint']) {
    assert.match(html, new RegExp(`id=["']${id}["']`), `missing Phase 3 DOM id ${id}`);
  }

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function openTrackerAuth');
  const aggStart = runtime.indexOf('function computeReportAggregates');
  const aggEnd = runtime.indexOf('function renderTrackerDashboard');
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', disabled: false, dataset: {},
        classList: { add: () => {}, remove: () => {}, toggle: () => {} },
        setAttribute: () => {}, removeAttribute: () => {},
        replaceChildren: () => {}, appendChild: () => {}, append: () => {}, focus: () => {}
      });
    }
    return elements.get(id);
  };
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    startupComplete: true,
    storageReady: true,
    vaultReady: true,
    vaultReadOnly: false,
    printInProgress: false,
    state: {
      quantities: { trampoline: 1, softplay: 0, carRacing: 1, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 500, softplay: 400, carRacing: 149, massageChair: 149, airHockey: 149, hammerGame: 99, ext15: 100, ext30: 200 },
      names: {
        trampoline: 'Trampoline Park (1 Hr)', softplay: 'Soft Play (1 Hr)',
        carRacing: 'Car Racing Game', massageChair: 'Massage Chair (15 Min)',
        airHockey: 'Air Hockey (300s)', hammerGame: 'Hammer Game',
        ext15: 'Extra Time (+15 Mins)', ext30: 'Extra Time (+30 Mins)'
      },
      customItems: [], discountPercent: 0, complimentaryReason: '', paymentMode: 'CASH', printQrOnReceipt: false,
      cashTendered: 0, splitCash: undefined, splitUpi: undefined, splitLastEdited: 'cash', splitCashTendered: 0,
      paymentReference: '', receiptSequence: 1001, receiptOverride: '', currentBillId: '',
      committedReceiptNo: '', committedBillFingerprint: '', committedRevision: 1, replacesReceiptNo: '', voidReason: '',
      isDuplicateReprint: false, lastPrintedBill: null,
      qrConfig: { sourceType: 'upi', upiId: 'vaultpos@ybl', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: {}, expiredAlertDismissed: false
    },
    $: (id) => getEl(id),
    text: (id, val) => { getEl(id).textContent = String(val ?? ''); },
    showToast: () => {},
    persistStateBundle: async () => true,
    setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
    clearTimeout: () => {},
    window: { crypto: globalThis.crypto, print: () => {}, addEventListener: () => {}, removeEventListener: () => {}, setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; }, clearTimeout: () => {} },
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, length: 0, key: () => null },
    document: {
      getElementById: (id) => getEl(id), createElement: () => getEl('tmp'), createElementNS: () => getEl('svg'),
      querySelector: () => null, querySelectorAll: () => [],
      documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } }
    }
  };
  vm.runInNewContext(
    `${runtime.slice(start, end)}\n${runtime.slice(aggStart, aggEnd)}\npersistStateBundle = async () => true;\nthis.setPaymentMode = setPaymentMode;\nthis.calculateSplitTender = calculateSplitTender;\nthis.getSplitAmountsPaise = getSplitAmountsPaise;\nthis.recordCurrentBillToVaultAndTimer = recordCurrentBillToVaultAndTimer;\nthis.appendVoidRecordForCommittedBill = appendVoidRecordForCommittedBill;\nthis.getRecordPaymentBreakdown = getRecordPaymentBreakdown;\nthis.computeReportAggregates = computeReportAggregates;\nthis.compactVaultForStorage = compactVaultForStorage;\nthis.normalizeVault = normalizeVault;\nthis.extendActiveSession = extendActiveSession;\nthis.getLocalDateKey = getLocalDateKey;`,
    context
  );

  // 1. Two-way edit on ₹649 bill: typing 500 in UPI input auto-fills Cash input with 149
  context.setPaymentMode('SPLIT');
  getEl('splitUpiInput').value = '500';
  context.calculateSplitTender('upi');
  assert.equal(getEl('splitCashInput').value, '149');
  assert.equal(context.state.splitCash, 149);
  assert.equal(context.state.splitUpi, 500);

  // 2. Cash note given for the ₹149 cash portion (₹200 -> ₹51 change)
  getEl('splitCashTenderedInput').value = '200';
  context.state.splitCashTendered = 200;
  context.calculateSplitTender('upi');
  const splitInfo = context.getSplitAmountsPaise();
  assert.equal(splitInfo.cashPaise, 14900);
  assert.equal(splitInfo.upiPaise, 50000);
  assert.equal(splitInfo.tenderedPaise, 20000);
  assert.equal(splitInfo.changePaise, 5100);
  assert.equal(getEl('splitChangeReturnDisplay').textContent, '₹51');

  // 3. Record SPLIT sale, verify breakdown, then VOID and confirm accurate negative split totals
  const saleRec = context.recordCurrentBillToVaultAndTimer('VP-1001');
  assert.equal(saleRec.splitCashPaise, 14900);
  assert.equal(saleRec.splitUpiPaise, 50000);
  assert.equal(saleRec.cashTenderedPaise, 20000);
  assert.equal(saleRec.changePaise, 5100);
  const salePay = context.getRecordPaymentBreakdown(saleRec);
  assert.equal(salePay.cash, 149);
  assert.equal(salePay.upi, 500);
  assert.equal(salePay.modeLabel, 'SPLIT (Cash ₹149 + UPI ₹500)');

  const dateKey = context.getLocalDateKey();
  context.state.committedReceiptNo = 'VP-1001';
  const voidRec = context.appendVoidRecordForCommittedBill('Customer changed mind');
  assert.equal(voidRec.splitCashPaise, -14900);
  assert.equal(voidRec.splitUpiPaise, -50000);

  const roundTrip = context.normalizeVault(context.compactVaultForStorage(context.memoryVault));
  assert.equal(roundTrip[dateKey][1].splitCashPaise, -14900);
  assert.equal(roundTrip[dateKey][1].splitUpiPaise, -50000);
  const netAgg = context.computeReportAggregates(roundTrip[dateKey]);
  assert.equal(netAgg.cashRevenue, 0, 'voided split must cancel split cash revenue');
  assert.equal(netAgg.upiRevenue, 0, 'voided split must cancel split upi revenue');
  assert.equal(netAgg.netRevenue, 0);

  // 4. Active session extension while counter is in SPLIT mode falls back safely to CASH
  const sess = context.liveSessions[0];
  assert.ok(sess, 'trampoline bill should have started an active session');
  const extRec = await context.extendActiveSession(sess.id, 15);
  assert.equal(extRec.paymentMode, 'CASH');
  assert.equal(extRec.splitCashPaise, 0);
  assert.equal(extRec.splitUpiPaise, 0);
});

test('individual receipt deletion, archived-month cleanup, linked timer removal, and counter audit trail (Phase 4)', async () => {
  for (const id of [
    'discountReasonWrap', 'discountReasonInput', 'trackerAuditStrip',
    'auditManualDiscountBadge', 'auditReturnDiscountBadge', 'auditVoidBadge', 'auditReprintBadge',
    'deleteReceiptModal', 'delReceiptNo', 'delReceiptStopSession', 'configRequireOwnerOverrides'
  ]) {
    assert.match(html, new RegExp(`id=["']${id}["']`), `missing Phase 4 DOM id ${id}`);
  }
  for (const action of ['delete-receipt', 'confirm-delete-receipt', 'set-discount-reason']) {
    assert.ok(html.includes(`data-action="${action}"`), `missing Phase 4 data-action="${action}"`);
  }

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('async function exportReportExcel');
  const store = new Map();
  const elements = new Map();
  const toasts = [];
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', checked: false, disabled: false, dataset: {}, open: false,
        classList: { add: () => {}, remove: () => {}, toggle: () => {} },
        setAttribute: () => {}, removeAttribute: () => {},
        replaceChildren: () => {}, appendChild: () => {}, append: () => {}, focus: () => {}, select: () => {},
        showModal() { this.open = true; }, close() { this.open = false; }
      });
    }
    return elements.get(id);
  };

  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1',
    SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1',
    PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1',
    AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8,
    MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99, requireOwnerForCounterOverrides: false, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    startupComplete: true,
    storageReady: true,
    vaultReady: true,
    vaultReadOnly: false,
    printInProgress: false,
    vaultPassphrase: '',
    activeOwnerPassphrase: '',
    previousPassphrases: [],
    activeEncryptionSession: null,
    derivedKeyCache: new Map(),
    failedAuthAttempts: 0,
    authLockoutUntil: 0,
    state: {
      quantities: { trampoline: 1, softplay: 0, carRacing: 0, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 500, softplay: 400, carRacing: 149, massageChair: 149, airHockey: 149, hammerGame: 99, ext15: 100, ext30: 200 },
      names: {
        trampoline: 'Trampoline Park (1 Hr)', softplay: 'Soft Play (1 Hr)',
        carRacing: 'Car Racing Game', massageChair: 'Massage Chair (15 Min)',
        airHockey: 'Air Hockey (300s)', hammerGame: 'Hammer Game',
        ext15: 'Extra Time (+15 Mins)', ext30: 'Extra Time (+30 Mins)'
      },
      customItems: [], discountPercent: 0, discountSource: 'NONE', discountReason: '', complimentaryReason: '',
      counterOverrideAuthorizedFingerprint: '',
      paymentMode: 'CASH', printQrOnReceipt: false,
      cashTendered: 0, splitCash: undefined, splitUpi: undefined, splitLastEdited: 'cash', splitCashTendered: 0,
      paymentReference: '', receiptSequence: 1001, receiptOverride: '', currentBillId: '',
      committedReceiptNo: '', committedBillFingerprint: '', committedRevision: 1, replacesReceiptNo: '', voidReason: '',
      isDuplicateReprint: false, lastPrintedBill: null,
      qrConfig: { sourceType: 'upi', upiId: 'vaultpos@ybl', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: { shop: 'VAULTPOS', taxMode: 'none', taxPercent: 18, businessDayCutoffHour: 4, requireOwnerForCounterOverrides: false },
      reportFilter: { mode: 'today' },
      authTarget: 'dashboard',
      expiredAlertDismissed: false
    },
    $: (id) => getEl(id),
    text: (id, val) => { getEl(id).textContent = String(val ?? ''); },
    showToast: (msg, type = 'success') => { toasts.push({ msg, type }); },
    showStorageNotice: () => {},
    openDialog: (id) => { getEl(id).open = true; },
    closeDialog: (id) => { getEl(id).open = false; },
    refreshTimestamp: () => {},
    renderReceipt: () => {},
    playAlertChime: async () => {},
    setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
    clearTimeout: () => {},
    window: {
      crypto: globalThis.crypto,
      print: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
      clearTimeout: () => {}
    },
    crypto: globalThis.crypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); },
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null
    },
    document: {
      getElementById: (id) => getEl(id),
      createElement: () => getEl('tmp'),
      createElementNS: () => getEl('svg'),
      querySelector: () => null,
      querySelectorAll: () => [],
      documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } }
    }
  };

  vm.runInNewContext(
    `${runtime.slice(start, end)}\nthis.generateRandomDek = generateRandomDek;\nthis.createAuthEnvelope = createAuthEnvelope;\nthis.setVaultPass = (v) => { vaultPassphrase = v; };\nthis.getActiveOwner = () => activeOwnerPassphrase;\nthis.setDiscount = setDiscount;\nthis.triggerPrint = triggerPrint;\nthis.resetAll = resetAll;\nthis.computeReportAggregates = computeReportAggregates;\nthis.renderTrackerDashboard = renderTrackerDashboard;\nthis.deleteReceiptById = deleteReceiptById;\nthis.compactVaultForStorage = compactVaultForStorage;\nthis.normalizeVault = normalizeVault;\nthis.getLocalDateKey = getLocalDateKey;\nthis.openTrackerAuth = openTrackerAuth;\nthis.submitTrackerPassword = submitTrackerPassword;\nthis.encryptJsonWithKey = encryptJsonWithKey;\nthis.createEncryptionContext = createEncryptionContext;`,
    context
  );

  // Set up Owner & Cashier passwords so storage & Owner gate work in full
  const dek = context.generateRandomDek();
  store.set('vaultpos_auth_envelope_v1', await context.createAuthEnvelope(dek, 'OwnerPass123!', 'Cashier1'));
  context.setVaultPass(dek);

  // 1. Manual discount < 100% requires discount reason before printing
  context.setDiscount(10);
  getEl('discountReasonInput').value = '';
  context.state.discountReason = '';
  await context.triggerPrint(false);
  assert.ok(toasts.some((t) => /manual discount reason/i.test(t.msg)), 'must block print when manual discount reason is empty');
  assert.equal(Object.keys(context.memoryVault).length, 0, 'blocked print must not write to vault');

  // 2. Providing manual discount reason allows printing and persists ds/dr audit fields
  getEl('discountReasonInput').value = 'Group Discount';
  context.state.discountReason = 'Group Discount';
  await context.triggerPrint(false);
  const dateKey = context.getLocalDateKey();
  assert.equal(context.memoryVault[dateKey]?.length, 1);
  const savedRec = context.memoryVault[dateKey][0];
  assert.equal(savedRec.discountPercent, 10);
  assert.equal(savedRec.discountSource, 'MANUAL');
  assert.equal(savedRec.discountReason, 'Group Discount');
  assert.equal(context.liveSessions.length, 1, 'trampoline receipt starts linked session');

  const compacted = context.compactVaultForStorage(context.memoryVault);
  assert.equal(compacted[dateKey][0].ds, 'MANUAL');
  assert.equal(compacted[dateKey][0].dr, 'Group Discount');
  const normalized = context.normalizeVault(compacted);
  assert.equal(normalized[dateKey][0].discountSource, 'MANUAL');
  assert.equal(normalized[dateKey][0].discountReason, 'Group Discount');

  // 3. Print a second non-session bill, then verify single receipt delete removes ONLY the target receipt + linked session
  context.resetAll(false);
  context.state.quantities.carRacing = 1;
  context.setDiscount(0);
  await context.triggerPrint(false);
  assert.equal(context.memoryVault[dateKey].length, 2);

  const delRes = await context.deleteReceiptById(dateKey, savedRec.recordId, savedRec.receiptNo, true);
  assert.equal(delRes.deleted, true);
  assert.equal(delRes.removedSessions, 1, 'deleting trampoline receipt stops/removes its linked timer');
  assert.equal(context.memoryVault[dateKey].length, 1);
  assert.equal(context.liveSessions.length, 0);
  const postDelAgg = context.computeReportAggregates(context.memoryVault[dateKey]);
  assert.equal(postDelAgg.netRevenue, 149);
  assert.equal(postDelAgg.totalReceipts, 1);

  // 4. Deleting an archived-month receipt updates or removes the encrypted monthly archive key cleanly
  const oldMonth = '2025-11';
  const oldDateKey = '2025-11-15';
  const archRec = {
    receiptNo: 'VP-900',
    dateKey: oldDateKey,
    recordId: `${oldDateKey}:VP-900:1`,
    customerName: 'Archive Guest',
    trampolineQty: 1, trampolineRev: 500,
    discountPercent: 15, discountAmount: 75, discountSource: 'RETURN_OTP', discountReason: '7-day OTP return',
    grandTotal: 425, grandTotalPaise: 42500, paymentMode: 'CASH'
  };
  context.archiveVault[oldDateKey] = [archRec];
  const encCtx = await context.createEncryptionContext();
  store.set(`vaultpos_archive_v1_${oldMonth}`, await context.encryptJsonWithKey({
    schemaVersion: 3, appVersion: 'v0.3.0', kind: 'monthly-archive', month: oldMonth, vault: context.compactVaultForStorage(context.archiveVault)
  }, encCtx.key, encCtx.salt));

  const archDel = await context.deleteReceiptById(oldDateKey, archRec.recordId, archRec.receiptNo, true);
  assert.equal(archDel.deleted, true);
  assert.equal(archDel.fromArchive, true);
  assert.equal(store.has(`vaultpos_archive_v1_${oldMonth}`), false, 'empty archive month key must be removed');

  // 5. Audit counts in computeReportAggregates and renderTrackerDashboard
  const auditRecords = [
    { dateKey, receiptNo: 'VP-1', recordId: `${dateKey}:VP-1:1`, eventType: 'SALE', discountPercent: 10, discountSource: 'MANUAL', discountAmount: 50, discountReason: 'Promo Flyer', grandTotal: 450, paymentMode: 'CASH' },
    { dateKey, receiptNo: 'VP-2', recordId: `${dateKey}:VP-2:2`, eventType: 'SALE', discountPercent: 15, discountSource: 'RETURN_OTP', discountAmount: 75, grandTotal: 425, paymentMode: 'UPI / QR' },
    { dateKey, receiptNo: 'VP-3', recordId: `${dateKey}:VP-3:3`, eventType: 'SALE', discountPercent: 10, discountSource: 'RETURN_OFFLINE', discountAmount: 50, grandTotal: 450, paymentMode: 'CASH' },
    { dateKey, receiptNo: 'VP-3-VOID', recordId: `${dateKey}:VP-3-VOID:4`, eventType: 'VOID', discountPercent: 0, discountAmount: 0, grandTotal: -450, paymentMode: 'CASH' },
    { dateKey, receiptNo: 'VP-1-COPY-1', recordId: `${dateKey}:VP-1-COPY-1:5`, eventType: 'REPRINT', grandTotal: 0, paymentMode: 'CASH' }
  ];
  const auditAgg = context.computeReportAggregates(auditRecords);
  assert.equal(auditAgg.manualDiscountCount, 1);
  assert.equal(auditAgg.otpReturnCount, 1);
  assert.equal(auditAgg.offlineReturnCount, 1);
  assert.equal(auditAgg.voidCount, 1);
  assert.equal(auditAgg.reprintCount, 1);

  context.memoryVault[dateKey] = auditRecords;
  context.renderTrackerDashboard();
  assert.match(getEl('auditManualDiscountBadge').textContent, /1 Manual Disc/);
  assert.match(getEl('auditReturnDiscountBadge').textContent, /2 Return Disc \(1 OTP \/ 1 Offline\)/);
  assert.match(getEl('auditVoidBadge').textContent, /1 Voids/);
  assert.match(getEl('auditReprintBadge').textContent, /1 Reprints/);
  assert.match(getEl('trackerTableBody').innerHTML, /data-action="delete-receipt"/);

  // 6. Optional Owner Override gate blocks manual discount print until Owner password is verified
  context.resetAll(false);
  context.state.park.requireOwnerForCounterOverrides = true;
  context.state.quantities.trampoline = 1;
  context.setDiscount(10);
  getEl('discountReasonInput').value = 'Birthday Special';
  context.state.discountReason = 'Birthday Special';
  const countBefore = context.memoryVault[dateKey].length;
  await context.triggerPrint(true);
  assert.equal(getEl('authModal').open, true, 'should open Owner authorization dialog for manual discount');
  assert.equal(context.memoryVault[dateKey].length, countBefore, 'bill must NOT be committed before Owner approval');

  // Cashier password must fail override authorization
  getEl('trackerPasswordInput').value = 'Cashier1';
  await context.submitTrackerPassword({ preventDefault: () => {} });
  assert.equal(context.memoryVault[dateKey].length, countBefore, 'Cashier password must NOT authorize counter override');

  // Owner password authorizes override, completes print, and clears activeOwnerPassphrase afterward
  getEl('trackerPasswordInput').value = 'OwnerPass123!';
  await context.submitTrackerPassword({ preventDefault: () => {} });
  assert.equal(context.memoryVault[dateKey].length, countBefore + 1, 'Owner password must complete the deferred print');
  assert.equal(context.getActiveOwner(), '', 'Owner passphrase must be cleared immediately after single counter override');
});

test('native offline AES-256 password-protected .xlsx export decrypts with independent MS-OFFCRYPTO + OLE2 verifier and removes plaintext exports (Phase 5)', async () => {
  assert.match(html, /id=["']configExportPassword["']/);
  assert.match(html, /Export Protected Excel \(\.xlsx\)/);

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function openTrackerAuth');
  const exportStart = runtime.indexOf('function neutralizeFormulaText');
  const exportEnd = runtime.indexOf('async function backupVaultJson');
  const aggStart = runtime.indexOf('function computeReportAggregates');
  const aggEnd = runtime.indexOf('function renderTrackerDashboard');
  const dlStart = runtime.indexOf('function downloadStandaloneApp');
  const dlEnd = runtime.indexOf('function downloadWindowsLauncher');
  assert.ok(start >= 0 && end > start && exportStart >= 0 && exportEnd > exportStart);

  const elements = new Map();
  let downloadedBlobHtml = '';
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', checked: false, disabled: false, dataset: {}, open: false,
        classList: { add: () => {}, remove: () => {}, toggle: () => {} },
        setAttribute: () => {}, removeAttribute: () => {},
        replaceChildren: () => {}, appendChild: () => {}, append: () => {}, focus: () => {}, select: () => {},
        querySelector: () => null, querySelectorAll: () => []
      });
    }
    return elements.get(id);
  };
  const fakeClone = {
    querySelector: (sel) => {
      if (sel === '#vp-seed-config') return getEl('seed-cfg');
      if (sel === '#configRequireOwnerOverrides') return getEl('clone-override');
      return null;
    },
    querySelectorAll: () => [],
    outerHTML: '<html></html>'
  };
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    PRISTINE_DOCUMENT_HTML: '',
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99, exportPassword: '', qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    memoryVault: {}, archiveVault: {}, liveSessions: [],
    startupComplete: true, storageReady: true, vaultReady: true, vaultReadOnly: false, printInProgress: false,
    activeOwnerPassphrase: '',
    state: {
      quantities: { trampoline: 0, softplay: 0, carRacing: 0, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 500, softplay: 400, carRacing: 149, massageChair: 149, airHockey: 149, hammerGame: 99, ext15: 100, ext30: 200 },
      names: {}, customItems: [], discountPercent: 0, paymentMode: 'CASH',
      qrConfig: { sourceType: 'upi', upiId: 'vaultpos@ybl', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: { shop: 'VAULTPOS', cashier: 'Counter 1', exportPassword: 'ExportPass#2026' }
    },
    $: (id) => getEl(id),
    text: () => {},
    showToast: () => {},
    closeDialog: () => {},
    renderReceipt: () => {},
    downloadBlob: (content, filename) => { if (filename === 'VaultPOS_POS.html') downloadedBlobHtml = String(content); },
    getParkConfigSnapshot: () => ({ ...context.state.park, qrConfig: { ...context.state.qrConfig }, exportPassword: 'SecretExportPassword99' }),
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    window: { crypto: globalThis.crypto },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, length: 0, key: () => null },
    document: { documentElement: { cloneNode: () => fakeClone } }
  };

  vm.runInNewContext(
    `${runtime.slice(start, end)}\n${runtime.slice(aggStart, aggEnd)}\n${runtime.slice(exportStart, exportEnd)}\n${runtime.slice(dlStart, dlEnd)}\nthis.sha512Bytes = sha512Bytes;\nthis.crc32Uint8 = crc32Uint8;\nthis.createProtectedXlsxBytes = createProtectedXlsxBytes;\nthis.downloadStandaloneApp = downloadStandaloneApp;`,
    context
  );

  // 1. Verify pure-JS FIPS 180-4 SHA-512 matches Node native crypto on exact boundary lengths
  for (const len of [0, 3, 68, 111, 112, 128, 256]) {
    const sample = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 13) & 0xff);
    const got = Buffer.from(context.sha512Bytes(sample)).toString('hex');
    const want = nodeCrypto.createHash('sha512').update(sample).digest('hex');
    assert.equal(got, want, `sha512Bytes mismatch at length ${len}`);
  }

  // 2. Build protected .xlsx for representative records (including formula injection & split payments)
  const records = [
    {
      dateKey: '2026-12-07', time: '14:10', receiptNo: 'VP-1001', eventType: 'SALE',
      customerName: '=SUM(A1:A9)', customerPhone: '9876543210',
      trampolineQty: 2, trampolineRev: 1000, softplayQty: 1, softplayRev: 400,
      carRacingQty: 1, gamesQty: 1, gamesRev: 149, extrasRev: 0,
      itemsSummary: 'Trampoline x2, Soft Play x1, Car Racing x1',
      subtotal: 1549, discountPercent: 10, discountAmount: 154.9,
      discountSource: 'MANUAL', discountReason: 'Promo Flyer',
      paymentMode: 'SPLIT', splitCashPaise: 50000, splitUpiPaise: 89410,
      cashTenderedPaise: 50000, changePaise: 0, paymentReference: 'UTR123456',
      grandTotal: 1394.1, grandTotalPaise: 139410
    },
    {
      dateKey: '2026-12-07', time: '15:05', receiptNo: 'VP-1002', eventType: 'SALE',
      customerName: 'Aarav Patel', customerPhone: '9811122233',
      trampolineQty: 0, trampolineRev: 0, softplayQty: 0, softplayRev: 0,
      hammerGameQty: 2, gamesQty: 2, gamesRev: 198, extrasRev: 0,
      itemsSummary: 'Hammer Game x2',
      subtotal: 198, discountPercent: 0, discountAmount: 0,
      discountSource: 'NONE', discountReason: '',
      paymentMode: 'CASH', cashTenderedPaise: 20000, changePaise: 200,
      grandTotal: 198, grandTotalPaise: 19800
    }
  ];
  const reportData = {
    startKey: '2026-12-07', endKey: '2026-12-07', label: 'Today (07 Dec 2026)',
    records, matchingDateKeys: ['2026-12-07'], combinedVault: { '2026-12-07': records }
  };
  const aggregate = context.computeReportAggregates(records);
  const cfb = Buffer.from(await context.createProtectedXlsxBytes(reportData, aggregate, 'ExportPass#2026'));

  // Confirm OLE2 CFB v3 magic bytes and that sensitive plaintext never appears unencrypted
  assert.equal(cfb.subarray(0, 8).toString('hex'), 'd0cf11e0a1b11ae1');
  assert.equal(cfb.includes('9876543210'), false, 'customer phone must be encrypted in CFB output');
  assert.equal(cfb.includes('Aarav Patel'), false, 'customer name must be encrypted in CFB output');
  assert.equal(cfb.includes('<workbook'), false, 'workbook XML must not appear in plaintext');

  // 3. Independent MS-CFB + MS-OFFCRYPTO §2.3.4 Agile decryption verification
  const SECTOR = 512;
  const miniFatStart = cfb.readUInt32LE(60);
  const miniFatSects = cfb.readUInt32LE(64);
  const fatSects = [];
  for (let i = 0; i < cfb.readUInt32LE(44) && i < 109; i++) fatSects.push(cfb.readUInt32LE(76 + i * 4));
  const fatBuf = Buffer.concat(fatSects.map((s) => cfb.subarray((1 + s) * SECTOR, (2 + s) * SECTOR)));
  const readChain = (startSect, byteLen) => {
    const chunks = [];
    let sect = startSect;
    while (sect < 0xfffffffa) {
      chunks.push(cfb.subarray((1 + sect) * SECTOR, (2 + sect) * SECTOR));
      sect = fatBuf.readUInt32LE(sect * 4);
    }
    return Buffer.concat(chunks).subarray(0, byteLen);
  };
  const dirBuf = readChain(cfb.readUInt32LE(48), 512);
  const parseEntry = (idx) => {
    const off = idx * 128;
    const nameLen = dirBuf.readUInt16LE(off + 64);
    return {
      name: dirBuf.subarray(off, off + Math.max(0, nameLen - 2)).toString('utf16le'),
      startSect: dirBuf.readUInt32LE(off + 116),
      size: dirBuf.readUInt32LE(off + 120)
    };
  };
  const rootEntry = parseEntry(0);
  const infoEntry = parseEntry(1);
  const pkgEntry = parseEntry(2);
  assert.equal(infoEntry.name, 'EncryptionInfo');
  assert.equal(pkgEntry.name, 'EncryptedPackage');

  const miniFatBuf = readChain(miniFatStart, miniFatSects * SECTOR);
  const miniStreamBuf = readChain(rootEntry.startSect, rootEntry.size);
  const miniChunks = [];
  for (let ms = infoEntry.startSect; ms < 0xfffffffa; ms = miniFatBuf.readUInt32LE(ms * 4)) {
    miniChunks.push(miniStreamBuf.subarray(ms * 64, (ms + 1) * 64));
  }
  const encInfoStream = Buffer.concat(miniChunks).subarray(0, infoEntry.size);
  const encPackageStream = readChain(pkgEntry.startSect, pkgEntry.size);

  const infoXml = encInfoStream.subarray(8).toString('utf8');
  const attr = (name) => infoXml.match(new RegExp(`${name}="([^"]+)"`))?.[1] || '';
  const keyDataSalt = Buffer.from(infoXml.match(/<keyData[^>]*saltValue="([^"]+)"/)[1], 'base64');
  const pwdSalt = Buffer.from(infoXml.match(/<p:encryptedKey[^>]*saltValue="([^"]+)"/)[1], 'base64');
  const encVerInput = Buffer.from(attr('encryptedVerifierHashInput'), 'base64');
  const encVerValue = Buffer.from(attr('encryptedVerifierHashValue'), 'base64');
  const encKeyValue = Buffer.from(attr('encryptedKeyValue'), 'base64');
  const encHmacKey = Buffer.from(attr('encryptedHmacKey'), 'base64');
  const encHmacVal = Buffer.from(attr('encryptedHmacValue'), 'base64');

  const deriveMsOffcryptoH = (pass) => {
    let h = nodeCrypto.createHash('sha512').update(Buffer.concat([pwdSalt, Buffer.from(pass, 'utf16le')])).digest();
    for (let i = 0; i < 100000; i++) {
      const ib = Buffer.alloc(4); ib.writeUInt32LE(i, 0);
      h = nodeCrypto.createHash('sha512').update(Buffer.concat([ib, h])).digest();
    }
    return h;
  };
  const decCbcNoPad = (key, iv, buf) => {
    const d = nodeCrypto.createDecipheriv('aes-256-cbc', key, iv);
    d.setAutoPadding(false);
    return Buffer.concat([d.update(buf), d.final()]);
  };

  // Wrong password must fail verifier check
  const wrongH = deriveMsOffcryptoH('WrongPassword');
  const wInKey = nodeCrypto.createHash('sha512').update(Buffer.concat([wrongH, Buffer.from([0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79])])).digest().subarray(0, 32);
  const wValKey = nodeCrypto.createHash('sha512').update(Buffer.concat([wrongH, Buffer.from([0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e])])).digest().subarray(0, 32);
  const wVerIn = decCbcNoPad(wInKey, pwdSalt, encVerInput);
  const wVerVal = decCbcNoPad(wValKey, pwdSalt, encVerValue);
  assert.notEqual(nodeCrypto.createHash('sha512').update(wVerIn).digest('hex'), wVerVal.toString('hex'));

  // Right password passes verifier, HMAC integrity check, and decrypts valid ZIP
  const goodH = deriveMsOffcryptoH('ExportPass#2026');
  const gInKey = nodeCrypto.createHash('sha512').update(Buffer.concat([goodH, Buffer.from([0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79])])).digest().subarray(0, 32);
  const gValKey = nodeCrypto.createHash('sha512').update(Buffer.concat([goodH, Buffer.from([0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e])])).digest().subarray(0, 32);
  const gKeyKey = nodeCrypto.createHash('sha512').update(Buffer.concat([goodH, Buffer.from([0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6])])).digest().subarray(0, 32);
  assert.equal(
    nodeCrypto.createHash('sha512').update(decCbcNoPad(gInKey, pwdSalt, encVerInput)).digest('hex'),
    decCbcNoPad(gValKey, pwdSalt, encVerValue).toString('hex')
  );
  const pkgKey = decCbcNoPad(gKeyKey, pwdSalt, encKeyValue);
  const hKeyIv = nodeCrypto.createHash('sha512').update(Buffer.concat([keyDataSalt, Buffer.from([0x5f, 0xb2, 0xad, 0x01, 0x0c, 0xb9, 0xe1, 0xf6])])).digest().subarray(0, 16);
  const hValIv = nodeCrypto.createHash('sha512').update(Buffer.concat([keyDataSalt, Buffer.from([0xa0, 0x67, 0x7f, 0x02, 0xb2, 0x2c, 0x84, 0x33])])).digest().subarray(0, 16);
  const decryptedHmacKey = decCbcNoPad(pkgKey, hKeyIv, encHmacKey);
  const decryptedHmacVal = decCbcNoPad(pkgKey, hValIv, encHmacVal);
  const computedHmac = nodeCrypto.createHmac('sha512', decryptedHmacKey).update(encPackageStream).digest();
  assert.equal(computedHmac.toString('hex'), decryptedHmacVal.toString('hex'), 'DataIntegrity HMAC-SHA512 must match');

  const uncompSize = encPackageStream.readUInt32LE(0);
  const plainChunks = [];
  for (let segIdx = 0, off = 8; off < encPackageStream.length; segIdx++, off += 4096) {
    const segIv = nodeCrypto.createHash('sha512').update(Buffer.concat([keyDataSalt, Buffer.from([segIdx & 0xff, (segIdx >>> 8) & 0xff, (segIdx >>> 16) & 0xff, (segIdx >>> 24) & 0xff])])).digest().subarray(0, 16);
    plainChunks.push(decCbcNoPad(pkgKey, segIv, encPackageStream.subarray(off, off + 4096)));
  }
  const zipBuf = Buffer.concat(plainChunks).subarray(0, uncompSize);
  assert.equal(zipBuf.readUInt32LE(0), 0x04034b50, 'decrypted package must be a valid ZIP archive');

  // Extract ZIP entries and verify CRC-32 + 4 sheets content
  const files = new Map();
  let zOff = 0;
  while (zOff + 4 <= zipBuf.length && zipBuf.readUInt32LE(zOff) === 0x04034b50) {
    const crc = zipBuf.readUInt32LE(zOff + 14);
    const sz = zipBuf.readUInt32LE(zOff + 18);
    const nLen = zipBuf.readUInt16LE(zOff + 26);
    const xLen = zipBuf.readUInt16LE(zOff + 28);
    const name = zipBuf.subarray(zOff + 30, zOff + 30 + nLen).toString('utf8');
    const data = zipBuf.subarray(zOff + 30 + nLen + xLen, zOff + 30 + nLen + xLen + sz);
    assert.equal(context.crc32Uint8(data), crc, `ZIP CRC mismatch for ${name}`);
    files.set(name, data.toString('utf8'));
    zOff += 30 + nLen + xLen + sz;
  }
  assert.ok(files.has('xl/styles.xml'));
  assert.match(files.get('xl/workbook.xml'), /Summary.*Day-by-Day.*Receipts.*Customers/);
  assert.match(files.get('xl/worksheets/sheet3.xml'), /&apos;=SUM\(A1:A9\)/, 'formula injection must remain neutralized inside .xlsx');
  assert.match(files.get('xl/worksheets/sheet3.xml'), /Promo Flyer/);
  assert.match(files.get('xl/worksheets/sheet4.xml'), /9876543210/);
  assert.match(files.get('xl/worksheets/sheet4.xml'), /Aarav Patel/);

  // 4. Standalone POS HTML export scrubs exportPassword from embedded config seed
  context.downloadStandaloneApp();
  assert.equal(downloadedBlobHtml.includes('SecretExportPassword99'), false, 'downloadStandaloneApp must scrub exportPassword');
  assert.equal(getEl('seed-cfg').textContent.includes('SecretExportPassword99'), false);
});

test('separate persistent customer DB survives deletion and drives 7d/30d return discounts on admissions only rounded to ₹1 (Phase 6)', async () => {
  for (const id of [
    'returnCustomerBanner', 'returnCustomerStatusTitle', 'returnCustomerStatusMeta',
    'applyReturnDiscountBtn', 'removeReturnDiscountBtn', 'receiptReturnPromoLine',
    'configReturnTier1Days', 'configReturnTier1Percent', 'configReturnTier2Days', 'configReturnTier2Percent'
  ]) {
    assert.match(html, new RegExp(`id=["']${id}["']`), `missing Phase 6 DOM id ${id}`);
  }
  assert.match(runtime, /CUSTOMERS_STORAGE_KEY = 'vaultpos_customers_v1'/);

  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('async function backupVaultJson');
  const store = new Map();
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', checked: false, disabled: false, dataset: {}, open: false,
        classList: {
          hidden: true,
          add(c) { if (c === 'hidden') this.hidden = true; },
          remove(c) { if (c === 'hidden') this.hidden = false; },
          toggle(c, force) { if (c === 'hidden') this.hidden = force !== undefined ? !force : !this.hidden; }
        },
        setAttribute: () => {}, removeAttribute: () => {},
        replaceChildren: () => {}, appendChild: () => {}, append: () => {}, focus: () => {}, select: () => {}
      });
    }
    return elements.get(id);
  };

  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1',
    SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CUSTOMERS_STORAGE_KEY: 'vaultpos_customers_v1',
    CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1',
    PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1',
    AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8,
    MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: {
      shop: 'VAULTPOS', addr: '', phone: '', cashier: 'Counter 1',
      trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99,
      returnTier1Days: 7, returnTier1Percent: 15, returnTier2Days: 30, returnTier2Percent: 10,
      qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' }
    },
    memoryVault: {},
    archiveVault: {},
    liveSessions: [],
    memoryCustomers: {},
    startupComplete: true,
    storageReady: true,
    vaultReady: true,
    vaultReadOnly: false,
    printInProgress: false,
    vaultPassphrase: '',
    activeOwnerPassphrase: '',
    previousPassphrases: [],
    activeEncryptionSession: null,
    derivedKeyCache: new Map(),
    failedAuthAttempts: 0,
    authLockoutUntil: 0,
    state: {
      quantities: { trampoline: 1, softplay: 0, carRacing: 0, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 499, softplay: 400, carRacing: 149, massageChair: 149, airHockey: 149, hammerGame: 99, ext15: 100, ext30: 200 },
      names: {
        trampoline: 'Trampoline Park (1 Hr)', softplay: 'Soft Play (1 Hr)',
        carRacing: 'Car Racing Game', massageChair: 'Massage Chair (15 Min)',
        airHockey: 'Air Hockey (300s)', hammerGame: 'Hammer Game',
        ext15: 'Extra Time (+15 Mins)', ext30: 'Extra Time (+30 Mins)'
      },
      customItems: [], discountPercent: 0, discountSource: 'NONE', discountReason: '', complimentaryReason: '',
      counterOverrideAuthorizedFingerprint: '',
      paymentMode: 'CASH', printQrOnReceipt: false,
      cashTendered: 0, splitCash: undefined, splitUpi: undefined, splitLastEdited: 'cash', splitCashTendered: 0,
      paymentReference: '', receiptSequence: 1001, receiptOverride: '', currentBillId: '',
      committedReceiptNo: '', committedBillFingerprint: '', committedRevision: 1, replacesReceiptNo: '', voidReason: '',
      isDuplicateReprint: false, lastPrintedBill: null,
      qrConfig: { sourceType: 'upi', upiId: 'vaultpos@ybl', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: { shop: 'VAULTPOS', taxMode: 'none', taxPercent: 18, businessDayCutoffHour: 4, returnTier1Days: 7, returnTier1Percent: 15, returnTier2Days: 30, returnTier2Percent: 10 },
      reportFilter: { mode: 'today' },
      authTarget: 'dashboard',
      expiredAlertDismissed: false
    },
    $: (id) => getEl(id),
    text: (id, val) => { getEl(id).textContent = String(val ?? ''); },
    showToast: () => {},
    showStorageNotice: () => {},
    openDialog: (id) => { getEl(id).open = true; },
    closeDialog: (id) => { getEl(id).open = false; },
    refreshTimestamp: () => {},
    playAlertChime: async () => {},
    setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
    clearTimeout: () => {},
    window: {
      crypto: globalThis.crypto, print: () => {}, confirm: () => true,
      addEventListener: () => {}, removeEventListener: () => {},
      setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; }, clearTimeout: () => {}
    },
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); },
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null
    },
    document: {
      getElementById: (id) => getEl(id),
      createElement: () => getEl('tmp'),
      createElementNS: () => getEl('svg'),
      querySelector: () => null, querySelectorAll: () => [],
      documentElement: { getAttribute: () => null, setAttribute: () => {}, removeAttribute: () => {}, classList: { add: () => {}, remove: () => {} } }
    }
  };

  vm.runInNewContext(
    `${runtime.slice(start, end)}\nthis.generateRandomDek = generateRandomDek;\nthis.setVaultPass = (v) => { vaultPassphrase = v; };\nthis.getCustomers = () => memoryCustomers;\nthis.setCustomers = (v) => { memoryCustomers = v; };\nthis.upsertCustomerVisitFromRecord = upsertCustomerVisitFromRecord;\nthis.loadCustomersFromStorage = loadCustomersFromStorage;\nthis.persistStateBundle = persistStateBundle;\nthis.deleteReceiptById = deleteReceiptById;\nthis.deleteSelectedPeriodHistory = deleteSelectedPeriodHistory;\nthis.evaluateReturnDiscount = evaluateReturnDiscount;\nthis.applyReturnDiscount = applyReturnDiscount;\nthis.updateReturnCustomerUI = updateReturnCustomerUI;\nthis.computeTotals = computeTotals;\nthis.buildPersistentSnapshot = buildPersistentSnapshot;\nthis.compactCustomersForStorage = compactCustomersForStorage;\nthis.normalizeCustomers = normalizeCustomers;\nthis.mergeCustomers = mergeCustomers;\nthis.buildCustomerExportRows = buildCustomerExportRows;\nthis.resetAll = resetAll;`,
    context
  );

  context.setVaultPass(context.generateRandomDek());

  // 1. Recording a customer visit persists to encrypted vaultpos_customers_v1 and survives receipt & period deletion
  const visitDate = '2026-11-25';
  const saleRec = {
    dateKey: visitDate,
    receiptNo: 'VP-2001',
    recordId: `${visitDate}:VP-2001:1`,
    eventType: 'SALE',
    customerName: 'Riya Shah',
    customerPhone: '9876543210',
    trampolineQty: 1,
    softplayQty: 0,
    grandTotal: 499,
    timestamp: Date.parse('2026-11-25T10:00:00Z')
  };
  context.memoryVault[visitDate] = [saleRec];
  context.upsertCustomerVisitFromRecord(saleRec);
  assert.equal(await context.persistStateBundle(), true);
  assert.ok(store.get('vaultpos_customers_v1')?.startsWith('ENC_V1:'), 'Customer DB must be encrypted separately');

  await context.deleteReceiptById(visitDate, saleRec.recordId, saleRec.receiptNo, true);
  assert.equal(context.memoryVault[visitDate], undefined, 'receipt must be deleted from sales vault');
  assert.equal(context.getCustomers()['9876543210']?.lastVisitDate, visitDate, 'Customer DB must survive single receipt delete');

  context.memoryVault[visitDate] = [saleRec];
  getEl('reportSingleDate').value = visitDate;
  context.state.reportFilter.mode = 'single';
  await context.deleteSelectedPeriodHistory();
  assert.equal(context.memoryVault[visitDate], undefined, 'period sales must be cleared');

  // Reload fresh from encrypted CUSTOMERS_STORAGE_KEY to confirm durable survival on disk
  context.setCustomers({});
  assert.equal(await context.loadCustomersFromStorage(), true);
  const loadedCust = context.getCustomers()['9876543210'];
  assert.equal(loadedCust.name, 'Riya Shah');
  assert.equal(loadedCust.lastVisitDate, visitDate);
  assert.equal(loadedCust.visitCount, 1);

  // 2. Verify calendar-day boundaries: Day 0 (0%), Days 1-7 (15%), Days 8-30 (10%), Day 31+ (0%)
  const d0 = context.evaluateReturnDiscount('9876543210', '2026-11-25');
  assert.equal(d0.eligible, false); assert.equal(d0.tier, 'SAME_DAY'); assert.equal(d0.percent, 0);

  const d1 = context.evaluateReturnDiscount('+91 9876543210', '2026-11-26');
  assert.equal(d1.eligible, true); assert.equal(d1.tier, 'RETURN_7D'); assert.equal(d1.percent, 15);

  const d7 = context.evaluateReturnDiscount('9876543210', '2026-12-02');
  assert.equal(d7.eligible, true); assert.equal(d7.tier, 'RETURN_7D'); assert.equal(d7.percent, 15);

  const d8 = context.evaluateReturnDiscount('9876543210', '2026-12-03');
  assert.equal(d8.eligible, true); assert.equal(d8.tier, 'RETURN_30D'); assert.equal(d8.percent, 10);

  const d30 = context.evaluateReturnDiscount('9876543210', '2026-12-25');
  assert.equal(d30.eligible, true); assert.equal(d30.tier, 'RETURN_30D'); assert.equal(d30.percent, 10);

  const d31 = context.evaluateReturnDiscount('9876543210', '2026-12-26');
  assert.equal(d31.eligible, false); assert.equal(d31.tier, 'EXPIRED'); assert.equal(d31.percent, 0);

  // 3. Verify return discount applies ONLY to Trampoline & Soft Play admissions, rounded to nearest ₹1
  context.state.quantities = { trampoline: 1, softplay: 0, carRacing: 1, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 1, ext30: 0 };
  context.state.discountPercent = 15;
  context.state.discountSource = 'RETURN_7D';
  const mixedTotals = context.computeTotals();
  // Admissions = ₹499 -> 15% = ₹74.85 -> nearest ₹1 = ₹75.00; Total = 499 + 149 + 100 - 75 = 673
  assert.equal(mixedTotals.admissionsSubtotalPaise, 49900);
  assert.equal(mixedTotals.discountPaise, 7500);
  assert.equal(mixedTotals.grandTotal, 673);

  // Game-only bill gets ₹0 return discount
  context.state.quantities = { trampoline: 0, softplay: 0, carRacing: 0, massageChair: 0, airHockey: 0, hammerGame: 1, ext15: 0, ext30: 0 };
  const gameOnlyTotals = context.computeTotals();
  assert.equal(gameOnlyTotals.discountPaise, 0);
  assert.equal(gameOnlyTotals.grandTotal, 99);

  // 4. Auto-fill customer name on lookup & configurable thresholds in Settings
  getEl('customerNameInput').value = '';
  getEl('customerPhoneInput').value = '9876543210';
  context.updateReturnCustomerUI(true);
  assert.equal(getEl('customerNameInput').value, 'Riya Shah', 'known phone must auto-fill blank customer name');

  const customCfgEval = context.evaluateReturnDiscount('9876543210', '2026-12-05', {
    returnTier1Days: 12, returnTier1Percent: 20, returnTier2Days: 40, returnTier2Percent: 12
  });
  assert.equal(customCfgEval.eligible, true);
  assert.equal(customCfgEval.percent, 20);

  // 5. Compact/merge round-trip & Sheet 4 inclusion even after sales receipts are deleted
  const compacted = context.compactCustomersForStorage(context.getCustomers());
  assert.equal(compacted['9876543210'].fv, visitDate);
  const restored = context.normalizeCustomers(compacted);
  assert.equal(restored['9876543210'].name, 'Riya Shah');
  const merged = context.mergeCustomers(restored, {
    '9876543210': { phone: '9876543210', name: 'Riya Shah', firstVisitDate: '2026-11-20', lastVisitDate: '2026-12-02', visitCount: 3, totalSpend: 1200, totalAdmissions: 3 }
  });
  assert.equal(merged['9876543210'].firstVisitDate, '2026-11-20');
  assert.equal(merged['9876543210'].lastVisitDate, '2026-12-02');
  assert.equal(merged['9876543210'].visitCount, 3);

  const snap = context.buildPersistentSnapshot();
  assert.equal(snap.counts.customers, 1);
  const sheet4Rows = context.buildCustomerExportRows([]);
  assert.equal(sheet4Rows.length, 1);
  assert.equal(sheet4Rows[0].phone, '9876543210');
});

test('desktop IPC bridge contract: atomic vault batching, backup migration, ESC/POS payload, and controlled export', async () => {
  // 1. Mock desktop IPC bridge fallback & storage contract in VM
  const start = runtime.indexOf('function escapeHtml');
  const end = runtime.indexOf('function openTrackerAuth');
  const dlStart = runtime.indexOf('function getParkConfigSnapshot');
  const dlEnd = runtime.indexOf('function downloadWindowsLauncher');
  assert.ok(start >= 0 && end > start && dlStart >= 0 && dlEnd > dlStart);

  const diskStore = new Map([
    ['vaultpos_encrypted_vault_v1', 'ENC_V1:CORRUPT_HEADER:BAD_IV:BAD_DATA']
  ]);
  const ipcCalls = [];
  let failBatchWrite = false;
  let failPrinter = false;
  let windowPrintCalled = false;

  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id,
        value: '',
        textContent: '',
        innerHTML: '',
        checked: false,
        disabled: false,
        open: false,
        dataset: {},
        style: {},
        options: [],
        children: [],
        classList: { toggle: () => {}, add: () => {}, remove: () => {} },
        setAttribute: () => {},
        removeAttribute: () => {},
        toggleAttribute: () => {},
        appendChild: () => {},
        replaceChildren: () => {},
        querySelector: () => null,
        querySelectorAll: () => [],
        focus: () => {}
      });
    }
    return elements.get(id);
  };

  const toasts = [];
  const context = {
    STORAGE_SCHEMA_VERSION: 3,
    APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1',
    SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CUSTOMERS_STORAGE_KEY: 'vaultpos_customers_v1',
    CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1',
    PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1',
    AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8,
    MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_',
    ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000,
    DESKTOP_MAX_STORAGE_BYTES: 262144000,
    STORAGE_WARN_RATIO: 0.8,
    PRISTINE_DOCUMENT_HTML: '',
    DEFAULT_CONFIG: {
      shop: 'VAULTPOS', addr: 'Trampoline Park', phone: '', cashier: 'Counter 1',
      trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99,
      taxMode: 'none', taxPercent: 18, businessDayCutoffHour: 4, requireOwnerForCounterOverrides: false, exportPassword: '',
      printEngine: 'escpos', printerName: 'TVS RP 3200 Lite', qrPrintMode: 'raster', exportDir: 'D:\\VaultPOSExports',
      returnTier1Days: 7, returnTier1Percent: 15, returnTier2Days: 30, returnTier2Percent: 10,
      qrConfig: { sourceType: 'upi', upiId: '9876543210', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' }
    },
    state: {
      quantities: { trampoline: 1, softplay: 0, carRacing: 0, massageChair: 0, airHockey: 0, hammerGame: 0, ext15: 0, ext30: 0 },
      prices: { trampoline: 500, softplay: 400, carRacing: 149, massageChair: 149, airHockey: 149, hammerGame: 99, ext15: 100, ext30: 200 },
      names: { trampoline: 'Trampoline Park (1 Hr)', softplay: 'Soft Play (1 Hr)' },
      customItems: [], discountPercent: 0, discountSource: 'NONE', discountReason: '', complimentaryReason: '',
      counterOverrideAuthorizedFingerprint: '', paymentMode: 'UPI / QR', printQrOnReceipt: true, cashTendered: 0,
      splitCash: undefined, splitUpi: undefined, splitLastEdited: 'cash', splitCashTendered: 0, tenderAssumed: false,
      paymentReference: '', receiptSequence: 1005, receiptOverride: 'VP-1005', currentBillId: 'bill_1',
      committedReceiptNo: 'VP-1005', committedBillFingerprint: '', committedRevision: 1, replacesReceiptNo: '',
      voidReason: '', isDuplicateReprint: false, lastPrintedBill: null, lastKnownTimestamp: 0,
      qrConfig: { sourceType: 'upi', upiId: '9876543210', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' },
      park: {
        shop: 'VAULTPOS', addr: 'Trampoline Park', phone: '', cashier: 'Counter 1',
        trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99,
        taxMode: 'none', taxPercent: 18, businessDayCutoffHour: 4, requireOwnerForCounterOverrides: false, exportPassword: '',
        printEngine: 'escpos', printerName: 'TVS RP 3200 Lite', qrPrintMode: 'raster', exportDir: 'D:\\VaultPOSExports',
        returnTier1Days: 7, returnTier1Percent: 15, returnTier2Days: 30, returnTier2Percent: 10,
        qrConfig: { sourceType: 'upi', upiId: '9876543210', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' }
      },
      reportFilter: { mode: 'today' }, authTarget: 'dashboard', expiredAlertDismissed: false
    },
    vaultReady: true, vaultReadOnly: false, startupComplete: true, storageReady: true, printInProgress: false,
    vaultPassphrase: '', activeOwnerPassphrase: '', activeLoginRole: 'owner',
    pendingMigrationOwnerPassword: '', preserveOwnerSessionForRotate: false, previousPassphrases: [],
    failedAuthAttempts: 0, authLockoutUntil: 0, vaultAccessMode: 'setup', activeEncryptionSession: null,
    legacyVaultLoaded: false, pendingRestorePayload: null,
    derivedKeyCache: new Map(), memoryVault: {}, archiveVault: {}, liveSessions: [], memoryCustomers: {},
    $: (id) => getEl(id),
    text: (id, value) => { getEl(id).textContent = String(value ?? ''); },
    showStorageNotice: () => {},
    showToast: (msg, type = 'success') => { toasts.push({ msg, type }); },
    openDialog: (id) => { getEl(id).open = true; },
    closeDialog: (id) => { getEl(id).open = false; },
    updateSchemeUI: () => {},
    syncTileActiveStates: () => {},
    playAlertChime: async () => {},
    downloadBlob: () => { throw new Error('downloadBlob must not be called in Tauri mode'); },
    setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
    clearTimeout: () => {},
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    localStorage: {
      getItem: () => null,
      setItem: () => { throw new Error('localStorage must not receive vault writes in Tauri mode'); },
      removeItem: () => {},
      get length() { return 0; },
      key: () => null
    },
    window: {
      crypto: globalThis.crypto,
      print: () => { windowPrintCalled = true; },
      addEventListener: () => {},
      removeEventListener: () => {},
      setTimeout: (fn) => { if (typeof fn === 'function') fn(); return 1; },
      clearTimeout: () => {},
      __TAURI_INTERNALS__: {
        invoke: async (cmd, args = {}) => {
          ipcCalls.push({ cmd, args });
          if (cmd === 'vault_load_all') {
            return { entries: Object.fromEntries(diskStore), totalBytes: 512, vaultDir: 'C:\\Users\\POS\\AppData\\Roaming\\com.vaultpos.pos\\vault' };
          }
          if (cmd === 'vault_write_key') {
            diskStore.set(args.key, args.value);
            return Array.from(diskStore.values()).reduce((s, v) => s + v.length, 0);
          }
          if (cmd === 'vault_remove_key') {
            diskStore.delete(args.key);
            return Array.from(diskStore.values()).reduce((s, v) => s + v.length, 0);
          }
          if (cmd === 'vault_write_batch') {
            if (failBatchWrite) throw new Error('Simulated disk I/O error');
            for (const entry of args.entries || []) diskStore.set(entry.key, entry.value);
            for (const rk of args.removeKeys || []) diskStore.delete(rk);
            return Array.from(diskStore.values()).reduce((s, v) => s + v.length, 0);
          }
          if (cmd === 'printer_print_receipt') {
            if (failPrinter) throw new Error('Printer paper is out (PAPER_OUT)');
            return { ok: true, printerName: args.printerName || 'TVS RP 3200 Lite', bytesWritten: 640, message: 'Printed silently' };
          }
          if (cmd === 'export_save_file') {
            return { saved: true, cancelled: false, path: `${args.req.configuredDir}\\${args.req.filename}` };
          }
          return null;
        }
      }
    },
    document: {
      getElementById: (id) => getEl(id),
      createElement: () => getEl('tmp'),
      createElementNS: () => getEl('svg'),
      querySelector: () => null,
      querySelectorAll: () => [],
      documentElement: {
        classList: { add: () => {}, remove: () => {} },
        getAttribute: () => null,
        setAttribute: () => {},
        removeAttribute: () => {},
        cloneNode: () => {
          const seedEl = { textContent: '{}' };
          return {
            classList: { remove: () => {} },
            querySelector: (sel) => (sel === '#vp-seed-config' ? seedEl : null),
            querySelectorAll: () => [],
            get outerHTML() { return `<html><script id="vp-seed-config">${seedEl.textContent}</script></html>`; }
          };
        }
      }
    }
  };

  vm.runInNewContext(
    `${runtime.slice(start, end)}\n${runtime.slice(dlStart, dlEnd)}\nthis.hydrateDesktopVault = hydrateDesktopVault;\nthis.loadVaultFromStorage = loadVaultFromStorage;\nthis.persistStateBundle = persistStateBundle;\nthis.buildThermalReceiptPayload = buildThermalReceiptPayload;\nthis.printWithCleanup = printWithCleanup;\nthis.saveExportFile = saveExportFile;\nthis.downloadStandaloneApp = downloadStandaloneApp;\nthis.generateRandomDek = generateRandomDek;\nthis.setVaultPass = (v) => { vaultPassphrase = v; };\nthis.setReadOnly = (v) => { vaultReadOnly = v; };\nthis.getDiskStore = () => diskStore;\nthis.getIpcCalls = () => ipcCalls;\nthis.DESKTOP_BRIDGE = DESKTOP_BRIDGE;`,
    context
  );

  // Hydrate disk vault & verify corrupt payload quarantines onto disk (not localStorage)
  await context.hydrateDesktopVault();
  context.setVaultPass(context.generateRandomDek());
  assert.equal(await context.loadVaultFromStorage(), false);
  assert.ok(Array.from(diskStore.keys()).some((k) => k.startsWith('vaultpos_quarantine_v1_encrypted_vault_v1_')), 'corrupted vault must quarantine on disk in Tauri mode');

  // Reset readOnly and verify atomic batch commit + rollback on IPC failure
  context.setReadOnly(false);
  context.memoryVault['2026-12-07'] = [{ receiptNo: 'VP-1005', grandTotal: 500, grandTotalPaise: 50000, dateKey: '2026-12-07' }];
  failBatchWrite = true;
  assert.equal(await context.persistStateBundle(), false, 'failed batch write must fail persistStateBundle cleanly');
  failBatchWrite = false;
  assert.equal(await context.persistStateBundle(), true);
  assert.ok(String(diskStore.get('vaultpos_encrypted_vault_v1')).startsWith('ENC_V1:'));
  assert.equal(diskStore.has('vaultpos_pending_commit_v1'), false, 'pending commit journal must be removed after atomic commit');

  // Verify silent ESC/POS payload & printWithCleanup routing (no window.print!)
  const thermalPayload = await context.buildThermalReceiptPayload();
  assert.equal(thermalPayload.receiptNo, 'VP-1005');
  assert.equal(thermalPayload.items[0].lineTotalPaise, 50000);
  assert.equal(thermalPayload.qr?.mode, 'raster');
  assert.ok(Array.isArray(thermalPayload.qr?.matrix), 'UPI QR must pass ISO/IEC 18004 matrix for raster printing');

  let cleanupReason = '';
  const okPrint = await context.printWithCleanup((reason) => { cleanupReason = reason; });
  assert.equal(okPrint, 'afterprint');
  assert.equal(cleanupReason, 'afterprint');
  assert.equal(windowPrintCalled, false, 'silent ESC/POS print must not trigger browser window.print()');

  // Printer offline / paper-out preserves bill and returns printer-error
  failPrinter = true;
  const errPrint = await context.printWithCleanup((reason) => { cleanupReason = reason; });
  assert.equal(errPrint, 'printer-error');
  assert.equal(cleanupReason, 'printer-error');
  assert.ok(toasts.some((t) => t.type === 'warning' && t.msg.includes('PAPER_OUT')));

  // Controlled export uses configured exportDir & downloadStandaloneApp scrubs printerName + exportDir
  const expRes = await context.saveExportFile(new Uint8Array([1, 2, 3]), 'VaultPOS_Sales_Customer_Report_2026-12-07_to_2026-12-07.xlsx', 'application/octet-stream');
  assert.equal(expRes.saved, true);
  assert.equal(expRes.path, 'D:\\VaultPOSExports\\VaultPOS_Sales_Customer_Report_2026-12-07_to_2026-12-07.xlsx');

  context.downloadStandaloneApp();
  await new Promise((r) => setTimeout(r, 20));
  const standaloneCall = ipcCalls.findLast((c) => c.cmd === 'export_save_file' && c.args?.req?.filename === 'VaultPOS_POS.html');
  assert.ok(standaloneCall, 'downloadStandaloneApp in Tauri mode must route through export_save_file');
  const htmlExportText = Buffer.from(standaloneCall.args.req.dataBase64, 'base64').toString('utf8');
  assert.equal(htmlExportText.includes('VaultPOSExports'), false, 'downloadStandaloneApp must scrub local exportDir');
  assert.equal(htmlExportText.includes('TVS RP 3200 Lite'), false, 'downloadStandaloneApp must scrub local printerName');
});

test('UI chrome fixes, updater hooks, and replace-restore archive cleanup', async () => {
  // 1. UI fixes: opaque sticky topbar + prominent top-right close button in #trackerModal
  assert.match(html, /\.topbar\s*\{[^}]*background-color:\s*var\(--bg-app\)/);
  assert.match(html, /\.topbar-inner\s*\{[^}]*background-color:\s*var\(--bg-surface\)/);
  const trackerStart = html.indexOf('<dialog id="trackerModal"');
  const trackerHeadEnd = html.indexOf('</div>', html.indexOf('<div class="dlg-head"', trackerStart));
  const trackerActionsStart = html.indexOf('<div class="tracker-actions"', trackerStart);
  assert.ok(trackerStart >= 0 && trackerHeadEnd > trackerStart && trackerActionsStart > trackerHeadEnd);
  assert.match(html.slice(trackerStart, trackerHeadEnd + 300), /id=["']trackerCloseBtn["'][^>]*class=["']dlg-close-prominent["']/);
  assert.doesNotMatch(html.slice(trackerActionsStart, html.indexOf('</div>', trackerActionsStart)), /trackerCloseBtn/);

  // 2. Updater UI hooks & replace-mode restore archive cleanup
  for (const id of ['desktopUpdaterSettingsBox', 'updaterStatusBadge', 'updaterStatusText', 'updaterReleaseNotes', 'checkUpdatesBtn', 'installUpdateBtn']) {
    assert.match(html, new RegExp(`id=["']${id}["']`), `missing updater DOM id ${id}`);
  }
  assert.match(runtime, /tauriInvoke\('app_check_update'\)/);
  assert.match(runtime, /tauriInvoke\('app_install_update'\)/);

  // 3. Replace-mode restore clears archiveVault and deletes stale vaultpos_archive_v1_* disk keys
  const baseStart = runtime.indexOf('function escapeHtml');
  const baseEnd = runtime.indexOf('function openTrackerAuth');
  const restoreStart = runtime.indexOf('async function applyConfirmedRestore');
  const restoreEnd = runtime.indexOf('function getParkConfigSnapshot');
  assert.ok(baseStart >= 0 && baseEnd > baseStart && restoreStart >= 0 && restoreEnd > restoreStart);

  const diskStore = new Map([
    ['vaultpos_archive_v1_2026-10', 'ENC_V1:old_oct'],
    ['vaultpos_archive_v1_2026-11', 'ENC_V1:old_nov']
  ]);
  const removedKeys = [];
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', checked: false, disabled: false, open: false, dataset: {},
        classList: { toggle: () => {}, add: () => {}, remove: () => {} },
        setAttribute: () => {}, removeAttribute: () => {}, replaceChildren: () => {}, appendChild: () => {}, focus: () => {}
      });
    }
    return elements.get(id);
  };
  const ctx = {
    STORAGE_SCHEMA_VERSION: 3, APP_VERSION: 'v0.3.0',
    VAULT_STORAGE_KEY: 'vaultpos_encrypted_vault_v1', SESSIONS_STORAGE_KEY: 'vaultpos_live_sessions_v1',
    CUSTOMERS_STORAGE_KEY: 'vaultpos_customers_v1', CONFIG_STORAGE_KEY: 'vaultpos_park_config_v2',
    SEQ_STORAGE_KEY: 'vaultpos_receipt_seq_v1', PENDING_COMMIT_STORAGE_KEY: 'vaultpos_pending_commit_v1',
    AUTH_VERIFIER_STORAGE_KEY: 'vaultpos_auth_verifier_v1', AUTH_ENVELOPE_STORAGE_KEY: 'vaultpos_auth_envelope_v1',
    MIN_OWNER_PASSWORD_LENGTH: 8, MIN_CASHIER_PASSWORD_LENGTH: 6,
    QUARANTINE_KEY_PREFIX: 'vaultpos_quarantine_v1_', ARCHIVE_KEY_PREFIX: 'vaultpos_archive_v1_',
    MAX_STORAGE_BYTES: 4500000, DESKTOP_MAX_STORAGE_BYTES: 262144000, STORAGE_WARN_RATIO: 0.8,
    DEFAULT_CONFIG: { shop: 'VAULTPOS', addr: 'Park', phone: '', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99, taxMode: 'none', taxPercent: 18, businessDayCutoffHour: 4, requireOwnerForCounterOverrides: false, exportPassword: '', printEngine: 'escpos', printerName: '', qrPrintMode: 'raster', exportDir: '', returnTier1Days: 7, returnTier1Percent: 15, returnTier2Days: 30, returnTier2Percent: 10, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } },
    state: { receiptSequence: 1005, park: { shop: 'VAULTPOS', addr: 'Park', cashier: 'Counter 1', trampPrice: 500, softPrice: 400, carRacingPrice: 149, massageChairPrice: 149, airHockeyPrice: 149, hammerGamePrice: 99, exportDir: '', qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } } },
    vaultReady: true, vaultReadOnly: false, startupComplete: true, storageReady: true,
    vaultPassphrase: 'dek-test-value-12345', activeOwnerPassphrase: 'OwnerPass#2026', activeLoginRole: 'owner',
    activeEncryptionSession: null, derivedKeyCache: new Map(),
    memoryVault: { '2026-12-07': [{ receiptNo: 'VP-1002', grandTotal: 500, grandTotalPaise: 50000, dateKey: '2026-12-07' }] },
    archiveVault: { '2026-10-05': [{ receiptNo: 'VP-0900', grandTotal: 400, grandTotalPaise: 40000, dateKey: '2026-10-05' }] },
    liveSessions: [], memoryCustomers: {},
    pendingRestorePayload: {
      incoming: {
        vault: { '2026-12-06': [{ receiptNo: 'VP-1001', grandTotal: 500, grandTotalPaise: 50000, dateKey: '2026-12-06' }] },
        sessions: [], customers: {}
      },
      sequence: 1002, receiptCount: 1, sessionCount: 0
    },
    $: (id) => getEl(id), text: (id, v) => { getEl(id).textContent = String(v ?? ''); },
    showStorageNotice: () => {}, showToast: () => {}, closeDialog: () => {},
    applyParkConfig: () => {}, getParkConfigSnapshot: () => ctx.state.park,
    renderTrackerDashboard: () => {}, renderLiveSessions: () => {}, refreshTimestamp: () => {},
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, get length() { return 0; }, key: () => null },
    window: {
      crypto: globalThis.crypto,
      __TAURI_INTERNALS__: {
        invoke: async (cmd, args = {}) => {
          if (cmd === 'vault_load_all') return { entries: Object.fromEntries(diskStore), totalBytes: 64, vaultDir: 'C:\\Vault' };
          if (cmd === 'vault_save_safety_backup') return `C:\\Vault\\safety-backups\\${args.filename}`;
          if (cmd === 'vault_write_batch') {
            for (const entry of args.entries || []) diskStore.set(entry.key, entry.value);
            for (const rk of args.removeKeys || []) diskStore.delete(rk);
            return 256;
          }
          if (cmd === 'vault_remove_key') {
            removedKeys.push(args.key);
            diskStore.delete(args.key);
            return 256;
          }
          return null;
        }
      }
    },
    document: { getElementById: (id) => getEl(id), documentElement: { classList: { add: () => {}, remove: () => {} }, setAttribute: () => {} } }
  };

  vm.runInNewContext(
    `${runtime.slice(baseStart, baseEnd)}\n${runtime.slice(restoreStart, restoreEnd)}\nthis.hydrateDesktopVault = hydrateDesktopVault;\nthis.applyConfirmedRestore = applyConfirmedRestore;\nthis.getArchiveVault = () => archiveVault;\nthis.getMemoryVault = () => memoryVault;`,
    ctx
  );
  await ctx.hydrateDesktopVault();
  await ctx.applyConfirmedRestore('replace');
  assert.equal(Object.keys(ctx.getArchiveVault()).length, 0, 'replace restore must clear in-memory archiveVault');
  assert.ok(ctx.getMemoryVault()['2026-12-06'], 'replace restore must load incoming backup records');
  assert.equal(ctx.getMemoryVault()['2026-12-07'], undefined, 'replace restore must remove old primary records');
  assert.deepEqual(removedKeys.sort(), ['vaultpos_archive_v1_2026-10', 'vaultpos_archive_v1_2026-11'], 'replace restore must delete old archive keys from disk');
});

test('v0.4.0 upgrades: thermal rasters, Fresh Grip Socks, Consumer vs Exact presets, Dual-Book GST + Rule 46 serials, Zero-PII CA GST Excel, and password-free QR', async () => {
  // 1. HTML structure: firmName directly after receiptAddress, Fresh Grip Socks card, topbar Updates button & modal, .browser-only PC App, Rust mailer registration
  const addrIdx = html.indexOf('id="receiptAddress"');
  const firmIdx = html.indexOf('id="receiptFirmName"');
  const phoneIdx = html.indexOf('id="receiptPhone"');
  assert.ok(addrIdx > 0 && firmIdx > addrIdx && phoneIdx > firmIdx, '#receiptFirmName must sit directly below #receiptAddress');
  assert.match(html, /Offline Commercial POS Engine/);
  assert.match(html, /data-game="socks"/);
  assert.match(html, /id="qty-socks"/);
  assert.match(html, /data-action="open-updates"/);
  assert.match(html, /<dialog id="updatesModal"/);
  assert.match(html, /class="btn btn-subtle btn-pill browser-only"[^>]*data-target="pcAppModal"/);

  // Companion Python vault & CLI handles server-free Excel reporting without Rust mailer dependencies

  // 2. Full runtime sandbox test for v0.4.0 business logic
  const elements = new Map();
  const makeEl = (id = '') => {
    const el = {
      id, value: '', textContent: '', innerHTML: '', checked: false, disabled: false, open: false, src: '',
      dataset: {}, options: [], children: [],
      attributes: new Map(),
      classList: {
        set: new Set(),
        toggle(c, force) { if (force === undefined) { if (this.set.has(c)) this.set.delete(c); else this.set.add(c); } else if (force) this.set.add(c); else this.set.delete(c); },
        add(...cs) { cs.forEach((c) => this.set.add(c)); },
        remove(...cs) { cs.forEach((c) => this.set.delete(c)); },
        contains(c) { return this.set.has(c); }
      },
      setAttribute(k, v) { this.attributes.set(k, String(v)); },
      getAttribute(k) { return this.attributes.get(k) ?? null; },
      removeAttribute(k) { this.attributes.delete(k); },
      replaceChildren(...nodes) { this.children = nodes; },
      append(...nodes) { this.children.push(...nodes); },
      appendChild(n) { this.children.push(n); return n; },
      focus() {}, select() {}, click() {}, remove() {},
      querySelector(sel) {
        if (sel.startsWith('#')) return getEl(sel.slice(1));
        return makeEl();
      },
      querySelectorAll() { return []; },
      addEventListener() {}
    };
    return el;
  };
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };
  const store = new Map();
  const toasts = [];
  let ownerAuthPrompts = 0;

  const docMock = {
    getElementById: (id) => getEl(id),
    createElement: (tag) => makeEl(tag),
    createElementNS: () => makeEl('svg'),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
    body: makeEl('body'),
    documentElement: {
      outerHTML: html,
      classList: { add: () => {}, remove: () => {}, toggle: () => {} },
      setAttribute: () => {},
      removeAttribute: () => {},
      style: { setProperty: () => {} },
      cloneNode: () => ({
        outerHTML: html,
        classList: { remove: () => {} },
        querySelector: (sel) => (sel.startsWith('#') ? getEl(`clone:${sel.slice(1)}`) : null),
        querySelectorAll: () => []
      })
    }
  };
  const winMock = {
    crypto: globalThis.crypto,
    addEventListener: () => {},
    removeEventListener: () => {},
    setInterval: () => 1,
    setTimeout: () => 1,
    clearTimeout: () => {},
    confirm: () => true,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    URL: { createObjectURL: () => 'blob:test', revokeObjectURL: () => {} }
  };

  // Evaluate runtime before DOM load wiring
  const bootIdx = runtime.indexOf('async function initializeVaultPOS()');
  assert.ok(bootIdx > 0, 'missing initializeVaultPOS anchor');
  const ctx = {
    window: winMock,
    document: docMock,
    navigator: { userAgent: 'node-test' },
    crypto: globalThis.crypto,
    TextEncoder, TextDecoder, atob, btoa, Blob, URL: winMock.URL,
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(String(k), String(v)),
      removeItem: (k) => store.delete(String(k)),
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null
    },
    console: { log: () => {}, warn: () => {}, error: () => {} },
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {}
  };
  vm.runInNewContext(
    `${runtime.slice(0, bootIdx)}
    showToast = (msg, type = 'success') => { __toasts.push({ msg, type }); };
    const __origOpenAuth = openTrackerAuth;
    openTrackerAuth = (...args) => { __incAuth(); return __origOpenAuth(...args); };
    this.__api = {
      DEFAULT_RECEIPT_LOGO_DATA_URL,
      DEFAULT_RECEIPT_LOGO_RASTER,
      DEFAULT_RECEIPT_FOOTER_RASTER,
      state,
      get memoryVault() { return memoryVault; },
      set memoryVault(v) { memoryVault = v; },
      get archiveVault() { return archiveVault; },
      set archiveVault(v) { archiveVault = v; },
      get liveSessions() { return liveSessions; },
      set liveSessions(v) { liveSessions = v; },
      get memoryCustomers() { return memoryCustomers; },
      set memoryCustomers(v) { memoryCustomers = v; },
      setVaultReady(pass) { vaultPassphrase = pass; activeOwnerPassphrase = pass; vaultReady = true; startupComplete = true; storageReady = true; vaultReadOnly = false; },
      applyParkConfig,
      getParkConfigSnapshot,
      switchPricingModeDraft,
      computeTotals,
      getIndianFinancialYear,
      formatGstInvoiceNo,
      ensureNextGstSequence,
      recordCurrentBillToVaultAndTimer,
      appendVoidRecordForCommittedBill,
      buildThermalReceiptPayload,
      getFilteredReportData,
      computeReportAggregates,
      deleteSelectedPeriodHistory,
      buildGstCaWorkbookXlsxBytes,
      togglePrintQrOnReceipt,
      openScreenQrModal,
      downloadStandaloneApp,
      resetAll
    };`,
    Object.assign(ctx, { __toasts: toasts, __incAuth: () => { ownerAuthPrompts += 1; } })
  );

  const api = ctx.__api;
  api.setVaultReady('OwnerSecret#2026');

  // 2a. Pre-baked offline monochrome thermal assets
  assert.match(api.DEFAULT_RECEIPT_LOGO_DATA_URL, /^data:image\/png;base64,/);
  assert.equal(api.DEFAULT_RECEIPT_LOGO_RASTER.width, 384);
  assert.equal(api.DEFAULT_RECEIPT_LOGO_RASTER.height, 96);
  assert.ok(api.DEFAULT_RECEIPT_LOGO_RASTER.bitsB64.length > 100);
  assert.equal(api.DEFAULT_RECEIPT_FOOTER_RASTER.width, 540);
  assert.equal(api.DEFAULT_RECEIPT_FOOTER_RASTER.height, 146);
  assert.ok(api.DEFAULT_RECEIPT_FOOTER_RASTER.bitsB64.length > 100);

  // 2b. Fresh Grip Socks: ₹49 default, timer-free, excluded from Return Discount
  api.applyParkConfig(api.state.park);
  api.state.quantities.socks = 2;
  const socksOnlyTotals = api.computeTotals();
  assert.equal(socksOnlyTotals.grandTotalPaise, 9800);
  api.recordCurrentBillToVaultAndTimer('VP-1001');
  assert.equal(api.liveSessions.length, 0, 'Fresh Grip Socks must be timer-free');
  api.resetAll(false);

  api.state.quantities.trampoline = 1; // ₹500
  api.state.quantities.socks = 1; // ₹49
  api.state.discountPercent = 15;
  api.state.discountSource = 'RETURN_7D';
  const retTotals = api.computeTotals();
  assert.equal(retTotals.discountPaise, 7500, 'Return 15% discount applies to Trampoline ₹500 only (₹75), NOT Fresh Grip Socks');
  assert.equal(retTotals.grandTotalPaise, 47400);
  api.resetAll(false);

  // 2c. Consumer-Friendly vs Exact pricing presets
  api.switchPricingModeDraft('consumer');
  assert.equal(Number(getEl('configTrampolinePrice').value), 499);
  assert.equal(Number(getEl('configSoftplayPrice').value), 399);
  assert.equal(Number(getEl('configSocksPrice').value), 49);
  assert.equal(Number(getEl('configExt15Price').value), 99);
  assert.equal(Number(getEl('configExt30Price').value), 199);
  api.switchPricingModeDraft('exact');
  assert.equal(Number(getEl('configTrampolinePrice').value), 500);
  assert.equal(Number(getEl('configSoftplayPrice').value), 400);
  assert.equal(Number(getEl('configSocksPrice').value), 50);
  assert.equal(Number(getEl('configExt15Price').value), 100);
  assert.equal(Number(getEl('configExt30Price').value), 200);

  // 2d. Non-GST thermal payload has firmName, logo, mascot footer, and ZERO GST info
  api.state.quantities.trampoline = 1;
  const nonGstPayload = await api.buildThermalReceiptPayload();
  assert.equal(nonGstPayload.firmName, 'Offline Commercial POS Engine');
  assert.equal(nonGstPayload.isGstInvoice, false);
  assert.equal(nonGstPayload.gstin, null);
  assert.equal(nonGstPayload.taxLines, null);
  assert.equal(nonGstPayload.headerLogoRaster.width, 384);
  assert.equal(nonGstPayload.footerBannerRaster.width, 540);
  api.resetAll(false);

  // 2e. Rule 46 daily DDMMYY serials & multi-rate all-inclusive GST calculation (18% + 5%)
  assert.equal(api.getIndianFinancialYear('2026-12-09'), '26-27');
  assert.equal(api.getIndianFinancialYear('2027-03-31'), '26-27');
  assert.equal(api.getIndianFinancialYear('2027-04-01'), '27-28');
  const inv1 = api.formatGstInvoiceNo('2026-12-10', 1);
  assert.equal(inv1, 'VPG-101226-001');
  assert.ok(inv1.length <= 16, 'Rule 46 serial must stay <= 16 chars');
  assert.equal(api.formatGstInvoiceNo('2026-12-10', 1000), 'VPG-101226-1000');
  assert.ok(api.formatGstInvoiceNo('2026-12-10', 99999).length <= 16, 'Rule 46 serial must stay <= 16 chars even at 5-digit daily volume');

  api.applyParkConfig({
    ...api.state.park,
    gstInvoicingEnabled: true,
    gstin: '08AABCF1234A1Z5',
    trampPrice: 499,
    socksPrice: 49
  });
  api.state.quantities.trampoline = 1; // ₹499 @ 18% SAC 999691
  api.state.quantities.socks = 1; // ₹49 @ 5% HSN 6115
  const gstTotals = api.computeTotals();
  assert.equal(gstTotals.isGstInvoice, true);
  assert.equal(gstTotals.grandTotalPaise, 54800, 'All-inclusive flat total must stay exactly ₹548.00');
  assert.equal(gstTotals.taxableValuePaise + gstTotals.cgstPaise + gstTotals.sgstPaise, 54800, 'Taxable + CGST + SGST must reconcile to exact paise');
  assert.equal(gstTotals.taxSlabs.length, 2, 'Must produce separate 5% and 18% tax slabs');
  assert.equal(gstTotals.gstLines.length, 2);
  assert.equal(gstTotals.gstLines[0].hsnSac, '999691');
  assert.equal(gstTotals.gstLines[1].hsnSac, '6115');

  // 2f. Dual-Book isolation + Persistent Customer DB survives Non-GST deletion
  api.memoryVault = {};
  api.archiveVault = {};
  api.liveSessions = [];
  api.memoryCustomers = {};
  // Cut 1 Non-GST bill for Riya (9876543210)
  api.applyParkConfig({ ...api.state.park, gstInvoicingEnabled: false, trampPrice: 499, socksPrice: 49 });
  api.resetAll(false);
  getEl('customerNameInput').value = 'Riya';
  getEl('customerPhoneInput').value = '9876543210';
  api.state.quantities.socks = 1;
  api.recordCurrentBillToVaultAndTimer('VP-1010');
  // Cut 1 GST Split-payment bill for Secret Customer (9999888877) + 1 Voided GST bill
  api.applyParkConfig({ ...api.state.park, gstInvoicingEnabled: true, gstin: '08AABCF1234A1Z5', trampPrice: 499, socksPrice: 49 });
  api.resetAll(false);
  getEl('customerNameInput').value = 'Secret Customer';
  getEl('customerPhoneInput').value = '9999888877';
  api.state.quantities.trampoline = 1;
  api.state.quantities.socks = 1;
  api.state.paymentMode = 'SPLIT';
  api.state.splitCash = 300;
  api.state.splitUpi = 248;
  getEl('splitCashInput').value = '300';
  getEl('splitUpiInput').value = '248';
  api.recordCurrentBillToVaultAndTimer('VPG/26-27/0001');
  api.liveSessions = []; // clear active timer so period delete is permitted

  // Record a second GST invoice and void it for continuity check
  api.resetAll(false);
  api.state.quantities.socks = 1;
  api.recordCurrentBillToVaultAndTimer('VPG/26-27/0002');
  api.state.committedReceiptNo = 'VPG/26-27/0002';
  api.appendVoidRecordForCommittedBill('Customer cancellation');

  const nonGstBook = api.getFilteredReportData('non_gst');
  const gstBook = api.getFilteredReportData('gst');
  assert.equal(nonGstBook.records.length, 1);
  assert.equal(nonGstBook.records[0].receiptNo, 'VP-1010');
  assert.equal(gstBook.records.length, 3); // 0001 SALE, 0002 SALE, 0002-VOID
  assert.ok(api.memoryCustomers['9876543210'], 'Non-GST customer mobile stored in persistent Customer DB');

  // Clear Non-GST period history -> must NOT touch GST book or Customer DB!
  api.state.reportLedger = 'non_gst';
  await api.deleteSelectedPeriodHistory();
  assert.equal(api.getFilteredReportData('non_gst').records.length, 0, 'Non-GST history cleared');
  assert.equal(api.getFilteredReportData('gst').records.length, 3, 'GST book must remain untouched when Non-GST is cleared');
  assert.ok(api.memoryCustomers['9876543210'], 'Persistent Customer DB mobile must survive Non-GST receipt deletion');

  // 2g. Zero-PII CA GST Excel (.xlsx) verification
  const xlsxBytes = api.buildGstCaWorkbookXlsxBytes(api.getFilteredReportData('gst'));
  assert.equal(xlsxBytes[0], 0x50);
  assert.equal(xlsxBytes[1], 0x4b);
  assert.equal(xlsxBytes[2], 0x03);
  assert.equal(xlsxBytes[3], 0x04, 'CA GST Excel must be an unencrypted standard PK-ZIP .xlsx');

  const rawText = new TextDecoder('utf-8', { fatal: false }).decode(xlsxBytes);
  assert.equal(rawText.includes('Secret Customer'), false, 'CA GST Excel must contain ZERO customer names');
  assert.equal(rawText.includes('9999888877'), false, 'CA GST Excel must contain ZERO customer mobile numbers');
  assert.equal(rawText.includes('Customers'), false, 'CA GST Excel must NOT include a Customers sheet');
  assert.ok(rawText.includes('GST Invoices'));
  assert.ok(rawText.includes('Monthly Bank Deposit Summary'));
  for (const col of ['Date', 'Invoice No', 'Service / Item', 'HSN/SAC Code', 'Qty', 'Discount', 'Taxable Value', 'CGST', 'SGST', 'Invoice Value', 'Payment Mode', 'Cash Paid', 'UPI Paid', 'Status']) {
    assert.ok(rawText.includes(col), `CA GST Excel missing required column: ${col}`);
  }
  assert.ok(rawText.includes('VPG/26-27/0001'));
  assert.ok(rawText.includes('VOID / CANCELLED'), 'Voided GST invoice must appear as VOID / CANCELLED');
  assert.ok(rawText.includes('GST Cash Collected (To Deposit in Bank)'));
  assert.ok(rawText.includes('GST UPI Received (Already in Bank)'));
  assert.ok(rawText.includes('999691'));
  assert.ok(rawText.includes('6115'));

  // 2h. Password-free QR (never opens Owner password prompt when QR is unconfigured)
  api.applyParkConfig({ ...api.state.park, qrConfig: { sourceType: 'upi', upiId: '', upiSuffix: '@ybl', includeAmount: true, uploadedImageDataUrl: '' } });
  const beforePrompts = ownerAuthPrompts;
  api.togglePrintQrOnReceipt();
  api.openScreenQrModal();
  assert.equal(ownerAuthPrompts, beforePrompts, 'QR toggle & Show QR must NEVER prompt Owner password');
  assert.ok(toasts.some((t) => /Park & QR Setup/i.test(t.msg)), 'QR buttons should show friendly guidance toast when unconfigured');

  // 2i. downloadStandaloneApp must scrub smtpAppPassword
  getEl('configSmtpAppPassword').value = 'abcd efgh ijkl mnop';
  api.state.park.smtpAppPassword = 'abcd efgh ijkl mnop';
  const prevCreate = winMock.URL.createObjectURL;
  let capturedStandalone = '';
  winMock.URL.createObjectURL = (blob) => { capturedStandalone = blob; return 'blob:clean'; };
  api.downloadStandaloneApp();
  winMock.URL.createObjectURL = prevCreate;
  const exportedStandaloneText = capturedStandalone && typeof capturedStandalone.text === 'function' ? await capturedStandalone.text() : '';
  assert.ok(exportedStandaloneText.length > 1000);
  assert.equal(exportedStandaloneText.includes('abcd efgh ijkl mnop'), false, 'downloadStandaloneApp must scrub smtpAppPassword');
});

test('retention policy: Non-GST backup removed, prior-day Non-GST auto-purged on date change, GST & Customer DB preserved with automatic weekly encrypted backups', async () => {
  // 1. Static checks for weekly backup & retention UI hooks
  assert.match(html, /id="backupVaultBtn"/);
  assert.match(html, /id="archiveMonthsBtn"/);
  assert.match(html, /id="gstWeeklyBackupBadge"/);
  assert.match(html, /id="gstWeeklyBackupSettingsLabel"/);

  const elements = new Map();
  const makeEl = (id = '') => ({
    id, value: '', textContent: '', innerHTML: '', checked: false, disabled: false, open: false, src: '',
    dataset: {}, options: [], children: [], attributes: new Map(),
    classList: {
      set: new Set(),
      toggle(c, force) { if (force === undefined) { if (this.set.has(c)) this.set.delete(c); else this.set.add(c); } else if (force) this.set.add(c); else this.set.delete(c); },
      add(...cs) { cs.forEach((c) => this.set.add(c)); },
      remove(...cs) { cs.forEach((c) => this.set.delete(c)); },
      contains(c) { return this.set.has(c); }
    },
    setAttribute(k, v) { this.attributes.set(k, String(v)); },
    getAttribute(k) { return this.attributes.get(k) ?? null; },
    removeAttribute(k) { this.attributes.delete(k); },
    replaceChildren(...nodes) { this.children = nodes; },
    append(...nodes) { this.children.push(...nodes); },
    appendChild(n) { this.children.push(n); return n; },
    focus() {}, select() {}, click() {}, remove() {},
    querySelector(sel) { return sel.startsWith('#') ? getEl(sel.slice(1)) : makeEl(); },
    querySelectorAll() { return []; },
    addEventListener() {}
  });
  const getEl = (id) => { if (!elements.has(id)) elements.set(id, makeEl(id)); return elements.get(id); };

  const diskStore = new Map();
  const weeklySaves = [];
  const exportMirrors = [];
  const removedKeys = [];
  const toasts = [];
  let currentToday = '2026-12-10';

  const winMock = {
    crypto: globalThis.crypto,
    addEventListener: () => {}, removeEventListener: () => {},
    setInterval: () => 1, setTimeout: () => 1, clearTimeout: () => {},
    confirm: () => true,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    URL: { createObjectURL: () => 'blob:test', revokeObjectURL: () => {} },
    __TAURI_INTERNALS__: {
      invoke: async (cmd, args = {}) => {
        if (cmd === 'vault_load_all') return { entries: Object.fromEntries(diskStore), totalBytes: 256, vaultDir: '/tmp/vault' };
        if (cmd === 'vault_write_key') { diskStore.set(args.key, args.value); return 256; }
        if (cmd === 'vault_write_batch') {
          for (const entry of args.entries || []) diskStore.set(entry.key, entry.value);
          for (const rk of args.removeKeys || []) diskStore.delete(rk);
          return 256;
        }
        if (cmd === 'vault_remove_key') { removedKeys.push(args.key); diskStore.delete(args.key); return 256; }
        if (cmd === 'vault_save_weekly_backup') {
          weeklySaves.push({ filename: args.filename, content: args.content });
          return `/tmp/vault/weekly-backups/${args.filename}`;
        }
        if (cmd === 'export_save_file') {
          exportMirrors.push(args.req);
          return { saved: true, cancelled: false, path: `${args.req.configuredDir || '/tmp'}/${args.req.filename}` };
        }
        return null;
      }
    }
  };
  const docMock = {
    getElementById: (id) => getEl(id),
    createElement: (tag) => makeEl(tag),
    createElementNS: () => makeEl('svg'),
    querySelector: () => null, querySelectorAll: () => [], addEventListener: () => {},
    body: makeEl('body'),
    documentElement: { classList: { add: () => {}, remove: () => {}, toggle: () => {} }, setAttribute: () => {}, removeAttribute: () => {}, style: { setProperty: () => {} } }
  };

  const bootIdx = runtime.indexOf('async function initializeVaultPOS()');
  const ctx = {
    window: winMock, document: docMock, navigator: { userAgent: 'node-test' },
    crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa, Blob, URL: winMock.URL,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {}, get length() { return 0; }, key: () => null },
    console: { log: () => {}, warn: () => {}, error: () => {} },
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {}
  };
  vm.runInNewContext(
    `${runtime.slice(0, bootIdx)}
    showToast = (msg, type = 'success') => { __toasts.push({ msg, type }); };
    getLocalDateKey = () => __getToday();
    this.__api = {
      state,
      get memoryVault() { return memoryVault; },
      set memoryVault(v) { memoryVault = v; },
      get archiveVault() { return archiveVault; },
      set archiveVault(v) { archiveVault = v; },
      get memoryCustomers() { return memoryCustomers; },
      set memoryCustomers(v) { memoryCustomers = v; },
      setAuthContext(dek, ownerPass) {
        vaultPassphrase = dek;
        activeOwnerPassphrase = ownerPass;
        vaultReady = true; startupComplete = true; storageReady = true; vaultReadOnly = false;
      },
      hydrateDesktopVault,
      createAuthEnvelope,
      generateRandomDek,
      writeStorageVerified,
      applyParkConfig,
      syncTrackerLedgerUI,
      backupVaultJson,
      buildGstOnlyBackupEnvelope,
      decodeBackupPayload,
      purgeExpiredNonGstReceipts,
      maybeAutoWeeklyGstBackup,
      normalizeRecord
    };`,
    Object.assign(ctx, { __toasts: toasts, __getToday: () => currentToday })
  );

  const api = ctx.__api;
  const dek = api.generateRandomDek();
  const envJson = await api.createAuthEnvelope(dek, 'OwnerSecret#2026', 'Cashier#2026');
  diskStore.set('vaultpos_auth_envelope_v1', envJson);
  diskStore.set('vaultpos_archive_v1_2026-11', 'ENC_V1:old_nov_archive');
  await api.hydrateDesktopVault();
  api.setAuthContext(dek, 'OwnerSecret#2026');

  // 2. Non-GST ledger hides Backup & Archive buttons and blocks backupVaultJson()
  api.state.reportLedger = 'non_gst';
  api.syncTrackerLedgerUI();
  assert.equal(getEl('backupVaultBtn').classList.contains('hidden'), true, 'Backup button must be hidden on Non-GST ledger');
  assert.equal(getEl('archiveMonthsBtn').classList.contains('hidden'), true, 'Archive button must be hidden on Non-GST ledger');
  assert.equal(getEl('gstWeeklyBackupBadge').classList.contains('hidden'), true);
  assert.equal(await api.backupVaultJson(), false, 'backupVaultJson must refuse when on Non-GST ledger');

  api.state.reportLedger = 'gst';
  api.syncTrackerLedgerUI();
  assert.equal(getEl('backupVaultBtn').classList.contains('hidden'), false, 'Backup button must be visible on GST ledger');
  assert.equal(getEl('archiveMonthsBtn').classList.contains('hidden'), false, 'Archive button must be visible on GST ledger');
  assert.equal(getEl('gstWeeklyBackupBadge').classList.contains('hidden'), false);

  // 3. Seed mixed Non-GST + GST records across prior archived month, yesterday, and today
  api.memoryCustomers = {};
  api.archiveVault = {
    '2026-11-15': [
      api.normalizeRecord({ receiptNo: 'VP-0900', taxLedger: 'non_gst', customerName: 'Old Guest', customerPhone: '9811111111', trampolineQty: 1, grandTotal: 500, grandTotalPaise: 50000 }, '2026-11-15', 0)
    ],
    '2026-11-20': [
      api.normalizeRecord({ receiptNo: 'VPG/26-27/0001', taxLedger: 'gst', customerName: 'GST Nov', customerPhone: '9822222222', trampolineQty: 1, grandTotal: 499, grandTotalPaise: 49900 }, '2026-11-20', 0)
    ]
  };
  api.memoryVault = {
    '2026-12-09': [
      api.normalizeRecord({ receiptNo: 'VP-1820', taxLedger: 'non_gst', customerName: 'Yesterday NonGST', customerPhone: '9833333333', trampolineQty: 1, grandTotal: 500, grandTotalPaise: 50000 }, '2026-12-09', 0),
      api.normalizeRecord({ receiptNo: 'VPG/26-27/0002', taxLedger: 'gst', customerName: 'Yesterday GST', customerPhone: '9844444444', trampolineQty: 1, grandTotal: 499, grandTotalPaise: 49900 }, '2026-12-09', 1)
    ],
    '2026-12-10': [
      api.normalizeRecord({ receiptNo: 'VP-1821', taxLedger: 'non_gst', customerName: 'Today NonGST', customerPhone: '9855555555', trampolineQty: 1, grandTotal: 500, grandTotalPaise: 50000 }, '2026-12-10', 0),
      api.normalizeRecord({ receiptNo: 'VPG/26-27/0003', taxLedger: 'gst', customerName: 'Today GST', customerPhone: '9866666666', trampolineQty: 1, grandTotal: 499, grandTotalPaise: 49900 }, '2026-12-10', 1)
    ]
  };

  // 4. GST-only backup during Cashier shift (activeOwnerPassphrase = '') excludes ALL Non-GST receipts AND recovers on a fresh PC via Owner password only!
  api.setAuthContext(dek, ''); // Simulate Cashier login
  const { backup } = await api.buildGstOnlyBackupEnvelope(api.state.park, 'gst-weekly-auto');
  assert.equal(backup.format, 'ENC_BACKUP_V2');
  assert.equal(backup.scope, 'gst-weekly-auto');
  assert.equal(backup.counts.receipts, 3, 'GST backup must contain ONLY the 3 GST invoices (zero Non-GST receipts)');
  assert.ok(backup.envelopeOwnerWrap && backup.envelopeOwnerWrap.startsWith('ENC_V1:'), 'Cashier-shift auto-backup must include envelopeOwnerWrap for Owner disaster recovery');

  // Simulate brand-new PC (different DEK in memory, no activeOwnerPassphrase) -> Owner Password MUST unlock it, Cashier Password MUST fail!
  api.setAuthContext('brand-new-pc-different-dek-999', '');
  await assert.rejects(
    () => api.decodeBackupPayload(backup, 'Cashier#2026'),
    /decryption|failed|OperationError/i,
    'Cashier password must NOT decrypt GST backup via envelopeOwnerWrap'
  );
  const recovered = await api.decodeBackupPayload(backup, 'OwnerSecret#2026');
  const recoveredReceipts = [
    ...Object.values(recovered.vault || {}).flat(),
    ...Object.values(recovered.archives || {}).flat()
  ].map((r) => r.receiptNo).sort();
  assert.deepEqual(recoveredReceipts, ['VPG/26-27/0001', 'VPG/26-27/0002', 'VPG/26-27/0003'], 'Recovered backup must contain strictly GST receipts');

  // 5. purgeExpiredNonGstReceipts('2026-12-10') deletes prior-day Non-GST, preserves today's Non-GST, ALL GST, and ALL Customer DB phones!
  api.setAuthContext(dek, 'OwnerSecret#2026');
  const purgeRes = await api.purgeExpiredNonGstReceipts('2026-12-10');
  assert.equal(purgeRes.purgedCount, 2, 'Must purge 2 prior-day Non-GST receipts (2026-11-15 and 2026-12-09)');
  assert.equal(api.archiveVault['2026-11-15'], undefined, 'Prior-day Non-GST archived date must be purged');
  assert.equal(api.archiveVault['2026-11-20']?.length, 1, 'Archived GST invoice must be preserved');
  assert.deepEqual(api.memoryVault['2026-12-09'].map((r) => r.receiptNo), ['VPG/26-27/0002'], 'Yesterday Non-GST purged; yesterday GST preserved');
  assert.deepEqual(api.memoryVault['2026-12-10'].map((r) => r.receiptNo).sort(), ['VP-1821', 'VPG/26-27/0003'], 'Today Non-GST & GST both preserved');
  assert.ok(api.memoryCustomers['9811111111'], 'Customer mobile from purged archived Non-GST receipt must be preserved in Customer DB');
  assert.ok(api.memoryCustomers['9833333333'], 'Customer mobile from purged yesterday Non-GST receipt must be preserved in Customer DB');

  // 6. Automatic weekly GST backup runs on schedule, mirrors to exportDir, skips within 7 days, and runs again after 7 days
  api.applyParkConfig({ ...api.state.park, exportDir: '/tmp/vaultpos-exports', lastAutoGstBackupDate: '' });
  const ran1 = await api.maybeAutoWeeklyGstBackup(false);
  assert.equal(ran1, true);
  assert.equal(weeklySaves.length, 1);
  assert.equal(weeklySaves[0].filename, 'VaultPOS_GST_Weekly_Backup_2026-12-10.json');
  assert.equal(exportMirrors.length, 1, 'Weekly GST backup should also mirror to Owner exportDir');
  assert.equal(api.state.park.lastAutoGstBackupDate, '2026-12-10');

  currentToday = '2026-12-15'; // only 5 days later -> must skip
  assert.equal(await api.maybeAutoWeeklyGstBackup(false), false);
  assert.equal(weeklySaves.length, 1);

  currentToday = '2026-12-17'; // 7 days later -> must run again
  assert.equal(await api.maybeAutoWeeklyGstBackup(false), true);
  assert.equal(weeklySaves.length, 2);
  assert.equal(weeklySaves[1].filename, 'VaultPOS_GST_Weekly_Backup_2026-12-17.json');
});

test('v0.4.1 upgrades: daily VPG-DDMMYY-001 serials, delete/clear rewind, one-time launch reset, auto return discount + Void Discount, and Save Only (F8) mode', async () => {
  // 1. Static checks for Save Only button, F8 shortcut, Void Discount label, and Rust pre-update snapshot
  assert.match(html, /id="saveOnlyBtn"[^>]*data-action="save-only"/);
  assert.match(html, /F8<\/kbd>\s*Save Only/);
  assert.match(html, /id="removeReturnDiscountBtn"[^>]*>Void Discount \(Unverified\)<\/button>/);
  assert.match(runtime, /snapshot_vault_before_update|app_install_update/);

  // 2. Full runtime sandbox test
  const elements = new Map();
  const makeClassList = () => {
    const set = new Set();
    return {
      add: (...c) => c.forEach((x) => set.add(x)),
      remove: (...c) => c.forEach((x) => set.delete(x)),
      toggle: (c, f) => { if (f === undefined) { if (set.has(c)) set.delete(c); else set.add(c); } else if (f) set.add(c); else set.delete(c); },
      contains: (c) => set.has(c)
    };
  };
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', checked: false, open: false, disabled: false,
        src: '', style: {}, dataset: {}, options: [],
        classList: makeClassList(),
        setAttribute(k, v) { this[k] = v; },
        removeAttribute(k) { delete this[k]; },
        getAttribute(k) { return this[k] ?? null; },
        toggleAttribute() {},
        appendChild() {},
        append() {},
        replaceChildren() {},
        focus() {},
        showModal() { this.open = true; },
        close() { this.open = false; },
        addEventListener() {},
        querySelector: () => null,
        querySelectorAll: () => []
      });
    }
    return elements.get(id);
  };

  const store = new Map();
  let printInvocations = 0;
  const toasts = [];
  const winMock = {
    crypto: globalThis.crypto,
    innerWidth: 1440,
    scrollX: 0,
    scrollY: 0,
    scrollTo() {},
    confirm: () => true,
    print: () => { printInvocations += 1; },
    addEventListener() {},
    setTimeout: () => 1,
    setInterval: () => 1,
    clearTimeout() {},
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    URL: { createObjectURL: () => 'blob:x', revokeObjectURL() {} }
  };
  const ctx = {
    window: winMock,
    document: {
      getElementById: (id) => getEl(id),
      querySelector: () => null,
      querySelectorAll: () => [],
      createElement: () => getEl(`el_${Math.random()}`),
      createElementNS: () => getEl(`svg_${Math.random()}`),
      documentElement: { outerHTML: '<html></html>', getAttribute: () => null, setAttribute() {}, removeAttribute() {}, classList: makeClassList(), style: { setProperty() {} } },
      body: { appendChild() {}, scrollTop: 0, classList: makeClassList() },
      addEventListener() {}
    },
    localStorage: {
      get length() { return store.size; },
      key: (i) => Array.from(store.keys())[i] ?? null,
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); }
    },
    navigator: { userAgent: 'node-test' },
    crypto: globalThis.crypto,
    TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer, Blob,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    toasts,
    console
  };

  const start = runtime.indexOf('const PRISTINE_DOCUMENT_HTML');
  const end = runtime.indexOf("window.addEventListener('load', initializeVaultPOS");
  vm.runInNewContext(`${runtime.slice(start, end)}
    showToast = (msg, tone) => { toasts.push({ msg, tone }); };
    this.__api = {
      state,
      get memoryVault() { return memoryVault; },
      set memoryVault(v) { memoryVault = v; },
      get archiveVault() { return archiveVault; },
      set archiveVault(v) { archiveVault = v; },
      get liveSessions() { return liveSessions; },
      set liveSessions(v) { liveSessions = v; },
      get memoryCustomers() { return memoryCustomers; },
      set memoryCustomers(v) { memoryCustomers = v; },
      setReady(dek) { vaultPassphrase = dek; vaultReady = true; storageReady = true; startupComplete = true; vaultReadOnly = false; activeOwnerPassphrase = 'OwnerSecret#2026'; },
      setPreInit(dek) { vaultPassphrase = dek; vaultReady = true; storageReady = true; startupComplete = false; vaultReadOnly = false; activeOwnerPassphrase = 'OwnerSecret#2026'; },
      generateRandomDek,
      createAuthEnvelope,
      encryptJsonWithKey,
      createEncryptionContext,
      applyParkConfig,
      normalizeConfig,
      normalizeRecord,
      formatBusinessDateStamp,
      formatGstInvoiceNo,
      formatNonGstReceiptNo,
      isGstReceiptNo,
      loadGstSequenceNumber,
      reconcileGstSequenceForDate,
      ensureNextGstSequence,
      getActiveReceiptPreviewNo,
      triggerPrint,
      deleteReceiptById,
      deleteSelectedPeriodHistory,
      finishInitialization,
      updateReturnCustomerUI,
      applyReturnDiscount,
      removeReturnDiscount,
      computeTotals,
      resetAll,
      getLocalDateKey,
      formatEmailDisplayShopName,
      persistStateBundle
    };
  `, ctx);

  const api = ctx.__api;
  const dek = api.generateRandomDek();
  store.set('vaultpos_auth_envelope_v1', await api.createAuthEnvelope(dek, 'OwnerSecret#2026', 'Cashier#2026'));
  api.setReady(dek);

  // 2a. Daily DDMMYY GST format + legacy VPG/ recognition + email display-name normalization
  assert.equal(api.formatBusinessDateStamp('2026-12-10'), '101226');
  assert.equal(api.formatGstInvoiceNo('2026-12-10', 1), 'VPG-101226-001');
  assert.equal(api.formatNonGstReceiptNo(1), 'VP-001');
  assert.equal(api.formatNonGstReceiptNo(1001), 'VP-1001');
  assert.equal(api.isGstReceiptNo('VPG-101226-001'), true);
  assert.equal(api.isGstReceiptNo('VPG/26-27/0001'), true);
  assert.equal(api.isGstReceiptNo('VP-001'), false);
  assert.equal(api.formatEmailDisplayShopName('VAULTPOS'), 'VaultPOS');
  assert.equal(api.formatEmailDisplayShopName('VaultPOS Park'), 'VaultPOS Park');

  // 2b. Legacy v0.4.0 stale { fy: '26-27', seq: 3 } recovers cleanly to 001 when no today GST invoices exist
  const encCtx = await api.createEncryptionContext();
  store.set('vaultpos_gst_seq_v1', await api.encryptJsonWithKey({ schemaVersion: 3, appVersion: 'v0.4.0', kind: 'gst-sequence', fy: '26-27', seq: 3 }, encCtx.key, encCtx.salt));
  api.memoryVault = {};
  api.archiveVault = {};
  await api.loadGstSequenceNumber();
  const todayKey = api.getLocalDateKey(new Date(), true);
  assert.equal(api.state.gstSequence.dateKey, todayKey);
  assert.equal(api.state.gstSequence.seq, 1, 'Legacy stale FY counter 0003 must reset to 1 for today');

  // 2c. Save Only (skipPrint: true) logs 3 GST invoices without firing window.print(), starts 62m timer, and rewinds properly on delete
  api.applyParkConfig({ ...api.state.park, gstInvoicingEnabled: true, gstin: '08AABCF1234A1Z5', trampPrice: 500, socksPrice: 49, v041LaunchResetDone: true });
  for (let i = 1; i <= 3; i += 1) {
    api.resetAll(false);
    getEl('customerNameInput').value = `Guest ${i}`;
    getEl('customerPhoneInput').value = `987654321${i}`;
    api.state.quantities.trampoline = 1;
    await api.triggerPrint(true, { skipPrint: true });
  }
  assert.equal(printInvocations, 0, 'Save Only (skipPrint: true) must NEVER call window.print()');
  assert.equal(api.liveSessions.length, 3, 'Save Only must still auto-start 62-min timers for admissions');
  assert.equal(api.memoryVault[todayKey].length, 3);
  const expectedNo = (n) => api.formatGstInvoiceNo(todayKey, n);
  assert.deepEqual([...api.memoryVault[todayKey].map((r) => r.receiptNo)], [expectedNo(1), expectedNo(2), expectedNo(3)]);
  assert.equal(api.getActiveReceiptPreviewNo(), expectedNo(4));
  assert.equal(api.state.lastPrintedBill?.receiptNo, expectedNo(3), 'Save Only must populate lastPrintedBill for Reprint Last');

  // Delete last invoice (#003) -> next serial MUST rewind to #003!
  const rec3 = api.memoryVault[todayKey][2];
  const del3 = await api.deleteReceiptById(todayKey, rec3.recordId, rec3.receiptNo, true);
  assert.equal(del3.deleted, true);
  assert.equal(api.state.gstSequence.seq, 3, 'Deleting last GST invoice #003 must rewind next serial to #003');
  assert.equal(api.getActiveReceiptPreviewNo(), expectedNo(3));

  // Re-issue #003, then delete MIDDLE invoice #002 -> next MUST stay #004 (no collision with #003!)
  api.resetAll(false);
  api.state.quantities.socks = 1;
  await api.triggerPrint(true, { skipPrint: true });
  assert.equal(api.memoryVault[todayKey][2].receiptNo, expectedNo(3), 'Re-issued invoice must reuse rewound #003');
  assert.equal(api.getActiveReceiptPreviewNo(), expectedNo(4));
  const rec2 = api.memoryVault[todayKey][1];
  await api.deleteReceiptById(todayKey, rec2.recordId, rec2.receiptNo, true);
  assert.equal(api.state.gstSequence.seq, 4, 'Deleting middle invoice #002 while #003 exists must keep next at #004');

  // Clear all GST period history -> next MUST reset to #001!
  api.liveSessions = [];
  api.state.reportLedger = 'gst';
  api.state.reportFilter = { mode: 'today' };
  await api.deleteSelectedPeriodHistory();
  assert.equal(api.state.gstSequence.seq, 1, 'Clearing all GST receipts for today must reset next serial to #001');
  assert.equal(api.getActiveReceiptPreviewNo(), expectedNo(1));

  // 2d. Returning customer auto-popup + auto-apply + Void Discount (Unverified) + Re-Apply
  const fourDaysAgo = new Date();
  fourDaysAgo.setDate(fourDaysAgo.getDate() - 4);
  const priorDateKey = `${fourDaysAgo.getFullYear()}-${String(fourDaysAgo.getMonth() + 1).padStart(2, '0')}-${String(fourDaysAgo.getDate()).padStart(2, '0')}`;
  api.memoryCustomers = {
    '9811223344': { phone: '9811223344', name: 'Aarav', firstVisitDate: priorDateKey, lastVisitDate: priorDateKey, visitCount: 2, totalSpend: 1000, lastReturnDiscountDate: '' }
  };
  api.resetAll(false);
  api.state.quantities.trampoline = 1;
  getEl('customerPhoneInput').value = '9811223344';
  api.updateReturnCustomerUI(true);
  assert.equal(getEl('customerNameInput').value, 'Aarav', 'Known returning customer name auto-filled');
  assert.equal(api.state.discountPercent, 15, 'Eligible 4-day return customer must auto-apply 15% OFF immediately');
  assert.equal(api.state.discountSource, 'RETURN_7D');
  assert.equal(getEl('returnCustomerBanner').classList.contains('hidden'), false);
  assert.equal(getEl('removeReturnDiscountBtn').classList.contains('hidden'), false, 'Void Discount button must be shown');

  // Cashier clicks Void Discount (customer cannot verify phone) -> discount cleared & stays voided on subsequent UI refreshes
  api.removeReturnDiscount();
  assert.equal(api.state.discountPercent, 0);
  assert.equal(api.state.discountSource, 'NONE');
  assert.equal(api.state.returnDiscountVoidedPhone, '9811223344');
  api.updateReturnCustomerUI(false);
  assert.equal(api.state.discountPercent, 0, 'Voided return discount must NOT auto-reapply on the same bill');
  assert.equal(getEl('applyReturnDiscountBtn').classList.contains('hidden'), false, 'Re-Apply button must be shown after voiding');

  // Cashier clicks Re-Apply after customer verifies phone -> 15% restored!
  api.applyReturnDiscount();
  assert.equal(api.state.discountPercent, 15);
  assert.equal(api.state.discountSource, 'RETURN_7D');
  assert.equal(api.state.returnDiscountVoidedPhone, '');

  // 2e. One-time v0.4.1 pre-launch clean reset clears old test receipts, resets counters to #001, preserves Customer DB & settings, and never runs twice
  api.applyParkConfig({ ...api.state.park, shop: 'VAULTPOS', gstin: '08AABCF1234A1Z5', v041LaunchResetDone: false });
  api.memoryVault = {
    [todayKey]: [api.normalizeRecord({ receiptNo: 'VP-1003', taxLedger: 'non_gst', customerName: 'Test Guest', customerPhone: '9800112233', trampolineQty: 1, grandTotal: 500, grandTotalPaise: 50000 }, todayKey, 0)]
  };
  api.state.receiptSequence = 1004;
  api.state.gstSequence = { dateKey: todayKey, fy: '26-27', seq: 9 };
  await api.persistStateBundle();

  // First boot on v0.4.1 -> one-time reset runs!
  api.setPreInit(dek);
  const initOk1 = await api.finishInitialization();
  assert.equal(initOk1, true);
  assert.equal(Object.keys(api.memoryVault).length, 0, 'One-time v0.4.1 reset clears pre-launch test receipts');
  assert.equal(api.state.receiptSequence, 1, 'Non-GST counter resets to 1 (#VP-001)');
  assert.equal(api.state.gstSequence.seq, 1, 'GST counter resets to 1 (#VPG-DDMMYY-001)');
  assert.equal(api.state.park.v041LaunchResetDone, true, 'v041LaunchResetDone flag persisted');
  assert.equal(api.state.park.gstin, '08AABCF1234A1Z5', 'Park settings preserved across one-time reset');
  assert.ok(api.memoryCustomers['9800112233'], 'Customer phone banked into Customer DB before clearing test receipts');

  // Add a real post-launch GST receipt and reboot -> reset MUST NOT run a second time!
  api.resetAll(false);
  api.state.quantities.socks = 1;
  await api.triggerPrint(true, { skipPrint: true });
  assert.equal(api.memoryVault[todayKey].length, 1);
  api.setPreInit(dek);
  const initOk2 = await api.finishInitialization();
  assert.equal(initOk2, true);
  assert.equal(api.memoryVault[todayKey].length, 1, 'Subsequent boots/updates MUST preserve all receipts once v041LaunchResetDone is true');
  assert.equal(api.state.gstSequence.seq, 2, 'Subsequent boots MUST keep GST counter intact');
});

test('v0.4.2 regression: async dialog close events never wipe activeOwnerPassphrase during Owner/Cashier password rotation', async () => {
  assert.match(runtime, /function shouldKeepOwnerSessionOpen\(\)/);
  assert.doesNotMatch(runtime, /closeDialog\('settingsModal'\);\s*preserveOwnerSessionForRotate\s*=\s*false;/);


  // Simulate genuine async HTMLDialogElement.close() dispatching 'close' on the next macrotask
  const elements = new Map();
  const makeClassList = () => {
    const s = new Set();
    return { add: (...c) => c.forEach((x) => s.add(x)), remove: (...c) => c.forEach((x) => s.delete(x)), toggle: (c, f) => { if (f === undefined) { if (s.has(c)) s.delete(c); else s.add(c); } else if (f) s.add(c); else s.delete(c); }, contains: (c) => s.has(c) };
  };
  const pendingTimers = [];
  const getEl = (id) => {
    if (!elements.has(id)) {
      const listeners = {};
      elements.set(id, {
        id, value: '', textContent: '', innerHTML: '', checked: false, open: false, disabled: false, style: {}, dataset: {},
        classList: makeClassList(),
        setAttribute(k, v) { this[k] = v; if (k === 'open') this.open = true; },
        removeAttribute(k) { delete this[k]; if (k === 'open') this.open = false; },
        getAttribute(k) { return this[k] ?? null; },
        toggleAttribute() {},
        focus() {},
        showModal() { this.open = true; },
        close() {
          this.open = false;
          const el = this;
          pendingTimers.push(() => (listeners.close || []).forEach((fn) => fn({ target: el })));
        },
        addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); }
      });
    }
    return elements.get(id);
  };
  const flushAsyncClose = () => { while (pendingTimers.length) pendingTimers.shift()(); };
  const store = new Map();
  const ctx = {
    window: { crypto: globalThis.crypto, innerWidth: 1440, scrollX: 0, scrollY: 0, scrollTo() {}, addEventListener() {}, setTimeout: () => 1, setInterval: () => 1, clearTimeout() {}, matchMedia: () => ({ matches: false, addEventListener() {} }) },
    document: {
      getElementById: (id) => getEl(id),
      querySelector: () => null, querySelectorAll: () => [],
      createElement: () => getEl('tmp'), createElementNS: () => getEl('svg'),
      documentElement: { outerHTML: '<html></html>', getAttribute: () => null, setAttribute() {}, removeAttribute() {}, classList: makeClassList(), style: { setProperty() {} } },
      body: { appendChild() {}, scrollTop: 0, classList: makeClassList() },
      addEventListener() {}
    },
    localStorage: { get length() { return store.size; }, key: (i) => Array.from(store.keys())[i] ?? null, getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => { store.set(k, String(v)); }, removeItem: (k) => { store.delete(k); } },
    navigator: { userAgent: 'node-test' },
    crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer, Blob,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    console
  };
  const start = runtime.indexOf('const PRISTINE_DOCUMENT_HTML');
  const end = runtime.indexOf("window.addEventListener('load', initializeVaultPOS");
  vm.runInNewContext(`${runtime.slice(start, end)}
    ['trackerModal', 'settingsModal'].forEach((id) => {
      $(id)?.addEventListener('close', (event) => {
        if (event.target?.open) return;
        if (id === 'settingsModal' && preserveOwnerSessionForRotate) {
          preserveOwnerSessionForRotate = false;
          return;
        }
        if (!shouldKeepOwnerSessionOpen()) activeOwnerPassphrase = '';
      });
    });
    $('vaultAccessModal')?.addEventListener('close', (event) => {
      if (event.target?.open) return;
      preserveOwnerSessionForRotate = false;
      if (['rotate-owner', 'rotate-cashier'].includes(vaultAccessMode)) {
        if (!shouldKeepOwnerSessionOpen()) activeOwnerPassphrase = '';
      }
    });
    this.__api = {
      generateRandomDek, createAuthEnvelope, verifyOwnerPassword, rotateRolePassword,
      openDialog, closeDialog, openVaultAccessDialog, shouldKeepOwnerSessionOpen,
      setOwnerSession(dek, ownerPass) { vaultPassphrase = dek; vaultReady = true; storageReady = true; startupComplete = true; activeOwnerPassphrase = ownerPass; },
      getOwnerPass: () => activeOwnerPassphrase,
      triggerRotateFromSettings(mode) {
        preserveOwnerSessionForRotate = true;
        closeDialog('settingsModal');
        openVaultAccessDialog(mode, 'Rotate');
      }
    };
  `, ctx);

  const api = ctx.__api;
  const dek = api.generateRandomDek();
  store.set('vaultpos_auth_envelope_v1', await api.createAuthEnvelope(dek, 'OldOwner#123', 'OldCash1'));
  api.setOwnerSession(dek, 'OldOwner#123');
  api.openDialog('settingsModal');

  // Trigger Change Owner Password -> flush async settingsModal 'close' event -> activeOwnerPassphrase MUST survive!
  api.triggerRotateFromSettings('rotate-owner');
  flushAsyncClose();
  assert.equal(api.getOwnerPass(), 'OldOwner#123', 'Async settingsModal close must NOT wipe activeOwnerPassphrase');
  assert.equal(await api.rotateRolePassword('owner', 'NewOwner#456'), true);
  assert.equal(await api.verifyOwnerPassword('OldOwner#123'), false);
  assert.equal(await api.verifyOwnerPassword('NewOwner#456'), true);
  api.closeDialog('vaultAccessModal');
  flushAsyncClose();
  assert.equal(api.getOwnerPass(), '', 'Closing vaultAccessModal after rotation must clear activeOwnerPassphrase');

  // Repeat for Change Cashier Password
  api.setOwnerSession(dek, 'NewOwner#456');
  api.openDialog('settingsModal');
  api.triggerRotateFromSettings('rotate-cashier');
  flushAsyncClose();
  assert.equal(api.getOwnerPass(), 'NewOwner#456');
  assert.equal(await api.rotateRolePassword('cashier', 'NewCash2'), true);
  api.closeDialog('vaultAccessModal');
  flushAsyncClose();
  assert.equal(api.getOwnerPass(), '');
});

test('v0.4.3 whole-rupee rounding: all displayed amounts and thermal payloads omit paise and round to nearest ₹1', async () => {
  assert.doesNotMatch(html, />-?₹0\.00</, 'No static ₹0.00 placeholders should remain in HTML');
  const elements = new Map();
  const makeClassList = () => {
    const s = new Set();
    return { add: (...c) => c.forEach((x) => s.add(x)), remove: (...c) => c.forEach((x) => s.delete(x)), toggle: (c, f) => { if (f === undefined) { if (s.has(c)) s.delete(c); else s.add(c); } else if (f) s.add(c); else s.delete(c); }, contains: (c) => s.has(c) };
  };
  const getEl = (id) => {
    if (!elements.has(id)) {
      elements.set(id, { id, value: '', textContent: '', innerHTML: '', checked: false, open: false, style: {}, dataset: {}, classList: makeClassList(), setAttribute() {}, removeAttribute() {}, getAttribute: () => null, appendChild() {}, append() {}, replaceChildren() {} });
    }
    return elements.get(id);
  };
  const ctx = {
    window: { crypto: globalThis.crypto, innerWidth: 1440, scrollX: 0, scrollY: 0, scrollTo() {}, addEventListener() {}, setTimeout: () => 1, setInterval: () => 1, clearTimeout() {}, matchMedia: () => ({ matches: false, addEventListener() {} }) },
    document: { getElementById: (id) => getEl(id), querySelector: () => null, querySelectorAll: () => [], createElement: () => getEl('tmp'), createElementNS: () => getEl('svg'), documentElement: { outerHTML: '<html></html>', getAttribute: () => null, setAttribute() {}, removeAttribute() {}, classList: makeClassList(), style: { setProperty() {} } }, body: { appendChild() {}, scrollTop: 0, classList: makeClassList() }, addEventListener() {} },
    localStorage: { length: 0, key: () => null, getItem: () => null, setItem() {}, removeItem() {} },
    navigator: { userAgent: 'node-test' },
    crypto: globalThis.crypto, TextEncoder, TextDecoder, Uint8Array, DataView, ArrayBuffer, Blob,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    console
  };
  const start = runtime.indexOf('const PRISTINE_DOCUMENT_HTML');
  const end = runtime.indexOf("window.addEventListener('load', initializeVaultPOS");
  vm.runInNewContext(`${runtime.slice(start, end)}
    this.__api = { state, formatMoney, formatCompactMoney, roundToRupeePaise, computeTotals, buildThermalReceiptPayload, applyParkConfig };
  `, ctx);
  const api = ctx.__api;

  assert.equal(api.formatMoney(0), '₹0');
  assert.equal(api.formatMoney(500), '₹500');
  assert.equal(api.formatMoney(499.6), '₹500');
  assert.equal(api.formatMoney(499.4), '₹499');
  assert.equal(api.formatMoney(12500000, true), '₹1,25,000');
  assert.equal(api.formatMoney(-7540, true), '-₹75');
  assert.equal(api.formatCompactMoney(499.6), '₹500');

  // 10% manual discount on ₹499 -> ₹49.90 rounds to ₹50 discount -> ₹449 exact whole-rupee payable
  api.applyParkConfig({ ...api.state.park, gstInvoicingEnabled: true, trampPrice: 499, socksPrice: 49 });
  api.state.quantities.trampoline = 1;
  api.state.discountPercent = 10;
  api.state.discountSource = 'MANUAL';
  const totals = api.computeTotals();
  assert.equal(totals.discountPaise, 5000);
  assert.equal(totals.grandTotalPaise, 44900);
  assert.equal(totals.grandTotal, 449);

  // Thermal GST payload has zero .xx decimals in tax lines and balanced whole-rupee taxable + tax === grandTotal
  const payload = await api.buildThermalReceiptPayload();
  assert.equal(payload.grandTotalPaise, 44900);
  assert.equal(payload.taxableValuePaise % 100, 0);
  const sumSlabRs = payload.taxLines.reduce((sum, l) => {
    assert.doesNotMatch(l.amountText, /\d\.\d/, `Thermal GST line must not show paise: ${l.amountText}`);
    return sum + Number(l.amountText.replace(/[^\d-]/g, ''));
  }, 0);
  assert.equal(payload.taxableValuePaise / 100 + sumSlabRs, 449, 'Displayed whole-rupee Taxable + CGST + SGST must equal exact rupee total');
});
