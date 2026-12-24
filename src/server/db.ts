/**
 * SQLite storage layer via Node 22 built-in node:sqlite (DatabaseSync).
 * Enforces strict foreign keys, WAL mode, synchronous=FULL, append-only
 * triggers on AUDIT_EVENTS / AUDIT_CHECKPOINTS / SIGNATURES, WORM & legal-hold
 * deletion guards, and immutable cryptographic column protections.
 */
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createSecurityError } from './types.ts';

export type VaultDb = DatabaseSync;

const SCHEMA_SQL = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS TENANTS (
  tenant_id TEXT PRIMARY KEY,
  name_en TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS KEY_RING (
  kid TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('KEK', 'INGEST_SEAL', 'AUDIT_CHECKPOINT', 'MANIFEST_SIG')),
  algorithm TEXT NOT NULL CHECK (algorithm IN ('AES-256-GCM', 'Ed25519')),
  key_version INTEGER NOT NULL,
  hkdf_salt_hex TEXT NOT NULL,
  public_key_pem TEXT,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED', 'COMPROMISED')),
  created_at_utc TEXT NOT NULL,
  rotated_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS USERS (
  user_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  name_en TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('IO', 'PROSECUTOR', 'FORENSIC', 'SUPERVISOR', 'AUDITOR', 'ADMIN')),
  badge_number TEXT NOT NULL,
  department_en TEXT NOT NULL,
  department_hi TEXT NOT NULL,
  clearance_level INTEGER NOT NULL CHECK (clearance_level BETWEEN 1 AND 4),
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED')),
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS RETENTION_RULES (
  rule_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name_en TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  statute_ref TEXT NOT NULL,
  min_retention_days INTEGER NOT NULL CHECK (min_retention_days >= 1),
  worm_lock_required INTEGER NOT NULL CHECK (worm_lock_required IN (0, 1)),
  legal_hold_override INTEGER NOT NULL CHECK (legal_hold_override IN (0, 1)),
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS CASES (
  case_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  case_number TEXT NOT NULL UNIQUE,
  title_en TEXT NOT NULL,
  title_hi TEXT NOT NULL,
  summary_en TEXT NOT NULL,
  summary_hi TEXT NOT NULL,
  court_station TEXT NOT NULL,
  statutes_json TEXT NOT NULL,
  classification TEXT NOT NULL CHECK (classification IN ('STANDARD', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET')),
  legal_hold INTEGER NOT NULL DEFAULT 1 CHECK (legal_hold IN (0, 1)),
  retention_rule_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'UNDER_INVESTIGATION', 'TRIAL', 'CLOSED', 'ARCHIVED')),
  lead_io_id TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (retention_rule_id) REFERENCES RETENTION_RULES(rule_id) ON DELETE RESTRICT,
  FOREIGN KEY (lead_io_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS CASE_ASSIGNMENTS (
  assignment_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  assignment_role TEXT NOT NULL CHECK (assignment_role IN ('IO', 'PROSECUTOR', 'FORENSIC', 'SUPERVISOR', 'AUDITOR')),
  granted_by TEXT NOT NULL,
  granted_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  revoked_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (granted_by) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_case_assignments_lookup
  ON CASE_ASSIGNMENTS (tenant_id, user_id, case_id);

CREATE TABLE IF NOT EXISTS SIGNATURES (
  sig_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  domain TEXT NOT NULL CHECK (domain IN ('INGEST_SEAL', 'AUDIT_CHECKPOINT', 'MANIFEST_SIG')),
  kid TEXT NOT NULL,
  algorithm TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
  canonical_payload_hash TEXT NOT NULL,
  signature_b64 TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  ref_type TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  signed_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (kid) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS DOCUMENTS (
  doc_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  title_en TEXT NOT NULL,
  title_hi TEXT NOT NULL,
  doc_type TEXT NOT NULL,
  mime_class TEXT NOT NULL CHECK (mime_class IN ('PDF', 'IMAGE', 'TEXT', 'JSON', 'AUDIO', 'ARCHIVE')),
  classification TEXT NOT NULL CHECK (classification IN ('STANDARD', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET')),
  legal_hold INTEGER NOT NULL DEFAULT 1 CHECK (legal_hold IN (0, 1)),
  worm_locked_until_utc TEXT NOT NULL,
  retention_rule_id TEXT NOT NULL,
  evidence_tag TEXT NOT NULL,
  source_device TEXT NOT NULL,
  created_by TEXT NOT NULL,
  current_version_id TEXT,
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (retention_rule_id) REFERENCES RETENTION_RULES(rule_id) ON DELETE RESTRICT,
  FOREIGN KEY (created_by) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS DOC_VERSIONS (
  version_id TEXT PRIMARY KEY,
  doc_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  version_no INTEGER NOT NULL CHECK (version_no >= 1),
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  mime_class TEXT NOT NULL CHECK (mime_class IN ('PDF', 'IMAGE', 'TEXT', 'JSON', 'AUDIO', 'ARCHIVE')),
  size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
  raw_sha256 TEXT NOT NULL CHECK (length(raw_sha256) = 64),
  sanitized_sha256 TEXT NOT NULL CHECK (length(sanitized_sha256) = 64),
  sanitized_meta_json TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  auth_tag_b64 TEXT NOT NULL,
  wrapped_dek_b64 TEXT NOT NULL,
  dek_wrap_iv_b64 TEXT NOT NULL,
  dek_wrap_tag_b64 TEXT NOT NULL,
  dek_kek_id TEXT NOT NULL,
  aad_string TEXT NOT NULL,
  ocr_text_ciphertext_b64 TEXT,
  ocr_iv_b64 TEXT,
  ocr_tag_b64 TEXT,
  ocr_confidence REAL CHECK (ocr_confidence IS NULL OR (ocr_confidence >= 0 AND ocr_confidence <= 1)),
  ocr_confirmed_by TEXT,
  ocr_confirmed_at_utc TEXT,
  ingest_seal_sig_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  UNIQUE (doc_id, version_no),
  FOREIGN KEY (doc_id) REFERENCES DOCUMENTS(doc_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT,
  FOREIGN KEY (ingest_seal_sig_id) REFERENCES SIGNATURES(sig_id) ON DELETE RESTRICT,
  FOREIGN KEY (created_by) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (ocr_confirmed_by) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS ACCESS_REQUESTS (
  request_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  version_id TEXT,
  requester_id TEXT NOT NULL,
  request_type TEXT NOT NULL CHECK (request_type IN ('READ', 'EXPORT', 'BREAK_GLASS', 'LEGAL_HOLD_RELEASE')),
  purpose TEXT NOT NULL CHECK (length(trim(purpose)) >= 8),
  justification TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED')),
  approver_id TEXT,
  decision_reason TEXT,
  decided_at_utc TEXT,
  review_status TEXT NOT NULL CHECK (review_status IN ('NOT_REQUIRED', 'PENDING_SUPERVISOR_AUDITOR', 'REVIEWED')),
  supervisor_reviewed_by TEXT,
  auditor_reviewed_by TEXT,
  lock_version INTEGER NOT NULL DEFAULT 1,
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  CHECK (approver_id IS NULL OR approver_id != requester_id),
  CHECK (request_type != 'BREAK_GLASS' OR length(trim(justification)) >= 25),
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (doc_id) REFERENCES DOCUMENTS(doc_id) ON DELETE RESTRICT,
  FOREIGN KEY (version_id) REFERENCES DOC_VERSIONS(version_id) ON DELETE RESTRICT,
  FOREIGN KEY (requester_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (approver_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS AUDIT_EVENTS (
  seq_no INTEGER PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL,
  case_id TEXT,
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('ALLOW', 'DENY', 'ALERT', 'INFO')),
  reason_code TEXT NOT NULL,
  payload_canonical_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64),
  event_hash TEXT NOT NULL CHECK (length(event_hash) = 64),
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_audit_events_case ON AUDIT_EVENTS (tenant_id, case_id, seq_no);

CREATE TABLE IF NOT EXISTS AUDIT_CHECKPOINTS (
  checkpoint_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  from_seq INTEGER NOT NULL CHECK (from_seq >= 1),
  to_seq INTEGER NOT NULL CHECK (to_seq >= from_seq),
  event_count INTEGER NOT NULL CHECK (event_count = (to_seq - from_seq + 1)),
  root_event_hash TEXT NOT NULL CHECK (length(root_event_hash) = 64),
  merkle_root_sha256 TEXT NOT NULL CHECK (length(merkle_root_sha256) = 64),
  prev_checkpoint_hash TEXT NOT NULL CHECK (length(prev_checkpoint_hash) = 64),
  checkpoint_hash TEXT NOT NULL CHECK (length(checkpoint_hash) = 64),
  signature_id TEXT NOT NULL UNIQUE,
  kid TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (signature_id) REFERENCES SIGNATURES(sig_id) ON DELETE RESTRICT,
  FOREIGN KEY (kid) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS NONCES (
  nonce TEXT PRIMARY KEY CHECK (length(nonce) >= 16),
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  route_key TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  payload_hash TEXT NOT NULL CHECK (length(payload_hash) = 64),
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  consumed_at_utc TEXT NOT NULL,
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS SESSIONS (
  session_id_hash TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  csrf_token_hash TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  revoked_at_utc TEXT,
  last_seen_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS PASSWORD_RESET_TOKENS (
  token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  used_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS LOGIN_SNAPSHOTS (
  snapshot_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  session_id_hash TEXT NOT NULL,
  mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png')),
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  auth_tag_b64 TEXT NOT NULL,
  wrapped_dek_b64 TEXT NOT NULL,
  dek_wrap_iv_b64 TEXT NOT NULL,
  dek_wrap_tag_b64 TEXT NOT NULL,
  dek_kek_id TEXT NOT NULL,
  aad_string TEXT NOT NULL,
  captured_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (session_id_hash) REFERENCES SESSIONS(session_id_hash) ON DELETE RESTRICT,
  FOREIGN KEY (dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TRIGGER IF NOT EXISTS trg_login_snapshots_no_update
BEFORE UPDATE ON LOGIN_SNAPSHOTS
BEGIN
  SELECT RAISE(ABORT, 'LOGIN_SNAPSHOTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_login_snapshots_no_delete
BEFORE DELETE ON LOGIN_SNAPSHOTS
BEGIN
  SELECT RAISE(ABORT, 'LOGIN_SNAPSHOTS_IMMUTABLE');
END;

CREATE TABLE IF NOT EXISTS LOGIN_OTP_CHALLENGES (
  challenge_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  otp_hash TEXT NOT NULL CHECK (length(otp_hash) = 64),
  otp_salt TEXT NOT NULL CHECK (length(otp_salt) = 32),
  pending_snapshot_ciphertext_b64 TEXT NOT NULL,
  pending_snapshot_iv_b64 TEXT NOT NULL,
  pending_snapshot_auth_tag_b64 TEXT NOT NULL,
  pending_snapshot_wrapped_dek_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_iv_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_tag_b64 TEXT NOT NULL,
  pending_snapshot_dek_kek_id TEXT NOT NULL,
  pending_snapshot_aad_string TEXT NOT NULL,
  pending_snapshot_mime_type TEXT NOT NULL CHECK (pending_snapshot_mime_type IN ('image/jpeg', 'image/png')),
  pending_snapshot_size_bytes INTEGER NOT NULL CHECK (pending_snapshot_size_bytes > 0),
  pending_snapshot_sha256 TEXT NOT NULL CHECK (length(pending_snapshot_sha256) = 64),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5,
  created_at_utc TEXT NOT NULL,
  last_sent_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  consumed_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (pending_snapshot_dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS PENDING_REGISTRATIONS (
  challenge_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  department TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  otp_hash TEXT NOT NULL CHECK (length(otp_hash) = 64),
  otp_salt TEXT NOT NULL CHECK (length(otp_salt) = 32),
  pending_snapshot_ciphertext_b64 TEXT NOT NULL,
  pending_snapshot_iv_b64 TEXT NOT NULL,
  pending_snapshot_auth_tag_b64 TEXT NOT NULL,
  pending_snapshot_wrapped_dek_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_iv_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_tag_b64 TEXT NOT NULL,
  pending_snapshot_dek_kek_id TEXT NOT NULL,
  pending_snapshot_aad_string TEXT NOT NULL,
  pending_snapshot_mime_type TEXT NOT NULL CHECK (pending_snapshot_mime_type IN ('image/jpeg', 'image/png')),
  pending_snapshot_size_bytes INTEGER NOT NULL CHECK (pending_snapshot_size_bytes > 0),
  pending_snapshot_sha256 TEXT NOT NULL CHECK (length(pending_snapshot_sha256) = 64),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5,
  created_at_utc TEXT NOT NULL,
  last_sent_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  consumed_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (pending_snapshot_dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS SESSION_ACTIVITY (
  activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id_hash TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  activity_type TEXT NOT NULL CHECK (activity_type IN ('PAGE_VIEW', 'ACTION')),
  route_or_action TEXT NOT NULL,
  detail TEXT,
  occurred_at_utc TEXT NOT NULL,
  FOREIGN KEY (session_id_hash) REFERENCES SESSIONS(session_id_hash) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_session_activity_session
  ON SESSION_ACTIVITY (session_id_hash, occurred_at_utc);

-- Strict append-only triggers
CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON AUDIT_EVENTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON AUDIT_EVENTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_checkpoints_no_update
BEFORE UPDATE ON AUDIT_CHECKPOINTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_CHECKPOINTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_checkpoints_no_delete
BEFORE DELETE ON AUDIT_CHECKPOINTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_CHECKPOINTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_signatures_no_update
BEFORE UPDATE ON SIGNATURES
BEGIN
  SELECT RAISE(ABORT, 'SIGNATURES_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_signatures_no_delete
BEFORE DELETE ON SIGNATURES
BEGIN
  SELECT RAISE(ABORT, 'SIGNATURES_IMMUTABLE');
END;

-- Legal hold & WORM deletion protection triggers
CREATE TRIGGER IF NOT EXISTS trg_documents_legal_hold_delete
BEFORE DELETE ON DOCUMENTS
WHEN OLD.legal_hold = 1
BEGIN
  SELECT RAISE(ABORT, 'LEGAL_HOLD_ACTIVE');
END;

CREATE TRIGGER IF NOT EXISTS trg_documents_worm_delete
BEFORE DELETE ON DOCUMENTS
WHEN OLD.legal_hold = 0 AND OLD.worm_locked_until_utc > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
BEGIN
  SELECT RAISE(ABORT, 'WORM_LOCK_ACTIVE');
END;

CREATE TRIGGER IF NOT EXISTS trg_doc_versions_no_delete
BEFORE DELETE ON DOC_VERSIONS
BEGIN
  SELECT RAISE(ABORT, 'DOC_VERSIONS_WORM_PROTECTED');
END;

-- Immutable cryptographic columns on DOC_VERSIONS; only DEK re-wrap (KEK rotation) and one-time OCR confirm allowed.
CREATE TRIGGER IF NOT EXISTS trg_doc_versions_immutable_crypto
BEFORE UPDATE ON DOC_VERSIONS
WHEN
  NEW.raw_sha256 != OLD.raw_sha256 OR
  NEW.sanitized_sha256 != OLD.sanitized_sha256 OR
  NEW.ciphertext_b64 != OLD.ciphertext_b64 OR
  NEW.iv_b64 != OLD.iv_b64 OR
  NEW.auth_tag_b64 != OLD.auth_tag_b64 OR
  NEW.aad_string != OLD.aad_string OR
  NEW.ingest_seal_sig_id != OLD.ingest_seal_sig_id OR
  NEW.doc_id != OLD.doc_id OR
  NEW.case_id != OLD.case_id OR
  NEW.tenant_id != OLD.tenant_id OR
  NEW.version_no != OLD.version_no OR
  (OLD.ocr_confirmed_at_utc IS NOT NULL AND NEW.ocr_confirmed_at_utc != OLD.ocr_confirmed_at_utc)
BEGIN
  SELECT RAISE(ABORT, 'DOC_VERSION_CRYPTO_FIELDS_IMMUTABLE');
END;
`;

function ensureColumn(db: VaultDb, table: string, column: string, definition: string): void {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as unknown as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition};`);
  }
}

export function openVaultDb(dbPath?: string): VaultDb {
  const resolved = dbPath ?? process.env.NYAYAVAULT_DB_PATH ?? './data/nyayavault.sqlite';
  if (resolved !== ':memory:') {
    const absPath = path.resolve(resolved);
    const parent = path.dirname(absPath);
    if (!fs.existsSync(parent)) {
      fs.mkdirSync(parent, { recursive: true });
    }
  }
  const db = new DatabaseSync(resolved);
  db.exec('PRAGMA foreign_keys = ON;');
  if (resolved !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = FULL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA_SQL);
  ensureColumn(db, 'SESSIONS', 'ended_reason', 'TEXT');
  return db;
}

/**
 * Runs a function inside a SQLite BEGIN IMMEDIATE transaction so concurrent
 * writers serialize at the database write lock (prevents seq_no forks,
 * double-approvals, and nonce replay races).
 */
export function withImmediateTransaction<T>(db: VaultDb, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE;');
  try {
    const result = fn();
    db.exec('COMMIT;');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // ignore rollback failure if already rolled back
    }
    throw err;
  }
}

/**
 * Strictly DEV/TEST-ONLY tamper simulator helper.
 * Unconditionally refuses to run when NODE_ENV === 'production'.
 */
export function __devOnlyUnsafeTamperForTesting(
  db: VaultDb,
  options: { target: 'AUDIT_EVENT_PAYLOAD' | 'AUDIT_EVENT_HASH'; seqNo: number; confirmDevTamper: boolean },
): { seqNo: number; mutatedColumn: string; previousValue: string; newValue: string } {
  if (process.env.NODE_ENV === 'production') {
    throw createSecurityError(
      'TAMPER_SIMULATOR_FORBIDDEN_IN_PROD',
      'Tamper simulation is strictly disabled in production mode.',
      403,
    );
  }
  if (!options.confirmDevTamper) {
    throw createSecurityError('TAMPER_CONFIRM_REQUIRED', 'Explicit dev tamper confirmation required.', 400);
  }

  return withImmediateTransaction(db, () => {
    const row = db
      .prepare('SELECT seq_no, payload_canonical_json, event_hash FROM AUDIT_EVENTS WHERE seq_no = ?')
      .get(options.seqNo) as { seq_no: number; payload_canonical_json: string; event_hash: string } | undefined;

    if (!row) {
      throw createSecurityError('AUDIT_EVENT_NOT_FOUND', `Audit event seq_no=${options.seqNo} not found.`, 404);
    }

    db.exec('DROP TRIGGER IF EXISTS trg_audit_events_no_update;');
    try {
      if (options.target === 'AUDIT_EVENT_PAYLOAD') {
        const mutated = row.payload_canonical_json.endsWith('}')
          ? row.payload_canonical_json.slice(0, -1) + ',"__tamper":1}'
          : row.payload_canonical_json + ' ';
        db.prepare('UPDATE AUDIT_EVENTS SET payload_canonical_json = ? WHERE seq_no = ?').run(mutated, options.seqNo);
        return {
          seqNo: options.seqNo,
          mutatedColumn: 'payload_canonical_json',
          previousValue: row.payload_canonical_json,
          newValue: mutated,
        };
      }
      const flippedChar = row.event_hash[0] === '0' ? '1' : '0';
      const mutatedHash = flippedChar + row.event_hash.slice(1);
      db.prepare('UPDATE AUDIT_EVENTS SET event_hash = ? WHERE seq_no = ?').run(mutatedHash, options.seqNo);
      return {
        seqNo: options.seqNo,
        mutatedColumn: 'event_hash',
        previousValue: row.event_hash,
        newValue: mutatedHash,
      };
    } finally {
      db.exec(`
        CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
        BEFORE UPDATE ON AUDIT_EVENTS
        BEGIN
          SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
        END;
      `);
    }
  });
}

/**
 * Restores a dev-only tampered row from backup snapshot (only allowed when NODE_ENV !== 'production').
 */
export function __devOnlyRestoreAuditEventForTesting(
  db: VaultDb,
  snapshot: { seqNo: number; mutatedColumn: string; previousValue: string },
): void {
  if (process.env.NODE_ENV === 'production') {
    throw createSecurityError('RESTORE_FORBIDDEN_IN_PROD', 'Forbidden in production.', 403);
  }
  withImmediateTransaction(db, () => {
    db.exec('DROP TRIGGER IF EXISTS trg_audit_events_no_update;');
    try {
      if (snapshot.mutatedColumn === 'payload_canonical_json') {
        db.prepare('UPDATE AUDIT_EVENTS SET payload_canonical_json = ? WHERE seq_no = ?').run(
          snapshot.previousValue,
          snapshot.seqNo,
        );
      } else if (snapshot.mutatedColumn === 'event_hash') {
        db.prepare('UPDATE AUDIT_EVENTS SET event_hash = ? WHERE seq_no = ?').run(
          snapshot.previousValue,
          snapshot.seqNo,
        );
      }
    } finally {
      db.exec(`
        CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
        BEFORE UPDATE ON AUDIT_EVENTS
        BEGIN
          SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
        END;
      `);
    }
  });
}
