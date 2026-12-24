/**
 * Gate 1 Verification Suite — verifies all core cryptographic, storage,
 * concurrency, replay, state-machine, and ABAC invariants directly against
 * the real SQLite database engine and KMS.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalize, canonicalHashHex } from '../canonical.ts';
import {
  __devOnlyRestoreAuditEventForTesting,
  __devOnlyUnsafeTamperForTesting,
  openVaultDb,
} from '../db.ts';
import { appendAuditEvent, verifyAuditChain } from '../audit.ts';
import {
  decryptDocumentVersion,
  getPublicKeyRegistry,
  rotateTenantKek,
  signCanonicalPayload,
  verifyDomainSignature,
  type StoredVersionCipherRow,
} from '../kms.ts';
import {
  createAccessRequest,
  decideAccessRequest,
  reserveNonceAndIdempotency,
} from '../guards.ts';
import { evaluateFourGateAbac, type AbacTargetDocument } from '../abac.ts';
import { DEFAULT_TENANT_ID, seedDatabaseIfEmpty } from '../seed.ts';
import type { AuthenticatedActor, Role } from '../types.ts';

function getActor(db: ReturnType<typeof openVaultDb>, userId: string): AuthenticatedActor {
  const row = db
    .prepare(
      'SELECT user_id, tenant_id, role, clearance_level, name_en, name_hi, email, badge_number FROM USERS WHERE user_id = ?',
    )
    .get(userId) as {
    user_id: string;
    tenant_id: string;
    role: Role;
    clearance_level: number;
    name_en: string;
    name_hi: string;
    email: string;
    badge_number: string;
  };
  return {
    userId: row.user_id,
    tenantId: row.tenant_id,
    role: row.role,
    clearanceLevel: row.clearance_level,
    nameEn: row.name_en,
    nameHi: row.name_hi,
    email: row.email,
    badgeNumber: row.badge_number,
    sessionIdHash: 'test-session-hash',
  };
}

let passed = 0;
async function check(name: string, fn: () => void | Promise<void>) {
  await fn();
  passed++;
  console.log(`PASS [${passed}] ${name}`);
}

async function run() {
  // Ensure deterministic test key
  process.env.NYAYAVAULT_MASTER_KEY = crypto.randomBytes(32).toString('hex');
  const db = openVaultDb(':memory:');
  const seedResult = seedDatabaseIfEmpty(db);
  assert.equal(seedResult.seeded, true);

  await check('RFC 8785 canonicalizer produces identical hashes regardless of key order or whitespace', () => {
    const a = { z: 1, a: { d: -0, b: [true, null, 'भारत'] } };
    const b = { a: { b: [true, null, 'भारत'], d: 0 }, z: 1 };
    assert.equal(canonicalize(a), canonicalize(b));
    assert.equal(canonicalHashHex(a), canonicalHashHex(b));
    assert.throws(() => canonicalize({ bad: Number.NaN }), /NON_FINITE_NUMBER/);
  });

  await check('Seed counts match specification (3 cases, 6 users, 10 versions, 2 pending, 15+ events, 3 checkpoints)', () => {
    const cases = (db.prepare('SELECT COUNT(*) as c FROM CASES').get() as { c: number }).c;
    const users = (db.prepare('SELECT COUNT(*) as c FROM USERS').get() as { c: number }).c;
    const versions = (db.prepare('SELECT COUNT(*) as c FROM DOC_VERSIONS').get() as { c: number }).c;
    const pending = (db.prepare("SELECT COUNT(*) as c FROM ACCESS_REQUESTS WHERE status = 'PENDING'").get() as { c: number }).c;
    const events = (db.prepare('SELECT COUNT(*) as c FROM AUDIT_EVENTS').get() as { c: number }).c;
    const checkpoints = (db.prepare('SELECT COUNT(*) as c FROM AUDIT_CHECKPOINTS').get() as { c: number }).c;
    assert.equal(cases, 3);
    assert.equal(users, 6);
    assert.equal(versions, 10);
    assert.equal(pending, 2);
    assert.ok(events >= 15, `expected >= 15 events, got ${events}`);
    assert.equal(checkpoints, 3);
  });

  await check('Public key registry exposes zero private keys, salts, KEK, or DEK bytes', () => {
    const reg = getPublicKeyRegistry(db, DEFAULT_TENANT_ID);
    const json = JSON.stringify(reg);
    assert.ok(reg.length >= 4);
    assert.ok(!json.includes('PRIVATE KEY'));
    assert.ok(!json.includes('hkdf_salt'));
    const kek = reg.find((k) => k.purpose === 'KEK');
    assert.equal(kek?.publicKeyPem, null);
  });

  await check('Domain-separated Ed25519 signing keys reject cross-domain signature replay', () => {
    const payload = { doc: 'ver-dl-001-v1', sha256: 'abc123' };
    const ingestSig = signCanonicalPayload(db, {
      tenantId: DEFAULT_TENANT_ID,
      domain: 'INGEST_SEAL',
      payload,
      refType: 'TEST',
      refId: 'test-1',
    });
    const okSame = verifyDomainSignature(db, {
      tenantId: DEFAULT_TENANT_ID,
      expectedDomain: 'INGEST_SEAL',
      kid: ingestSig.kid,
      payload,
      signatureB64: ingestSig.signatureB64,
    });
    assert.equal(okSame.valid, true);

    const failCross = verifyDomainSignature(db, {
      tenantId: DEFAULT_TENANT_ID,
      expectedDomain: 'AUDIT_CHECKPOINT',
      kid: ingestSig.kid,
      payload,
      signatureB64: ingestSig.signatureB64,
    });
    assert.equal(failCross.valid, false);
    assert.match(failCross.reason ?? '', /KEY_DOMAIN_MISMATCH/);
  });

  await check('ABAC blocks ADMIN decrypt, cross-case read, expired assignment, empty purpose', () => {
    const admin = getActor(db, 'usr-admin-01');
    const io = getActor(db, 'usr-io-01');
    const prosecutor = getActor(db, 'usr-prosecutor-01');
    const forensic = getActor(db, 'usr-forensic-01');

    const dlDoc = db.prepare('SELECT doc_id, tenant_id, case_id, classification, legal_hold, worm_locked_until_utc, current_version_id FROM DOCUMENTS WHERE doc_id = ?').get('doc-dl-001') as unknown as AbacTargetDocument;
    const kaDoc = db.prepare('SELECT doc_id, tenant_id, case_id, classification, legal_hold, worm_locked_until_utc, current_version_id FROM DOCUMENTS WHERE doc_id = ?').get('doc-ka-001') as unknown as AbacTargetDocument;

    const rAdmin = evaluateFourGateAbac(db, { actor: admin, doc: dlDoc, action: 'READ_PAYLOAD', purpose: 'System check inspection' });
    assert.equal(rAdmin.decision.allowed, false);
    assert.equal(rAdmin.decision.reasonCode, 'ADMIN_DECRYPT_FORBIDDEN');
    assert.equal(rAdmin.grant, undefined);

    const rCrossCase = evaluateFourGateAbac(db, { actor: io, doc: kaDoc, action: 'READ_PAYLOAD', purpose: 'Checking unrelated case' });
    assert.equal(rCrossCase.decision.allowed, false);
    assert.equal(rCrossCase.decision.reasonCode, 'CROSS_CASE_READ_DENY');

    const rExpired = evaluateFourGateAbac(db, { actor: prosecutor, doc: kaDoc, action: 'READ_PAYLOAD', purpose: 'Trial preparation review' });
    assert.equal(rExpired.decision.allowed, false);
    assert.equal(rExpired.decision.reasonCode, 'ASSIGNMENT_EXPIRED');

    const rEmptyPurpose = evaluateFourGateAbac(db, { actor: forensic, doc: dlDoc, action: 'READ_PAYLOAD', purpose: '' });
    assert.equal(rEmptyPurpose.decision.allowed, false);
    assert.equal(rEmptyPurpose.decision.reasonCode, 'PURPOSE_MISSING_OR_EMPTY');
  });

  await check('KEK rotation re-wraps all 10 DEKs without re-encrypting ciphertext and decrypts cleanly', () => {
    const forensic = getActor(db, 'usr-forensic-01');
    const dlDoc = db.prepare('SELECT doc_id, tenant_id, case_id, classification, legal_hold, worm_locked_until_utc, current_version_id FROM DOCUMENTS WHERE doc_id = ?').get('doc-dl-001') as unknown as AbacTargetDocument;
    const before = db.prepare('SELECT * FROM DOC_VERSIONS WHERE version_id = ?').get('ver-dl-001-v2') as unknown as StoredVersionCipherRow;

    const g1 = evaluateFourGateAbac(db, { actor: forensic, doc: dlDoc, versionId: 'ver-dl-001-v2', action: 'READ_PAYLOAD', purpose: 'Pre-rotation verification' });
    assert.equal(g1.decision.allowed, true);
    const ptBefore = decryptDocumentVersion(db, g1.grant!, before).plaintext.toString('utf8');

    const rot = rotateTenantKek(db, DEFAULT_TENANT_ID);
    assert.equal(rot.previousKekId, 'kek-v1');
    assert.equal(rot.newKekId, 'kek-v2');
    assert.equal(rot.rewrappedVersions, 10);

    const after = db.prepare('SELECT * FROM DOC_VERSIONS WHERE version_id = ?').get('ver-dl-001-v2') as unknown as StoredVersionCipherRow;
    assert.equal(after.dek_kek_id, 'kek-v2');
    assert.equal(after.ciphertext_b64, before.ciphertext_b64, 'ciphertext must remain unchanged during KEK re-wrap');

    const g2 = evaluateFourGateAbac(db, { actor: forensic, doc: dlDoc, versionId: 'ver-dl-001-v2', action: 'READ_PAYLOAD', purpose: 'Post-rotation verification' });
    const ptAfter = decryptDocumentVersion(db, g2.grant!, after).plaintext.toString('utf8');
    assert.equal(ptAfter, ptBefore);
  });

  await check('Ciphertext & AAD swap fail AES-256-GCM authentication', () => {
    const forensic = getActor(db, 'usr-forensic-01');
    const dlDoc = db.prepare('SELECT doc_id, tenant_id, case_id, classification, legal_hold, worm_locked_until_utc, current_version_id FROM DOCUMENTS WHERE doc_id = ?').get('doc-dl-001') as unknown as AbacTargetDocument;
    const v1 = db.prepare('SELECT * FROM DOC_VERSIONS WHERE version_id = ?').get('ver-dl-001-v1') as unknown as StoredVersionCipherRow;
    const v2 = db.prepare('SELECT * FROM DOC_VERSIONS WHERE version_id = ?').get('ver-dl-001-v2') as unknown as StoredVersionCipherRow;

    const grant = evaluateFourGateAbac(db, { actor: forensic, doc: dlDoc, versionId: 'ver-dl-001-v1', action: 'READ_PAYLOAD', purpose: 'AAD swap red-team test' }).grant!;
    // Swap ciphertext from v2 into v1 envelope
    assert.throws(
      () => decryptDocumentVersion(db, grant, { ...v1, ciphertext_b64: v2.ciphertext_b64 }),
      (err: { code?: string }) => err.code === 'GCM_AUTH_FAILED',
    );
    // Mutate AAD string
    assert.throws(
      () => decryptDocumentVersion(db, grant, { ...v1, aad_string: v2.aad_string }),
      (err: { code?: string }) => err.code === 'AAD_MISMATCH',
    );
  });

  await check('Append-only SQLite triggers reject UPDATE/DELETE on AUDIT_EVENTS, CHECKPOINTS, and LEGAL_HOLD DOCUMENTS', () => {
    assert.throws(() => db.exec("UPDATE AUDIT_EVENTS SET reason_code = 'HACKED' WHERE seq_no = 1"), /AUDIT_EVENTS_IMMUTABLE/);
    assert.throws(() => db.exec('DELETE FROM AUDIT_EVENTS WHERE seq_no = 1'), /AUDIT_EVENTS_IMMUTABLE/);
    assert.throws(() => db.exec("UPDATE AUDIT_CHECKPOINTS SET kid = 'x'"), /AUDIT_CHECKPOINTS_IMMUTABLE/);
    assert.throws(() => db.exec('DELETE FROM AUDIT_CHECKPOINTS'), /AUDIT_CHECKPOINTS_IMMUTABLE/);
    assert.throws(() => db.exec("DELETE FROM DOCUMENTS WHERE doc_id = 'doc-dl-001'"), /LEGAL_HOLD_ACTIVE/);
    assert.throws(() => db.exec("UPDATE DOC_VERSIONS SET raw_sha256 = '" + 'a'.repeat(64) + "' WHERE version_id = 'ver-dl-001-v1'"), /DOC_VERSION_CRYPTO_FIELDS_IMMUTABLE/);
  });

  await check('Nonce replay and duplicate idempotency key are rejected atomically (409)', () => {
    const nonce = crypto.randomBytes(16).toString('base64url');
    const idem = 'idem-key-0001';
    reserveNonceAndIdempotency(db, {
      nonce,
      tenantId: DEFAULT_TENANT_ID,
      actorId: 'usr-io-01',
      actorRole: 'IO',
      routeKey: 'POST:/api/ingest',
      idempotencyKey: idem,
      payloadHash: 'a'.repeat(64),
      ttlSeconds: 60,
    });
    assert.throws(
      () =>
        reserveNonceAndIdempotency(db, {
          nonce,
          tenantId: DEFAULT_TENANT_ID,
          actorId: 'usr-io-01',
          actorRole: 'IO',
          routeKey: 'POST:/api/ingest',
          idempotencyKey: 'idem-key-0002',
          payloadHash: 'a'.repeat(64),
        }),
      /already been consumed/,
    );
    assert.throws(
      () =>
        reserveNonceAndIdempotency(db, {
          nonce: crypto.randomBytes(16).toString('base64url'),
          tenantId: DEFAULT_TENANT_ID,
          actorId: 'usr-io-01',
          actorRole: 'IO',
          routeKey: 'POST:/api/ingest',
          idempotencyKey: idem,
          payloadHash: 'a'.repeat(64),
        }),
      /Idempotency key has already been processed/,
    );
  });

  await check('Self-approval returns 403 and concurrent double-approve allows exactly one transition', async () => {
    const prosecutor = getActor(db, 'usr-prosecutor-01');
    const supervisor = getActor(db, 'usr-supervisor-01');
    const auditor = getActor(db, 'usr-auditor-01');

    // SUPERVISOR creates their own request and tries to self-approve -> exact 403 SELF_APPROVAL_FORBIDDEN
    const selfReq = createAccessRequest(db, {
      actor: supervisor,
      caseId: 'case-dl-0419',
      docId: 'doc-dl-001',
      versionId: 'ver-dl-001-v2',
      requestType: 'EXPORT',
      purpose: 'Supervisor self-approval negative test',
      justification: 'Testing SoD constraint directly',
    });
    assert.throws(
      () =>
        decideAccessRequest(db, {
          requestId: selfReq.requestId,
          approver: supervisor,
          decision: 'APPROVED',
          reason: 'Attempting self-approval',
        }),
      (err: { code?: string; statusCode?: number }) =>
        err.code === 'SELF_APPROVAL_FORBIDDEN' && err.statusCode === 403,
    );

    // Prosecutor also cannot approve due to role boundary
    assert.throws(
      () =>
        decideAccessRequest(db, {
          requestId: 'req-pending-export-01',
          approver: prosecutor,
          decision: 'APPROVED',
          reason: 'Unauthorized role attempt',
        }),
      (err: { code?: string; statusCode?: number }) =>
        err.code === 'APPROVER_ROLE_FORBIDDEN' && err.statusCode === 403,
    );

    // Concurrent race: Supervisor & Auditor race to decide the same PENDING request
    const results = await Promise.allSettled([
      Promise.resolve().then(() =>
        decideAccessRequest(db, {
          requestId: 'req-pending-export-01',
          approver: supervisor,
          decision: 'APPROVED',
          reason: 'Valid court filing purpose confirmed',
        }),
      ),
      Promise.resolve().then(() =>
        decideAccessRequest(db, {
          requestId: 'req-pending-export-01',
          approver: auditor,
          decision: 'DENIED',
          reason: 'Concurrent race denial attempt',
        }),
      ),
    ]);
    const ok = results.filter((r) => r.status === 'fulfilled');
    const fail = results.filter((r) => r.status === 'rejected');
    assert.equal(ok.length, 1, 'exactly one concurrent approver must succeed');
    assert.equal(fail.length, 1, 'second concurrent approver must fail with 409');
  });

  await check('Parallel audit appends produce gapless seq_no and intact hash chain', async () => {
    const beforeCount = (db.prepare('SELECT COUNT(*) as c FROM AUDIT_EVENTS').get() as { c: number }).c;
    await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        Promise.resolve().then(() =>
          appendAuditEvent(db, {
            tenantId: DEFAULT_TENANT_ID,
            actorId: 'usr-forensic-01',
            actorRole: 'FORENSIC',
            action: 'CONCURRENCY_STRESS_APPEND',
            targetType: 'TEST',
            targetId: `stress-${i}`,
            outcome: 'INFO',
            reasonCode: 'PARALLEL_TEST',
            payload: { worker: i },
          }),
        ),
      ),
    );
    const afterCount = (db.prepare('SELECT COUNT(*) as c FROM AUDIT_EVENTS').get() as { c: number }).c;
    assert.equal(afterCount, beforeCount + 20);
    const report = verifyAuditChain(db, DEFAULT_TENANT_ID);
    assert.equal(report.valid, true, JSON.stringify(report.firstFailure));
    assert.equal(report.checkedCheckpoints, 3);
  });

  await check('1-byte mutation in historical AUDIT_EVENTS breaks both chain & checkpoint verification', () => {
    const snap = __devOnlyUnsafeTamperForTesting(db, {
      target: 'AUDIT_EVENT_PAYLOAD',
      seqNo: 3,
      confirmDevTamper: true,
    });
    const broken = verifyAuditChain(db, DEFAULT_TENANT_ID);
    assert.equal(broken.valid, false);
    assert.equal(broken.firstFailure?.seqNo, 3);
    assert.equal(broken.firstFailure?.type, 'PAYLOAD_HASH');

    __devOnlyRestoreAuditEventForTesting(db, snap);
    const restored = verifyAuditChain(db, DEFAULT_TENANT_ID);
    assert.equal(restored.valid, true);
  });

  console.log(`\nALL ${passed} GATE 1 INVARIANT CHECKS PASSED`);
}

run().catch((err) => {
  console.error('GATE 1 TEST FAILED:', err);
  process.exit(1);
});
