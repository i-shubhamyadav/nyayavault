/**
 * Atomic, hash-chained AUDIT_EVENTS and signed AUDIT_CHECKPOINTS.
 * seq_no allocation executes inside SQLite BEGIN IMMEDIATE transactions so
 * concurrent appends can never fork prev_hash or skip sequence numbers.
 */
import crypto from 'node:crypto';
import {
  canonicalize,
  computeMerkleRootHex,
  nowUtcIso,
  sha256Hex,
} from './canonical.ts';
import { withImmediateTransaction, type VaultDb } from './db.ts';
import { signCanonicalPayload, verifyDomainSignature } from './kms.ts';
import {
  createSecurityError,
  type AuditOutcome,
  type AuditVerificationReport,
  type Role,
} from './types.ts';

export const GENESIS_PREV_HASH = '0'.repeat(64);

export interface AuditEventInput {
  tenantId: string;
  caseId?: string | null;
  actorId: string;
  actorRole: Role | 'SYSTEM';
  action: string;
  targetType: string;
  targetId: string;
  outcome: AuditOutcome;
  reasonCode: string;
  payload: Record<string, unknown>;
  createdAtUtc?: string;
}

export interface AuditEventRow {
  seq_no: number;
  event_id: string;
  tenant_id: string;
  case_id: string | null;
  actor_id: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: AuditOutcome;
  reason_code: string;
  payload_canonical_json: string;
  payload_sha256: string;
  prev_hash: string;
  event_hash: string;
  created_at_utc: string;
}

export interface AuditCheckpointRow {
  checkpoint_id: string;
  tenant_id: string;
  from_seq: number;
  to_seq: number;
  event_count: number;
  root_event_hash: string;
  merkle_root_sha256: string;
  prev_checkpoint_hash: string;
  checkpoint_hash: string;
  signature_id: string;
  kid: string;
  created_at_utc: string;
}

function computeEventHash(row: {
  seq_no: number;
  event_id: string;
  tenant_id: string;
  case_id: string | null;
  actor_id: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: string;
  reason_code: string;
  payload_sha256: string;
  prev_hash: string;
  created_at_utc: string;
}): string {
  return sha256Hex(canonicalize(row));
}

function computeCheckpointDescriptor(cp: {
  checkpoint_id: string;
  tenant_id: string;
  from_seq: number;
  to_seq: number;
  event_count: number;
  root_event_hash: string;
  merkle_root_sha256: string;
  prev_checkpoint_hash: string;
  created_at_utc: string;
}) {
  return {
    checkpoint_id: cp.checkpoint_id,
    created_at_utc: cp.created_at_utc,
    event_count: cp.event_count,
    from_seq: cp.from_seq,
    merkle_root_sha256: cp.merkle_root_sha256,
    prev_checkpoint_hash: cp.prev_checkpoint_hash,
    root_event_hash: cp.root_event_hash,
    tenant_id: cp.tenant_id,
    to_seq: cp.to_seq,
  };
}

/**
 * Must only be called when already inside a BEGIN IMMEDIATE transaction.
 */
export function appendAuditEventInTx(db: VaultDb, input: AuditEventInput): AuditEventRow {
  const prev = db
    .prepare('SELECT seq_no, event_hash FROM AUDIT_EVENTS ORDER BY seq_no DESC LIMIT 1')
    .get() as { seq_no: number; event_hash: string } | undefined;

  const seqNo = prev ? prev.seq_no + 1 : 1;
  const prevHash = prev ? prev.event_hash : GENESIS_PREV_HASH;
  const eventId = `evt_${crypto.randomUUID().replace(/-/g, '')}`;
  const createdAtUtc = input.createdAtUtc ?? nowUtcIso();
  const payloadCanonicalJson = canonicalize(input.payload);
  const payloadSha256 = sha256Hex(Buffer.from(payloadCanonicalJson, 'utf8'));

  const eventHash = computeEventHash({
    seq_no: seqNo,
    event_id: eventId,
    tenant_id: input.tenantId,
    case_id: input.caseId ?? null,
    actor_id: input.actorId,
    actor_role: input.actorRole,
    action: input.action,
    target_type: input.targetType,
    target_id: input.targetId,
    outcome: input.outcome,
    reason_code: input.reasonCode,
    payload_sha256: payloadSha256,
    prev_hash: prevHash,
    created_at_utc: createdAtUtc,
  });

  db.prepare(
    `INSERT INTO AUDIT_EVENTS (
      seq_no, event_id, tenant_id, case_id, actor_id, actor_role,
      action, target_type, target_id, outcome, reason_code,
      payload_canonical_json, payload_sha256, prev_hash, event_hash, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    seqNo,
    eventId,
    input.tenantId,
    input.caseId ?? null,
    input.actorId,
    input.actorRole,
    input.action,
    input.targetType,
    input.targetId,
    input.outcome,
    input.reasonCode,
    payloadCanonicalJson,
    payloadSha256,
    prevHash,
    eventHash,
    createdAtUtc,
  );

  return {
    seq_no: seqNo,
    event_id: eventId,
    tenant_id: input.tenantId,
    case_id: input.caseId ?? null,
    actor_id: input.actorId,
    actor_role: input.actorRole,
    action: input.action,
    target_type: input.targetType,
    target_id: input.targetId,
    outcome: input.outcome,
    reason_code: input.reasonCode,
    payload_canonical_json: payloadCanonicalJson,
    payload_sha256: payloadSha256,
    prev_hash: prevHash,
    event_hash: eventHash,
    created_at_utc: createdAtUtc,
  };
}

export function appendAuditEvent(db: VaultDb, input: AuditEventInput): AuditEventRow {
  return withImmediateTransaction(db, () => appendAuditEventInTx(db, input));
}

export function createAuditCheckpointInTx(
  db: VaultDb,
  tenantId: string,
  createdAtUtc?: string,
): AuditCheckpointRow {
  const prevCp = db
    .prepare('SELECT * FROM AUDIT_CHECKPOINTS WHERE tenant_id = ? ORDER BY to_seq DESC LIMIT 1')
    .get(tenantId) as AuditCheckpointRow | undefined;

  const fromSeq = prevCp ? prevCp.to_seq + 1 : 1;
  const events = db
    .prepare('SELECT seq_no, event_hash FROM AUDIT_EVENTS WHERE seq_no >= ? ORDER BY seq_no ASC')
    .all(fromSeq) as Array<{ seq_no: number; event_hash: string }>;

  if (events.length === 0) {
    throw createSecurityError(
      'CHECKPOINT_NO_NEW_EVENTS',
      'No new audit events available to checkpoint.',
      409,
    );
  }

  const toSeq = events[events.length - 1].seq_no;
  const expectedCount = toSeq - fromSeq + 1;
  if (events.length !== expectedCount) {
    throw createSecurityError(
      'AUDIT_CHAIN_GAP_DETECTED',
      `Cannot checkpoint across sequence gap: expected ${expectedCount}, found ${events.length}.`,
      500,
    );
  }

  const rootEventHash = events[events.length - 1].event_hash;
  const merkleRootSha256 = computeMerkleRootHex(events.map((e) => e.event_hash));
  const prevCheckpointHash = prevCp ? prevCp.checkpoint_hash : GENESIS_PREV_HASH;
  const checkpointId = `ckpt_${crypto.randomUUID().replace(/-/g, '')}`;
  const ts = createdAtUtc ?? nowUtcIso();

  const descriptor = computeCheckpointDescriptor({
    checkpoint_id: checkpointId,
    tenant_id: tenantId,
    from_seq: fromSeq,
    to_seq: toSeq,
    event_count: events.length,
    root_event_hash: rootEventHash,
    merkle_root_sha256: merkleRootSha256,
    prev_checkpoint_hash: prevCheckpointHash,
    created_at_utc: ts,
  });

  const checkpointHash = sha256Hex(canonicalize(descriptor));
  const sig = signCanonicalPayload(db, {
    tenantId,
    domain: 'AUDIT_CHECKPOINT',
    payload: { ...descriptor, checkpoint_hash: checkpointHash },
    refType: 'AUDIT_CHECKPOINT',
    refId: checkpointId,
    signedAtUtc: ts,
  });

  db.prepare(
    `INSERT INTO AUDIT_CHECKPOINTS (
      checkpoint_id, tenant_id, from_seq, to_seq, event_count,
      root_event_hash, merkle_root_sha256, prev_checkpoint_hash,
      checkpoint_hash, signature_id, kid, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    checkpointId,
    tenantId,
    fromSeq,
    toSeq,
    events.length,
    rootEventHash,
    merkleRootSha256,
    prevCheckpointHash,
    checkpointHash,
    sig.sigId,
    sig.kid,
    ts,
  );

  return {
    checkpoint_id: checkpointId,
    tenant_id: tenantId,
    from_seq: fromSeq,
    to_seq: toSeq,
    event_count: events.length,
    root_event_hash: rootEventHash,
    merkle_root_sha256: merkleRootSha256,
    prev_checkpoint_hash: prevCheckpointHash,
    checkpoint_hash: checkpointHash,
    signature_id: sig.sigId,
    kid: sig.kid,
    created_at_utc: ts,
  };
}

export function createAuditCheckpoint(db: VaultDb, tenantId: string): AuditCheckpointRow {
  return withImmediateTransaction(db, () => createAuditCheckpointInTx(db, tenantId));
}

export function verifyAuditChain(db: VaultDb, tenantId: string): AuditVerificationReport {
  const verifiedAtUtc = nowUtcIso();
  const events = db
    .prepare('SELECT * FROM AUDIT_EVENTS ORDER BY seq_no ASC')
    .all() as unknown as AuditEventRow[];

  const eventMap = new Map<number, AuditEventRow>();
  let expectedPrevHash = GENESIS_PREV_HASH;
  let expectedSeq = 1;

  for (const ev of events) {
    if (ev.seq_no !== expectedSeq) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'SEQ_GAP',
          seqNo: ev.seq_no,
          expected: String(expectedSeq),
          actual: String(ev.seq_no),
          reason: `Sequence gap or out-of-order row at seq_no=${ev.seq_no} (expected ${expectedSeq}).`,
        },
        verifiedAtUtc,
      };
    }

    if (ev.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: expectedSeq === 1 ? 'GENESIS_HASH' : 'PREV_HASH',
          seqNo: ev.seq_no,
          expected: expectedPrevHash,
          actual: ev.prev_hash,
          reason: `Hash chain break at seq_no=${ev.seq_no}: prev_hash mismatch.`,
        },
        verifiedAtUtc,
      };
    }

    const recomputedPayloadHash = sha256Hex(Buffer.from(ev.payload_canonical_json, 'utf8'));
    if (recomputedPayloadHash !== ev.payload_sha256) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'PAYLOAD_HASH',
          seqNo: ev.seq_no,
          expected: ev.payload_sha256,
          actual: recomputedPayloadHash,
          reason: `Payload mutation detected at seq_no=${ev.seq_no}: payload_sha256 mismatch.`,
        },
        verifiedAtUtc,
      };
    }

    const recomputedEventHash = computeEventHash({
      seq_no: ev.seq_no,
      event_id: ev.event_id,
      tenant_id: ev.tenant_id,
      case_id: ev.case_id,
      actor_id: ev.actor_id,
      actor_role: ev.actor_role,
      action: ev.action,
      target_type: ev.target_type,
      target_id: ev.target_id,
      outcome: ev.outcome,
      reason_code: ev.reason_code,
      payload_sha256: ev.payload_sha256,
      prev_hash: ev.prev_hash,
      created_at_utc: ev.created_at_utc,
    });

    if (recomputedEventHash !== ev.event_hash) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'EVENT_HASH',
          seqNo: ev.seq_no,
          expected: ev.event_hash,
          actual: recomputedEventHash,
          reason: `Event hash mismatch at seq_no=${ev.seq_no}.`,
        },
        verifiedAtUtc,
      };
    }

    eventMap.set(ev.seq_no, ev);
    expectedPrevHash = ev.event_hash;
    expectedSeq++;
  }

  // Verify all signed checkpoints
  const checkpoints = db
    .prepare('SELECT * FROM AUDIT_CHECKPOINTS WHERE tenant_id = ? ORDER BY from_seq ASC')
    .all(tenantId) as unknown as AuditCheckpointRow[];

  let expectedPrevCpHash = GENESIS_PREV_HASH;
  let checkedCheckpoints = 0;

  for (const cp of checkpoints) {
    if (cp.prev_checkpoint_hash !== expectedPrevCpHash) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'CHECKPOINT_LINK',
          checkpointId: cp.checkpoint_id,
          expected: expectedPrevCpHash,
          actual: cp.prev_checkpoint_hash,
          reason: `Checkpoint chain break at ${cp.checkpoint_id}.`,
        },
        verifiedAtUtc,
      };
    }

    const sliceHashes: string[] = [];
    for (let s = cp.from_seq; s <= cp.to_seq; s++) {
      const ev = eventMap.get(s);
      if (!ev) {
        return {
          valid: false,
          checkedEvents: events.length,
          checkedCheckpoints,
          headSeqNo: events[events.length - 1]?.seq_no ?? 0,
          headEventHash: events[events.length - 1]?.event_hash ?? null,
          firstFailure: {
            type: 'CHECKPOINT_RANGE',
            checkpointId: cp.checkpoint_id,
            seqNo: s,
            expected: `event ${s}`,
            actual: 'MISSING',
            reason: `Checkpoint ${cp.checkpoint_id} references missing event seq_no=${s}.`,
          },
          verifiedAtUtc,
        };
      }
      sliceHashes.push(ev.event_hash);
    }

    const merkle = computeMerkleRootHex(sliceHashes);
    if (merkle !== cp.merkle_root_sha256) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'CHECKPOINT_MERKLE',
          checkpointId: cp.checkpoint_id,
          expected: cp.merkle_root_sha256,
          actual: merkle,
          reason: `Checkpoint ${cp.checkpoint_id} Merkle root mismatch.`,
        },
        verifiedAtUtc,
      };
    }

    const lastEvHash = sliceHashes[sliceHashes.length - 1];
    if (lastEvHash !== cp.root_event_hash) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'CHECKPOINT_MERKLE',
          checkpointId: cp.checkpoint_id,
          expected: cp.root_event_hash,
          actual: lastEvHash,
          reason: `Checkpoint ${cp.checkpoint_id} root_event_hash mismatch.`,
        },
        verifiedAtUtc,
      };
    }

    const descriptor = computeCheckpointDescriptor(cp);
    const recomputedCpHash = sha256Hex(canonicalize(descriptor));
    if (recomputedCpHash !== cp.checkpoint_hash) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'CHECKPOINT_HASH',
          checkpointId: cp.checkpoint_id,
          expected: cp.checkpoint_hash,
          actual: recomputedCpHash,
          reason: `Checkpoint ${cp.checkpoint_id} descriptor hash mismatch.`,
        },
        verifiedAtUtc,
      };
    }

    const sigRow = db
      .prepare('SELECT domain, kid, signature_b64 FROM SIGNATURES WHERE sig_id = ?')
      .get(cp.signature_id) as { domain: string; kid: string; signature_b64: string } | undefined;

    if (!sigRow || sigRow.domain !== 'AUDIT_CHECKPOINT' || sigRow.kid !== cp.kid) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'CHECKPOINT_KEY_DOMAIN',
          checkpointId: cp.checkpoint_id,
          expected: 'AUDIT_CHECKPOINT',
          actual: sigRow?.domain ?? 'MISSING',
          reason: `Checkpoint ${cp.checkpoint_id} signature domain/kid mismatch.`,
        },
        verifiedAtUtc,
      };
    }

    const verify = verifyDomainSignature(db, {
      tenantId,
      expectedDomain: 'AUDIT_CHECKPOINT',
      kid: cp.kid,
      payload: { ...descriptor, checkpoint_hash: cp.checkpoint_hash },
      signatureB64: sigRow.signature_b64,
    });
    if (!verify.valid) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: 'CHECKPOINT_SIG',
          checkpointId: cp.checkpoint_id,
          expected: 'VALID_ED25519',
          actual: verify.reason ?? 'INVALID',
          reason: `Checkpoint ${cp.checkpoint_id} Ed25519 signature invalid: ${verify.reason}.`,
        },
        verifiedAtUtc,
      };
    }

    expectedPrevCpHash = cp.checkpoint_hash;
    checkedCheckpoints++;
  }

  return {
    valid: true,
    checkedEvents: events.length,
    checkedCheckpoints,
    headSeqNo: events[events.length - 1]?.seq_no ?? 0,
    headEventHash: events[events.length - 1]?.event_hash ?? null,
    firstFailure: null,
    verifiedAtUtc,
  };
}
