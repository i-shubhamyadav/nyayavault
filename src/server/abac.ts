/**
 * 4-Gate Attribute-Based Access Control (ABAC) Policy Engine (Default Deny).
 * Produces an auditable 4-gate trace for every evaluation and mints an unforgeable
 * server-only DecryptCapability exclusively when all 4 gates pass for payload access.
 */
import { nowUtcIso } from './canonical.ts';
import type { VaultDb } from './db.ts';
import { registerDecryptCapability, type DecryptCapability } from './kms.ts';
import {
  CLASSIFICATION_RANK,
  type AbacDecision,
  type AbacGateResult,
  type AccessAction,
  type AuthenticatedActor,
  type Classification,
} from './types.ts';

export interface AbacTargetDocument {
  doc_id: string;
  tenant_id: string;
  case_id: string;
  classification: Classification;
  legal_hold: number;
  worm_locked_until_utc: string;
  current_version_id: string | null;
}

export interface EvaluateAbacInput {
  actor: AuthenticatedActor;
  doc: AbacTargetDocument;
  versionId?: string;
  action: AccessAction;
  purpose: string;
  breakGlassJustification?: string;
  nowIso?: string;
}

export interface EvaluatedAbacResult {
  decision: AbacDecision;
  grant?: DecryptCapability;
}

export function evaluateFourGateAbac(db: VaultDb, input: EvaluateAbacInput): EvaluatedAbacResult {
  const now = input.nowIso ?? nowUtcIso();
  const { actor, doc, action } = input;
  const purpose = (input.purpose ?? '').trim();
  const bgJust = (input.breakGlassJustification ?? '').trim();
  const isBreakGlass = action === 'BREAK_GLASS' || bgJust.length > 0;

  const gates: AbacGateResult[] = [];

  // ---- GATE 1: Identity, Tenant Isolation & Separation of Duties ----
  let gate1Passed = true;
  let gate1Code = 'IDENTITY_VERIFIED';
  let gate1Detail = `Active ${actor.role} (${actor.badgeNumber}) in tenant ${actor.tenantId}.`;

  if (actor.tenantId !== doc.tenant_id) {
    gate1Passed = false;
    gate1Code = 'CROSS_TENANT_DENY';
    gate1Detail = `Actor tenant ${actor.tenantId} does not match document tenant ${doc.tenant_id}.`;
  } else if (actor.role === 'ADMIN' && (action === 'READ_PAYLOAD' || action === 'EXPORT' || action === 'BREAK_GLASS')) {
    gate1Passed = false;
    gate1Code = 'ADMIN_DECRYPT_FORBIDDEN';
    gate1Detail = 'Separation of Duties: ADMIN has zero document decryption or payload read capability.';
  } else if (actor.role === 'ADMIN' && action === 'INGEST') {
    gate1Passed = false;
    gate1Code = 'ADMIN_INGEST_FORBIDDEN';
    gate1Detail = 'Separation of Duties: ADMIN cannot ingest evidentiary artifacts.';
  } else if (actor.role === 'AUDITOR' && action === 'INGEST') {
    gate1Passed = false;
    gate1Code = 'AUDITOR_READ_ONLY';
    gate1Detail = 'AUDITOR role is strictly read/verify only and cannot ingest evidence.';
  }

  gates.push({
    gate: 1,
    nameEn: 'Identity & Separation of Duties',
    nameHi: 'पहचान और कर्तव्य पृथक्करण',
    passed: gate1Passed,
    code: gate1Code,
    detail: gate1Detail,
  });

  // ---- GATE 2: Case Assignment & Temporal Scope ----
  const assignment = db
    .prepare(
      `SELECT assignment_id, assignment_role, expires_at_utc, revoked_at_utc
       FROM CASE_ASSIGNMENTS
       WHERE tenant_id = ? AND user_id = ? AND case_id = ?
       ORDER BY expires_at_utc DESC LIMIT 1`,
    )
    .get(actor.tenantId, actor.userId, doc.case_id) as
    | { assignment_id: string; assignment_role: string; expires_at_utc: string; revoked_at_utc: string | null }
    | undefined;

  let gate2Passed = false;
  let gate2Code = 'NO_CASE_ASSIGNMENT';
  let gate2Detail = `No active assignment found for case ${doc.case_id}.`;

  if (actor.role === 'SUPERVISOR' && action === 'READ_METADATA') {
    gate2Passed = true;
    gate2Code = 'SUPERVISOR_METADATA_SCOPE';
    gate2Detail = 'SUPERVISOR holds oversight metadata visibility within tenant.';
  } else if (actor.role === 'AUDITOR' && action === 'READ_METADATA') {
    gate2Passed = true;
    gate2Code = 'AUDITOR_METADATA_SCOPE';
    gate2Detail = 'AUDITOR holds oversight metadata visibility (payload remains gated).';
  } else if (actor.role === 'ADMIN' && action === 'READ_METADATA') {
    gate2Passed = true;
    gate2Code = 'ADMIN_METADATA_ONLY';
    gate2Detail = 'ADMIN may view non-content metadata only (zero plaintext).';
  } else if (!assignment) {
    gate2Passed = false;
    gate2Code = 'CROSS_CASE_READ_DENY';
    gate2Detail = `Actor is not assigned to case ${doc.case_id} (cross-case access denied).`;
  } else if (assignment.revoked_at_utc !== null) {
    gate2Passed = false;
    gate2Code = 'ASSIGNMENT_REVOKED';
    gate2Detail = `Case assignment was revoked at ${assignment.revoked_at_utc}.`;
  } else if (assignment.expires_at_utc <= now) {
    gate2Passed = false;
    gate2Code = 'ASSIGNMENT_EXPIRED';
    gate2Detail = `Case assignment expired at ${assignment.expires_at_utc}.`;
  } else {
    gate2Passed = true;
    gate2Code = 'ASSIGNMENT_ACTIVE';
    gate2Detail = `Active ${assignment.assignment_role} assignment valid until ${assignment.expires_at_utc}.`;
  }

  gates.push({
    gate: 2,
    nameEn: 'Case Assignment & Time Scope',
    nameHi: 'मामला नियुक्ति और समय सीमा',
    passed: gate2Passed,
    code: gate2Code,
    detail: gate2Detail,
  });

  // ---- GATE 3: Purpose Binding, Clearance & Break-Glass Policy ----
  const docRank = CLASSIFICATION_RANK[doc.classification];
  let gate3Passed = true;
  let gate3Code = 'PURPOSE_AND_CLEARANCE_OK';
  let gate3Detail = `Clearance L${actor.clearanceLevel} satisfies ${doc.classification} (L${docRank}) with stated purpose.`;

  if (purpose.length < 8) {
    gate3Passed = false;
    gate3Code = 'PURPOSE_MISSING_OR_EMPTY';
    gate3Detail = 'Explicit investigative/legal purpose (>= 8 chars) is mandatory (DPDP Act 2023 §6).';
  } else if (isBreakGlass) {
    if (actor.role === 'ADMIN') {
      gate3Passed = false;
      gate3Code = 'ADMIN_DECRYPT_FORBIDDEN';
      gate3Detail = 'ADMIN cannot invoke BREAK_GLASS to decrypt evidence.';
    } else if (bgJust.length < 25) {
      gate3Passed = false;
      gate3Code = 'BREAK_GLASS_JUSTIFICATION_TOO_SHORT';
      gate3Detail = `BREAK_GLASS requires justification >= 25 characters (received ${bgJust.length}).`;
    } else {
      gate3Passed = true;
      gate3Code = 'BREAK_GLASS_JUSTIFIED';
      gate3Detail = 'Emergency BREAK_GLASS justified; flagged for mandatory Supervisor + Auditor review.';
    }
  } else if (actor.clearanceLevel < docRank && action !== 'READ_METADATA') {
    gate3Passed = false;
    gate3Code = 'INSUFFICIENT_CLEARANCE';
    gate3Detail = `Clearance L${actor.clearanceLevel} is below required ${doc.classification} (L${docRank}).`;
  }

  gates.push({
    gate: 3,
    nameEn: 'Purpose & Clearance',
    nameHi: 'उद्देश्य और सुरक्षा स्तर',
    passed: gate3Passed,
    code: gate3Code,
    detail: gate3Detail,
  });

  // ---- GATE 4: Dual Approval, Legal Hold / WORM & Watermark Mandate ----
  let gate4Passed = true;
  let gate4Code = 'CONTROL_GATE_SATISFIED';
  let gate4Detail = 'Watermarked access authorized; direct unwatermarked binary download blocked.';
  let approvalRequestId: string | undefined;

  if (action === 'DELETE') {
    if (doc.legal_hold === 1) {
      gate4Passed = false;
      gate4Code = 'LEGAL_HOLD_ACTIVE';
      gate4Detail = 'Deletion unconditionally blocked: document is under active LEGAL_HOLD.';
    } else if (doc.worm_locked_until_utc > now) {
      gate4Passed = false;
      gate4Code = 'WORM_LOCK_ACTIVE';
      gate4Detail = `Deletion blocked: WORM retention lock active until ${doc.worm_locked_until_utc}.`;
    } else {
      gate4Passed = false;
      gate4Code = 'DESTRUCTION_REQUIRES_COURT_ORDER';
      gate4Detail = 'Default deny: evidentiary deletion requires separate judicial disposal workflow.';
    }
  } else if (action === 'EXPORT' || (action === 'READ_PAYLOAD' && doc.classification === 'SECRET' && !isBreakGlass)) {
    const approved = db
      .prepare(
        `SELECT request_id, approver_id, expires_at_utc
         FROM ACCESS_REQUESTS
         WHERE tenant_id = ? AND case_id = ? AND doc_id = ? AND requester_id = ?
           AND status = 'APPROVED' AND approver_id IS NOT NULL AND approver_id != requester_id
           AND expires_at_utc > ?
           AND request_type IN ('EXPORT', 'READ')
         ORDER BY decided_at_utc DESC LIMIT 1`,
      )
      .get(actor.tenantId, doc.case_id, doc.doc_id, actor.userId, now) as
      | { request_id: string; approver_id: string; expires_at_utc: string }
      | undefined;

    if (!approved) {
      gate4Passed = false;
      gate4Code = action === 'EXPORT' ? 'EXPORT_APPROVAL_REQUIRED' : 'DUAL_APPROVAL_REQUIRED';
      gate4Detail =
        action === 'EXPORT'
          ? 'Court bundle/evidence export requires an active APPROVED ACCESS_REQUEST (approver != requester).'
          : 'SECRET classification payload access requires APPROVED ACCESS_REQUEST or justified BREAK_GLASS.';
    } else {
      approvalRequestId = approved.request_id;
      gate4Passed = true;
      gate4Code = 'APPROVED_REQUEST_VERIFIED';
      gate4Detail = `Verified non-self approval (${approved.request_id}) valid until ${approved.expires_at_utc}.`;
    }
  } else if (isBreakGlass && gate1Passed && gate3Passed) {
    gate4Passed = true;
    gate4Code = 'BREAK_GLASS_ALERT_ISSUED';
    gate4Detail = 'Emergency access allowed with watermark; Supervisor + Auditor review mandatory.';
  } else if (action === 'READ_METADATA') {
    gate4Passed = true;
    gate4Code = 'METADATA_ONLY_NO_PLAINTEXT';
    gate4Detail = 'Metadata envelope inspected without decrypting document payload.';
  } else if (action === 'INGEST') {
    gate4Passed = true;
    gate4Code = 'INGEST_SEAL_READY';
    gate4Detail = 'Intake passes policy gate; dual-hash + Ed25519 seal + WORM lock will apply.';
  }

  gates.push({
    gate: 4,
    nameEn: 'Approval, Hold & Watermark',
    nameHi: 'स्वीकृति, होल्ड और वॉटरमार्क',
    passed: gate4Passed,
    code: gate4Code,
    detail: gate4Detail,
  });

  // For BREAK_GLASS, bypass Gate 2 only if Gate 1 (not ADMIN/tenant) and Gate 3 (justification >= 25) passed
  const effectiveAllowed = isBreakGlass
    ? gate1Passed && gate3Passed && gate4Passed
    : gate1Passed && gate2Passed && gate3Passed && gate4Passed;

  const firstFailed = isBreakGlass && !gate3Passed ? gates[2] : gates.find((g) => !g.passed);
  const reasonCode = effectiveAllowed
    ? isBreakGlass
      ? 'ALLOW_BREAK_GLASS'
      : 'ALLOW_ALL_GATES'
    : firstFailed?.code ?? 'DEFAULT_DENY';

  const decision: AbacDecision = {
    allowed: effectiveAllowed,
    reasonCode,
    gates,
    requiresWatermark: action === 'READ_PAYLOAD' || action === 'EXPORT' || action === 'BREAK_GLASS',
    isBreakGlass: effectiveAllowed && isBreakGlass,
    reviewStatus: effectiveAllowed && isBreakGlass ? 'PENDING_SUPERVISOR_AUDITOR' : 'NOT_REQUIRED',
    approvalRequestId,
  };

  let grant: DecryptCapability | undefined;
  const targetVersionId = input.versionId ?? doc.current_version_id;
  if (
    effectiveAllowed &&
    targetVersionId &&
    (action === 'READ_PAYLOAD' || action === 'EXPORT' || action === 'BREAK_GLASS')
  ) {
    grant = registerDecryptCapability(actor, {
      tenantId: doc.tenant_id,
      caseId: doc.case_id,
      docId: doc.doc_id,
      versionId: targetVersionId,
    });
  }

  return { decision, grant };
}
