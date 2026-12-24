export type Role =
  | 'IO'
  | 'PROSECUTOR'
  | 'FORENSIC'
  | 'SUPERVISOR'
  | 'AUDITOR'
  | 'ADMIN';

export type Classification = 'STANDARD' | 'CONFIDENTIAL' | 'RESTRICTED' | 'SECRET';

export const CLASSIFICATION_RANK: Record<Classification, number> = {
  STANDARD: 1,
  CONFIDENTIAL: 2,
  RESTRICTED: 3,
  SECRET: 4,
};

export type MimeClass = 'PDF' | 'IMAGE' | 'TEXT' | 'JSON' | 'AUDIO' | 'ARCHIVE';

export type SigningDomain = 'INGEST_SEAL' | 'AUDIT_CHECKPOINT' | 'MANIFEST_SIG';

export type AccessAction = 'READ_METADATA' | 'READ_PAYLOAD' | 'EXPORT' | 'BREAK_GLASS' | 'DELETE' | 'INGEST';

export type AccessRequestType = 'READ' | 'EXPORT' | 'BREAK_GLASS' | 'LEGAL_HOLD_RELEASE';

export type AccessRequestStatus = 'PENDING' | 'APPROVED' | 'DENIED' | 'EXPIRED' | 'CANCELLED';

export type ReviewStatus = 'NOT_REQUIRED' | 'PENDING_SUPERVISOR_AUDITOR' | 'REVIEWED';

export type AuditOutcome = 'ALLOW' | 'DENY' | 'ALERT' | 'INFO';

export interface SecurityError extends Error {
  statusCode: number;
  code: string;
  details?: Record<string, unknown>;
}

export function createSecurityError(
  code: string,
  message: string,
  statusCode = 403,
  details?: Record<string, unknown>,
): SecurityError {
  const err = new Error(message) as SecurityError;
  err.name = 'SecurityError';
  err.code = code;
  err.statusCode = statusCode;
  err.details = details;
  return err;
}

export interface AuthenticatedActor {
  userId: string;
  tenantId: string;
  role: Role;
  clearanceLevel: number;
  nameEn: string;
  nameHi: string;
  email: string;
  badgeNumber: string;
  sessionIdHash: string;
}

export interface AbacGateResult {
  gate: 1 | 2 | 3 | 4;
  nameEn: string;
  nameHi: string;
  passed: boolean;
  code: string;
  detail: string;
}

export interface AbacDecision {
  allowed: boolean;
  reasonCode: string;
  gates: AbacGateResult[];
  requiresWatermark: boolean;
  isBreakGlass: boolean;
  reviewStatus: ReviewStatus;
  approvalRequestId?: string;
}

export interface PublicKeyEntry {
  kid: string;
  purpose: 'KEK' | SigningDomain;
  algorithm: 'AES-256-GCM' | 'Ed25519';
  status: 'ACTIVE' | 'RETIRED' | 'COMPROMISED';
  publicKeyPem: string | null;
  createdAtUtc: string;
  rotatedAtUtc: string | null;
}

export interface AuditVerificationFailure {
  type: 'SEQ_GAP' | 'GENESIS_HASH' | 'PREV_HASH' | 'PAYLOAD_HASH' | 'EVENT_HASH' | 'CHECKPOINT_HASH' | 'CHECKPOINT_LINK' | 'CHECKPOINT_MERKLE' | 'CHECKPOINT_SIG' | 'CHECKPOINT_KEY_DOMAIN' | 'CHECKPOINT_RANGE';
  seqNo?: number;
  checkpointId?: string;
  expected: string;
  actual: string;
  reason: string;
}

export interface AuditVerificationReport {
  valid: boolean;
  checkedEvents: number;
  checkedCheckpoints: number;
  headSeqNo: number;
  headEventHash: string | null;
  firstFailure: AuditVerificationFailure | null;
  verifiedAtUtc: string;
}
