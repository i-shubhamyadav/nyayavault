/**
 * TOCTOU, Replay, Concurrency & Authentication Guards:
 * - scrypt password hashing & constant-time verification
 * - Hashed session tokens & CSRF token binding
 * - Atomic NONCES + idempotency key reservation (short TTL)
 * - State-machine guarded ACCESS_REQUESTS transitions (self-approval ban,
 *   optimistic lock_version, single terminal transition under concurrency)
 */
import crypto from 'node:crypto';
import { nowUtcIso, sha256Hex } from './canonical.ts';
import { appendAuditEventInTx } from './audit.ts';
import { withImmediateTransaction, type VaultDb } from './db.ts';
import {
  createSecurityError,
  type AccessRequestStatus,
  type AccessRequestType,
  type AuthenticatedActor,
  type Role,
} from './types.ts';

export const MAX_NONCE_TTL_SECONDS = 300;
export const SESSION_TTL_SECONDS = 8 * 60 * 60;

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexHash] = parts;
  const expected = Buffer.from(hexHash, 'hex');
  const derived = crypto.scryptSync(password, salt, expected.length);
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return crypto.timingSafeEqual(bufA, bufB);
}

export function createSession(
  db: VaultDb,
  userId: string,
  tenantId: string,
): { rawSessionToken: string; rawCsrfToken: string; expiresAtUtc: string } {
  const rawSessionToken = crypto.randomBytes(32).toString('base64url');
  const rawCsrfToken = crypto.randomBytes(24).toString('base64url');
  const sessionIdHash = sha256Hex(rawSessionToken);
  const csrfTokenHash = sha256Hex(rawCsrfToken);
  const createdAtUtc = nowUtcIso();
  const expiresAtUtc = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();

  db.prepare(
    `INSERT INTO SESSIONS (session_id_hash, tenant_id, user_id, csrf_token_hash, created_at_utc, expires_at_utc, revoked_at_utc, last_seen_at_utc)
     VALUES (?, ?, ?, ?, ?, ?, NULL, ?)`,
  ).run(sessionIdHash, tenantId, userId, csrfTokenHash, createdAtUtc, expiresAtUtc, createdAtUtc);

  return { rawSessionToken, rawCsrfToken, expiresAtUtc };
}

export function lookupSession(
  db: VaultDb,
  rawSessionToken: string,
): { actor: AuthenticatedActor; csrfTokenHash: string } | null {
  if (!rawSessionToken || rawSessionToken.length < 24) return null;
  const sessionIdHash = sha256Hex(rawSessionToken);
  const row = db
    .prepare(
      `SELECT s.session_id_hash, s.tenant_id, s.csrf_token_hash, s.expires_at_utc, s.revoked_at_utc,
              u.user_id, u.role, u.clearance_level, u.name_en, u.name_hi, u.email, u.badge_number, u.status
       FROM SESSIONS s
       JOIN USERS u ON u.user_id = s.user_id
       WHERE s.session_id_hash = ?`,
    )
    .get(sessionIdHash) as
    | {
        session_id_hash: string;
        tenant_id: string;
        csrf_token_hash: string;
        expires_at_utc: string;
        revoked_at_utc: string | null;
        user_id: string;
        role: Role;
        clearance_level: number;
        name_en: string;
        name_hi: string;
        email: string;
        badge_number: string;
        status: string;
      }
    | undefined;

  if (!row) return null;
  if (row.revoked_at_utc !== null) return null;
  if (row.status !== 'ACTIVE') return null;
  if (row.expires_at_utc <= nowUtcIso()) return null;

  return {
    actor: {
      userId: row.user_id,
      tenantId: row.tenant_id,
      role: row.role,
      clearanceLevel: row.clearance_level,
      nameEn: row.name_en,
      nameHi: row.name_hi,
      email: row.email,
      badgeNumber: row.badge_number,
      sessionIdHash: row.session_id_hash,
    },
    csrfTokenHash: row.csrf_token_hash,
  };
}

export function revokeSession(db: VaultDb, sessionIdHash: string, reason = 'LOGOUT'): void {
  const now = nowUtcIso();
  db.prepare(
    'UPDATE SESSIONS SET revoked_at_utc = ?, last_seen_at_utc = ?, ended_reason = ? WHERE session_id_hash = ? AND revoked_at_utc IS NULL',
  ).run(now, now, reason, sessionIdHash);
}

export function rotateCsrfTokenForSession(db: VaultDb, sessionIdHash: string): string {
  const rawCsrfToken = crypto.randomBytes(24).toString('base64url');
  const csrfTokenHash = sha256Hex(rawCsrfToken);
  db.prepare('UPDATE SESSIONS SET csrf_token_hash = ?, last_seen_at_utc = ? WHERE session_id_hash = ?').run(
    csrfTokenHash,
    nowUtcIso(),
    sessionIdHash,
  );
  return rawCsrfToken;
}

export function revokeAllUserSessions(db: VaultDb, userId: string, reason = 'PASSWORD_RESET'): void {
  const now = nowUtcIso();
  db.prepare(
    'UPDATE SESSIONS SET revoked_at_utc = ?, last_seen_at_utc = ?, ended_reason = ? WHERE user_id = ? AND revoked_at_utc IS NULL',
  ).run(now, now, reason, userId);
}

export function recordSessionActivity(
  db: VaultDb,
  params: {
    sessionIdHash: string;
    tenantId: string;
    userId: string;
    activityType: 'PAGE_VIEW' | 'ACTION';
    routeOrAction: string;
    detail?: string | null;
  },
): void {
  const now = nowUtcIso();
  db.prepare('UPDATE SESSIONS SET last_seen_at_utc = ? WHERE session_id_hash = ?').run(now, params.sessionIdHash);

  if (params.activityType === 'PAGE_VIEW') {
    const last = db
      .prepare(
        'SELECT route_or_action FROM SESSION_ACTIVITY WHERE session_id_hash = ? AND activity_type = ? ORDER BY activity_id DESC LIMIT 1',
      )
      .get(params.sessionIdHash, 'PAGE_VIEW') as unknown as { route_or_action: string } | undefined;
    if (last && last.route_or_action === params.routeOrAction) {
      return;
    }
  }

  db.prepare(
    `INSERT INTO SESSION_ACTIVITY (session_id_hash, tenant_id, user_id, activity_type, route_or_action, detail, occurred_at_utc)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    params.sessionIdHash,
    params.tenantId,
    params.userId,
    params.activityType,
    params.routeOrAction.slice(0, 160),
    params.detail ? params.detail.slice(0, 240) : null,
    now,
  );
}

/**
 * Atomic NONCE + Idempotency Key reservation under BEGIN IMMEDIATE lock.
 * Rejects replays, duplicate idempotency keys, low-entropy nonces, and excessive TTLs.
 */
export function reserveNonceAndIdempotency(
  db: VaultDb,
  params: {
    nonce: string;
    tenantId: string;
    actorId: string;
    actorRole: Role;
    routeKey: string;
    idempotencyKey: string;
    payloadHash: string;
    ttlSeconds?: number;
  },
): { nonce: string; idempotencyKey: string; expiresAtUtc: string } {
  const nonce = params.nonce?.trim() ?? '';
  const idempotencyKey = params.idempotencyKey?.trim() ?? '';
  const ttl = params.ttlSeconds ?? 120;

  if (nonce.length < 16 || !/^[A-Za-z0-9._-]+$/.test(nonce)) {
    throw createSecurityError(
      'INVALID_NONCE',
      'Request nonce must be at least 16 URL-safe characters.',
      400,
    );
  }
  if (idempotencyKey.length < 8 || !/^[A-Za-z0-9._-]+$/.test(idempotencyKey)) {
    throw createSecurityError(
      'INVALID_IDEMPOTENCY_KEY',
      'Idempotency-Key must be at least 8 URL-safe characters.',
      400,
    );
  }
  if (ttl < 5 || ttl > MAX_NONCE_TTL_SECONDS) {
    throw createSecurityError(
      'INVALID_NONCE_TTL',
      `Nonce TTL must be between 5 and ${MAX_NONCE_TTL_SECONDS} seconds.`,
      400,
    );
  }

  return withImmediateTransaction(db, () => {
    const existingNonce = db
      .prepare('SELECT nonce, route_key, actor_id FROM NONCES WHERE nonce = ?')
      .get(nonce) as { nonce: string; route_key: string; actor_id: string } | undefined;

    if (existingNonce) {
      appendAuditEventInTx(db, {
        tenantId: params.tenantId,
        actorId: params.actorId,
        actorRole: params.actorRole,
        action: 'NONCE_REPLAY_BLOCKED',
        targetType: 'ROUTE',
        targetId: params.routeKey,
        outcome: 'DENY',
        reasonCode: 'REPLAY_DETECTED',
        payload: { routeKey: params.routeKey, nonceHash: sha256Hex(nonce) },
      });
      throw createSecurityError('REPLAY_DETECTED', 'Nonce has already been consumed (replay blocked).', 409);
    }

    const existingIdem = db
      .prepare('SELECT idempotency_key FROM NONCES WHERE tenant_id = ? AND idempotency_key = ?')
      .get(params.tenantId, idempotencyKey) as { idempotency_key: string } | undefined;

    if (existingIdem) {
      appendAuditEventInTx(db, {
        tenantId: params.tenantId,
        actorId: params.actorId,
        actorRole: params.actorRole,
        action: 'IDEMPOTENCY_COLLISION_BLOCKED',
        targetType: 'ROUTE',
        targetId: params.routeKey,
        outcome: 'DENY',
        reasonCode: 'IDEMPOTENCY_CONFLICT',
        payload: { routeKey: params.routeKey, idempotencyKeyHash: sha256Hex(idempotencyKey) },
      });
      throw createSecurityError(
        'IDEMPOTENCY_CONFLICT',
        'Idempotency key has already been processed.',
        409,
      );
    }

    const now = nowUtcIso();
    const expiresAtUtc = new Date(Date.now() + ttl * 1000).toISOString();
    db.prepare(
      `INSERT INTO NONCES (nonce, tenant_id, actor_id, route_key, idempotency_key, payload_hash, created_at_utc, expires_at_utc, consumed_at_utc)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(nonce, params.tenantId, params.actorId, params.routeKey, idempotencyKey, params.payloadHash, now, expiresAtUtc, now);

    return { nonce, idempotencyKey, expiresAtUtc };
  });
}

export function createAccessRequest(
  db: VaultDb,
  params: {
    actor: AuthenticatedActor;
    caseId: string;
    docId: string;
    versionId?: string | null;
    requestType: AccessRequestType;
    purpose: string;
    justification: string;
    ttlHours?: number;
  },
): { requestId: string; status: AccessRequestStatus; reviewStatus: string } {
  const purpose = params.purpose.trim();
  const justification = params.justification.trim();
  if (purpose.length < 8) {
    throw createSecurityError('INVALID_PURPOSE', 'Purpose must be at least 8 characters.', 400);
  }
  if (params.requestType === 'BREAK_GLASS' && justification.length < 25) {
    throw createSecurityError(
      'BREAK_GLASS_JUSTIFICATION_TOO_SHORT',
      'BREAK_GLASS requests require justification of at least 25 characters.',
      400,
    );
  }

  return withImmediateTransaction(db, () => {
    const doc = db
      .prepare('SELECT doc_id, case_id, tenant_id FROM DOCUMENTS WHERE doc_id = ? AND tenant_id = ?')
      .get(params.docId, params.actor.tenantId) as { doc_id: string; case_id: string; tenant_id: string } | undefined;

    if (!doc || doc.case_id !== params.caseId) {
      throw createSecurityError('DOCUMENT_CASE_MISMATCH', 'Document does not belong to specified case.', 404);
    }

    const requestId = `req_${crypto.randomUUID().replace(/-/g, '')}`;
    const createdAtUtc = nowUtcIso();
    const expiresAtUtc = new Date(Date.now() + (params.ttlHours ?? 24) * 3600 * 1000).toISOString();
    const reviewStatus = params.requestType === 'BREAK_GLASS' ? 'PENDING_SUPERVISOR_AUDITOR' : 'NOT_REQUIRED';

    db.prepare(
      `INSERT INTO ACCESS_REQUESTS (
        request_id, tenant_id, case_id, doc_id, version_id, requester_id,
        request_type, purpose, justification, status, approver_id, decision_reason,
        decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
        lock_version, created_at_utc, expires_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, NULL, NULL, ?, NULL, NULL, 1, ?, ?)`,
    ).run(
      requestId,
      params.actor.tenantId,
      params.caseId,
      params.docId,
      params.versionId ?? null,
      params.actor.userId,
      params.requestType,
      purpose,
      justification,
      reviewStatus,
      createdAtUtc,
      expiresAtUtc,
    );

    appendAuditEventInTx(db, {
      tenantId: params.actor.tenantId,
      caseId: params.caseId,
      actorId: params.actor.userId,
      actorRole: params.actor.role,
      action: params.requestType === 'BREAK_GLASS' ? 'BREAK_GLASS_REQUESTED' : 'ACCESS_REQUEST_CREATED',
      targetType: 'ACCESS_REQUEST',
      targetId: requestId,
      outcome: params.requestType === 'BREAK_GLASS' ? 'ALERT' : 'INFO',
      reasonCode: params.requestType === 'BREAK_GLASS' ? 'MANDATORY_DUAL_REVIEW_FLAGGED' : 'PENDING_APPROVAL',
      payload: {
        docId: params.docId,
        requestType: params.requestType,
        purpose,
        justificationLength: justification.length,
        reviewStatus,
      },
    });

    return { requestId, status: 'PENDING' as AccessRequestStatus, reviewStatus };
  });
}

/**
 * State-machine & optimistic lock guarded approval/denial transition.
 * Enforces:
 * - Only SUPERVISOR or AUDITOR can decide (ADMIN cannot approve evidence access).
 * - approver_id !== requester_id (403 SELF_APPROVAL_FORBIDDEN).
 * - PENDING -> terminal state exactly once (409 on concurrent double-approve).
 */
export function decideAccessRequest(
  db: VaultDb,
  params: {
    requestId: string;
    approver: AuthenticatedActor;
    decision: 'APPROVED' | 'DENIED';
    reason: string;
  },
): { requestId: string; status: AccessRequestStatus; decidedAtUtc: string; lockVersion: number } {
  const reason = params.reason.trim();
  if (reason.length < 5) {
    throw createSecurityError('INVALID_DECISION_REASON', 'Decision reason must be at least 5 characters.', 400);
  }
  if (params.approver.role !== 'SUPERVISOR' && params.approver.role !== 'AUDITOR') {
    throw createSecurityError(
      'APPROVER_ROLE_FORBIDDEN',
      `Role ${params.approver.role} is not authorized to approve or deny access requests.`,
      403,
    );
  }

  return withImmediateTransaction(db, () => {
    const req = db
      .prepare('SELECT * FROM ACCESS_REQUESTS WHERE request_id = ? AND tenant_id = ?')
      .get(params.requestId, params.approver.tenantId) as
      | {
          request_id: string;
          case_id: string;
          doc_id: string;
          requester_id: string;
          request_type: AccessRequestType;
          status: AccessRequestStatus;
          lock_version: number;
          expires_at_utc: string;
        }
      | undefined;

    if (!req) {
      throw createSecurityError('ACCESS_REQUEST_NOT_FOUND', 'Access request not found.', 404);
    }

    if (req.requester_id === params.approver.userId) {
      appendAuditEventInTx(db, {
        tenantId: params.approver.tenantId,
        caseId: req.case_id,
        actorId: params.approver.userId,
        actorRole: params.approver.role,
        action: 'ACCESS_REQUEST_DECISION',
        targetType: 'ACCESS_REQUEST',
        targetId: req.request_id,
        outcome: 'DENY',
        reasonCode: 'SELF_APPROVAL_FORBIDDEN',
        payload: { attemptedDecision: params.decision },
      });
      throw createSecurityError(
        'SELF_APPROVAL_FORBIDDEN',
        'Separation of Duties: requester cannot approve or deny their own request.',
        403,
      );
    }

    if (req.status !== 'PENDING') {
      appendAuditEventInTx(db, {
        tenantId: params.approver.tenantId,
        caseId: req.case_id,
        actorId: params.approver.userId,
        actorRole: params.approver.role,
        action: 'ACCESS_REQUEST_DECISION',
        targetType: 'ACCESS_REQUEST',
        targetId: req.request_id,
        outcome: 'DENY',
        reasonCode: 'ALREADY_TERMINAL_STATE',
        payload: { currentStatus: req.status, attemptedDecision: params.decision },
      });
      throw createSecurityError(
        'REQUEST_ALREADY_DECIDED',
        `Access request is already in terminal state: ${req.status}.`,
        409,
      );
    }

    if (req.expires_at_utc <= nowUtcIso()) {
      db.prepare(
        "UPDATE ACCESS_REQUESTS SET status = 'EXPIRED', lock_version = lock_version + 1 WHERE request_id = ? AND status = 'PENDING' AND lock_version = ?",
      ).run(req.request_id, req.lock_version);
      throw createSecurityError('REQUEST_EXPIRED', 'Access request has expired.', 409);
    }

    const decidedAtUtc = nowUtcIso();
    const res = db
      .prepare(
        `UPDATE ACCESS_REQUESTS
         SET status = ?, approver_id = ?, decision_reason = ?, decided_at_utc = ?, lock_version = lock_version + 1
         WHERE request_id = ? AND status = 'PENDING' AND lock_version = ? AND requester_id != ?`,
      )
      .run(
        params.decision,
        params.approver.userId,
        reason,
        decidedAtUtc,
        req.request_id,
        req.lock_version,
        params.approver.userId,
      );

    if (Number(res.changes) !== 1) {
      throw createSecurityError(
        'CONCURRENT_STATE_CONFLICT',
        'Concurrent modification blocked: request already transitioned.',
        409,
      );
    }

    appendAuditEventInTx(db, {
      tenantId: params.approver.tenantId,
      caseId: req.case_id,
      actorId: params.approver.userId,
      actorRole: params.approver.role,
      action: params.decision === 'APPROVED' ? 'ACCESS_REQUEST_APPROVED' : 'ACCESS_REQUEST_DENIED',
      targetType: 'ACCESS_REQUEST',
      targetId: req.request_id,
      outcome: params.decision === 'APPROVED' ? 'ALLOW' : 'DENY',
      reasonCode: params.decision === 'APPROVED' ? 'APPROVED_BY_AUTHORIZED_OFFICER' : 'DENIED_BY_AUTHORIZED_OFFICER',
      payload: {
        docId: req.doc_id,
        requesterId: req.requester_id,
        requestType: req.request_type,
        reason,
        newLockVersion: req.lock_version + 1,
      },
    });

    return {
      requestId: req.request_id,
      status: params.decision,
      decidedAtUtc,
      lockVersion: req.lock_version + 1,
    };
  });
}

/**
 * Dual-sign-off post-incident review for BREAK_GLASS events (Supervisor + Auditor).
 */
export function recordBreakGlassReview(
  db: VaultDb,
  params: { requestId: string; reviewer: AuthenticatedActor; notes: string },
): { reviewStatus: string } {
  if (params.reviewer.role !== 'SUPERVISOR' && params.reviewer.role !== 'AUDITOR') {
    throw createSecurityError('REVIEW_ROLE_FORBIDDEN', 'Only SUPERVISOR or AUDITOR may complete break-glass review.', 403);
  }
  return withImmediateTransaction(db, () => {
    const req = db
      .prepare('SELECT request_id, case_id, request_type, supervisor_reviewed_by, auditor_reviewed_by, review_status FROM ACCESS_REQUESTS WHERE request_id = ? AND tenant_id = ?')
      .get(params.requestId, params.reviewer.tenantId) as
      | {
          request_id: string;
          case_id: string;
          request_type: string;
          supervisor_reviewed_by: string | null;
          auditor_reviewed_by: string | null;
          review_status: string;
        }
      | undefined;

    if (!req || req.request_type !== 'BREAK_GLASS') {
      throw createSecurityError('BREAK_GLASS_NOT_FOUND', 'Break-glass request not found.', 404);
    }

    const sup = params.reviewer.role === 'SUPERVISOR' ? params.reviewer.userId : req.supervisor_reviewed_by;
    const aud = params.reviewer.role === 'AUDITOR' ? params.reviewer.userId : req.auditor_reviewed_by;
    const nextStatus = sup && aud ? 'REVIEWED' : 'PENDING_SUPERVISOR_AUDITOR';

    db.prepare(
      'UPDATE ACCESS_REQUESTS SET supervisor_reviewed_by = ?, auditor_reviewed_by = ?, review_status = ?, lock_version = lock_version + 1 WHERE request_id = ?',
    ).run(sup, aud, nextStatus, req.request_id);

    appendAuditEventInTx(db, {
      tenantId: params.reviewer.tenantId,
      caseId: req.case_id,
      actorId: params.reviewer.userId,
      actorRole: params.reviewer.role,
      action: 'BREAK_GLASS_REVIEWED',
      targetType: 'ACCESS_REQUEST',
      targetId: req.request_id,
      outcome: 'INFO',
      reasonCode: nextStatus === 'REVIEWED' ? 'DUAL_REVIEW_COMPLETE' : 'PARTIAL_REVIEW_RECORDED',
      payload: { reviewerRole: params.reviewer.role, notes: params.notes.trim(), reviewStatus: nextStatus },
    });

    return { reviewStatus: nextStatus };
  });
}
