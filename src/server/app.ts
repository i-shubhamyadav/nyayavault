/**
 * Hardened Express API server for NyayaVault.
 * Enforces strict CSP, no-store API headers, HttpOnly/Secure/SameSite=Strict
 * session cookies (+ in-memory Bearer compatibility), CSRF & Origin checks,
 * atomic NONCES + idempotency reservation on mutating/export/approval routes,
 * and strict server-side Separation of Duties.
 */
import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { evaluateFourGateAbac, type AbacTargetDocument } from './abac.ts';
import {
  appendAuditEvent,
  createAuditCheckpoint,
  verifyAuditChain,
} from './audit.ts';
import { buildEvidenceBundle } from './bundle.ts';
import { canonicalize, nowUtcIso, sha256Hex } from './canonical.ts';
import {
  __devOnlyRestoreAuditEventForTesting,
  __devOnlyUnsafeTamperForTesting,
  withImmediateTransaction,
  type VaultDb,
} from './db.ts';
import {
  constantTimeEqualHex,
  createAccessRequest,
  createSession,
  decideAccessRequest,
  hashPassword,
  lookupSession,
  recordBreakGlassReview,
  recordSessionActivity,
  reserveNonceAndIdempotency,
  revokeAllUserSessions,
  revokeSession,
  rotateCsrfTokenForSession,
  SESSION_TTL_SECONDS,
  verifyPassword,
} from './guards.ts';
import {
  getGoogleProjectId,
  isGoogleAuthConfigured,
  verifyFirebaseIdToken,
} from './googleAuth.ts';
import {
  decryptDocumentVersion,
  decryptLoginSnapshot,
  encryptAuxTextWithVersionDek,
  encryptDocumentPayload,
  encryptLoginSnapshot,
  getPublicKeyRegistry,
  rotateTenantKek,
  signCanonicalPayload,
  type StoredVersionCipherRow,
} from './kms.ts';
import {
  classifySmtpError,
  isSmtpConfigured,
  maskEmail,
  sendLoginOtpEmail,
  sendPasswordResetEmail,
  sendRegistrationOtpEmail,
  validateSmtpEnv,
  verifySmtpConnection,
} from './mailer.ts';
import { applyForensicWatermark, MAX_UPLOAD_BYTES, validateAndSanitizeIntake } from './sanitizer.ts';
import { DEFAULT_TENANT_ID } from './seed.ts';
import {
  createSecurityError,
  type AuthenticatedActor,
  type Classification,
  type MimeClass,
  type Role,
} from './types.ts';

declare global {
  namespace Express {
    interface Request {
      vaultActor?: AuthenticatedActor;
      vaultCsrfHash?: string;
      vaultSessionRaw?: string;
    }
  }
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const pair of cookieHeader.split(';')) {
    const idx = pair.indexOf('=');
    if (idx <= 0) continue;
    const key = pair.slice(0, idx).trim();
    const val = decodeURIComponent(pair.slice(idx + 1).trim());
    out[key] = val;
  }
  return out;
}

function setSessionCookie(res: Response, rawToken: string): void {
  res.setHeader(
    'Set-Cookie',
    `nv_session=${encodeURIComponent(rawToken)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL_SECONDS}`,
  );
}

function clearSessionCookie(res: Response): void {
  res.setHeader(
    'Set-Cookie',
    'nv_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0',
  );
}

function getClientErrorPayload(err: unknown): { status: number; body: Record<string, unknown> } {
  if (err && typeof err === 'object' && 'statusCode' in err && 'code' in err) {
    const se = err as { statusCode: number; code: string; message: string; details?: Record<string, unknown> };
    return {
      status: se.statusCode || 500,
      body: {
        error: se.message,
        code: se.code,
        ...(se.details ? { details: se.details } : {}),
      },
    };
  }
  if (err instanceof z.ZodError) {
    return {
      status: 400,
      body: {
        error: 'Request validation failed.',
        code: 'VALIDATION_ERROR',
        issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      },
    };
  }
  const message = err instanceof Error ? err.message : 'Internal server error';
  if (message.includes('LEGAL_HOLD_ACTIVE')) {
    return { status: 423, body: { error: 'Deletion blocked: LEGAL_HOLD is active.', code: 'LEGAL_HOLD_ACTIVE' } };
  }
  if (message.includes('WORM_LOCK_ACTIVE') || message.includes('DOC_VERSIONS_WORM_PROTECTED')) {
    return { status: 423, body: { error: 'Deletion blocked: WORM retention lock active.', code: 'WORM_LOCK_ACTIVE' } };
  }
  return { status: 500, body: { error: message, code: 'INTERNAL_ERROR' } };
}

function asyncHandler(fn: (req: Request, res: Response) => Promise<void> | void) {
  return (req: Request, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req, res)).catch(next);
  };
}

// Keep latest dev tamper snapshot strictly in server memory (disabled in production)
let activeTamperSnapshot: { seqNo: number; mutatedColumn: string; previousValue: string; target: string } | null = null;

export function createNyayaVaultApp(db: VaultDb): express.Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Strict security headers on every response (no wildcard CORS, strict CSP, no-store on /api)
  const googleProjectId = getGoogleProjectId();
  const firebaseOrigin = googleProjectId ? `https://${googleProjectId}.firebaseapp.com` : '';
  app.use((req, res, next) => {
    const scriptSrc = [
      "'self'",
      "'unsafe-inline'",
      'https://apis.google.com',
      'https://accounts.google.com',
    ].join(' ');
    const connectSrc = [
      "'self'",
      'https://identitytoolkit.googleapis.com',
      'https://securetoken.googleapis.com',
      'https://www.googleapis.com',
      'https://accounts.google.com',
      'https://apis.google.com',
      firebaseOrigin,
    ]
      .filter(Boolean)
      .join(' ');
    const frameSrc = ["'self'", 'https://accounts.google.com', firebaseOrigin].filter(Boolean).join(' ');
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'self'",
        `script-src ${scriptSrc}`,
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: blob: https://lh3.googleusercontent.com",
        "object-src 'none'",
        "base-uri 'self'",
        `connect-src ${connectSrc}`,
        `frame-src ${frameSrc}`,
        "form-action 'self'",
      ].join('; '),
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), interest-cohort=()');
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
    }
    next();
  });

  app.use(express.json({ limit: '8mb' }));

  // Origin check helper for mutating cookie-authenticated requests
  function verifyOrigin(req: Request): void {
    const origin = req.headers.origin;
    if (!origin) return;
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const forwardedHost = String(req.headers['x-forwarded-host'] ?? '').split(',')[0].trim().toLowerCase();
      const host = String(req.headers.host ?? '').toLowerCase();
      if (originHost !== host && (!forwardedHost || originHost !== forwardedHost)) {
        throw createSecurityError('ORIGIN_MISMATCH', `Cross-origin request rejected (${originHost}).`, 403);
      }
    } catch (err) {
      if ((err as { name?: string }).name === 'SecurityError') throw err;
      throw createSecurityError('INVALID_ORIGIN', 'Malformed Origin header.', 403);
    }
  }

  function extractRawSession(req: Request): string | null {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.nv_session) return cookies.nv_session;
    const auth = req.headers.authorization;
    if (auth && auth.startsWith('Bearer ')) {
      return auth.slice(7).trim();
    }
    return null;
  }

  const SKIP_ACTION_PATHS = new Set([
    '/api/auth/session-ping',
    '/api/auth/me',
    '/api/auth/sessions',
    '/api/auth/login-history',
    '/api/auth/logout',
    '/api/health',
  ]);

  function requireAuth(req: Request, res: Response, next: NextFunction): void {
    const raw = extractRawSession(req);
    if (!raw) {
      next(createSecurityError('UNAUTHENTICATED', 'Authentication required.', 401));
      return;
    }
    const session = lookupSession(db, raw);
    if (!session) {
      next(createSecurityError('SESSION_INVALID_OR_EXPIRED', 'Session is invalid, expired, or revoked.', 401));
      return;
    }
    req.vaultActor = session.actor;
    req.vaultCsrfHash = session.csrfTokenHash;
    req.vaultSessionRaw = raw;

    const reqPath = req.path;
    const reqMethod = req.method;
    if (!SKIP_ACTION_PATHS.has(reqPath)) {
      res.on('finish', () => {
        try {
          recordSessionActivity(db, {
            sessionIdHash: session.actor.sessionIdHash,
            tenantId: session.actor.tenantId,
            userId: session.actor.userId,
            activityType: 'ACTION',
            routeOrAction: `${reqMethod} ${reqPath}`,
            detail: `status=${res.statusCode}`,
          });
        } catch {
          // Never fail a completed HTTP response on telemetry logging
        }
      });
    }
    next();
  }

  function requireCsrfAndOrigin(req: Request, _res: Response, next: NextFunction): void {
    try {
      verifyOrigin(req);
      const token = String(req.headers['x-csrf-token'] ?? '');
      if (!token || !req.vaultCsrfHash || !constantTimeEqualHex(sha256Hex(token), req.vaultCsrfHash)) {
        throw createSecurityError('CSRF_TOKEN_INVALID', 'Missing or invalid X-CSRF-Token header.', 403);
      }
      next();
    } catch (err) {
      next(err);
    }
  }

  function enforceReplayGuard(req: Request, routeKey: string, bodyObj: unknown): void {
    const actor = req.vaultActor!;
    const nonce = String(req.headers['x-request-nonce'] ?? '');
    const idempotencyKey = String(req.headers['idempotency-key'] ?? '');
    reserveNonceAndIdempotency(db, {
      nonce,
      tenantId: actor.tenantId,
      actorId: actor.userId,
      actorRole: actor.role,
      routeKey,
      idempotencyKey,
      payloadHash: sha256Hex(canonicalize(bodyObj ?? {})),
      ttlSeconds: 120,
    });
  }

  function getDirectoryUsers(tenantId: string) {
    return db
      .prepare(
        `SELECT user_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, status
         FROM USERS WHERE tenant_id = ? ORDER BY clearance_level DESC, role ASC`,
      )
      .all(tenantId) as unknown as Array<Record<string, unknown>>;
  }

  // ---- Health ----
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'NyayaVault',
      nodeEnv: process.env.NODE_ENV ?? 'development',
      devTamperEnabled: process.env.NODE_ENV !== 'production',
      timestampUtc: nowUtcIso(),
    });
  });

  // Helper to sanitize a mandatory webcam snapshot (magic-byte + EXIF strip)
  function sanitizeMandatorySnapshot(snapshotBase64: string | undefined, snapshotMimeType?: string) {
    const b64 = snapshotBase64?.trim();
    if (!b64) {
      throw createSecurityError(
        'CAMERA_REQUIRED',
        'A live camera verification photo is mandatory to sign in or register.',
        400,
      );
    }
    const rawBuf = Buffer.from(b64.replace(/^data:image\/(jpeg|png);base64,/, ''), 'base64');
    if (rawBuf.length === 0 || rawBuf.length > 1_200_000) {
      throw createSecurityError('INVALID_SNAPSHOT_SIZE', 'Camera snapshot must be between 1 byte and 1.2 MB.', 400);
    }
    const isPng =
      rawBuf.length >= 8 && rawBuf[0] === 0x89 && rawBuf[1] === 0x50 && rawBuf[2] === 0x4e && rawBuf[3] === 0x47;
    const ext = isPng ? 'png' : 'jpg';
    const declaredMime = snapshotMimeType === 'image/png' || isPng ? 'image/png' : 'image/jpeg';
    const clean = validateAndSanitizeIntake({
      filename: `login_capture.${ext}`,
      declaredMimeType: declaredMime,
      rawBytes: rawBuf,
    });
    if (clean.mimeClass !== 'IMAGE') {
      throw createSecurityError('INVALID_SNAPSHOT_TYPE', 'Camera snapshot must be a valid JPEG or PNG image.', 400);
    }
    return clean;
  }

  function insertEncryptedLoginSnapshot(params: {
    tenantId: string;
    userId: string;
    sessionToken: string;
    plaintext: Buffer;
    mimeType: 'image/jpeg' | 'image/png';
    sizeBytes: number;
    sha256: string;
  }): { snapshotId: string; sha256: string; mimeType: string } {
    const sessionIdHash = sha256Hex(params.sessionToken);
    const enc = encryptLoginSnapshot(db, {
      tenantId: params.tenantId,
      userId: params.userId,
      sessionIdHash,
      plaintext: params.plaintext,
    });
    const snapshotId = `snp_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
    db.prepare(
      `INSERT INTO LOGIN_SNAPSHOTS (
        snapshot_id, tenant_id, user_id, session_id_hash, mime_type, size_bytes, sha256,
        ciphertext_b64, iv_b64, auth_tag_b64, wrapped_dek_b64, dek_wrap_iv_b64, dek_wrap_tag_b64,
        dek_kek_id, aad_string, captured_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      snapshotId,
      params.tenantId,
      params.userId,
      sessionIdHash,
      params.mimeType,
      params.sizeBytes,
      params.sha256,
      enc.ciphertextB64,
      enc.ivB64,
      enc.authTagB64,
      enc.wrappedDekB64,
      enc.dekWrapIvB64,
      enc.dekWrapTagB64,
      enc.dekKekId,
      enc.aadString,
      nowUtcIso(),
    );
    return { snapshotId, sha256: params.sha256, mimeType: params.mimeType };
  }

  function computeOtpHash(challengeId: string, otpSalt: string, otp: string): string {
    return sha256Hex(`${challengeId}:${otpSalt}:${otp}`);
  }

  // ---- Auth Routes ----
  // Safe public status check so UI can warn honestly when SMTP env vars are not set (field names only, zero secrets)
  app.get('/api/auth/email-status', (_req, res) => {
    const validation = validateSmtpEnv();
    const configured = isSmtpConfigured();
    res.json({
      smtpConfigured: configured,
      googleAuthEnabled: isGoogleAuthConfigured(),
      missingFields: configured ? [] : validation.missingFields,
      invalidFields: configured ? [] : validation.invalidFields,
    });
  });

  // Google Sign-In (verified server-side RS256 ID token + MANDATORY live camera snapshot)
  app.post(
    '/api/auth/google',
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z
        .object({
          idToken: z.string().min(10).max(8192),
          department: z.string().min(2).max(120).optional(),
          snapshotBase64: z.string().optional(),
          snapshotMimeType: z.enum(['image/jpeg', 'image/png']).optional(),
        })
        .parse(req.body);

      // Camera photo remains strictly mandatory for Google sign-in as well
      const cleanSnap = sanitizeMandatorySnapshot(parsed.snapshotBase64, parsed.snapshotMimeType);

      // Cryptographically verify Google/Firebase ID token on the server (never trust client email)
      const identity = await verifyFirebaseIdToken(parsed.idToken);
      const now = nowUtcIso();
      const dept = (parsed.department?.trim() || 'Investigation Unit').slice(0, 120);

      type GoogleUserRow = {
        user_id: string;
        tenant_id: string;
        role: Role;
        clearance_level: number;
        name_en: string;
        name_hi: string;
        email: string;
        badge_number: string;
        status: string;
      };

      const outcome = withImmediateTransaction(db, () => {
        let user = db
          .prepare('SELECT user_id, tenant_id, role, clearance_level, name_en, name_hi, email, badge_number, status FROM USERS WHERE email = ?')
          .get(identity.email) as unknown as GoogleUserRow | undefined;

        let isNewUser = false;
        if (user) {
          if (user.status !== 'ACTIVE') {
            return { error: createSecurityError('USER_NOT_ACTIVE', 'Account is not active.', 403) };
          }
        } else {
          isNewUser = true;
          const userId = `usr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
          const badge = `OFF-G${crypto.randomBytes(2).toString('hex').toUpperCase()}-${new Date().getFullYear()}`;
          // Random unguessable password hash so password login cannot be guessed for Google-created accounts
          const randomPasswordHash = hashPassword(crypto.randomBytes(32).toString('base64url'));
          db.prepare(
            `INSERT INTO USERS (user_id, tenant_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, password_hash, status, created_at_utc)
             VALUES (?, ?, ?, ?, ?, 'IO', ?, ?, ?, 2, ?, 'ACTIVE', ?)`,
          ).run(userId, DEFAULT_TENANT_ID, identity.email, identity.name, identity.name, badge, dept, dept, randomPasswordHash, now);

          user = {
            user_id: userId,
            tenant_id: DEFAULT_TENANT_ID,
            role: 'IO',
            clearance_level: 2,
            name_en: identity.name,
            name_hi: identity.name,
            email: identity.email,
            badge_number: badge,
            status: 'ACTIVE',
          };
        }

        const sess = createSession(db, user.user_id, user.tenant_id);
        const snap = insertEncryptedLoginSnapshot({
          tenantId: user.tenant_id,
          userId: user.user_id,
          sessionToken: sess.rawSessionToken,
          plaintext: cleanSnap.sanitizedBytes,
          mimeType: cleanSnap.mimeType === 'image/png' ? 'image/png' : 'image/jpeg',
          sizeBytes: cleanSnap.sanitizedSizeBytes,
          sha256: cleanSnap.sanitizedSha256,
        });

        return { ok: true as const, user, isNewUser, sess, snap };
      });

      if ('error' in outcome && outcome.error) {
        throw outcome.error;
      }

      setSessionCookie(res, outcome.sess.rawSessionToken);

      if (outcome.isNewUser) {
        appendAuditEvent(db, {
          tenantId: outcome.user.tenant_id,
          actorId: outcome.user.user_id,
          actorRole: outcome.user.role,
          action: 'GOOGLE_USER_REGISTERED',
          targetType: 'USER',
          targetId: outcome.user.user_id,
          outcome: 'ALLOW',
          reasonCode: 'GOOGLE_VERIFIED_SIGNUP',
          payload: {
            email: outcome.user.email,
            provider: identity.provider,
            snapshotId: outcome.snap.snapshotId,
            hasCameraCapture: true,
          },
        });
      }

      appendAuditEvent(db, {
        tenantId: outcome.user.tenant_id,
        actorId: outcome.user.user_id,
        actorRole: outcome.user.role,
        action: 'SESSION_LOGIN',
        targetType: 'USER',
        targetId: outcome.user.user_id,
        outcome: 'ALLOW',
        reasonCode: 'GOOGLE_VERIFIED_AND_CAMERA_OK',
        payload: {
          email: outcome.user.email,
          provider: identity.provider,
          snapshotId: outcome.snap.snapshotId,
          snapshotSha256: outcome.snap.sha256,
          isNewUser: outcome.isNewUser,
          hasCameraCapture: true,
        },
      });

      res.status(outcome.isNewUser ? 201 : 200).json({
        user: {
          userId: outcome.user.user_id,
          tenantId: outcome.user.tenant_id,
          role: outcome.user.role,
          clearanceLevel: outcome.user.clearance_level,
          nameEn: outcome.user.name_en,
          nameHi: outcome.user.name_hi,
          email: outcome.user.email,
          badgeNumber: outcome.user.badge_number,
        },
        csrfToken: outcome.sess.rawCsrfToken,
        sessionToken: outcome.sess.rawSessionToken,
        snapshotId: outcome.snap.snapshotId,
        isNewUser: outcome.isNewUser,
        authMethod: 'GOOGLE',
      });
    }),
  );

  // Safe ADMIN-only SMTP connection test (never exposes credentials)
  app.post(
    '/api/admin/smtp/verify',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler(async (req, res) => {
      const actor = req.vaultActor!;
      if (actor.role !== 'ADMIN') {
        throw createSecurityError('ADMIN_ROLE_REQUIRED', 'Only ADMIN may run the SMTP connection check.', 403);
      }
      const result = await verifySmtpConnection();
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'SMTP_CONNECTION_CHECK',
        targetType: 'SYSTEM',
        targetId: 'SMTP',
        outcome: result.ok ? 'ALLOW' : 'DENY',
        reasonCode: result.code,
        payload: { latencyMs: result.latencyMs, missingFields: result.missingFields ?? [], invalidFields: result.invalidFields ?? [] },
      });
      res.status(result.ok ? 200 : 503).json(result);
    }),
  );

  // Step 1: Verify email + password + MANDATORY camera photo, then send real 6-digit OTP via SMTP (fail closed)
  app.post(
    '/api/auth/login',
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z
        .object({
          email: z.string().email(),
          password: z.string().min(1),
          snapshotBase64: z.string().optional(),
          snapshotMimeType: z.enum(['image/jpeg', 'image/png']).optional(),
        })
        .parse(req.body);

      const normalizedEmail = parsed.email.toLowerCase().trim();
      const user = db
        .prepare('SELECT * FROM USERS WHERE email = ? AND status = ?')
        .get(normalizedEmail, 'ACTIVE') as unknown as
        | {
            user_id: string;
            tenant_id: string;
            role: Role;
            clearance_level: number;
            name_en: string;
            name_hi: string;
            email: string;
            badge_number: string;
            password_hash: string;
          }
        | undefined;

      if (!parsed.snapshotBase64?.trim()) {
        appendAuditEvent(db, {
          tenantId: user?.tenant_id ?? DEFAULT_TENANT_ID,
          actorId: user?.user_id ?? 'unknown',
          actorRole: user?.role ?? 'SYSTEM',
          action: 'SESSION_LOGIN_FAILED',
          targetType: 'USER',
          targetId: normalizedEmail,
          outcome: 'DENY',
          reasonCode: 'CAMERA_SNAPSHOT_REQUIRED',
          payload: { email: normalizedEmail, hasCameraCapture: false },
        });
        throw createSecurityError(
          'CAMERA_REQUIRED',
          'A live camera verification photo is mandatory to sign in.',
          400,
        );
      }

      if (!user || !verifyPassword(parsed.password, user.password_hash)) {
        appendAuditEvent(db, {
          tenantId: user?.tenant_id ?? DEFAULT_TENANT_ID,
          actorId: user?.user_id ?? 'unknown',
          actorRole: user?.role ?? 'SYSTEM',
          action: 'SESSION_LOGIN_FAILED',
          targetType: 'USER',
          targetId: normalizedEmail,
          outcome: 'DENY',
          reasonCode: 'INVALID_CREDENTIALS',
          payload: { email: normalizedEmail, hasCameraCapture: true },
        });
        throw createSecurityError('INVALID_CREDENTIALS', 'Invalid email or password.', 401);
      }

      const cleanSnap = sanitizeMandatorySnapshot(parsed.snapshotBase64, parsed.snapshotMimeType);
      const challengeId = `otp_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
      const otpSalt = crypto.randomBytes(16).toString('hex');
      const otpCode = String(crypto.randomInt(100000, 1_000_000));
      const otpHash = computeOtpHash(challengeId, otpSalt, otpCode);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 60_000).toISOString();

      // Envelope-encrypt pending camera photo under challengeId AAD context (zero plaintext on disk)
      const pendingEnc = encryptLoginSnapshot(db, {
        tenantId: user.tenant_id,
        userId: user.user_id,
        sessionIdHash: challengeId,
        plaintext: cleanSnap.sanitizedBytes,
      });

      const smtpReady = isSmtpConfigured();
      if (!smtpReady) {
        appendAuditEvent(db, {
          tenantId: user.tenant_id,
          actorId: user.user_id,
          actorRole: user.role,
          action: 'LOGIN_OTP_FAILED',
          targetType: 'USER',
          targetId: user.user_id,
          outcome: 'DENY',
          reasonCode: 'SMTP_NOT_CONFIGURED',
          payload: { email: user.email, hasCameraCapture: true },
        });
        throw createSecurityError(
          'SMTP_NOT_CONFIGURED',
          'Real email OTP server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, SMTP_FROM_NAME) is not configured. Login is blocked until SMTP is configured.',
          503,
        );
      }

      try {
        await sendLoginOtpEmail({
          to: user.email,
          code: otpCode,
          officerName: user.name_en,
          expiresMinutes: 5,
          challengeId,
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        appendAuditEvent(db, {
          tenantId: user.tenant_id,
          actorId: user.user_id,
          actorRole: user.role,
          action: 'LOGIN_OTP_FAILED',
          targetType: 'USER',
          targetId: user.user_id,
          outcome: 'DENY',
          reasonCode: classified.code,
          payload: { email: user.email, challengeId },
        });
        throw createSecurityError(classified.code, classified.message, 502);
      }

      db.prepare(
        `INSERT INTO LOGIN_OTP_CHALLENGES (
          challenge_id, tenant_id, user_id, email, otp_hash, otp_salt,
          pending_snapshot_ciphertext_b64, pending_snapshot_iv_b64, pending_snapshot_auth_tag_b64,
          pending_snapshot_wrapped_dek_b64, pending_snapshot_dek_wrap_iv_b64, pending_snapshot_dek_wrap_tag_b64,
          pending_snapshot_dek_kek_id, pending_snapshot_aad_string, pending_snapshot_mime_type,
          pending_snapshot_size_bytes, pending_snapshot_sha256,
          attempts, max_attempts, created_at_utc, last_sent_at_utc, expires_at_utc, consumed_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 5, ?, ?, ?, NULL)`,
      ).run(
        challengeId,
        user.tenant_id,
        user.user_id,
        user.email,
        otpHash,
        otpSalt,
        pendingEnc.ciphertextB64,
        pendingEnc.ivB64,
        pendingEnc.authTagB64,
        pendingEnc.wrappedDekB64,
        pendingEnc.dekWrapIvB64,
        pendingEnc.dekWrapTagB64,
        pendingEnc.dekKekId,
        pendingEnc.aadString,
        cleanSnap.mimeType,
        cleanSnap.sanitizedSizeBytes,
        cleanSnap.sanitizedSha256,
        now,
        now,
        expiresAtUtc,
      );

      appendAuditEvent(db, {
        tenantId: user.tenant_id,
        actorId: user.user_id,
        actorRole: user.role,
        action: 'LOGIN_OTP_ISSUED',
        targetType: 'USER',
        targetId: user.user_id,
        outcome: 'INFO',
        reasonCode: 'OTP_SENT_SMTP',
        payload: {
          email: user.email,
          challengeId,
          delivery: 'SMTP',
          hasCameraCapture: true,
          snapshotSha256: cleanSnap.sanitizedSha256,
          expiresAtUtc,
        },
      });

      res.json({
        otpRequired: true,
        challengeId,
        maskedEmail: maskEmail(user.email),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: 'SMTP',
      });
    }),
  );

  // Step 2: Verify 6-digit OTP -> re-bind encrypted camera snapshot to real session -> issue HttpOnly cookie
  app.post(
    '/api/auth/login/verify-otp',
    asyncHandler((req, res) => {
      verifyOrigin(req);
      const parsed = z
        .object({
          challengeId: z.string().min(8),
          otp: z.string().regex(/^\d{6}$/, 'OTP must be a 6-digit number.'),
        })
        .parse(req.body);

      const now = nowUtcIso();
      type ChallengeRow = {
        challenge_id: string;
        tenant_id: string;
        user_id: string;
        email: string;
        otp_hash: string;
        otp_salt: string;
        pending_snapshot_ciphertext_b64: string;
        pending_snapshot_iv_b64: string;
        pending_snapshot_auth_tag_b64: string;
        pending_snapshot_wrapped_dek_b64: string;
        pending_snapshot_dek_wrap_iv_b64: string;
        pending_snapshot_dek_wrap_tag_b64: string;
        pending_snapshot_dek_kek_id: string;
        pending_snapshot_aad_string: string;
        pending_snapshot_mime_type: 'image/jpeg' | 'image/png';
        pending_snapshot_size_bytes: number;
        pending_snapshot_sha256: string;
        attempts: number;
        max_attempts: number;
        expires_at_utc: string;
        consumed_at_utc: string | null;
      };

      const outcome = withImmediateTransaction(db, () => {
        const ch = db
          .prepare('SELECT * FROM LOGIN_OTP_CHALLENGES WHERE challenge_id = ?')
          .get(parsed.challengeId) as unknown as ChallengeRow | undefined;

        if (!ch) {
          return { error: createSecurityError('OTP_CHALLENGE_NOT_FOUND', 'OTP challenge not found.', 400) };
        }
        if (ch.consumed_at_utc !== null) {
          return { error: createSecurityError('OTP_ALREADY_USED', 'This OTP challenge was already used.', 409) };
        }
        if (ch.expires_at_utc <= now) {
          return { error: createSecurityError('OTP_EXPIRED', 'OTP has expired. Please sign in again.', 409) };
        }
        if (ch.attempts >= ch.max_attempts) {
          return { error: createSecurityError('OTP_MAX_ATTEMPTS', 'Too many invalid OTP attempts. Please restart login.', 429) };
        }

        const expected = computeOtpHash(ch.challenge_id, ch.otp_salt, parsed.otp);
        if (!constantTimeEqualHex(expected, ch.otp_hash)) {
          const nextAttempts = ch.attempts + 1;
          db.prepare('UPDATE LOGIN_OTP_CHALLENGES SET attempts = ? WHERE challenge_id = ?').run(
            nextAttempts,
            ch.challenge_id,
          );
          return {
            mismatch: true as const,
            challenge: ch,
            remainingAttempts: Math.max(0, ch.max_attempts - nextAttempts),
          };
        }

        const user = db
          .prepare("SELECT * FROM USERS WHERE user_id = ? AND status = 'ACTIVE'")
          .get(ch.user_id) as unknown as
          | {
              user_id: string;
              tenant_id: string;
              role: Role;
              clearance_level: number;
              name_en: string;
              name_hi: string;
              email: string;
              badge_number: string;
            }
          | undefined;
        if (!user) {
          return { error: createSecurityError('USER_NOT_ACTIVE', 'Account is not active.', 403) };
        }

        // Consume OTP atomically so parallel replays can never succeed
        db.prepare('UPDATE LOGIN_OTP_CHALLENGES SET consumed_at_utc = ? WHERE challenge_id = ? AND consumed_at_utc IS NULL').run(
          now,
          ch.challenge_id,
        );

        const sess = createSession(db, user.user_id, user.tenant_id);
        const plainSnap = decryptLoginSnapshot(db, {
          tenant_id: ch.tenant_id,
          user_id: ch.user_id,
          session_id_hash: ch.challenge_id,
          ciphertext_b64: ch.pending_snapshot_ciphertext_b64,
          iv_b64: ch.pending_snapshot_iv_b64,
          auth_tag_b64: ch.pending_snapshot_auth_tag_b64,
          wrapped_dek_b64: ch.pending_snapshot_wrapped_dek_b64,
          dek_wrap_iv_b64: ch.pending_snapshot_dek_wrap_iv_b64,
          dek_wrap_tag_b64: ch.pending_snapshot_dek_wrap_tag_b64,
          dek_kek_id: ch.pending_snapshot_dek_kek_id,
          aad_string: ch.pending_snapshot_aad_string,
        });
        let snap: { snapshotId: string; sha256: string; mimeType: string };
        try {
          snap = insertEncryptedLoginSnapshot({
            tenantId: user.tenant_id,
            userId: user.user_id,
            sessionToken: sess.rawSessionToken,
            plaintext: plainSnap,
            mimeType: ch.pending_snapshot_mime_type,
            sizeBytes: ch.pending_snapshot_size_bytes,
            sha256: ch.pending_snapshot_sha256,
          });
        } finally {
          plainSnap.fill(0);
        }

        return { ok: true as const, user, sess, snap, challengeId: ch.challenge_id };
      });

      if ('error' in outcome && outcome.error) {
        throw outcome.error;
      }

      if ('mismatch' in outcome && outcome.mismatch) {
        appendAuditEvent(db, {
          tenantId: outcome.challenge.tenant_id,
          actorId: outcome.challenge.user_id,
          actorRole: 'SYSTEM',
          action: 'LOGIN_OTP_FAILED',
          targetType: 'USER',
          targetId: outcome.challenge.user_id,
          outcome: 'DENY',
          reasonCode: 'INVALID_OTP',
          payload: {
            email: outcome.challenge.email,
            challengeId: outcome.challenge.challenge_id,
            remainingAttempts: outcome.remainingAttempts,
          },
        });
        throw createSecurityError(
          'INVALID_OTP',
          `Invalid 6-digit OTP. ${outcome.remainingAttempts} attempt(s) remaining.`,
          401,
          { remainingAttempts: outcome.remainingAttempts },
        );
      }

      setSessionCookie(res, outcome.sess.rawSessionToken);
      appendAuditEvent(db, {
        tenantId: outcome.user.tenant_id,
        actorId: outcome.user.user_id,
        actorRole: outcome.user.role,
        action: 'SESSION_LOGIN',
        targetType: 'USER',
        targetId: outcome.user.user_id,
        outcome: 'INFO',
        reasonCode: 'SCRYPT_CAMERA_OTP_VERIFIED',
        payload: {
          email: outcome.user.email,
          badge: outcome.user.badge_number,
          challengeId: outcome.challengeId,
          hasCameraCapture: true,
          snapshotId: outcome.snap.snapshotId,
          snapshotSha256: outcome.snap.sha256,
        },
      });

      res.json({
        user: {
          userId: outcome.user.user_id,
          tenantId: outcome.user.tenant_id,
          role: outcome.user.role,
          clearanceLevel: outcome.user.clearance_level,
          nameEn: outcome.user.name_en,
          nameHi: outcome.user.name_hi,
          email: outcome.user.email,
          badgeNumber: outcome.user.badge_number,
        },
        csrfToken: outcome.sess.rawCsrfToken,
        sessionToken: outcome.sess.rawSessionToken,
        expiresAtUtc: outcome.sess.expiresAtUtc,
        snapshotId: outcome.snap.snapshotId,
        directory: getDirectoryUsers(outcome.user.tenant_id),
      });
    }),
  );

  // Resend OTP with 30-second cooldown
  app.post(
    '/api/auth/login/resend-otp',
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({ challengeId: z.string().min(8) }).parse(req.body);
      const ch = db
        .prepare('SELECT challenge_id, tenant_id, user_id, email, last_sent_at_utc, consumed_at_utc FROM LOGIN_OTP_CHALLENGES WHERE challenge_id = ?')
        .get(parsed.challengeId) as unknown as
        | {
            challenge_id: string;
            tenant_id: string;
            user_id: string;
            email: string;
            last_sent_at_utc: string;
            consumed_at_utc: string | null;
          }
        | undefined;

      if (!ch || ch.consumed_at_utc !== null) {
        throw createSecurityError('OTP_CHALLENGE_INVALID', 'OTP challenge is invalid or already used.', 400);
      }

      const elapsedMs = Date.now() - new Date(ch.last_sent_at_utc).getTime();
      if (elapsedMs < 30_000) {
        const waitSec = Math.ceil((30_000 - elapsedMs) / 1000);
        throw createSecurityError('OTP_RESEND_COOLDOWN', `Please wait ${waitSec}s before requesting another OTP.`, 429);
      }

      const user = db.prepare('SELECT name_en, role FROM USERS WHERE user_id = ?').get(ch.user_id) as unknown as
        | { name_en: string; role: Role }
        | undefined;

      const otpSalt = crypto.randomBytes(16).toString('hex');
      const otpCode = String(crypto.randomInt(100000, 1_000_000));
      const otpHash = computeOtpHash(ch.challenge_id, otpSalt, otpCode);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 60_000).toISOString();
      const smtpReady = isSmtpConfigured();

      if (!smtpReady) {
        throw createSecurityError(
          'SMTP_NOT_CONFIGURED',
          'Real email OTP server is not configured. OTP cannot be resent.',
          503,
        );
      }

      try {
        await sendLoginOtpEmail({
          to: ch.email,
          code: otpCode,
          officerName: user?.name_en ?? 'Officer',
          expiresMinutes: 5,
          challengeId: ch.challenge_id,
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        throw createSecurityError(classified.code, classified.message, 502);
      }

      db.prepare(
        'UPDATE LOGIN_OTP_CHALLENGES SET otp_hash = ?, otp_salt = ?, attempts = 0, last_sent_at_utc = ?, expires_at_utc = ? WHERE challenge_id = ?',
      ).run(otpHash, otpSalt, now, expiresAtUtc, ch.challenge_id);

      appendAuditEvent(db, {
        tenantId: ch.tenant_id,
        actorId: ch.user_id,
        actorRole: user?.role ?? 'SYSTEM',
        action: 'LOGIN_OTP_RESENT',
        targetType: 'USER',
        targetId: ch.user_id,
        outcome: 'INFO',
        reasonCode: 'OTP_RESENT_SMTP',
        payload: { email: ch.email, challengeId: ch.challenge_id, expiresAtUtc },
      });

      res.json({
        ok: true,
        challengeId: ch.challenge_id,
        maskedEmail: maskEmail(ch.email),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: 'SMTP',
      });
    }),
  );

  // Step 1 of Registration: Validate details + mandatory camera photo, send real OTP to email.
  // Account is NOT created in USERS until Step 2 verifies the OTP from the real email inbox!
  app.post(
    '/api/auth/register',
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z
        .object({
          name: z.string().min(2).max(120),
          email: z.string().email(),
          password: z.string().min(8).max(128),
          department: z.string().min(2).max(120).optional(),
          snapshotBase64: z.string().optional(),
          snapshotMimeType: z.enum(['image/jpeg', 'image/png']).optional(),
        })
        .parse(req.body);

      const normalizedEmail = parsed.email.toLowerCase().trim();
      const existing = db.prepare('SELECT user_id FROM USERS WHERE email = ?').get(normalizedEmail);
      if (existing) {
        throw createSecurityError('EMAIL_EXISTS', 'An account with this email ID already exists.', 409);
      }

      const cleanSnap = sanitizeMandatorySnapshot(parsed.snapshotBase64, parsed.snapshotMimeType);

      if (!isSmtpConfigured()) {
        const validation = validateSmtpEnv();
        throw createSecurityError(
          'SMTP_NOT_CONFIGURED',
          'Real email OTP server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, SMTP_FROM_NAME) is not configured. Account creation is blocked until SMTP is configured.',
          503,
          { missingFields: validation.missingFields, invalidFields: validation.invalidFields },
        );
      }

      const challengeId = `reg_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
      const otpSalt = crypto.randomBytes(16).toString('hex');
      const otpCode = String(crypto.randomInt(100000, 1_000_000));
      const otpHash = computeOtpHash(challengeId, otpSalt, otpCode);
      const passwordHash = hashPassword(parsed.password);
      const dept = (parsed.department?.trim() || 'Investigation Unit').slice(0, 120);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 60_000).toISOString();

      const pendingEnc = encryptLoginSnapshot(db, {
        tenantId: DEFAULT_TENANT_ID,
        userId: challengeId,
        sessionIdHash: challengeId,
        plaintext: cleanSnap.sanitizedBytes,
      });

      try {
        await sendRegistrationOtpEmail({
          to: normalizedEmail,
          code: otpCode,
          officerName: parsed.name.trim(),
          expiresMinutes: 5,
          challengeId,
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        appendAuditEvent(db, {
          tenantId: DEFAULT_TENANT_ID,
          actorId: 'unknown',
          actorRole: 'SYSTEM',
          action: 'REGISTER_OTP_FAILED',
          targetType: 'USER',
          targetId: normalizedEmail,
          outcome: 'DENY',
          reasonCode: classified.code,
          payload: { email: normalizedEmail },
        });
        throw createSecurityError(classified.code, classified.message, 502);
      }

      db.prepare(
        `INSERT INTO PENDING_REGISTRATIONS (
          challenge_id, tenant_id, name, email, department, password_hash, otp_hash, otp_salt,
          pending_snapshot_ciphertext_b64, pending_snapshot_iv_b64, pending_snapshot_auth_tag_b64,
          pending_snapshot_wrapped_dek_b64, pending_snapshot_dek_wrap_iv_b64, pending_snapshot_dek_wrap_tag_b64,
          pending_snapshot_dek_kek_id, pending_snapshot_aad_string, pending_snapshot_mime_type,
          pending_snapshot_size_bytes, pending_snapshot_sha256,
          attempts, max_attempts, created_at_utc, last_sent_at_utc, expires_at_utc, consumed_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 5, ?, ?, ?, NULL)`,
      ).run(
        challengeId,
        DEFAULT_TENANT_ID,
        parsed.name.trim(),
        normalizedEmail,
        dept,
        passwordHash,
        otpHash,
        otpSalt,
        pendingEnc.ciphertextB64,
        pendingEnc.ivB64,
        pendingEnc.authTagB64,
        pendingEnc.wrappedDekB64,
        pendingEnc.dekWrapIvB64,
        pendingEnc.dekWrapTagB64,
        pendingEnc.dekKekId,
        pendingEnc.aadString,
        cleanSnap.mimeType,
        cleanSnap.sanitizedSizeBytes,
        cleanSnap.sanitizedSha256,
        now,
        now,
        expiresAtUtc,
      );

      appendAuditEvent(db, {
        tenantId: DEFAULT_TENANT_ID,
        actorId: 'unknown',
        actorRole: 'SYSTEM',
        action: 'REGISTER_OTP_ISSUED',
        targetType: 'USER',
        targetId: normalizedEmail,
        outcome: 'INFO',
        reasonCode: 'OTP_SENT_SMTP',
        payload: { email: normalizedEmail, challengeId, hasCameraCapture: true, expiresAtUtc },
      });

      res.json({
        otpRequired: true,
        challengeId,
        maskedEmail: maskEmail(normalizedEmail),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: 'SMTP',
      });
    }),
  );

  // Step 2 of Registration: Verify real email OTP -> ONLY NOW create USERS account + session + sealed snapshot
  app.post(
    '/api/auth/register/verify-otp',
    asyncHandler((req, res) => {
      verifyOrigin(req);
      const parsed = z
        .object({
          challengeId: z.string().min(8),
          otp: z.string().regex(/^\d{6}$/, 'OTP must be a 6-digit number.'),
        })
        .parse(req.body);

      const now = nowUtcIso();
      type PendingRegRow = {
        challenge_id: string;
        tenant_id: string;
        name: string;
        email: string;
        department: string;
        password_hash: string;
        otp_hash: string;
        otp_salt: string;
        pending_snapshot_ciphertext_b64: string;
        pending_snapshot_iv_b64: string;
        pending_snapshot_auth_tag_b64: string;
        pending_snapshot_wrapped_dek_b64: string;
        pending_snapshot_dek_wrap_iv_b64: string;
        pending_snapshot_dek_wrap_tag_b64: string;
        pending_snapshot_dek_kek_id: string;
        pending_snapshot_aad_string: string;
        pending_snapshot_mime_type: 'image/jpeg' | 'image/png';
        pending_snapshot_size_bytes: number;
        pending_snapshot_sha256: string;
        attempts: number;
        max_attempts: number;
        expires_at_utc: string;
        consumed_at_utc: string | null;
      };

      const outcome = withImmediateTransaction(db, () => {
        const ch = db
          .prepare('SELECT * FROM PENDING_REGISTRATIONS WHERE challenge_id = ?')
          .get(parsed.challengeId) as unknown as PendingRegRow | undefined;

        if (!ch) {
          return { error: createSecurityError('OTP_CHALLENGE_NOT_FOUND', 'Verification challenge not found.', 400) };
        }
        if (ch.consumed_at_utc !== null) {
          return { error: createSecurityError('OTP_ALREADY_USED', 'This verification code was already used.', 409) };
        }
        if (ch.expires_at_utc <= now) {
          return { error: createSecurityError('OTP_EXPIRED', 'Verification OTP expired. Please restart registration.', 409) };
        }
        if (ch.attempts >= ch.max_attempts) {
          return { error: createSecurityError('OTP_MAX_ATTEMPTS', 'Too many invalid OTP attempts. Please restart registration.', 429) };
        }

        const expected = computeOtpHash(ch.challenge_id, ch.otp_salt, parsed.otp);
        if (!constantTimeEqualHex(expected, ch.otp_hash)) {
          const nextAttempts = ch.attempts + 1;
          db.prepare('UPDATE PENDING_REGISTRATIONS SET attempts = ? WHERE challenge_id = ?').run(
            nextAttempts,
            ch.challenge_id,
          );
          return {
            mismatch: true as const,
            challenge: ch,
            remainingAttempts: Math.max(0, ch.max_attempts - nextAttempts),
          };
        }

        const existing = db.prepare('SELECT user_id FROM USERS WHERE email = ?').get(ch.email);
        if (existing) {
          return { error: createSecurityError('EMAIL_EXISTS', 'An account with this email ID already exists.', 409) };
        }

        db.prepare('UPDATE PENDING_REGISTRATIONS SET consumed_at_utc = ? WHERE challenge_id = ? AND consumed_at_utc IS NULL').run(
          now,
          ch.challenge_id,
        );

        const userId = `usr_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
        const badge = `OFF-${crypto.randomBytes(2).toString('hex').toUpperCase()}-${new Date().getFullYear()}`;
        db.prepare(
          `INSERT INTO USERS (user_id, tenant_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, password_hash, status, created_at_utc)
           VALUES (?, ?, ?, ?, ?, 'IO', ?, ?, ?, 2, ?, 'ACTIVE', ?)`,
        ).run(userId, ch.tenant_id, ch.email, ch.name, ch.name, badge, ch.department, ch.department, ch.password_hash, now);

        const sess = createSession(db, userId, ch.tenant_id);
        const plainSnap = decryptLoginSnapshot(db, {
          tenant_id: ch.tenant_id,
          user_id: ch.challenge_id,
          session_id_hash: ch.challenge_id,
          ciphertext_b64: ch.pending_snapshot_ciphertext_b64,
          iv_b64: ch.pending_snapshot_iv_b64,
          auth_tag_b64: ch.pending_snapshot_auth_tag_b64,
          wrapped_dek_b64: ch.pending_snapshot_wrapped_dek_b64,
          dek_wrap_iv_b64: ch.pending_snapshot_dek_wrap_iv_b64,
          dek_wrap_tag_b64: ch.pending_snapshot_dek_wrap_tag_b64,
          dek_kek_id: ch.pending_snapshot_dek_kek_id,
          aad_string: ch.pending_snapshot_aad_string,
        });
        let snap: { snapshotId: string; sha256: string; mimeType: string };
        try {
          snap = insertEncryptedLoginSnapshot({
            tenantId: ch.tenant_id,
            userId,
            sessionToken: sess.rawSessionToken,
            plaintext: plainSnap,
            mimeType: ch.pending_snapshot_mime_type,
            sizeBytes: ch.pending_snapshot_size_bytes,
            sha256: ch.pending_snapshot_sha256,
          });
        } finally {
          plainSnap.fill(0);
        }

        return { ok: true as const, userId, badge, ch, sess, snap };
      });

      if ('error' in outcome && outcome.error) {
        throw outcome.error;
      }

      if ('mismatch' in outcome && outcome.mismatch) {
        appendAuditEvent(db, {
          tenantId: outcome.challenge.tenant_id,
          actorId: 'unknown',
          actorRole: 'SYSTEM',
          action: 'REGISTER_OTP_FAILED',
          targetType: 'USER',
          targetId: outcome.challenge.email,
          outcome: 'DENY',
          reasonCode: 'INVALID_OTP',
          payload: {
            email: outcome.challenge.email,
            challengeId: outcome.challenge.challenge_id,
            remainingAttempts: outcome.remainingAttempts,
          },
        });
        throw createSecurityError(
          'INVALID_OTP',
          `Invalid 6-digit OTP. ${outcome.remainingAttempts} attempt(s) remaining.`,
          401,
          { remainingAttempts: outcome.remainingAttempts },
        );
      }

      setSessionCookie(res, outcome.sess.rawSessionToken);
      appendAuditEvent(db, {
        tenantId: outcome.ch.tenant_id,
        actorId: outcome.userId,
        actorRole: 'IO',
        action: 'USER_REGISTERED',
        targetType: 'USER',
        targetId: outcome.userId,
        outcome: 'INFO',
        reasonCode: 'EMAIL_OTP_CAMERA_VERIFIED',
        payload: {
          email: outcome.ch.email,
          badge: outcome.badge,
          assignedRole: 'IO',
          hasCameraCapture: true,
          snapshotId: outcome.snap.snapshotId,
          snapshotSha256: outcome.snap.sha256,
        },
      });

      res.status(201).json({
        user: {
          userId: outcome.userId,
          tenantId: outcome.ch.tenant_id,
          role: 'IO',
          clearanceLevel: 2,
          nameEn: outcome.ch.name,
          nameHi: outcome.ch.name,
          email: outcome.ch.email,
          badgeNumber: outcome.badge,
        },
        csrfToken: outcome.sess.rawCsrfToken,
        sessionToken: outcome.sess.rawSessionToken,
        expiresAtUtc: outcome.sess.expiresAtUtc,
        snapshotId: outcome.snap.snapshotId,
        directory: getDirectoryUsers(outcome.ch.tenant_id),
      });
    }),
  );

  // Resend registration OTP (30-second cooldown, real SMTP only)
  app.post(
    '/api/auth/register/resend-otp',
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({ challengeId: z.string().min(8) }).parse(req.body);
      const ch = db
        .prepare('SELECT challenge_id, tenant_id, name, email, last_sent_at_utc, consumed_at_utc FROM PENDING_REGISTRATIONS WHERE challenge_id = ?')
        .get(parsed.challengeId) as unknown as
        | {
            challenge_id: string;
            tenant_id: string;
            name: string;
            email: string;
            last_sent_at_utc: string;
            consumed_at_utc: string | null;
          }
        | undefined;

      if (!ch || ch.consumed_at_utc !== null) {
        throw createSecurityError('OTP_CHALLENGE_INVALID', 'Registration challenge is invalid or already used.', 400);
      }

      const elapsedMs = Date.now() - new Date(ch.last_sent_at_utc).getTime();
      if (elapsedMs < 30_000) {
        const waitSec = Math.ceil((30_000 - elapsedMs) / 1000);
        throw createSecurityError('OTP_RESEND_COOLDOWN', `Please wait ${waitSec}s before requesting another OTP.`, 429);
      }

      if (!isSmtpConfigured()) {
        throw createSecurityError('SMTP_NOT_CONFIGURED', 'Real email OTP server is not configured.', 503);
      }

      const otpSalt = crypto.randomBytes(16).toString('hex');
      const otpCode = String(crypto.randomInt(100000, 1_000_000));
      const otpHash = computeOtpHash(ch.challenge_id, otpSalt, otpCode);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 60_000).toISOString();

      try {
        await sendRegistrationOtpEmail({
          to: ch.email,
          code: otpCode,
          officerName: ch.name,
          expiresMinutes: 5,
          challengeId: ch.challenge_id,
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        throw createSecurityError(classified.code, classified.message, 502);
      }

      db.prepare(
        'UPDATE PENDING_REGISTRATIONS SET otp_hash = ?, otp_salt = ?, attempts = 0, last_sent_at_utc = ?, expires_at_utc = ? WHERE challenge_id = ?',
      ).run(otpHash, otpSalt, now, expiresAtUtc, ch.challenge_id);

      res.json({
        ok: true,
        challengeId: ch.challenge_id,
        maskedEmail: maskEmail(ch.email),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: 'SMTP',
      });
    }),
  );

  // Forgot password — creates SHA-256 hashed 15-min single-use reset token and sends ONLY via real SMTP email
  app.post(
    '/api/auth/forgot-password',
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({ email: z.string().email() }).parse(req.body);
      const normalizedEmail = parsed.email.toLowerCase().trim();

      if (!isSmtpConfigured()) {
        throw createSecurityError(
          'SMTP_NOT_CONFIGURED',
          'Real email server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, SMTP_FROM_NAME) is not configured. Password reset email cannot be sent.',
          503,
        );
      }

      const user = db
        .prepare("SELECT user_id, tenant_id, role, name_en FROM USERS WHERE email = ? AND status = 'ACTIVE'")
        .get(normalizedEmail) as unknown as
        | { user_id: string; tenant_id: string; role: Role; name_en: string }
        | undefined;

      if (user) {
        const rawToken = crypto.randomBytes(24).toString('base64url');
        const tokenHash = sha256Hex(rawToken);
        const now = nowUtcIso();
        const expires = new Date(Date.now() + 15 * 60_000).toISOString();

        try {
          await sendPasswordResetEmail({
            to: normalizedEmail,
            token: rawToken,
            officerName: user.name_en,
            expiresMinutes: 15,
          });
        } catch (err) {
          const classified = classifySmtpError(err);
          throw createSecurityError(classified.code, classified.message, 502);
        }

        db.prepare(
          `INSERT INTO PASSWORD_RESET_TOKENS (token_hash, tenant_id, user_id, created_at_utc, expires_at_utc, used_at_utc)
           VALUES (?, ?, ?, ?, ?, NULL)`,
        ).run(tokenHash, user.tenant_id, user.user_id, now, expires);

        appendAuditEvent(db, {
          tenantId: user.tenant_id,
          actorId: user.user_id,
          actorRole: user.role,
          action: 'PASSWORD_RESET_REQUESTED',
          targetType: 'USER',
          targetId: user.user_id,
          outcome: 'INFO',
          reasonCode: 'RESET_TOKEN_SENT_SMTP_15M',
          payload: { email: normalizedEmail, expiresAtUtc: expires },
        });
      }

      res.json({
        ok: true,
        message: 'If this email ID is registered, a one-time 15-minute reset token has been sent to your email inbox.',
        smtpConfigured: true,
      });
    }),
  );

  // Complete password reset using hashed single-use token + revokes all active sessions
  app.post(
    '/api/auth/reset-password',
    asyncHandler((req, res) => {
      verifyOrigin(req);
      const parsed = z
        .object({
          token: z.string().min(16),
          newPassword: z.string().min(8).max(128),
        })
        .parse(req.body);

      const tokenHash = sha256Hex(parsed.token.trim());
      const now = nowUtcIso();

      const updatedUser = withImmediateTransaction(db, () => {
        const row = db
          .prepare(
            `SELECT t.token_hash, t.tenant_id, t.user_id, t.expires_at_utc, t.used_at_utc, u.role, u.email
             FROM PASSWORD_RESET_TOKENS t
             JOIN USERS u ON u.user_id = t.user_id
             WHERE t.token_hash = ?`,
          )
          .get(tokenHash) as
          | {
              token_hash: string;
              tenant_id: string;
              user_id: string;
              expires_at_utc: string;
              used_at_utc: string | null;
              role: Role;
              email: string;
            }
          | undefined;

        if (!row) {
          throw createSecurityError('INVALID_RESET_TOKEN', 'Reset token is invalid.', 400);
        }
        if (row.used_at_utc !== null) {
          throw createSecurityError('RESET_TOKEN_ALREADY_USED', 'Reset token has already been used.', 409);
        }
        if (row.expires_at_utc <= now) {
          throw createSecurityError('RESET_TOKEN_EXPIRED', 'Reset token has expired (15-min limit).', 409);
        }

        const newHash = hashPassword(parsed.newPassword);
        db.prepare('UPDATE USERS SET password_hash = ? WHERE user_id = ?').run(newHash, row.user_id);
        db.prepare('UPDATE PASSWORD_RESET_TOKENS SET used_at_utc = ? WHERE token_hash = ? AND used_at_utc IS NULL').run(
          now,
          tokenHash,
        );
        revokeAllUserSessions(db, row.user_id);
        return row;
      });

      appendAuditEvent(db, {
        tenantId: updatedUser.tenant_id,
        actorId: updatedUser.user_id,
        actorRole: updatedUser.role,
        action: 'PASSWORD_RESET_COMPLETED',
        targetType: 'USER',
        targetId: updatedUser.user_id,
        outcome: 'INFO',
        reasonCode: 'PASSWORD_ROTATED_SESSIONS_REVOKED',
        payload: { email: updatedUser.email },
      });

      res.json({ ok: true, message: 'Password updated and all previous sessions revoked. Please sign in.' });
    }),
  );

  // Evaluator live role switcher (strictly disabled when NODE_ENV === 'production')
  app.post(
    '/api/auth/switch-role',
    asyncHandler((req, res) => {
      verifyOrigin(req);
      if (process.env.NODE_ENV === 'production') {
        throw createSecurityError(
          'ROLE_SWITCHER_DISABLED_IN_PROD',
          'Passwordless role switching is disabled in production.',
          403,
        );
      }
      const parsed = z
        .object({
          role: z.enum(['IO', 'PROSECUTOR', 'FORENSIC', 'SUPERVISOR', 'AUDITOR', 'ADMIN']).optional(),
          userId: z.string().min(1).optional(),
        })
        .refine((v) => v.role || v.userId, 'Provide role or userId')
        .parse(req.body);

      const user = (parsed.userId
        ? db.prepare("SELECT * FROM USERS WHERE user_id = ? AND status = 'ACTIVE'").get(parsed.userId)
        : db.prepare("SELECT * FROM USERS WHERE tenant_id = ? AND role = ? AND status = 'ACTIVE' LIMIT 1").get(DEFAULT_TENANT_ID, String(parsed.role))) as unknown as
        | {
            user_id: string;
            tenant_id: string;
            role: Role;
            clearance_level: number;
            name_en: string;
            name_hi: string;
            email: string;
            badge_number: string;
          }
        | undefined;

      if (!user) {
        throw createSecurityError('USER_NOT_FOUND', 'Requested evaluator user not found.', 404);
      }

      const prevRaw = extractRawSession(req);
      const prevSess = prevRaw ? lookupSession(db, prevRaw) : null;
      if (prevSess) {
        revokeSession(db, prevSess.actor.sessionIdHash, 'ROLE_SWITCH');
      }

      const sess = createSession(db, user.user_id, user.tenant_id);
      setSessionCookie(res, sess.rawSessionToken);

      appendAuditEvent(db, {
        tenantId: user.tenant_id,
        actorId: user.user_id,
        actorRole: user.role,
        action: 'SESSION_ROLE_SWITCHED',
        targetType: 'USER',
        targetId: user.user_id,
        outcome: 'INFO',
        reasonCode: 'EVALUATOR_SWITCH',
        payload: { previousUserId: prevSess?.actor.userId ?? null, newRole: user.role },
      });

      res.json({
        user: {
          userId: user.user_id,
          tenantId: user.tenant_id,
          role: user.role,
          clearanceLevel: user.clearance_level,
          nameEn: user.name_en,
          nameHi: user.name_hi,
          email: user.email,
          badgeNumber: user.badge_number,
        },
        csrfToken: sess.rawCsrfToken,
        sessionToken: sess.rawSessionToken,
        expiresAtUtc: sess.expiresAtUtc,
        directory: getDirectoryUsers(user.tenant_id),
      });
    }),
  );

  app.post(
    '/api/auth/logout',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const a = req.vaultActor!;
      revokeSession(db, a.sessionIdHash, 'LOGOUT');
      clearSessionCookie(res);
      appendAuditEvent(db, {
        tenantId: a.tenantId,
        actorId: a.userId,
        actorRole: a.role,
        action: 'SESSION_LOGOUT',
        targetType: 'USER',
        targetId: a.userId,
        outcome: 'INFO',
        reasonCode: 'USER_INITIATED_LOGOUT',
        payload: { email: a.email, badge: a.badgeNumber },
      });
      res.json({ ok: true });
    }),
  );

  // Restores session seamlessly on browser refresh via HttpOnly cookie & rotates fresh CSRF token
  app.get(
    '/api/auth/me',
    requireAuth,
    asyncHandler((req, res) => {
      const a = req.vaultActor!;
      const csrfToken = rotateCsrfTokenForSession(db, a.sessionIdHash);
      res.json({
        user: {
          userId: a.userId,
          tenantId: a.tenantId,
          role: a.role,
          clearanceLevel: a.clearanceLevel,
          nameEn: a.nameEn,
          nameHi: a.nameHi,
          email: a.email,
          badgeNumber: a.badgeNumber,
        },
        csrfToken,
        devMode: process.env.NODE_ENV !== 'production',
        directory: getDirectoryUsers(a.tenantId),
      });
    }),
  );

  // Session heartbeat & page navigation tracker
  app.post(
    '/api/auth/session-ping',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const a = req.vaultActor!;
      const parsed = z
        .object({
          page: z.string().min(1).max(160),
        })
        .parse(req.body);
      recordSessionActivity(db, {
        sessionIdHash: a.sessionIdHash,
        tenantId: a.tenantId,
        userId: a.userId,
        activityType: 'PAGE_VIEW',
        routeOrAction: parsed.page.trim(),
        detail: null,
      });
      res.json({ ok: true, serverTimeUtc: nowUtcIso() });
    }),
  );

  // Full session metadata: who logged in, date/time, duration, photo reference, and page/action usage timeline
  app.get(
    '/api/auth/sessions',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const nowIso = nowUtcIso();
      const nowMs = Date.now();

      const sessionRows = db
        .prepare(
          `SELECT s.session_id_hash, s.user_id, s.created_at_utc, s.expires_at_utc,
                  s.revoked_at_utc, s.last_seen_at_utc, s.ended_reason,
                  u.email, u.name_en, u.name_hi, u.role, u.badge_number, u.department_en,
                  sn.snapshot_id, sn.sha256 AS snapshot_sha256, sn.captured_at_utc AS snapshot_captured_at_utc
           FROM SESSIONS s
           JOIN USERS u ON u.user_id = s.user_id
           LEFT JOIN LOGIN_SNAPSHOTS sn ON sn.session_id_hash = s.session_id_hash
           WHERE s.tenant_id = ?
           ORDER BY s.created_at_utc DESC
           LIMIT 50`,
        )
        .all(actor.tenantId) as unknown as Array<{
        session_id_hash: string;
        user_id: string;
        created_at_utc: string;
        expires_at_utc: string;
        revoked_at_utc: string | null;
        last_seen_at_utc: string;
        ended_reason: string | null;
        email: string;
        name_en: string;
        name_hi: string;
        role: Role;
        badge_number: string;
        department_en: string;
        snapshot_id: string | null;
        snapshot_sha256: string | null;
        snapshot_captured_at_utc: string | null;
      }>;

      const activityStmt = db.prepare(
        `SELECT activity_id, activity_type, route_or_action, detail, occurred_at_utc
         FROM SESSION_ACTIVITY
         WHERE session_id_hash = ?
         ORDER BY activity_id DESC
         LIMIT 60`,
      );

      const sessions = sessionRows.map((row) => {
        const activities = activityStmt.all(row.session_id_hash) as unknown as Array<{
          activity_id: number;
          activity_type: 'PAGE_VIEW' | 'ACTION';
          route_or_action: string;
          detail: string | null;
          occurred_at_utc: string;
        }>;

        const startMs = Date.parse(row.created_at_utc);
        const endIso = row.revoked_at_utc ?? row.last_seen_at_utc ?? row.created_at_utc;
        const rawEndMs = Date.parse(endIso);
        const isActive = row.revoked_at_utc === null && row.expires_at_utc > nowIso;
        const effectiveEndMs = isActive ? Math.max(rawEndMs, nowMs) : rawEndMs;
        const durationSeconds =
          Number.isFinite(startMs) && Number.isFinite(effectiveEndMs)
            ? Math.max(0, Math.round((effectiveEndMs - startMs) / 1000))
            : 0;

        let status: 'ACTIVE' | 'LOGGED_OUT' | 'ROLE_SWITCH' | 'PASSWORD_RESET' | 'EXPIRED' | 'REVOKED';
        if (isActive) {
          status = 'ACTIVE';
        } else if (row.ended_reason === 'LOGOUT') {
          status = 'LOGGED_OUT';
        } else if (row.ended_reason === 'ROLE_SWITCH') {
          status = 'ROLE_SWITCH';
        } else if (row.ended_reason === 'PASSWORD_RESET') {
          status = 'PASSWORD_RESET';
        } else if (row.revoked_at_utc === null && row.expires_at_utc <= nowIso) {
          status = 'EXPIRED';
        } else {
          status = 'REVOKED';
        }

        const seenPages = new Set<string>();
        const pagesVisited: string[] = [];
        let actionsCount = 0;
        for (let i = activities.length - 1; i >= 0; i -= 1) {
          const act = activities[i];
          if (act.activity_type === 'PAGE_VIEW') {
            if (!seenPages.has(act.route_or_action)) {
              seenPages.add(act.route_or_action);
              pagesVisited.push(act.route_or_action);
            }
          } else {
            actionsCount += 1;
          }
        }

        const canViewSnapshot =
          Boolean(row.snapshot_id) &&
          (row.user_id === actor.userId || actor.role === 'SUPERVISOR' || actor.role === 'AUDITOR');

        return {
          sessionIdRef: row.session_id_hash.slice(0, 12),
          userId: row.user_id,
          nameEn: row.name_en,
          nameHi: row.name_hi,
          email: row.email,
          role: row.role,
          badgeNumber: row.badge_number,
          departmentEn: row.department_en,
          status,
          endedReason: row.ended_reason,
          loginAtUtc: row.created_at_utc,
          lastSeenAtUtc: row.last_seen_at_utc,
          logoutAtUtc: row.revoked_at_utc,
          durationSeconds,
          isCurrentSession: row.session_id_hash === actor.sessionIdHash,
          hasCameraCapture: Boolean(row.snapshot_id),
          snapshotId: row.snapshot_id,
          snapshotSha256: row.snapshot_sha256,
          snapshotCapturedAtUtc: row.snapshot_captured_at_utc,
          canViewSnapshot,
          pagesVisited,
          actionsCount,
          activities: activities.slice(0, 40).map((act) => ({
            activityId: act.activity_id,
            activityType: act.activity_type,
            routeOrAction: act.route_or_action,
            detail: act.detail,
            occurredAtUtc: act.occurred_at_utc,
          })),
        };
      });

      res.json({ sessions });
    }),
  );

  // Login history logs (who logged in/failed/registered/reset password, when, and camera capture status)
  app.get(
    '/api/auth/login-history',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const rows = db
        .prepare(
          `SELECT seq_no, actor_id, actor_role, action, target_id, outcome, reason_code, payload_canonical_json, created_at_utc
           FROM AUDIT_EVENTS
           WHERE tenant_id = ?
             AND action IN ('SESSION_LOGIN', 'SESSION_LOGIN_FAILED', 'LOGIN_OTP_ISSUED', 'LOGIN_OTP_FAILED', 'LOGIN_OTP_RESENT', 'SESSION_ROLE_SWITCHED', 'SESSION_LOGOUT', 'USER_REGISTERED', 'PASSWORD_RESET_REQUESTED', 'PASSWORD_RESET_COMPLETED')
           ORDER BY seq_no DESC LIMIT 100`,
        )
        .all(actor.tenantId) as unknown as Array<{
        seq_no: number;
        actor_id: string;
        actor_role: string;
        action: string;
        target_id: string;
        outcome: string;
        reason_code: string;
        payload_canonical_json: string;
        created_at_utc: string;
      }>;

      const userRows = db
        .prepare('SELECT user_id, email, name_en, name_hi, badge_number FROM USERS WHERE tenant_id = ?')
        .all(actor.tenantId) as unknown as Array<{
        user_id: string;
        email: string;
        name_en: string;
        name_hi: string;
        badge_number: string;
      }>;
      const userMap = new Map(userRows.map((u) => [u.user_id, u]));

      const entries = rows.map((r) => {
        let payload: Record<string, unknown> = {};
        try {
          payload = JSON.parse(r.payload_canonical_json) as Record<string, unknown>;
        } catch {
          payload = {};
        }
        const u = userMap.get(r.actor_id);
        return {
          seqNo: r.seq_no,
          action: r.action,
          outcome: r.outcome,
          reasonCode: r.reason_code,
          actorId: r.actor_id,
          actorRole: r.actor_role,
          email: (payload.email as string) ?? u?.email ?? r.target_id,
          nameEn: u?.name_en ?? 'Unknown / Unauthenticated',
          nameHi: u?.name_hi ?? 'अज्ञात',
          badgeNumber: u?.badge_number ?? '—',
          hasCameraCapture: Boolean(payload.hasCameraCapture),
          snapshotId: (payload.snapshotId as string) ?? null,
          snapshotSha256: (payload.snapshotSha256 as string) ?? null,
          createdAtUtc: r.created_at_utc,
        };
      });

      res.json({ entries });
    }),
  );

  // Decrypts login verification camera snapshot only for the owner OR SUPERVISOR/AUDITOR
  app.get(
    '/api/auth/login-snapshots/:snapshotId',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const snapshotId = String(req.params.snapshotId);
      const row = db
        .prepare('SELECT * FROM LOGIN_SNAPSHOTS WHERE snapshot_id = ? AND tenant_id = ?')
        .get(snapshotId, actor.tenantId) as unknown as
        | {
            snapshot_id: string;
            tenant_id: string;
            user_id: string;
            session_id_hash: string;
            mime_type: string;
            sha256: string;
            ciphertext_b64: string;
            iv_b64: string;
            auth_tag_b64: string;
            wrapped_dek_b64: string;
            dek_wrap_iv_b64: string;
            dek_wrap_tag_b64: string;
            dek_kek_id: string;
            aad_string: string;
            captured_at_utc: string;
          }
        | undefined;

      if (!row) {
        throw createSecurityError('SNAPSHOT_NOT_FOUND', 'Login snapshot not found.', 404);
      }
      if (row.user_id !== actor.userId && actor.role !== 'SUPERVISOR' && actor.role !== 'AUDITOR') {
        throw createSecurityError(
          'SNAPSHOT_ACCESS_DENIED',
          'Only the account owner, SUPERVISOR, or AUDITOR may inspect login snapshots.',
          403,
        );
      }

      const plain = decryptLoginSnapshot(db, row);
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'LOGIN_SNAPSHOT_VIEWED',
        targetType: 'LOGIN_SNAPSHOT',
        targetId: row.snapshot_id,
        outcome: 'ALLOW',
        reasonCode: 'AUTHORIZED_IDENTITY_REVIEW',
        payload: { ownerUserId: row.user_id, sha256: row.sha256 },
      });

      res.json({
        snapshotId: row.snapshot_id,
        mimeType: row.mime_type,
        sha256: row.sha256,
        capturedAtUtc: row.captured_at_utc,
        dataUrl: `data:${row.mime_type};base64,${plain.toString('base64')}`,
      });
    }),
  );

  // ---- Dashboard ----
  app.get(
    '/api/dashboard',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const counts = {
        cases: (db.prepare('SELECT COUNT(*) as c FROM CASES WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c,
        documents: (db.prepare('SELECT COUNT(*) as c FROM DOCUMENTS WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c,
        versions: (db.prepare('SELECT COUNT(*) as c FROM DOC_VERSIONS WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c,
        pendingApprovals: (db.prepare("SELECT COUNT(*) as c FROM ACCESS_REQUESTS WHERE tenant_id = ? AND status = 'PENDING'").get(actor.tenantId) as { c: number }).c,
        breakGlassAlerts: (db.prepare("SELECT COUNT(*) as c FROM ACCESS_REQUESTS WHERE tenant_id = ? AND request_type = 'BREAK_GLASS' AND review_status = 'PENDING_SUPERVISOR_AUDITOR'").get(actor.tenantId) as { c: number }).c,
        auditEvents: (db.prepare('SELECT COUNT(*) as c FROM AUDIT_EVENTS WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c,
        checkpoints: (db.prepare('SELECT COUNT(*) as c FROM AUDIT_CHECKPOINTS WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c,
        noncesConsumed: (db.prepare('SELECT COUNT(*) as c FROM NONCES WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c,
      };

      const cases = db
        .prepare(
          `SELECT c.*, r.statute_ref,
                  (SELECT COUNT(*) FROM DOCUMENTS d WHERE d.case_id = c.case_id) as doc_count,
                  (SELECT COUNT(*) FROM DOC_VERSIONS v WHERE v.case_id = c.case_id) as version_count,
                  (SELECT expires_at_utc FROM CASE_ASSIGNMENTS a WHERE a.case_id = c.case_id AND a.user_id = ? AND a.revoked_at_utc IS NULL ORDER BY expires_at_utc DESC LIMIT 1) as actor_assignment_expires
           FROM CASES c
           JOIN RETENTION_RULES r ON r.rule_id = c.retention_rule_id
           WHERE c.tenant_id = ?
           ORDER BY c.case_number ASC`,
        )
        .all(actor.userId, actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const recentEvents = db
        .prepare('SELECT seq_no, event_id, case_id, actor_id, actor_role, action, target_type, target_id, outcome, reason_code, event_hash, prev_hash, created_at_utc FROM AUDIT_EVENTS WHERE tenant_id = ? ORDER BY seq_no DESC LIMIT 8')
        .all(actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const alerts = db
        .prepare(
          `SELECT ar.request_id, ar.case_id, ar.doc_id, ar.request_type, ar.purpose, ar.justification, ar.status, ar.review_status, ar.created_at_utc,
                  u.name_en as requester_name, u.role as requester_role, c.case_number
           FROM ACCESS_REQUESTS ar
           JOIN USERS u ON u.user_id = ar.requester_id
           JOIN CASES c ON c.case_id = ar.case_id
           WHERE ar.tenant_id = ? AND (ar.status = 'PENDING' OR ar.review_status = 'PENDING_SUPERVISOR_AUDITOR')
           ORDER BY ar.created_at_utc DESC`,
        )
        .all(actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const verify = verifyAuditChain(db, actor.tenantId);
      const keys = getPublicKeyRegistry(db, actor.tenantId);

      res.json({
        counts,
        chainHealth: {
          valid: verify.valid,
          headSeqNo: verify.headSeqNo,
          headEventHash: verify.headEventHash,
          checkedEvents: verify.checkedEvents,
          checkedCheckpoints: verify.checkedCheckpoints,
          firstFailure: verify.firstFailure,
        },
        activeKek: keys.find((k) => k.purpose === 'KEK' && k.status === 'ACTIVE')?.kid ?? null,
        cases: cases.map((c) => ({
          ...c,
          statutes: JSON.parse(String(c.statutes_json ?? '[]')),
          actorAssignmentActive: Boolean(c.actor_assignment_expires && String(c.actor_assignment_expires) > nowUtcIso()),
        })),
        alerts,
        recentEvents,
        devTamperActive: Boolean(activeTamperSnapshot),
      });
    }),
  );

  // ---- Cases ----
  app.get(
    '/api/cases',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const rows = db
        .prepare(
          `SELECT c.*, r.statute_ref,
                  (SELECT COUNT(*) FROM DOCUMENTS d WHERE d.case_id = c.case_id) as doc_count,
                  (SELECT COUNT(*) FROM DOC_VERSIONS v WHERE v.case_id = c.case_id) as version_count,
                  (SELECT expires_at_utc FROM CASE_ASSIGNMENTS a WHERE a.case_id = c.case_id AND a.user_id = ? AND a.revoked_at_utc IS NULL ORDER BY expires_at_utc DESC LIMIT 1) as actor_assignment_expires
           FROM CASES c
           JOIN RETENTION_RULES r ON r.rule_id = c.retention_rule_id
           WHERE c.tenant_id = ?
           ORDER BY c.case_number ASC`,
        )
        .all(actor.userId, actor.tenantId) as unknown as Array<Record<string, unknown>>;

      res.json({
        cases: rows.map((c) => ({
          ...c,
          statutes: JSON.parse(String(c.statutes_json ?? '[]')),
          actorAssignmentActive: Boolean(c.actor_assignment_expires && String(c.actor_assignment_expires) > nowUtcIso()),
        })),
      });
    }),
  );

  // Create a new case & auto-assign the creating officer so newly registered users can ingest evidence
  // without weakening 4-gate ABAC cross-case isolation on existing cases.
  app.post(
    '/api/cases',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      if (actor.role === 'ADMIN' || actor.role === 'AUDITOR') {
        throw createSecurityError(
          actor.role === 'ADMIN' ? 'ADMIN_CASE_CREATE_FORBIDDEN' : 'AUDITOR_READ_ONLY',
          `Role ${actor.role} cannot create investigation cases.`,
          403,
        );
      }

      const parsed = z
        .object({
          caseNumber: z.string().trim().min(3).max(40).optional(),
          titleEn: z.string().trim().min(3).max(160),
          titleHi: z.string().trim().min(1).max(160).optional(),
          summaryEn: z.string().trim().max(500).optional(),
          courtStation: z.string().trim().min(2).max(160).default('Cyber Crime Cell'),
          statutes: z.array(z.string().trim().min(1).max(40)).max(8).optional(),
          classification: z.enum(['STANDARD', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET']).default('CONFIDENTIAL'),
        })
        .parse(req.body);

      const classLevelMap: Record<Classification, number> = {
        STANDARD: 1,
        CONFIDENTIAL: 2,
        RESTRICTED: 3,
        SECRET: 4,
      };
      if (classLevelMap[parsed.classification] > actor.clearanceLevel) {
        throw createSecurityError(
          'CLEARANCE_EXCEEDED',
          `Case classification ${parsed.classification} exceeds your clearance level (L${actor.clearanceLevel}).`,
          403,
        );
      }

      const safeCaseNumber =
        parsed.caseNumber?.toUpperCase().replace(/[^A-Z0-9/-]/g, '-') ||
        `FIR-${new Date().getFullYear()}-NV-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

      enforceReplayGuard(req, 'POST:/api/cases', {
        caseNumber: safeCaseNumber,
        titleEn: parsed.titleEn,
      });

      const dup = db
        .prepare('SELECT case_id FROM CASES WHERE case_number = ?')
        .get(safeCaseNumber);
      if (dup) {
        throw createSecurityError('CASE_NUMBER_EXISTS', `Case number ${safeCaseNumber} already exists.`, 409);
      }

      const rule = db
        .prepare('SELECT rule_id FROM RETENTION_RULES WHERE tenant_id = ? ORDER BY min_retention_days DESC LIMIT 1')
        .get(actor.tenantId) as { rule_id: string } | undefined;
      if (!rule) {
        throw createSecurityError('RETENTION_RULE_MISSING', 'No retention rule configured for tenant.', 500);
      }

      const caseId = `case-${crypto.randomUUID().replace(/-/g, '').slice(0, 8)}`;
      const assignmentId = `asg-${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;
      const now = nowUtcIso();
      const expiresAt = new Date(Date.now() + 365 * 86400_000).toISOString();
      const titleHi = parsed.titleHi?.trim() || parsed.titleEn;
      const summary = parsed.summaryEn?.trim() || 'Investigation case file created by assigned officer.';
      const statutes = parsed.statutes && parsed.statutes.length > 0 ? parsed.statutes : ['BNSS 2023 s.105', 'BSA 2023 s.63(4)'];
      const assignmentRole =
        actor.role === 'IO' || actor.role === 'PROSECUTOR' || actor.role === 'FORENSIC' || actor.role === 'SUPERVISOR'
          ? actor.role
          : 'IO';

      withImmediateTransaction(db, () => {
        db.prepare(
          `INSERT INTO CASES (
            case_id, tenant_id, case_number, title_en, title_hi, summary_en, summary_hi,
            court_station, statutes_json, classification, legal_hold, retention_rule_id, status, lead_io_id, created_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'OPEN', ?, ?)`,
        ).run(
          caseId,
          actor.tenantId,
          safeCaseNumber,
          parsed.titleEn,
          titleHi,
          summary,
          summary,
          parsed.courtStation,
          JSON.stringify(statutes),
          parsed.classification,
          rule.rule_id,
          actor.userId,
          now,
        );

        db.prepare(
          `INSERT INTO CASE_ASSIGNMENTS (
            assignment_id, tenant_id, user_id, case_id, assignment_role, granted_by, granted_at_utc, expires_at_utc, revoked_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        ).run(assignmentId, actor.tenantId, actor.userId, caseId, assignmentRole, actor.userId, now, expiresAt);
      });

      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'CASE_CREATED',
        targetType: 'CASE',
        targetId: caseId,
        outcome: 'ALLOW',
        reasonCode: 'CASE_OPENED_AND_LEAD_ASSIGNED',
        payload: {
          caseNumber: safeCaseNumber,
          classification: parsed.classification,
          assignmentId,
          expiresAtUtc: expiresAt,
        },
      });

      res.status(201).json({
        case: {
          case_id: caseId,
          case_number: safeCaseNumber,
          title_en: parsed.titleEn,
          title_hi: titleHi,
          summary_en: summary,
          summary_hi: summary,
          court_station: parsed.courtStation,
          statutes,
          classification: parsed.classification,
          legal_hold: 1,
          status: 'OPEN',
          actorAssignmentActive: true,
          actorAssignmentExpires: expiresAt,
        },
      });
    }),
  );

  // Explicit SUPERVISOR/ADMIN assignment of an active officer to a case
  app.post(
    '/api/cases/:id/assign',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      if (actor.role !== 'SUPERVISOR' && actor.role !== 'ADMIN') {
        throw createSecurityError(
          'ASSIGNMENT_PRIVILEGE_REQUIRED',
          'Only SUPERVISOR or ADMIN can assign officers to a case.',
          403,
        );
      }

      const caseId = String(req.params.id);
      const parsed = z
        .object({
          userId: z.string().min(1),
          daysValid: z.number().int().min(1).max(365).default(180),
        })
        .parse(req.body);

      const caseRow = db
        .prepare('SELECT case_id, case_number FROM CASES WHERE case_id = ? AND tenant_id = ?')
        .get(caseId, actor.tenantId) as { case_id: string; case_number: string } | undefined;
      if (!caseRow) {
        throw createSecurityError('CASE_NOT_FOUND', `Case ${caseId} not found.`, 404);
      }

      const targetUser = db
        .prepare("SELECT user_id, role, name_en FROM USERS WHERE user_id = ? AND tenant_id = ? AND status = 'ACTIVE'")
        .get(parsed.userId, actor.tenantId) as { user_id: string; role: Role; name_en: string } | undefined;
      if (!targetUser) {
        throw createSecurityError('USER_NOT_FOUND', 'Target active user not found.', 404);
      }
      if (targetUser.role === 'ADMIN') {
        throw createSecurityError('ADMIN_CASE_ASSIGN_FORBIDDEN', 'ADMIN cannot be assigned operational case access.', 403);
      }

      const assignmentId = `asg-${crypto.randomUUID().replace(/-/g, '').slice(0, 10)}`;
      const now = nowUtcIso();
      const expiresAt = new Date(Date.now() + parsed.daysValid * 86400_000).toISOString();

      db.prepare(
        `INSERT INTO CASE_ASSIGNMENTS (
          assignment_id, tenant_id, user_id, case_id, assignment_role, granted_by, granted_at_utc, expires_at_utc, revoked_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      ).run(assignmentId, actor.tenantId, targetUser.user_id, caseId, targetUser.role, actor.userId, now, expiresAt);

      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'CASE_ASSIGNMENT_GRANTED',
        targetType: 'CASE_ASSIGNMENT',
        targetId: assignmentId,
        outcome: 'ALLOW',
        reasonCode: 'SUPERVISOR_OR_ADMIN_ASSIGNED',
        payload: { assignedUserId: targetUser.user_id, assignedRole: targetUser.role, expiresAtUtc: expiresAt },
      });

      res.status(201).json({
        assignmentId,
        caseId,
        userId: targetUser.user_id,
        role: targetUser.role,
        expiresAtUtc: expiresAt,
      });
    }),
  );

  app.get(
    '/api/cases/:id',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const caseId = String(req.params.id);
      const caseRow = db
        .prepare(
          `SELECT c.*, r.name_en as retention_name_en, r.name_hi as retention_name_hi, r.statute_ref, r.min_retention_days
           FROM CASES c
           JOIN RETENTION_RULES r ON r.rule_id = c.retention_rule_id
           WHERE c.case_id = ? AND c.tenant_id = ?`,
        )
        .get(caseId, actor.tenantId) as unknown as Record<string, unknown> | undefined;

      if (!caseRow) {
        throw createSecurityError('CASE_NOT_FOUND', `Case ${caseId} not found.`, 404);
      }

      const assignments = db
        .prepare(
          `SELECT a.assignment_id, a.assignment_role, a.granted_at_utc, a.expires_at_utc, a.revoked_at_utc,
                  u.user_id, u.name_en, u.name_hi, u.badge_number, u.role
           FROM CASE_ASSIGNMENTS a
           JOIN USERS u ON u.user_id = a.user_id
           WHERE a.case_id = ? AND a.tenant_id = ?
           ORDER BY a.expires_at_utc DESC`,
        )
        .all(caseId, actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const docs = db
        .prepare(
          `SELECT d.doc_id, d.case_id, d.title_en, d.title_hi, d.doc_type, d.mime_class, d.classification,
                  d.legal_hold, d.worm_locked_until_utc, d.evidence_tag, d.source_device, d.current_version_id, d.created_at_utc,
                  v.version_no, v.raw_sha256, v.sanitized_sha256, v.dek_kek_id, v.ocr_confidence, v.ocr_confirmed_at_utc, v.size_bytes,
                  (SELECT COUNT(*) FROM DOC_VERSIONS dv WHERE dv.doc_id = d.doc_id) as version_count
           FROM DOCUMENTS d
           LEFT JOIN DOC_VERSIONS v ON v.version_id = d.current_version_id
           WHERE d.case_id = ? AND d.tenant_id = ?
           ORDER BY d.evidence_tag ASC`,
        )
        .all(caseId, actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const actorAssignment = assignments.find(
        (a) => a.user_id === actor.userId && a.revoked_at_utc === null,
      );
      const isActorAssignedActive = Boolean(
        actorAssignment && String(actorAssignment.expires_at_utc) > nowUtcIso(),
      );

      res.json({
        case: {
          ...caseRow,
          statutes: JSON.parse(String(caseRow.statutes_json ?? '[]')),
          actorAssignmentActive: isActorAssignedActive,
          actorAssignmentExpires: actorAssignment?.expires_at_utc ?? null,
        },
        assignments,
        documents: docs,
      });
    }),
  );

  // ---- Hardened Ingest & Human-Confirmed OCR ----
  app.post(
    '/api/ingest/preview',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      if (actor.role === 'ADMIN' || actor.role === 'AUDITOR') {
        throw createSecurityError(
          actor.role === 'ADMIN' ? 'ADMIN_INGEST_FORBIDDEN' : 'AUDITOR_READ_ONLY',
          `Role ${actor.role} cannot ingest evidence artifacts.`,
          403,
        );
      }

      const parsed = z
        .object({
          filename: z.string().min(1).max(160),
          mimeType: z.string().optional(),
          contentBase64: z.string().min(1),
        })
        .parse(req.body);

      const rawBytes = Buffer.from(parsed.contentBase64, 'base64');
      if (rawBytes.length > MAX_UPLOAD_BYTES) {
        throw createSecurityError('UPLOAD_SIZE_CAP_EXCEEDED', 'Upload exceeds 5 MiB limit.', 413);
      }

      const result = validateAndSanitizeIntake({
        filename: parsed.filename,
        declaredMimeType: parsed.mimeType,
        rawBytes,
      });

      // Return ONLY inspection/hash preview — no persistence until human confirms OCR
      res.json({
        originalFilename: result.originalFilename,
        mimeClass: result.mimeClass,
        mimeType: result.mimeType,
        rawSizeBytes: result.rawSizeBytes,
        sanitizedSizeBytes: result.sanitizedSizeBytes,
        rawSha256: result.rawSha256,
        sanitizedSha256: result.sanitizedSha256,
        strippedMetadata: result.strippedMetadata,
        ocrPreviewText: result.extractedOcrText,
        ocrConfidence: result.ocrConfidence,
        requiresHumanConfirmation: true,
      });
    }),
  );

  app.post(
    '/api/ingest/commit',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const parsed = z
        .object({
          caseId: z.string().min(1),
          docId: z.string().optional(),
          titleEn: z.string().min(3).max(160),
          titleHi: z.string().min(1).max(160).optional(),
          docType: z.string().min(2).max(60).default('EXHIBIT'),
          classification: z.enum(['STANDARD', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET']).default('CONFIDENTIAL'),
          evidenceTag: z.string().min(3).max(60),
          sourceDevice: z.string().min(3).max(120).default('Verified Intake Terminal'),
          purpose: z.string().min(8).max(400),
          filename: z.string().min(1).max(160),
          mimeType: z.string().optional(),
          contentBase64: z.string().min(1),
          ocrConfirmed: z.literal(true),
          ocrTextEdited: z.string().max(4000).optional(),
        })
        .parse(req.body);

      enforceReplayGuard(req, 'POST:/api/ingest/commit', {
        caseId: parsed.caseId,
        filename: parsed.filename,
        evidenceTag: parsed.evidenceTag,
      });

      const caseRow = db
        .prepare('SELECT case_id, tenant_id, retention_rule_id FROM CASES WHERE case_id = ? AND tenant_id = ?')
        .get(parsed.caseId, actor.tenantId) as
        | { case_id: string; tenant_id: string; retention_rule_id: string }
        | undefined;
      if (!caseRow) {
        throw createSecurityError('CASE_NOT_FOUND', `Case ${parsed.caseId} not found.`, 404);
      }

      // Evaluate ABAC Gate 1–4 for INGEST (blocks ADMIN/AUDITOR & unassigned actors)
      const abac = evaluateFourGateAbac(db, {
        actor,
        doc: {
          doc_id: parsed.docId ?? 'new-doc',
          tenant_id: actor.tenantId,
          case_id: caseRow.case_id,
          classification: parsed.classification as Classification,
          legal_hold: 1,
          worm_locked_until_utc: new Date(Date.now() + 3650 * 86400_000).toISOString(),
          current_version_id: null,
        },
        action: 'INGEST',
        purpose: parsed.purpose,
      });

      if (!abac.decision.allowed) {
        appendAuditEvent(db, {
          tenantId: actor.tenantId,
          caseId: caseRow.case_id,
          actorId: actor.userId,
          actorRole: actor.role,
          action: 'DOCUMENT_INGEST_DENIED',
          targetType: 'CASE',
          targetId: caseRow.case_id,
          outcome: 'DENY',
          reasonCode: abac.decision.reasonCode,
          payload: { filename: parsed.filename, purpose: parsed.purpose },
        });
        throw createSecurityError(abac.decision.reasonCode, abac.decision.gates.find((g) => !g.passed)?.detail ?? 'Ingest denied.', 403, {
          gates: abac.decision.gates,
        });
      }

      // Re-run sanitizer server-side (never trust client hashes or OCR metadata!)
      const sanitized = validateAndSanitizeIntake({
        filename: parsed.filename,
        declaredMimeType: parsed.mimeType,
        rawBytes: Buffer.from(parsed.contentBase64, 'base64'),
      });

      const created = withImmediateTransaction(db, () => {
        const now = nowUtcIso();
        const wormUntil = new Date(Date.now() + 3650 * 86400_000).toISOString();
        let docId = parsed.docId?.trim();
        let nextVersionNo = 1;

        if (docId) {
          const existingDoc = db
            .prepare('SELECT doc_id, case_id FROM DOCUMENTS WHERE doc_id = ? AND tenant_id = ?')
            .get(docId, actor.tenantId) as { doc_id: string; case_id: string } | undefined;
          if (!existingDoc || existingDoc.case_id !== caseRow.case_id) {
            throw createSecurityError('DOCUMENT_CASE_MISMATCH', 'Target document not found in case.', 404);
          }
          const maxV = db
            .prepare('SELECT COALESCE(MAX(version_no), 0) as m FROM DOC_VERSIONS WHERE doc_id = ?')
            .get(docId) as { m: number };
          nextVersionNo = maxV.m + 1;
        } else {
          docId = `doc_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
          db.prepare(
            `INSERT INTO DOCUMENTS (
              doc_id, tenant_id, case_id, title_en, title_hi, doc_type, mime_class,
              classification, legal_hold, worm_locked_until_utc, retention_rule_id,
              evidence_tag, source_device, created_by, current_version_id, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, ?)`,
          ).run(
            docId,
            actor.tenantId,
            caseRow.case_id,
            parsed.titleEn.trim(),
            (parsed.titleHi ?? parsed.titleEn).trim(),
            parsed.docType.trim(),
            sanitized.mimeClass,
            parsed.classification,
            wormUntil,
            caseRow.retention_rule_id,
            parsed.evidenceTag.trim(),
            parsed.sourceDevice.trim(),
            actor.userId,
            now,
          );
        }

        const versionId = `ver_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
        const envelope = encryptDocumentPayload(db, {
          tenantId: actor.tenantId,
          caseId: caseRow.case_id,
          docId,
          versionId,
          mimeClass: sanitized.mimeClass,
          plaintext: sanitized.sanitizedBytes,
        });

        const confirmedOcr = (parsed.ocrTextEdited?.trim() || sanitized.extractedOcrText).slice(0, 4000);
        const ocrEnc = encryptAuxTextWithVersionDek(db, {
          tenantId: actor.tenantId,
          docId,
          versionId,
          dekKekId: envelope.dekKekId,
          wrappedDekB64: envelope.wrappedDekB64,
          dekWrapIvB64: envelope.dekWrapIvB64,
          dekWrapTagB64: envelope.dekWrapTagB64,
          text: confirmedOcr,
        });

        const seal = signCanonicalPayload(db, {
          tenantId: actor.tenantId,
          domain: 'INGEST_SEAL',
          payload: {
            aad: envelope.aadString,
            case_id: caseRow.case_id,
            doc_id: docId,
            kek_id: envelope.dekKekId,
            mime_class: sanitized.mimeClass,
            raw_sha256: sanitized.rawSha256,
            sanitized_sha256: sanitized.sanitizedSha256,
            sealed_at_utc: now,
            tenant_id: actor.tenantId,
            version_id: versionId,
          },
          refType: 'DOC_VERSION',
          refId: versionId,
          signedAtUtc: now,
        });

        db.prepare(
          `INSERT INTO DOC_VERSIONS (
            version_id, doc_id, tenant_id, case_id, version_no, original_filename,
            mime_type, mime_class, size_bytes, raw_sha256, sanitized_sha256,
            sanitized_meta_json, ciphertext_b64, iv_b64, auth_tag_b64,
            wrapped_dek_b64, dek_wrap_iv_b64, dek_wrap_tag_b64, dek_kek_id,
            aad_string, ocr_text_ciphertext_b64, ocr_iv_b64, ocr_tag_b64,
            ocr_confidence, ocr_confirmed_by, ocr_confirmed_at_utc,
            ingest_seal_sig_id, created_by, created_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).run(
          versionId,
          docId,
          actor.tenantId,
          caseRow.case_id,
          nextVersionNo,
          sanitized.originalFilename,
          sanitized.mimeType,
          sanitized.mimeClass,
          sanitized.sanitizedSizeBytes,
          sanitized.rawSha256,
          sanitized.sanitizedSha256,
          canonicalize(sanitized.strippedMetadata),
          envelope.ciphertextB64,
          envelope.ivB64,
          envelope.authTagB64,
          envelope.wrappedDekB64,
          envelope.dekWrapIvB64,
          envelope.dekWrapTagB64,
          envelope.dekKekId,
          envelope.aadString,
          ocrEnc.ocrCiphertextB64,
          ocrEnc.ocrIvB64,
          ocrEnc.ocrTagB64,
          sanitized.ocrConfidence,
          actor.userId,
          now,
          seal.sigId,
          actor.userId,
          now,
        );

        db.prepare('UPDATE DOCUMENTS SET current_version_id = ? WHERE doc_id = ?').run(versionId, docId);

        // Dual-hash & Ed25519 seal audit record inside same transaction
        db.prepare('SELECT 1').get();
        return {
          docId,
          versionId,
          versionNo: nextVersionNo,
          rawSha256: sanitized.rawSha256,
          sanitizedSha256: sanitized.sanitizedSha256,
          kekId: envelope.dekKekId,
          aadString: envelope.aadString,
          sealSigId: seal.sigId,
          sealKid: seal.kid,
          strippedMetadata: sanitized.strippedMetadata,
          ocrConfidence: sanitized.ocrConfidence,
          sealedAtUtc: now,
        };
      });

      const evt = appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId: caseRow.case_id,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'DOCUMENT_INGEST_SEALED',
        targetType: 'DOC_VERSION',
        targetId: created.versionId,
        outcome: 'ALLOW',
        reasonCode: 'HUMAN_CONFIRMED_OCR_AND_DUAL_HASH_SEAL',
        payload: {
          docId: created.docId,
          versionNo: created.versionNo,
          rawSha256: created.rawSha256,
          sanitizedSha256: created.sanitizedSha256,
          kekId: created.kekId,
          ingestSealSigId: created.sealSigId,
          ocrConfidence: created.ocrConfidence,
        },
      });

      res.status(201).json({ ...created, auditSeqNo: evt.seq_no });
    }),
  );

  // ---- Documents & 4-Gate ABAC Watermarked Preview ----
  app.get(
    '/api/documents/:id',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const docId = String(req.params.id);
      const docRow = db
        .prepare(
          `SELECT d.*, c.case_number, c.title_en as case_title_en, c.title_hi as case_title_hi, c.court_station,
                  r.name_en as retention_name_en, r.name_hi as retention_name_hi, r.statute_ref
           FROM DOCUMENTS d
           JOIN CASES c ON c.case_id = d.case_id
           JOIN RETENTION_RULES r ON r.rule_id = d.retention_rule_id
           WHERE d.doc_id = ? AND d.tenant_id = ?`,
        )
        .get(docId, actor.tenantId) as unknown as (AbacTargetDocument & Record<string, unknown>) | undefined;

      if (!docRow) {
        throw createSecurityError('DOCUMENT_NOT_FOUND', `Document ${docId} not found.`, 404);
      }

      // Metadata-only projection — NEVER returns ciphertext, IV, authTag, wrappedDEK, or plaintext!
      const versions = db
        .prepare(
          `SELECT v.version_id, v.version_no, v.original_filename, v.mime_type, v.mime_class, v.size_bytes,
                  v.raw_sha256, v.sanitized_sha256, v.sanitized_meta_json, v.dek_kek_id, v.aad_string,
                  v.ocr_confidence, v.ocr_confirmed_by, v.ocr_confirmed_at_utc, v.created_at_utc,
                  s.sig_id as seal_sig_id, s.kid as seal_kid, s.domain as seal_domain, s.signed_at_utc as seal_signed_at_utc,
                  u.name_en as created_by_name
           FROM DOC_VERSIONS v
           JOIN SIGNATURES s ON s.sig_id = v.ingest_seal_sig_id
           JOIN USERS u ON u.user_id = v.created_by
           WHERE v.doc_id = ? AND v.tenant_id = ?
           ORDER BY v.version_no DESC`,
        )
        .all(docId, actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const previewPurpose = String(req.query.purpose ?? 'Evidentiary inspection review');
      const evalRead = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        action: 'READ_PAYLOAD',
        purpose: previewPurpose,
      });
      const evalExport = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        action: 'EXPORT',
        purpose: previewPurpose,
      });

      const docEvents = db
        .prepare(
          `SELECT seq_no, action, actor_id, actor_role, outcome, reason_code, created_at_utc, target_id
           FROM AUDIT_EVENTS
           WHERE tenant_id = ? AND (target_id = ? OR target_id IN (SELECT version_id FROM DOC_VERSIONS WHERE doc_id = ?))
           ORDER BY seq_no DESC LIMIT 20`,
        )
        .all(actor.tenantId, docId, docId) as unknown as Array<Record<string, unknown>>;

      res.json({
        document: docRow,
        versions: versions.map((v) => ({
          ...v,
          sanitized_meta: JSON.parse(String(v.sanitized_meta_json ?? '{}')),
        })),
        abacPreview: {
          readPayload: evalRead.decision,
          exportBundle: evalExport.decision,
        },
        auditHistory: docEvents,
      });
    }),
  );

  app.post(
    '/api/documents/:id/preview',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const docId = String(req.params.id);
      const parsed = z
        .object({
          versionId: z.string().optional(),
          purpose: z.string().max(400),
          breakGlassJustification: z.string().max(600).optional(),
        })
        .parse(req.body);

      const docRow = db
        .prepare(
          `SELECT d.*, c.case_number
           FROM DOCUMENTS d
           JOIN CASES c ON c.case_id = d.case_id
           WHERE d.doc_id = ? AND d.tenant_id = ?`,
        )
        .get(docId, actor.tenantId) as unknown as (AbacTargetDocument & { case_number: string }) | undefined;

      if (!docRow) {
        throw createSecurityError('DOCUMENT_NOT_FOUND', `Document ${docId} not found.`, 404);
      }

      const targetVersionId = parsed.versionId ?? docRow.current_version_id;
      if (!targetVersionId) {
        throw createSecurityError('VERSION_NOT_FOUND', 'No sealed version found.', 404);
      }

      const action = parsed.breakGlassJustification?.trim() ? 'BREAK_GLASS' : 'READ_PAYLOAD';
      const { decision, grant } = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        versionId: targetVersionId,
        action,
        purpose: parsed.purpose,
        breakGlassJustification: parsed.breakGlassJustification,
      });

      if (!decision.allowed || !grant) {
        appendAuditEvent(db, {
          tenantId: actor.tenantId,
          caseId: docRow.case_id,
          actorId: actor.userId,
          actorRole: actor.role,
          action: action === 'BREAK_GLASS' ? 'BREAK_GLASS_DENIED' : 'PAYLOAD_DECRYPT_DENIED',
          targetType: 'DOC_VERSION',
          targetId: targetVersionId,
          outcome: 'DENY',
          reasonCode: decision.reasonCode,
          payload: { docId, purposeLength: parsed.purpose.trim().length },
        });
        throw createSecurityError(
          decision.reasonCode,
          decision.gates.find((g) => !g.passed)?.detail ?? 'Access denied by 4-gate ABAC policy.',
          403,
          { gates: decision.gates },
        );
      }

      const versionRow = db
        .prepare('SELECT * FROM DOC_VERSIONS WHERE version_id = ? AND doc_id = ? AND tenant_id = ?')
        .get(targetVersionId, docId, actor.tenantId) as unknown as
        | (StoredVersionCipherRow & { raw_sha256: string; sanitized_sha256: string; ocr_confidence: number | null })
        | undefined;

      if (!versionRow) {
        throw createSecurityError('VERSION_NOT_FOUND', 'Version not found.', 404);
      }

      const { plaintext, ocrText } = decryptDocumentVersion(db, grant, versionRow);
      const now = nowUtcIso();
      const wm = applyForensicWatermark({
        sanitizedBytes: plaintext,
        mimeClass: versionRow.mime_class as MimeClass,
        caseNumber: docRow.case_number,
        docId: docRow.doc_id,
        versionId: targetVersionId,
        actorBadge: actor.badgeNumber,
        actorRole: actor.role,
        purpose: parsed.purpose.trim(),
        exportedAtUtc: now,
        rawSha256: versionRow.raw_sha256,
        sanitizedSha256: versionRow.sanitized_sha256,
      });

      // If BREAK_GLASS succeeded, persist alert record requiring dual Supervisor + Auditor review
      if (decision.isBreakGlass) {
        const bgId = `bg_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
        db.prepare(
          `INSERT INTO ACCESS_REQUESTS (
            request_id, tenant_id, case_id, doc_id, version_id, requester_id,
            request_type, purpose, justification, status, approver_id, decision_reason,
            decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
            lock_version, created_at_utc, expires_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, 'BREAK_GLASS', ?, ?, 'APPROVED', NULL, 'EMERGENCY_BREAK_GLASS_EXERCISED', ?, 'PENDING_SUPERVISOR_AUDITOR', NULL, NULL, 1, ?, ?)`,
        ).run(
          bgId,
          actor.tenantId,
          docRow.case_id,
          docRow.doc_id,
          targetVersionId,
          actor.userId,
          parsed.purpose.trim(),
          parsed.breakGlassJustification!.trim(),
          now,
          now,
          new Date(Date.now() + 86_400_000).toISOString(),
        );
      }

      const evt = appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId: docRow.case_id,
        actorId: actor.userId,
        actorRole: actor.role,
        action: decision.isBreakGlass ? 'BREAK_GLASS_PREVIEW_ALERT' : 'DOCUMENT_WATERMARKED_PREVIEW',
        targetType: 'DOC_VERSION',
        targetId: targetVersionId,
        outcome: decision.isBreakGlass ? 'ALERT' : 'ALLOW',
        reasonCode: decision.reasonCode,
        payload: {
          docId,
          watermarkDigest: wm.watermarkDigest,
          purposeHash: sha256Hex(parsed.purpose.trim()),
          reviewStatus: decision.reviewStatus,
        },
      });

      res.json({
        allowed: true,
        decision,
        versionId: targetVersionId,
        watermarkDigest: wm.watermarkDigest,
        previewText: wm.previewText,
        ocrText,
        ocrConfidence: versionRow.ocr_confidence,
        auditSeqNo: evt.seq_no,
      });
    }),
  );

  // Explicitly block direct unwatermarked raw binary downloads
  app.get(
    '/api/documents/:id/download-raw',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const docId = String(req.params.id);
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'UNWATERMARKED_DOWNLOAD_BLOCKED',
        targetType: 'DOCUMENT',
        targetId: docId,
        outcome: 'DENY',
        reasonCode: 'DIRECT_BINARY_EXFILTRATION_BLOCKED',
        payload: { route: req.path },
      });
      res.status(403).json({
        error: 'Direct unwatermarked binary downloads are prohibited. Request an approved watermarked court bundle export.',
        code: 'UNWATERMARKED_DOWNLOAD_BLOCKED',
      });
    }),
  );

  app.delete(
    '/api/documents/:id',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const docId = String(req.params.id);
      const docRow = db
        .prepare('SELECT doc_id, tenant_id, case_id, classification, legal_hold, worm_locked_until_utc, current_version_id FROM DOCUMENTS WHERE doc_id = ? AND tenant_id = ?')
        .get(docId, actor.tenantId) as unknown as AbacTargetDocument | undefined;

      if (!docRow) {
        throw createSecurityError('DOCUMENT_NOT_FOUND', `Document ${docId} not found.`, 404);
      }

      const { decision } = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        action: 'DELETE',
        purpose: 'Attempted evidentiary document deletion',
      });

      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId: docRow.case_id,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'DOCUMENT_DELETE_BLOCKED',
        targetType: 'DOCUMENT',
        targetId: docId,
        outcome: 'DENY',
        reasonCode: decision.reasonCode,
        payload: { legalHold: docRow.legal_hold === 1, wormLockedUntil: docRow.worm_locked_until_utc },
      });

      res.status(docRow.legal_hold === 1 ? 423 : 403).json({
        error: decision.gates.find((g) => !g.passed)?.detail ?? 'Document deletion blocked.',
        code: decision.reasonCode,
        gates: decision.gates,
      });
    }),
  );

  // ---- Approvals & Governance ----
  app.get(
    '/api/approvals',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const rows = db
        .prepare(
          `SELECT ar.*, c.case_number, c.title_en as case_title_en, d.title_en as doc_title_en, d.evidence_tag,
                  u.name_en as requester_name, u.name_hi as requester_name_hi, u.role as requester_role, u.badge_number as requester_badge,
                  ap.name_en as approver_name, ap.role as approver_role
           FROM ACCESS_REQUESTS ar
           JOIN CASES c ON c.case_id = ar.case_id
           JOIN DOCUMENTS d ON d.doc_id = ar.doc_id
           JOIN USERS u ON u.user_id = ar.requester_id
           LEFT JOIN USERS ap ON ap.user_id = ar.approver_id
           WHERE ar.tenant_id = ?
           ORDER BY CASE ar.status WHEN 'PENDING' THEN 0 ELSE 1 END, ar.created_at_utc DESC`,
        )
        .all(actor.tenantId) as unknown as Array<Record<string, unknown>>;

      res.json({ requests: rows });
    }),
  );

  app.post(
    '/api/approvals',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const parsed = z
        .object({
          caseId: z.string().min(1),
          docId: z.string().min(1),
          versionId: z.string().optional(),
          requestType: z.enum(['READ', 'EXPORT', 'BREAK_GLASS', 'LEGAL_HOLD_RELEASE']),
          purpose: z.string().min(8).max(400),
          justification: z.string().min(5).max(800),
        })
        .parse(req.body);

      enforceReplayGuard(req, 'POST:/api/approvals', parsed);
      const created = createAccessRequest(db, {
        actor,
        caseId: parsed.caseId,
        docId: parsed.docId,
        versionId: parsed.versionId ?? null,
        requestType: parsed.requestType,
        purpose: parsed.purpose,
        justification: parsed.justification,
      });
      res.status(201).json(created);
    }),
  );

  app.post(
    '/api/approvals/:id/decide',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const requestId = String(req.params.id);
      const parsed = z
        .object({
          decision: z.enum(['APPROVED', 'DENIED']),
          reason: z.string().min(5).max(400),
        })
        .parse(req.body);

      enforceReplayGuard(req, `POST:/api/approvals/${requestId}/decide`, { requestId, ...parsed });
      const result = decideAccessRequest(db, {
        requestId,
        approver: actor,
        decision: parsed.decision,
        reason: parsed.reason,
      });
      res.json(result);
    }),
  );

  app.post(
    '/api/approvals/:id/review',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const requestId = String(req.params.id);
      const parsed = z.object({ notes: z.string().min(5).max(500) }).parse(req.body);
      enforceReplayGuard(req, `POST:/api/approvals/${requestId}/review`, { requestId, ...parsed });
      const result = recordBreakGlassReview(db, { requestId, reviewer: actor, notes: parsed.notes });
      res.json(result);
    }),
  );

  // ---- Court-Ready Offline Evidence Bundle Export (.zip) ----
  app.post(
    '/api/bundles/export',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const parsed = z
        .object({
          docId: z.string().min(1),
          versionId: z.string().optional(),
          purpose: z.string().min(8).max(400),
        })
        .parse(req.body);

      enforceReplayGuard(req, 'POST:/api/bundles/export', parsed);
      const bundle = buildEvidenceBundle(db, {
        actor,
        docId: parsed.docId,
        versionId: parsed.versionId,
        purpose: parsed.purpose,
      });

      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', `attachment; filename="${bundle.filename}"`);
      res.setHeader('X-NyayaVault-Bundle-Id', bundle.bundleId);
      res.setHeader('X-NyayaVault-Manifest-Sha256', bundle.manifestSha256);
      res.setHeader('X-NyayaVault-Manifest-Kid', bundle.kid);
      res.send(bundle.zipBuffer);
    }),
  );

  // ---- Audit Chain, Checkpoints & Dev-Only Tamper Simulator ----
  app.get(
    '/api/audit',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const caseFilter = typeof req.query.caseId === 'string' && req.query.caseId !== 'ALL' ? req.query.caseId : null;
      const outcomeFilter = typeof req.query.outcome === 'string' && req.query.outcome !== 'ALL' ? req.query.outcome : null;

      let sql = 'SELECT * FROM AUDIT_EVENTS WHERE tenant_id = ?';
      const args: Array<string> = [actor.tenantId];
      if (caseFilter) {
        sql += ' AND case_id = ?';
        args.push(caseFilter);
      }
      if (outcomeFilter) {
        sql += ' AND outcome = ?';
        args.push(outcomeFilter);
      }
      sql += ' ORDER BY seq_no DESC LIMIT 200';

      const events = db.prepare(sql).all(...args) as unknown as Array<Record<string, unknown>>;
      const checkpoints = db
        .prepare(
          `SELECT c.*, s.domain, s.algorithm, s.signature_b64
           FROM AUDIT_CHECKPOINTS c
           JOIN SIGNATURES s ON s.sig_id = c.signature_id
           WHERE c.tenant_id = ?
           ORDER BY c.to_seq DESC`,
        )
        .all(actor.tenantId) as unknown as Array<Record<string, unknown>>;

      const verification = verifyAuditChain(db, actor.tenantId);

      res.json({
        events,
        checkpoints,
        verification,
        devTamperAllowed: process.env.NODE_ENV !== 'production',
        activeTamperSnapshot: activeTamperSnapshot
          ? { seqNo: activeTamperSnapshot.seqNo, target: activeTamperSnapshot.target }
          : null,
      });
    }),
  );

  app.post(
    '/api/audit/verify',
    requireAuth,
    asyncHandler((req, res) => {
      const report = verifyAuditChain(db, req.vaultActor!.tenantId);
      res.json(report);
    }),
  );

  app.post(
    '/api/audit/checkpoint',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      if (actor.role !== 'SUPERVISOR' && actor.role !== 'AUDITOR' && actor.role !== 'ADMIN') {
        throw createSecurityError('CHECKPOINT_ROLE_FORBIDDEN', 'Only SUPERVISOR, AUDITOR, or ADMIN may anchor checkpoints.', 403);
      }
      enforceReplayGuard(req, 'POST:/api/audit/checkpoint', { tenantId: actor.tenantId });
      const cp = createAuditCheckpoint(db, actor.tenantId);
      res.status(201).json(cp);
    }),
  );

  app.post(
    '/api/audit/dev-tamper',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      if (process.env.NODE_ENV === 'production') {
        throw createSecurityError(
          'TAMPER_SIMULATOR_FORBIDDEN_IN_PROD',
          'Simulate Tamper is permanently disabled in production.',
          403,
        );
      }
      const parsed = z
        .object({
          mode: z.enum(['TAMPER', 'RESTORE']),
          seqNo: z.number().int().positive().default(3),
          target: z.enum(['AUDIT_EVENT_PAYLOAD', 'AUDIT_EVENT_HASH']).default('AUDIT_EVENT_PAYLOAD'),
        })
        .parse(req.body);

      if (parsed.mode === 'RESTORE') {
        if (!activeTamperSnapshot) {
          throw createSecurityError('NO_ACTIVE_TAMPER', 'No active simulated tamper to restore.', 409);
        }
        __devOnlyRestoreAuditEventForTesting(db, activeTamperSnapshot);
        activeTamperSnapshot = null;
        res.json({ restored: true, verification: verifyAuditChain(db, req.vaultActor!.tenantId) });
        return;
      }

      if (activeTamperSnapshot) {
        throw createSecurityError('TAMPER_ALREADY_ACTIVE', 'Restore the active simulated tamper before mutating another row.', 409);
      }
      const snap = __devOnlyUnsafeTamperForTesting(db, {
        target: parsed.target,
        seqNo: parsed.seqNo,
        confirmDevTamper: true,
      });
      activeTamperSnapshot = {
        seqNo: snap.seqNo,
        mutatedColumn: snap.mutatedColumn,
        previousValue: snap.previousValue,
        target: parsed.target,
      };
      res.json({
        tampered: true,
        seqNo: snap.seqNo,
        mutatedColumn: snap.mutatedColumn,
        verification: verifyAuditChain(db, req.vaultActor!.tenantId),
      });
    }),
  );

  // ---- Admin / KMS / Retention / Triggers ----
  app.get(
    '/api/admin/overview',
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      const keys = getPublicKeyRegistry(db, actor.tenantId);
      const retentionRules = db
        .prepare('SELECT * FROM RETENTION_RULES WHERE tenant_id = ? ORDER BY statute_ref ASC')
        .all(actor.tenantId) as unknown as Array<Record<string, unknown>>;
      const triggers = db
        .prepare("SELECT name, tbl_name FROM sqlite_master WHERE type = 'trigger' ORDER BY tbl_name, name")
        .all() as unknown as Array<{ name: string; tbl_name: string }>;
      const users = getDirectoryUsers(actor.tenantId);
      const nonceCount = (db.prepare('SELECT COUNT(*) as c FROM NONCES WHERE tenant_id = ?').get(actor.tenantId) as { c: number }).c;
      const versionKekStats = db
        .prepare('SELECT dek_kek_id, COUNT(*) as count FROM DOC_VERSIONS WHERE tenant_id = ? GROUP BY dek_kek_id')
        .all(actor.tenantId) as unknown as Array<{ dek_kek_id: string; count: number }>;

      res.json({
        keys,
        retentionRules,
        triggers,
        users,
        nonceCount,
        versionKekStats,
        separationOfDutiesNote: 'ADMIN role holds zero document-decryption or payload-read capability.',
      });
    }),
  );

  app.post(
    '/api/admin/rotate-kek',
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor!;
      if (actor.role !== 'ADMIN' && actor.role !== 'SUPERVISOR') {
        throw createSecurityError('KEK_ROTATE_FORBIDDEN', 'Only ADMIN or SUPERVISOR may rotate tenant KEK.', 403);
      }
      enforceReplayGuard(req, 'POST:/api/admin/rotate-kek', { tenantId: actor.tenantId });
      const result = withImmediateTransaction(db, () => rotateTenantKek(db, actor.tenantId));

      const evt = appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: 'KEK_ROTATED_DEKS_REWRAPPED',
        targetType: 'KEY_RING',
        targetId: result.newKekId,
        outcome: 'INFO',
        reasonCode: 'ZERO_PAYLOAD_REENCRYPTION_ROTATION',
        payload: result,
      });

      res.json({ ...result, auditSeqNo: evt.seq_no });
    }),
  );

  // Unknown API route handler
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API route not found.', code: 'NOT_FOUND' });
  });

  // Central error handler
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const { status, body } = getClientErrorPayload(err);
    res.status(status).json(body);
  });

  return app;
}
