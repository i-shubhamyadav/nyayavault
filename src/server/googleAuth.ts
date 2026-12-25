/**
 * Cryptographic server-side verification for Firebase / Google Sign-In ID tokens.
 * Verifies RS256 signatures against Google's official X.509 public certificates
 * (zero client secrets, zero trust in client-supplied email/name/verified flags).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createSecurityError } from './types.ts';

const GOOGLE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
const EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;

export interface VerifiedGoogleIdentity {
  uid: string;
  email: string;
  emailVerified: boolean;
  name: string;
  picture?: string;
  provider: string;
}

type TestTokenVerifier = (idToken: string) => Promise<VerifiedGoogleIdentity> | VerifiedGoogleIdentity;
let testTokenVerifier: TestTokenVerifier | null = null;

/**
 * Strictly for automated unit tests (never callable in production).
 */
export function __setGoogleTokenVerifierForTesting(verifier: TestTokenVerifier | null): void {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('Test Google token verifier is forbidden in production.');
  }
  testTokenVerifier = verifier;
}

interface CertCache {
  certs: Record<string, string>;
  expiresAtMs: number;
}
let certCache: CertCache | null = null;

let cachedProjectId: string | null | undefined;

export function getGoogleProjectId(): string | null {
  if (process.env.FIREBASE_PROJECT_ID?.trim()) {
    return process.env.FIREBASE_PROJECT_ID.trim();
  }
  if (cachedProjectId !== undefined) return cachedProjectId;
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) {
      cachedProjectId = null;
      return null;
    }
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as {
      projectId?: string;
      apiKey?: string;
    };
    cachedProjectId =
      typeof raw.projectId === 'string' && raw.projectId.trim() && typeof raw.apiKey === 'string' && raw.apiKey.trim()
        ? raw.projectId.trim()
        : null;
    return cachedProjectId;
  } catch {
    cachedProjectId = null;
    return null;
  }
}

export function isGoogleAuthConfigured(): boolean {
  return Boolean((testTokenVerifier && process.env.NODE_ENV !== 'production') || getGoogleProjectId());
}

function decodeBase64Url(segment: string): Buffer {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  return Buffer.from(padded, 'base64');
}

async function fetchGooglePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && certCache && certCache.expiresAtMs > now) {
    return certCache.certs;
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(GOOGLE_CERTS_URL, { signal: controller.signal });
    if (!res.ok) {
      throw createSecurityError(
        'GOOGLE_CERTS_UNAVAILABLE',
        'Could not fetch Google signing certificates to verify identity.',
        503,
      );
    }
    const certs = (await res.json()) as Record<string, string>;
    const cc = res.headers.get('cache-control') ?? '';
    const maxAgeMatch = cc.match(/max-age=(\d+)/i);
    const maxAgeSec = maxAgeMatch ? Math.min(3600 * 6, Math.max(60, Number(maxAgeMatch[1]))) : 3600;
    certCache = {
      certs,
      expiresAtMs: now + maxAgeSec * 1000,
    };
    return certs;
  } catch (err) {
    if (err && typeof err === 'object' && 'code' in err && (err as { name?: string }).name === 'SecurityError') {
      throw err;
    }
    throw createSecurityError(
      'GOOGLE_CERTS_UNAVAILABLE',
      'Could not reach Google identity verification service. Please try again.',
      503,
    );
  } finally {
    clearTimeout(timeout);
  }
}

export async function verifyFirebaseIdToken(idToken: string): Promise<VerifiedGoogleIdentity> {
  const trimmed = idToken.trim();
  if (!trimmed) {
    throw createSecurityError('GOOGLE_TOKEN_MISSING', 'Missing Google identity token.', 401);
  }

  if (testTokenVerifier && process.env.NODE_ENV !== 'production') {
    const verified = await testTokenVerifier(trimmed);
    if (!verified.email || !EMAIL_RE.test(verified.email)) {
      throw createSecurityError('GOOGLE_EMAIL_INVALID', 'Google account did not return a valid email address.', 401);
    }
    if (!verified.emailVerified) {
      throw createSecurityError(
        'GOOGLE_EMAIL_NOT_VERIFIED',
        'Your Google email address is not verified. Verify it with Google before signing in.',
        403,
      );
    }
    return {
      ...verified,
      email: verified.email.toLowerCase().trim(),
    };
  }

  const projectId = getGoogleProjectId();
  if (!projectId) {
    throw createSecurityError(
      'GOOGLE_AUTH_NOT_CONFIGURED',
      'Google Sign-In is not configured on this server.',
      503,
    );
  }

  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    throw createSecurityError('GOOGLE_TOKEN_MALFORMED', 'Google identity token is malformed.', 401);
  }

  let header: { alg?: string; kid?: string };
  let payload: Record<string, unknown>;
  let signature: Buffer;
  try {
    header = JSON.parse(decodeBase64Url(parts[0]).toString('utf8')) as { alg?: string; kid?: string };
    payload = JSON.parse(decodeBase64Url(parts[1]).toString('utf8')) as Record<string, unknown>;
    signature = decodeBase64Url(parts[2]);
  } catch {
    throw createSecurityError('GOOGLE_TOKEN_MALFORMED', 'Google identity token could not be decoded.', 401);
  }

  if (header.alg !== 'RS256' || !header.kid || typeof header.kid !== 'string') {
    throw createSecurityError('GOOGLE_TOKEN_INVALID_ALG', 'Unsupported Google identity token algorithm.', 401);
  }

  let certs = await fetchGooglePublicCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await fetchGooglePublicCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw createSecurityError('GOOGLE_TOKEN_UNKNOWN_KID', 'Google identity token signing key is unknown.', 401);
  }

  const signingInput = `${parts[0]}.${parts[1]}`;
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(signingInput);
  verifier.end();
  const sigValid = verifier.verify(certPem, signature);
  if (!sigValid) {
    throw createSecurityError('GOOGLE_TOKEN_INVALID_SIG', 'Google identity token signature verification failed.', 401);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;
  const iss = String(payload.iss ?? '');
  const aud = String(payload.aud ?? '');
  const sub = String(payload.sub ?? '').trim();
  const exp = Number(payload.exp ?? 0);
  const iat = Number(payload.iat ?? 0);
  const authTime = Number(payload.auth_time ?? 0);

  if (aud !== projectId || iss !== expectedIssuer || !sub || sub.length > 128) {
    throw createSecurityError('GOOGLE_TOKEN_INVALID_CLAIMS', 'Google identity token claims do not match this app.', 401);
  }
  if (!Number.isFinite(exp) || exp <= nowSec) {
    throw createSecurityError('GOOGLE_TOKEN_EXPIRED', 'Google sign-in token expired. Please try again.', 401);
  }
  if (!Number.isFinite(iat) || iat > nowSec + 60 || !Number.isFinite(authTime) || authTime > nowSec + 60) {
    throw createSecurityError('GOOGLE_TOKEN_INVALID_TIME', 'Google identity token timestamps are invalid.', 401);
  }

  const email = String(payload.email ?? '').toLowerCase().trim();
  const emailVerified = payload.email_verified === true;
  if (!email || !EMAIL_RE.test(email)) {
    throw createSecurityError('GOOGLE_EMAIL_MISSING', 'Google account did not supply a valid email address.', 401);
  }
  if (!emailVerified) {
    throw createSecurityError(
      'GOOGLE_EMAIL_NOT_VERIFIED',
      'Your Google email address is not verified. Verify it with Google before signing in.',
      403,
    );
  }

  const firebaseClaims = (payload.firebase && typeof payload.firebase === 'object'
    ? payload.firebase
    : {}) as { sign_in_provider?: string };
  const provider = String(firebaseClaims.sign_in_provider ?? 'google.com');
  const rawName = String(payload.name ?? '').trim();
  const fallbackName = email.split('@')[0].replace(/[._-]+/g, ' ').trim();
  const name = (rawName || fallbackName || 'Verified Officer').slice(0, 120);
  const picture = typeof payload.picture === 'string' ? payload.picture : undefined;

  return {
    uid: sub,
    email,
    emailVerified: true,
    name,
    picture,
    provider,
  };
}
