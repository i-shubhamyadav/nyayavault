/**
 * Memory-only API client for NyayaVault.
 * Strictly zero localStorage / sessionStorage / IndexedDB caching:
 * session & CSRF tokens live purely inside module memory for the page lifetime,
 * paired with HttpOnly; Secure; SameSite=Strict cookies set by the server.
 */
import { generateClientNonce, generateIdempotencyKey } from './utils.ts';

export type Role = 'IO' | 'PROSECUTOR' | 'FORENSIC' | 'SUPERVISOR' | 'AUDITOR' | 'ADMIN';

export interface SessionUser {
  userId: string;
  tenantId: string;
  role: Role;
  clearanceLevel: number;
  nameEn: string;
  nameHi: string;
  email: string;
  badgeNumber: string;
}

export class ApiError extends Error {
  status: number;
  code: string;
  details?: Record<string, unknown>;

  constructor(message: string, status: number, code: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

let inMemorySessionToken: string | null = null;
let inMemoryCsrfToken: string | null = null;

export function setAuthTokens(sessionToken: string | null, csrfToken: string | null): void {
  inMemorySessionToken = sessionToken;
  inMemoryCsrfToken = csrfToken;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'DELETE';
    body?: unknown;
    withReplayGuard?: boolean;
  } = {},
): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {};

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (inMemorySessionToken) {
    headers['Authorization'] = `Bearer ${inMemorySessionToken}`;
  }
  if (method !== 'GET' && inMemoryCsrfToken) {
    headers['X-CSRF-Token'] = inMemoryCsrfToken;
  }
  if (options.withReplayGuard) {
    headers['X-Request-Nonce'] = generateClientNonce();
    headers['Idempotency-Key'] = generateIdempotencyKey();
  }

  const res = await fetch(path, {
    method,
    credentials: 'include',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new ApiError(
      String(data.error ?? `Request failed (${res.status})`),
      res.status,
      String(data.code ?? 'HTTP_ERROR'),
      data.details as Record<string, unknown> | undefined,
    );
  }
  return data as T;
}

export async function apiDownloadZip(
  path: string,
  body: Record<string, unknown>,
): Promise<{ blob: Blob; filename: string; bundleId: string; manifestSha256: string; kid: string }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Request-Nonce': generateClientNonce(),
    'Idempotency-Key': generateIdempotencyKey('bnd'),
  };
  if (inMemorySessionToken) {
    headers['Authorization'] = `Bearer ${inMemorySessionToken}`;
  }
  if (inMemoryCsrfToken) {
    headers['X-CSRF-Token'] = inMemoryCsrfToken;
  }

  const res = await fetch(path, {
    method: 'POST',
    credentials: 'include',
    headers,
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new ApiError(
      String(errData.error ?? `Export failed (${res.status})`),
      res.status,
      String(errData.code ?? 'EXPORT_ERROR'),
      errData.details as Record<string, unknown> | undefined,
    );
  }

  const disp = res.headers.get('Content-Disposition') ?? '';
  const match = disp.match(/filename="([^"]+)"/);
  return {
    blob: await res.blob(),
    filename: match?.[1] ?? 'NyayaVault_Evidence_Bundle.zip',
    bundleId: res.headers.get('X-NyayaVault-Bundle-Id') ?? '',
    manifestSha256: res.headers.get('X-NyayaVault-Manifest-Sha256') ?? '',
    kid: res.headers.get('X-NyayaVault-Manifest-Kid') ?? '',
  };
}
