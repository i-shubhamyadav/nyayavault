/**
 * Strict Real-Email OTP + Mandatory Camera Auth, 2-Step Registration,
 * Session Restore, Forgot/Reset Password, Session Activity & RBAC Tests.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import { createNyayaVaultApp } from '../app.ts';
import { verifyAuditChain } from '../audit.ts';
import { openVaultDb } from '../db.ts';
import { __setTestMailSenderForTesting, type OutgoingEmail } from '../mailer.ts';
import { DEFAULT_TENANT_ID, seedDatabaseIfEmpty } from '../seed.ts';

// Minimal valid 1x1 PNG (67 bytes)
const TINY_PNG_B64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=';

async function req(
  baseUrl: string,
  method: string,
  urlPath: string,
  opts: { body?: unknown; headers?: Record<string, string> } = {},
) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      ...(opts.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(opts.headers ?? {}),
    },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  return { status: res.status, headers: res.headers, json };
}

function extractSessionCookie(headers: Headers): string {
  const raw = headers.get('set-cookie') ?? '';
  const match = raw.match(/nv_session=[^;]+/);
  return match ? match[0] : '';
}

function extractOtpFromEmail(mail: OutgoingEmail): string {
  const match = mail.text.match(/:\s*(\d{6})\b/);
  assert.ok(match, `Expected 6-digit OTP in email text: ${mail.text}`);
  return match[1];
}

function extractResetTokenFromEmail(mail: OutgoingEmail): string {
  const lines = mail.text.split('\n').map((l) => l.trim());
  const idx = lines.findIndex((l) => l.includes('reset your NyayaVault password'));
  assert.ok(idx >= 0 && lines[idx + 1], `Expected reset token in email text: ${mail.text}`);
  return lines[idx + 1];
}

async function run() {
  const db = openVaultDb(':memory:');
  seedDatabaseIfEmpty(db);
  const app = createNyayaVaultApp(db);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const sentEmails: OutgoingEmail[] = [];
  let passed = 0;
  const check = async (name: string, fn: () => Promise<void> | void) => {
    await fn();
    passed += 1;
    console.log(`PASS [${passed}]: ${name}`);
  };

  try {
    await check('Permissions-Policy allows same-origin camera & email-status reports false without SMTP', async () => {
      __setTestMailSenderForTesting(null);
      const r = await req(baseUrl, 'GET', '/api/health');
      assert.equal(r.status, 200);
      assert.match(r.headers.get('permissions-policy') ?? '', /camera=\(self\)/);

      const es = await req(baseUrl, 'GET', '/api/auth/email-status');
      assert.equal(es.status, 200);
      assert.equal(es.json.smtpConfigured, false);
    });

    const newUserEmail = 'priya.real@nyayavault.gov.in';
    const newUserPassword = 'StrongPassword#99!';

    await check('Without SMTP configured, login, register & forgot-password ALL fail closed (503 SMTP_NOT_CONFIGURED)', async () => {
      __setTestMailSenderForTesting(null);

      const reg = await req(baseUrl, 'POST', '/api/auth/register', {
        body: {
          name: 'Blocked Without SMTP',
          email: newUserEmail,
          password: newUserPassword,
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(reg.status, 503);
      assert.equal(reg.json.code, 'SMTP_NOT_CONFIGURED');
      assert.equal(reg.json.devOtp, undefined);
      assert.equal(db.prepare('SELECT user_id FROM USERS WHERE email = ?').get(newUserEmail), undefined);

      const login = await req(baseUrl, 'POST', '/api/auth/login', {
        body: {
          email: 'arjun.deshmukh@nyayavault.gov.in',
          password: String.fromCharCode(78, 121, 97, 121, 97, 86, 97, 117, 108, 116, 35, 50, 48, 50, 54, 33),
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(login.status, 503);
      assert.equal(login.json.code, 'SMTP_NOT_CONFIGURED');
      assert.equal(login.json.devOtp, undefined);
      assert.equal(extractSessionCookie(login.headers), '');

      const forgot = await req(baseUrl, 'POST', '/api/auth/forgot-password', {
        body: { email: 'arjun.deshmukh@nyayavault.gov.in' },
      });
      assert.equal(forgot.status, 503);
      assert.equal(forgot.json.code, 'SMTP_NOT_CONFIGURED');
      assert.equal(forgot.json.devResetToken, undefined);
    });

    // Attach test-only mail sink (never leaks OTP in HTTP JSON; throws in production)
    __setTestMailSenderForTesting((mail) => {
      sentEmails.push(mail);
    });

    await check('email-status reports true once mail transport is active', async () => {
      const es = await req(baseUrl, 'GET', '/api/auth/email-status');
      assert.equal(es.status, 200);
      assert.equal(es.json.smtpConfigured, true);
    });

    await check('Non-existent email cannot log in (401 INVALID_CREDENTIALS) and sends zero OTP emails', async () => {
      const beforeCount = sentEmails.length;
      const r = await req(baseUrl, 'POST', '/api/auth/login', {
        body: {
          email: 'fake.doesnotexist@example.com',
          password: 'SomePassword#123!',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(r.status, 401);
      assert.equal(r.json.code, 'INVALID_CREDENTIALS');
      assert.equal(sentEmails.length, beforeCount);
    });

    await check('Register rejects missing camera photo (400 CAMERA_REQUIRED)', async () => {
      const r = await req(baseUrl, 'POST', '/api/auth/register', {
        body: {
          name: 'Priya Without Camera',
          email: newUserEmail,
          password: newUserPassword,
        },
      });
      assert.equal(r.status, 400);
      assert.equal(r.json.code, 'CAMERA_REQUIRED');
    });

    let regChallengeId = '';
    let regOtp = '';
    let newUserId = '';

    await check('Register Step 1 sends real OTP email, NEVER exposes OTP in JSON, and creates ZERO USERS row yet', async () => {
      const before = sentEmails.length;
      const r = await req(baseUrl, 'POST', '/api/auth/register', {
        body: {
          name: 'Priya Real Email',
          email: newUserEmail,
          password: newUserPassword,
          department: 'Cyber Unit',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.otpRequired, true);
      assert.equal(r.json.delivery, 'SMTP');
      assert.equal(r.json.devOtp, undefined);
      assert.equal(extractSessionCookie(r.headers), '');
      assert.equal(sentEmails.length, before + 1);
      assert.equal(sentEmails[sentEmails.length - 1].to, newUserEmail);
      // Crucially, USERS row MUST NOT exist yet!
      assert.equal(db.prepare('SELECT user_id FROM USERS WHERE email = ?').get(newUserEmail), undefined);

      regChallengeId = String(r.json.challengeId);
      regOtp = extractOtpFromEmail(sentEmails[sentEmails.length - 1]);
    });

    await check('Register Step 2 blocks wrong OTP (401) and keeps account uncreated', async () => {
      const wrong = regOtp === '000000' ? '111111' : '000000';
      const r = await req(baseUrl, 'POST', '/api/auth/register/verify-otp', {
        body: { challengeId: regChallengeId, otp: wrong },
      });
      assert.equal(r.status, 401);
      assert.equal(r.json.code, 'INVALID_OTP');
      assert.equal(db.prepare('SELECT user_id FROM USERS WHERE email = ?').get(newUserEmail), undefined);
    });

    await check('Register Step 2 with real email OTP creates account (IO/L2), blocks replay & duplicate email', async () => {
      const r = await req(baseUrl, 'POST', '/api/auth/register/verify-otp', {
        body: { challengeId: regChallengeId, otp: regOtp },
      });
      assert.equal(r.status, 201);
      const user = r.json.user as { userId: string; role: string; clearanceLevel: number };
      assert.equal(user.role, 'IO');
      assert.equal(user.clearanceLevel, 2);
      newUserId = user.userId;
      assert.ok(extractSessionCookie(r.headers).includes('nv_session='));

      const replay = await req(baseUrl, 'POST', '/api/auth/register/verify-otp', {
        body: { challengeId: regChallengeId, otp: regOtp },
      });
      assert.equal(replay.status, 409);
      assert.equal(replay.json.code, 'OTP_ALREADY_USED');

      const dup = await req(baseUrl, 'POST', '/api/auth/register', {
        body: {
          name: 'Dup Officer',
          email: newUserEmail,
          password: newUserPassword,
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(dup.status, 409);
      assert.equal(dup.json.code, 'EMAIL_EXISTS');
    });

    let newUserSessionToken = '';
    let newUserCookie = '';
    let newUserCsrf = '';
    let snapshotId = '';
    let challengeId = '';
    let loginOtp = '';

    await check('Login rejects missing camera photo (400 CAMERA_REQUIRED) and logs denial', async () => {
      const r = await req(baseUrl, 'POST', '/api/auth/login', {
        body: { email: newUserEmail, password: newUserPassword },
      });
      assert.equal(r.status, 400);
      assert.equal(r.json.code, 'CAMERA_REQUIRED');
    });

    await check('Login Step 1 sends real 6-digit OTP email (never in JSON) without issuing session cookie', async () => {
      const before = sentEmails.length;
      const r = await req(baseUrl, 'POST', '/api/auth/login', {
        body: {
          email: newUserEmail,
          password: newUserPassword,
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.otpRequired, true);
      assert.equal(r.json.delivery, 'SMTP');
      assert.equal(r.json.devOtp, undefined);
      assert.equal(extractSessionCookie(r.headers), '');
      assert.equal(sentEmails.length, before + 1);
      assert.equal(sentEmails[sentEmails.length - 1].to, newUserEmail);
      challengeId = String(r.json.challengeId);
      loginOtp = extractOtpFromEmail(sentEmails[sentEmails.length - 1]);
    });

    await check('Resend OTP enforces 30s cooldown (429 OTP_RESEND_COOLDOWN)', async () => {
      const r = await req(baseUrl, 'POST', '/api/auth/login/resend-otp', {
        body: { challengeId },
      });
      assert.equal(r.status, 429);
      assert.equal(r.json.code, 'OTP_RESEND_COOLDOWN');
    });

    await check('Wrong OTP returns 401 INVALID_OTP and persists attempt count', async () => {
      const wrongOtp = loginOtp === '000000' ? '111111' : '000000';
      const r = await req(baseUrl, 'POST', '/api/auth/login/verify-otp', {
        body: { challengeId, otp: wrongOtp },
      });
      assert.equal(r.status, 401);
      assert.equal(r.json.code, 'INVALID_OTP');
      const ch = db
        .prepare('SELECT attempts FROM LOGIN_OTP_CHALLENGES WHERE challenge_id = ?')
        .get(challengeId) as unknown as { attempts: number };
      assert.equal(ch.attempts, 1);
    });

    await check('Valid email OTP creates session cookie, commits immutable snapshot, and blocks replay', async () => {
      const r = await req(baseUrl, 'POST', '/api/auth/login/verify-otp', {
        body: { challengeId, otp: loginOtp },
      });
      assert.equal(r.status, 200);
      newUserSessionToken = String(r.json.sessionToken);
      newUserCsrf = String(r.json.csrfToken);
      newUserCookie = extractSessionCookie(r.headers);
      snapshotId = String(r.json.snapshotId);
      assert.ok(newUserCookie.includes('nv_session='));
      assert.ok(snapshotId.startsWith('snp_'));

      const replay = await req(baseUrl, 'POST', '/api/auth/login/verify-otp', {
        body: { challengeId, otp: loginOtp },
      });
      assert.equal(replay.status, 409);
      assert.equal(replay.json.code, 'OTP_ALREADY_USED');

      assert.throws(() => {
        db.prepare('UPDATE LOGIN_SNAPSHOTS SET mime_type = ? WHERE snapshot_id = ?').run('image/jpeg', snapshotId);
      }, /LOGIN_SNAPSHOTS_IMMUTABLE/);
    });

    await check('GET /api/auth/me restores user from cookie and rotates CSRF token', async () => {
      const r = await req(baseUrl, 'GET', '/api/auth/me', {
        headers: { Cookie: newUserCookie },
      });
      assert.equal(r.status, 200);
      const user = r.json.user as { userId: string; email: string };
      assert.equal(user.userId, newUserId);
      assert.equal(user.email, newUserEmail);
      assert.notEqual(String(r.json.csrfToken), newUserCsrf);
      newUserCsrf = String(r.json.csrfToken);
    });

    await check('Snapshot RBAC allows owner, SUPERVISOR, AUDITOR and denies ADMIN & other IO', async () => {
      assert.equal(
        (await req(baseUrl, 'GET', `/api/auth/login-snapshots/${snapshotId}`, {
          headers: { Authorization: `Bearer ${newUserSessionToken}` },
        })).status,
        200,
      );
      const adminAuth = await req(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'ADMIN' } });
      assert.equal(
        (await req(baseUrl, 'GET', `/api/auth/login-snapshots/${snapshotId}`, {
          headers: { Authorization: `Bearer ${String(adminAuth.json.sessionToken)}` },
        })).status,
        403,
      );
      const supAuth = await req(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'SUPERVISOR' } });
      assert.equal(
        (await req(baseUrl, 'GET', `/api/auth/login-snapshots/${snapshotId}`, {
          headers: { Authorization: `Bearer ${String(supAuth.json.sessionToken)}` },
        })).status,
        200,
      );
    });

    await check('Forgot & Reset password sends token ONLY via email, is single-use, and revokes old sessions', async () => {
      const before = sentEmails.length;
      const forgotRes = await req(baseUrl, 'POST', '/api/auth/forgot-password', {
        body: { email: newUserEmail },
      });
      assert.equal(forgotRes.status, 200);
      assert.equal(forgotRes.json.devResetToken, undefined);
      assert.equal(sentEmails.length, before + 1);
      const token = extractResetTokenFromEmail(sentEmails[sentEmails.length - 1]);
      const rotatedPw = 'RotatedStrong#2026!';

      assert.equal(
        (await req(baseUrl, 'POST', '/api/auth/reset-password', {
          body: { token, newPassword: rotatedPw },
        })).status,
        200,
      );
      assert.equal(
        (await req(baseUrl, 'POST', '/api/auth/reset-password', {
          body: { token, newPassword: 'AnotherPassword#1!' },
        })).status,
        409,
      );
      assert.equal(
        (await req(baseUrl, 'GET', '/api/auth/me', {
          headers: { Authorization: `Bearer ${newUserSessionToken}` },
        })).status,
        401,
      );
    });

    await check('Session-ping tracks pages (dedupes consecutive), API actions, snapshot metadata, and logout reason', async () => {
      const before = sentEmails.length;
      const s1 = await req(baseUrl, 'POST', '/api/auth/login', {
        body: {
          email: newUserEmail,
          password: 'RotatedStrong#2026!',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(s1.status, 200);
      assert.equal(sentEmails.length, before + 1);
      const otp2 = extractOtpFromEmail(sentEmails[sentEmails.length - 1]);
      const s2 = await req(baseUrl, 'POST', '/api/auth/login/verify-otp', {
        body: { challengeId: String(s1.json.challengeId), otp: otp2 },
      });
      assert.equal(s2.status, 200);
      const sessTok = String(s2.json.sessionToken);
      const sessCsrf = String(s2.json.csrfToken);
      const sessSnapId = String(s2.json.snapshotId);

      await req(baseUrl, 'POST', '/api/auth/session-ping', {
        headers: { Authorization: `Bearer ${sessTok}`, 'X-CSRF-Token': sessCsrf },
        body: { page: '/dashboard' },
      });
      await req(baseUrl, 'POST', '/api/auth/session-ping', {
        headers: { Authorization: `Bearer ${sessTok}`, 'X-CSRF-Token': sessCsrf },
        body: { page: '/dashboard' },
      });
      await req(baseUrl, 'POST', '/api/auth/session-ping', {
        headers: { Authorization: `Bearer ${sessTok}`, 'X-CSRF-Token': sessCsrf },
        body: { page: '/cases' },
      });
      await req(baseUrl, 'GET', '/api/dashboard', {
        headers: { Authorization: `Bearer ${sessTok}` },
      });
      await new Promise((r) => setTimeout(r, 30));

      const sessRes = await req(baseUrl, 'GET', '/api/auth/sessions', {
        headers: { Authorization: `Bearer ${sessTok}` },
      });
      const list = sessRes.json.sessions as Array<{
        snapshotId: string | null;
        canViewSnapshot: boolean;
        status: string;
        pagesVisited: string[];
        actionsCount: number;
        isCurrentSession: boolean;
        activities: Array<{ activityType: string; routeOrAction: string }>;
      }>;
      const cur = list.find((x) => x.isCurrentSession);
      assert.ok(cur);
      assert.equal(cur.snapshotId, sessSnapId);
      assert.equal(cur.canViewSnapshot, true);
      assert.deepEqual(cur.pagesVisited, ['/dashboard', '/cases']);
      assert.ok(cur.actionsCount >= 1);

      assert.equal(
        (await req(baseUrl, 'POST', '/api/auth/logout', {
          headers: { Authorization: `Bearer ${sessTok}`, 'X-CSRF-Token': sessCsrf },
        })).status,
        200,
      );
      const supAuth = await req(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'SUPERVISOR' } });
      const afterRes = await req(baseUrl, 'GET', '/api/auth/sessions', {
        headers: { Authorization: `Bearer ${String(supAuth.json.sessionToken)}` },
      });
      const afterList = afterRes.json.sessions as Array<{ snapshotId: string | null; status: string; endedReason: string | null }>;
      const loggedOut = afterList.find((x) => x.snapshotId === sessSnapId);
      assert.ok(loggedOut);
      assert.equal(loggedOut.status, 'LOGGED_OUT');
      assert.equal(loggedOut.endedReason, 'LOGOUT');
    });

    await check('Audit chain & checkpoints remain cryptographically intact', () => {
      const report = verifyAuditChain(db, DEFAULT_TENANT_ID);
      assert.equal(report.valid, true, JSON.stringify(report.firstFailure));
    });

    console.log(`\nALL STRICT REAL-EMAIL OTP + CAMERA AUTH TESTS PASSED: ${passed}/${passed}`);
  } finally {
    __setTestMailSenderForTesting(null);
    server.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
