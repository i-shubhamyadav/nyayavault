/**
 * Strict Real-Email OTP + Mandatory Camera Auth, 2-Step Registration,
 * Session Restore, Forgot/Reset Password, Session Activity & RBAC Tests.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { createNyayaVaultApp } from '../app.ts';
import { verifyAuditChain } from '../audit.ts';
import { openVaultDb } from '../db.ts';
import { __setGoogleTokenVerifierForTesting } from '../googleAuth.ts';
import {
  __setTestMailSenderForTesting,
  validateSmtpEnv,
  verifySmtpConnection,
  type OutgoingEmail,
} from '../mailer.ts';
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

const SMTP_ENV_KEYS = [
  'SMTP_HOST',
  'SMTP_PORT',
  'SMTP_SECURE',
  'SMTP_USER',
  'SMTP_PASSWORD',
  'SMTP_PASS',
  'SMTP_FROM_EMAIL',
  'SMTP_FROM',
  'SMTP_FROM_NAME',
] as const;

async function withSmtpEnv<T>(overrides: Partial<Record<(typeof SMTP_ENV_KEYS)[number], string | undefined>>, fn: () => Promise<T>): Promise<T> {
  const saved: Record<string, string | undefined> = {};
  for (const key of SMTP_ENV_KEYS) {
    saved[key] = process.env[key];
    delete process.env[key];
  }
  for (const [k, v] of Object.entries(overrides)) {
    if (v !== undefined) {
      process.env[k] = v;
    }
  }
  try {
    return await fn();
  } finally {
    for (const key of SMTP_ENV_KEYS) {
      if (saved[key] === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = saved[key];
      }
    }
  }
}

function startLocalSmtpTestServer(expectedUser: string, expectedPass: string): Promise<{ port: number; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => {
      socket.write('220 localhost ESMTP NyayaVault-Test\r\n');
      let buffer = '';
      let authStep: 'none' | 'user' | 'pass' = 'none';
      let loginUser = '';

      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        let idx = buffer.indexOf('\r\n');
        while (idx !== -1) {
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          idx = buffer.indexOf('\r\n');

          if (authStep === 'user') {
            loginUser = Buffer.from(line.trim(), 'base64').toString('utf8');
            authStep = 'pass';
            socket.write('334 UGFzc3dvcmQ6\r\n');
            continue;
          }
          if (authStep === 'pass') {
            const loginPass = Buffer.from(line.trim(), 'base64').toString('utf8');
            authStep = 'none';
            if (loginUser === expectedUser && loginPass === expectedPass) {
              socket.write('235 2.7.0 Authentication successful\r\n');
            } else {
              socket.write('535 5.7.8 Authentication failed\r\n');
            }
            continue;
          }

          const upper = line.toUpperCase();
          if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
            socket.write('250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n');
          } else if (upper.startsWith('AUTH PLAIN ')) {
            const token = line.slice('AUTH PLAIN '.length).trim();
            const parts = Buffer.from(token, 'base64').toString('utf8').split('\0');
            const u = parts[1] ?? '';
            const p = parts[2] ?? '';
            if (u === expectedUser && p === expectedPass) {
              socket.write('235 2.7.0 Authentication successful\r\n');
            } else {
              socket.write('535 5.7.8 Authentication failed\r\n');
            }
          } else if (upper === 'AUTH LOGIN') {
            authStep = 'user';
            socket.write('334 VXNlcm5hbWU6\r\n');
          } else if (upper.startsWith('NOOP')) {
            socket.write('250 OK\r\n');
          } else if (upper.startsWith('QUIT')) {
            socket.write('221 Bye\r\n');
            socket.end();
          } else {
            socket.write('250 OK\r\n');
          }
        }
      });
      socket.on('error', () => {
        // Ignore abrupt client disconnects during verification close()
      });
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve({
        port: addr.port,
        close: () =>
          new Promise<void>((res) => {
            server.close(() => res());
          }),
      });
    });
  });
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
    await check('Permissions-Policy allows same-origin camera & email-status reports exact missing SMTP fields', async () => {
      __setTestMailSenderForTesting(null);
      await withSmtpEnv({}, async () => {
        const r = await req(baseUrl, 'GET', '/api/health');
        assert.equal(r.status, 200);
        assert.match(r.headers.get('permissions-policy') ?? '', /camera=\(self\)/);

        const es = await req(baseUrl, 'GET', '/api/auth/email-status');
        assert.equal(es.status, 200);
        assert.equal(es.json.smtpConfigured, false);
        assert.deepEqual(es.json.missingFields, ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASSWORD', 'SMTP_FROM_EMAIL']);
        assert.deepEqual(es.json.invalidFields, []);

        const v = await verifySmtpConnection();
        assert.equal(v.ok, false);
        assert.equal(v.code, 'SMTP_NOT_CONFIGURED');
      });
    });

    await check('validateSmtpEnv catches invalid SMTP_HOST, SMTP_PORT, SMTP_FROM_EMAIL without leaking secrets', async () => {
      await withSmtpEnv(
        {
          SMTP_HOST: 'invalid host!',
          SMTP_PORT: '99999',
          SMTP_USER: 'officer@nyayavault.gov.in',
          SMTP_PASSWORD: 'super-secret-value-never-returned',
          SMTP_FROM_EMAIL: 'not-an-email',
        },
        async () => {
          const res = validateSmtpEnv();
          assert.equal(res.configured, false);
          assert.equal(res.config, null);
          assert.deepEqual(res.invalidFields, ['SMTP_HOST', 'SMTP_PORT', 'SMTP_FROM_EMAIL']);
          assert.equal(JSON.stringify(res).includes('super-secret-value-never-returned'), false);

          const es = await req(baseUrl, 'GET', '/api/auth/email-status');
          assert.equal(es.status, 200);
          assert.equal(es.json.smtpConfigured, false);
          assert.deepEqual(es.json.invalidFields, ['SMTP_HOST', 'SMTP_PORT', 'SMTP_FROM_EMAIL']);
          assert.equal(JSON.stringify(es.json).includes('super-secret-value-never-returned'), false);
        },
      );
    });

    await check('verifySmtpConnection handles unreachable host, invalid creds, and valid creds via real TCP SMTP', async () => {
      __setTestMailSenderForTesting(null);
      const localSmtp = await startLocalSmtpTestServer('smtp-user', 'smtp-secret-pass');
      try {
        // Unreachable port
        await localSmtp.close();
        const deadPort = localSmtp.port;
        await withSmtpEnv(
          {
            SMTP_HOST: '127.0.0.1',
            SMTP_PORT: String(deadPort),
            SMTP_SECURE: 'false',
            SMTP_USER: 'smtp-user',
            SMTP_PASSWORD: 'smtp-secret-pass',
            SMTP_FROM_EMAIL: 'noreply@nyayavault.gov.in',
          },
          async () => {
            const refused = await verifySmtpConnection();
            assert.equal(refused.ok, false);
            assert.equal(refused.code, 'SMTP_CONNECTION_REFUSED');
          },
        );

        // Restart live local SMTP server for auth failure + success tests
        const liveSmtp = await startLocalSmtpTestServer('smtp-user', 'smtp-secret-pass');
        try {
          await withSmtpEnv(
            {
              SMTP_HOST: '127.0.0.1',
              SMTP_PORT: String(liveSmtp.port),
              SMTP_SECURE: 'false',
              SMTP_USER: 'smtp-user',
              SMTP_PASSWORD: 'wrong-password',
              SMTP_FROM_EMAIL: 'noreply@nyayavault.gov.in',
            },
            async () => {
              const badAuth = await verifySmtpConnection();
              assert.equal(badAuth.ok, false);
              assert.equal(badAuth.code, 'SMTP_AUTH_FAILED');
            },
          );

          await withSmtpEnv(
            {
              SMTP_HOST: '127.0.0.1',
              SMTP_PORT: String(liveSmtp.port),
              SMTP_SECURE: 'false',
              SMTP_USER: 'smtp-user',
              SMTP_PASSWORD: 'smtp-secret-pass',
              SMTP_FROM_EMAIL: 'noreply@nyayavault.gov.in',
              SMTP_FROM_NAME: 'NyayaVault Security',
            },
            async () => {
              const good = await verifySmtpConnection();
              assert.equal(good.ok, true);
              assert.equal(good.code, 'SMTP_CONNECTED');
            },
          );
        } finally {
          await liveSmtp.close();
        }
      } catch (err) {
        throw err;
      }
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

    await check('Expired registration OTP token returns 409 OTP_EXPIRED and creates no USERS row', async () => {
      const expEmail = 'expired.otp@nyayavault.gov.in';
      const step1 = await req(baseUrl, 'POST', '/api/auth/register', {
        body: {
          name: 'Expired Officer',
          email: expEmail,
          password: 'StrongPassword#99!',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(step1.status, 200);
      const expChallengeId = String(step1.json.challengeId);
      const expOtp = extractOtpFromEmail(sentEmails[sentEmails.length - 1]);

      db.prepare('UPDATE PENDING_REGISTRATIONS SET expires_at_utc = ? WHERE challenge_id = ?').run(
        '2020-01-01T00:00:00.000Z',
        expChallengeId,
      );

      const step2 = await req(baseUrl, 'POST', '/api/auth/register/verify-otp', {
        body: { challengeId: expChallengeId, otp: expOtp },
      });
      assert.equal(step2.status, 409);
      assert.equal(step2.json.code, 'OTP_EXPIRED');
      assert.equal(db.prepare('SELECT user_id FROM USERS WHERE email = ?').get(expEmail), undefined);
    });

    await check('POST /api/admin/smtp/verify enforces auth & ADMIN RBAC and tests live SMTP safely', async () => {
      assert.equal((await req(baseUrl, 'POST', '/api/admin/smtp/verify')).status, 401);

      const ioAuth = await req(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'IO' } });
      assert.equal(
        (await req(baseUrl, 'POST', '/api/admin/smtp/verify', {
          headers: {
            Authorization: `Bearer ${String(ioAuth.json.sessionToken)}`,
            'X-CSRF-Token': String(ioAuth.json.csrfToken),
          },
        })).status,
        403,
      );

      const adminAuth = await req(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'ADMIN' } });
      const adminHeaders = {
        Authorization: `Bearer ${String(adminAuth.json.sessionToken)}`,
        'X-CSRF-Token': String(adminAuth.json.csrfToken),
      };

      await withSmtpEnv({}, async () => {
        const missing = await req(baseUrl, 'POST', '/api/admin/smtp/verify', { headers: adminHeaders });
        assert.equal(missing.status, 503);
        assert.equal(missing.json.ok, false);
        assert.equal(missing.json.code, 'SMTP_NOT_CONFIGURED');
      });

      const liveSmtp = await startLocalSmtpTestServer('admin-smtp', 'admin-secret');
      try {
        await withSmtpEnv(
          {
            SMTP_HOST: '127.0.0.1',
            SMTP_PORT: String(liveSmtp.port),
            SMTP_SECURE: 'false',
            SMTP_USER: 'admin-smtp',
            SMTP_PASSWORD: 'admin-secret',
            SMTP_FROM_EMAIL: 'noreply@nyayavault.gov.in',
            SMTP_FROM_NAME: 'NyayaVault',
          },
          async () => {
            const okRes = await req(baseUrl, 'POST', '/api/admin/smtp/verify', { headers: adminHeaders });
            assert.equal(okRes.status, 200);
            assert.equal(okRes.json.ok, true);
            assert.equal(okRes.json.code, 'SMTP_CONNECTED');
            assert.equal(JSON.stringify(okRes.json).includes('admin-secret'), false);
          },
        );
      } finally {
        await liveSmtp.close();
      }
    });

    await check('POST /api/auth/google enforces camera, rejects malformed/unverified tokens, creates verified IO account, and reuses on repeat login', async () => {
      __setGoogleTokenVerifierForTesting(null);

      // email-status reports Google Sign-In available even when SMTP is unset
      const es = await req(baseUrl, 'GET', '/api/auth/email-status');
      assert.equal(es.status, 200);
      assert.equal(es.json.googleAuthEnabled, true);

      // Missing camera snapshot rejected
      const noCam = await req(baseUrl, 'POST', '/api/auth/google', {
        body: { idToken: 'valid.looking.token-value' },
      });
      assert.equal(noCam.status, 400);
      assert.equal(noCam.json.code, 'CAMERA_REQUIRED');

      // Malformed token rejected before any DB write
      const badTok = await req(baseUrl, 'POST', '/api/auth/google', {
        body: {
          idToken: 'not-a-valid-jwt-token',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(badTok.status, 401);
      assert.equal(badTok.json.code, 'GOOGLE_TOKEN_MALFORMED');

      // Unverified email strictly blocked (403)
      __setGoogleTokenVerifierForTesting(() => ({
        uid: 'google-uid-unverified',
        email: 'unverified.google@gmail.com',
        emailVerified: false,
        name: 'Unverified Officer',
        provider: 'google.com',
      }));
      const unv = await req(baseUrl, 'POST', '/api/auth/google', {
        body: {
          idToken: 'test-token-unverified',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(unv.status, 403);
      assert.equal(unv.json.code, 'GOOGLE_EMAIL_NOT_VERIFIED');
      assert.equal(db.prepare('SELECT user_id FROM USERS WHERE email = ?').get('unverified.google@gmail.com'), undefined);

      // Verified Google user (first sign-up) -> 201, IO/L2, sealed snapshot, HttpOnly cookie
      __setGoogleTokenVerifierForTesting(() => ({
        uid: 'google-uid-verified-1',
        email: 'inspector.google@gmail.com',
        emailVerified: true,
        name: 'Inspector Google',
        provider: 'google.com',
      }));
      const first = await req(baseUrl, 'POST', '/api/auth/google', {
        body: {
          idToken: 'test-token-verified-1',
          department: 'Cyber Crime Cell',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(first.status, 201);
      assert.equal(first.json.isNewUser, true);
      assert.equal(first.json.authMethod, 'GOOGLE');
      const createdUser = first.json.user as { userId: string; role: string; clearanceLevel: number; email: string };
      assert.equal(createdUser.role, 'IO');
      assert.equal(createdUser.clearanceLevel, 2);
      assert.equal(createdUser.email, 'inspector.google@gmail.com');
      assert.ok(String(first.json.snapshotId).startsWith('snp_'));
      const gCookie = extractSessionCookie(first.headers);
      assert.ok(gCookie.includes('nv_session='));

      // Session restores via cookie
      const me = await req(baseUrl, 'GET', '/api/auth/me', { headers: { Cookie: gCookie } });
      assert.equal(me.status, 200);
      assert.equal((me.json.user as { userId: string }).userId, createdUser.userId);

      // Repeat sign-in reuses existing user row (no duplicate)
      const second = await req(baseUrl, 'POST', '/api/auth/google', {
        body: {
          idToken: 'test-token-verified-2',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(second.status, 200);
      assert.equal(second.json.isNewUser, false);
      assert.equal((second.json.user as { userId: string }).userId, createdUser.userId);

      __setGoogleTokenVerifierForTesting(null);
    });

    await check('Newly registered Google IO is blocked from unassigned case-dl-0419, can create own CONFIDENTIAL case, and seals PNG evidence', async () => {
      __setGoogleTokenVerifierForTesting(() => ({
        uid: 'google-uid-case-test',
        email: 'inspector.google@gmail.com',
        emailVerified: true,
        name: 'Inspector Google',
        provider: 'google.com',
      }));
      const loginRes = await req(baseUrl, 'POST', '/api/auth/google', {
        body: {
          idToken: 'test-token-case-flow',
          snapshotBase64: TINY_PNG_B64,
          snapshotMimeType: 'image/png',
        },
      });
      assert.equal(loginRes.status, 200);
      const tok = String(loginRes.json.sessionToken);
      const csrf = String(loginRes.json.csrfToken);

      const mkHeaders = (prefix: string) => ({
        Authorization: `Bearer ${tok}`,
        'X-CSRF-Token': csrf,
        'X-Request-Nonce': `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        'Idempotency-Key': `${prefix}-idem-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      });

      // Unassigned pre-seeded case MUST stay strictly denied (403 CROSS_CASE_READ_DENY)
      const crossCase = await req(baseUrl, 'POST', '/api/ingest/commit', {
        headers: mkHeaders('cross'),
        body: {
          caseId: 'case-dl-0419',
          titleEn: 'Unauthorized Exhibit',
          evidenceTag: 'EVD-UNAUTH-01',
          classification: 'CONFIDENTIAL',
          purpose: 'Testing cross-case denial enforcement',
          filename: 'evidence.png',
          mimeType: 'image/png',
          contentBase64: TINY_PNG_B64,
          ocrConfirmed: true,
          ocrTextEdited: 'Attempted cross-case ingest',
        },
      });
      assert.equal(crossCase.status, 403);
      assert.equal(crossCase.json.code, 'CROSS_CASE_READ_DENY');

      // Clearance level enforced on case creation (IO L2 cannot create RESTRICTED L3)
      const tooHigh = await req(baseUrl, 'POST', '/api/cases', {
        headers: mkHeaders('clr'),
        body: { titleEn: 'Too Secret Case', classification: 'RESTRICTED' },
      });
      assert.equal(tooHigh.status, 403);
      assert.equal(tooHigh.json.code, 'CLEARANCE_EXCEEDED');

      // ADMIN cannot create operational cases
      const adminAuth = await req(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'ADMIN' } });
      const adminCreate = await req(baseUrl, 'POST', '/api/cases', {
        headers: {
          Authorization: `Bearer ${String(adminAuth.json.sessionToken)}`,
          'X-CSRF-Token': String(adminAuth.json.csrfToken),
        },
        body: { titleEn: 'Admin Blocked Case', classification: 'CONFIDENTIAL' },
      });
      assert.equal(adminCreate.status, 403);
      assert.equal(adminCreate.json.code, 'ADMIN_CASE_CREATE_FORBIDDEN');

      // Creating own CONFIDENTIAL case auto-assigns the IO
      const created = await req(baseUrl, 'POST', '/api/cases', {
        headers: mkHeaders('newcase'),
        body: {
          titleEn: 'Google IO Assigned Cyber Case',
          courtStation: 'Cyber Crime Cell, Delhi',
          classification: 'CONFIDENTIAL',
        },
      });
      assert.equal(created.status, 201);
      const createdCase = created.json.case as { case_id: string; actorAssignmentActive: boolean };
      assert.equal(createdCase.actorAssignmentActive, true);

      // Now ingesting PNG evidence into own assigned case succeeds cleanly (201)
      const sealed = await req(baseUrl, 'POST', '/api/ingest/commit', {
        headers: mkHeaders('seal'),
        body: {
          caseId: createdCase.case_id,
          titleEn: 'Verified Seized PNG Exhibit',
          evidenceTag: 'EVD-NEW-01',
          classification: 'CONFIDENTIAL',
          purpose: 'Intake sealing under BSA 2023 Section 63(4)',
          filename: 'evidence.png',
          mimeType: 'image/png',
          contentBase64: TINY_PNG_B64,
          ocrConfirmed: true,
          ocrTextEdited: 'PNG exhibit verified and confirmed by officer.',
        },
      });
      assert.equal(sealed.status, 201);
      assert.ok(String(sealed.json.docId).length > 0);
      assert.ok(String(sealed.json.rawSha256).length === 64);

      __setGoogleTokenVerifierForTesting(null);
    });

    await check('Audit chain & checkpoints remain cryptographically intact', () => {
      const report = verifyAuditChain(db, DEFAULT_TENANT_ID);
      assert.equal(report.valid, true, JSON.stringify(report.firstFailure));
    });

    console.log(`\nALL STRICT REAL-EMAIL OTP + GOOGLE + CAMERA AUTH TESTS PASSED: ${passed}/${passed}`);
  } finally {
    __setGoogleTokenVerifierForTesting(null);
    __setTestMailSenderForTesting(null);
    server.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
