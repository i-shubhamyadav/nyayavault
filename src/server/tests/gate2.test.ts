/**
 * Gate 2 Verification Suite — tests hardened sanitizer, magic-byte validation,
 * metadata stripping, deterministic ZIP builder, live Express HTTP routes,
 * CSP/cookie security attributes, unwatermarked download block, court-ready
 * bundle export, and REAL offline execution of extracted verify.mjs on both
 * clean and 1-byte tampered bundles.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createNyayaVaultApp } from '../app.ts';
import { openVaultDb } from '../db.ts';
import { createSyntheticTestPng, validateAndSanitizeIntake } from '../sanitizer.ts';
import { seedDatabaseIfEmpty } from '../seed.ts';
import { readZipEntries } from '../zip.ts';

function reqJson(
  baseUrl: string,
  method: string,
  urlPath: string,
  opts: { body?: unknown; headers?: Record<string, string> } = {},
): Promise<{ status: number; headers: Headers; json: Record<string, unknown>; buffer: Buffer }> {
  return fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: {
      ...(opts.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(opts.headers ?? {}),
    },
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  }).then(async (res) => {
    const buffer = Buffer.from(await res.arrayBuffer());
    let json: Record<string, unknown> = {};
    if ((res.headers.get('content-type') ?? '').includes('application/json')) {
      json = JSON.parse(buffer.toString('utf8'));
    }
    return { status: res.status, headers: res.headers, json, buffer };
  });
}

function nonceHeaders(csrf: string, sessionToken: string, idem?: string) {
  return {
    Authorization: `Bearer ${sessionToken}`,
    'X-CSRF-Token': csrf,
    'X-Request-Nonce': crypto.randomBytes(16).toString('base64url'),
    'Idempotency-Key': idem ?? `idem_${crypto.randomBytes(8).toString('hex')}`,
  };
}

let passed = 0;
async function check(name: string, fn: () => void | Promise<void>) {
  await fn();
  passed++;
  console.log(`PASS [${passed}] ${name}`);
}

async function run() {
  process.env.NYAYAVAULT_MASTER_KEY = crypto.randomBytes(32).toString('hex');
  const db = openVaultDb(':memory:');
  seedDatabaseIfEmpty(db);
  const app = createNyayaVaultApp(db);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    await check('Sanitizer blocks PE executable header, spoofed PDF magic, ZIP archive, and active PDF JS', () => {
      assert.throws(
        () => validateAndSanitizeIntake({ filename: 'report.txt', rawBytes: Buffer.from('MZ\x90\x00binary') }),
        (e: { code?: string }) => e.code === 'EXECUTABLE_CONTENT_BLOCKED',
      );
      assert.throws(
        () => validateAndSanitizeIntake({ filename: 'fake.pdf', rawBytes: Buffer.from('not really a pdf') }),
        (e: { code?: string }) => e.code === 'MIME_MAGIC_MISMATCH',
      );
      assert.throws(
        () => validateAndSanitizeIntake({ filename: 'bomb.zip', rawBytes: Buffer.from([0x50, 0x4b, 0x03, 0x04, 0, 0]) }),
        (e: { code?: string }) => e.code === 'ARCHIVE_UPLOAD_BLOCKED',
      );
      assert.throws(
        () => validateAndSanitizeIntake({ filename: 'evil.pdf', rawBytes: Buffer.from('%PDF-1.7\n/OpenAction << /S /JavaScript /JS (alert(1)) >>') }),
        (e: { code?: string }) => e.code === 'PDF_ACTIVE_CONTENT_BLOCKED',
      );
    });

    await check('Sanitizer strips PNG tEXt GPS metadata and RFC 8785 canonicalizes JSON while stripping __meta', () => {
      const png = createSyntheticTestPng();
      const pngRes = validateAndSanitizeIntake({ filename: 'scene.png', declaredMimeType: 'image/png', rawBytes: png });
      assert.equal(pngRes.mimeClass, 'IMAGE');
      assert.ok(pngRes.rawSha256 !== pngRes.sanitizedSha256);
      assert.ok(pngRes.strippedMetadata.removedItems.some((r) => r.startsWith('PNG:tEXt')));
      assert.ok(!pngRes.sanitizedBytes.includes(Buffer.from('28.5916N')));

      const jsonRes = validateAndSanitizeIntake({
        filename: 'trail.json',
        declaredMimeType: 'application/json',
        rawBytes: Buffer.from(JSON.stringify({ z: 1, __meta: { gps: 'secret' }, a: 2 })),
      });
      assert.equal(jsonRes.sanitizedBytes.toString('utf8'), '{"a":2,"z":1}');
      assert.ok(jsonRes.strippedMetadata.removedItems.includes('JSON:__meta'));
    });

    // Authenticate as Prosecutor, Supervisor, Admin
    const prosAuth = await reqJson(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'PROSECUTOR' } });
    assert.equal(prosAuth.status, 200);
    const setCookie = prosAuth.headers.get('set-cookie') ?? '';
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /Secure/i);
    assert.match(setCookie, /SameSite=Strict/i);
    assert.ok(prosAuth.headers.get('content-security-policy')?.includes("object-src 'none'"));

    const prosToken = String(prosAuth.json.sessionToken);
    const prosCsrf = String(prosAuth.json.csrfToken);

    const supAuth = await reqJson(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'SUPERVISOR' } });
    const supToken = String(supAuth.json.sessionToken);
    const supCsrf = String(supAuth.json.csrfToken);

    const admAuth = await reqJson(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'ADMIN' } });
    const admToken = String(admAuth.json.sessionToken);
    const admCsrf = String(admAuth.json.csrfToken);

    const ioAuth = await reqJson(baseUrl, 'POST', '/api/auth/switch-role', { body: { role: 'IO' } });
    const ioToken = String(ioAuth.json.sessionToken);
    const ioCsrf = String(ioAuth.json.csrfToken);

    await check('Direct unwatermarked download & ADMIN decrypt are blocked with 403 over HTTP', async () => {
      const rawDl = await reqJson(baseUrl, 'GET', '/api/documents/doc-dl-001/download-raw', {
        headers: { Authorization: `Bearer ${prosToken}` },
      });
      assert.equal(rawDl.status, 403);
      assert.equal(rawDl.json.code, 'UNWATERMARKED_DOWNLOAD_BLOCKED');

      const admPreview = await reqJson(baseUrl, 'POST', '/api/documents/doc-dl-001/preview', {
        headers: { Authorization: `Bearer ${admToken}`, 'X-CSRF-Token': admCsrf },
        body: { purpose: 'Admin trying to read plaintext evidence' },
      });
      assert.equal(admPreview.status, 403);
      assert.equal(admPreview.json.code, 'ADMIN_DECRYPT_FORBIDDEN');
    });

    await check('Human-confirmed ingest preview -> commit seals new version with dual hashes & blocks replay', async () => {
      const rawTxt = 'EXIF-GPS: 19.0760N,72.8777E\nEXHIBIT TEST\nMumbai cyber cell packet summary.';
      const b64 = Buffer.from(rawTxt, 'utf8').toString('base64');

      const preview = await reqJson(baseUrl, 'POST', '/api/ingest/preview', {
        headers: { Authorization: `Bearer ${ioToken}`, 'X-CSRF-Token': ioCsrf },
        body: { filename: 'packet_note.txt', mimeType: 'text/plain', contentBase64: b64 },
      });
      assert.equal(preview.status, 200);
      assert.notEqual(preview.json.rawSha256, preview.json.sanitizedSha256);

      const replayNonce = crypto.randomBytes(16).toString('base64url');
      const replayIdem = `idem_${crypto.randomBytes(8).toString('hex')}`;
      const commitPayload = {
        caseId: 'case-dl-0419',
        titleEn: 'Verified Packet Note',
        evidenceTag: 'EVD-DL-0419-Z9',
        purpose: 'Sealing corroborating intake memo under BSA 63',
        filename: 'packet_note.txt',
        mimeType: 'text/plain',
        contentBase64: b64,
        ocrConfirmed: true,
      };
      const commit1 = await reqJson(baseUrl, 'POST', '/api/ingest/commit', {
        headers: {
          Authorization: `Bearer ${ioToken}`,
          'X-CSRF-Token': ioCsrf,
          'X-Request-Nonce': replayNonce,
          'Idempotency-Key': replayIdem,
        },
        body: commitPayload,
      });
      assert.equal(commit1.status, 201);
      assert.ok(commit1.json.sealSigId);

      // Replay exact same nonce -> 409 REPLAY_DETECTED
      const commitReplay = await reqJson(baseUrl, 'POST', '/api/ingest/commit', {
        headers: {
          Authorization: `Bearer ${ioToken}`,
          'X-CSRF-Token': ioCsrf,
          'X-Request-Nonce': replayNonce,
          'Idempotency-Key': `idem_${crypto.randomBytes(8).toString('hex')}`,
        },
        body: commitPayload,
      });
      assert.equal(commitReplay.status, 409);
      assert.equal(commitReplay.json.code, 'REPLAY_DETECTED');
    });

    await check('Legal hold DELETE returns 423 LEGAL_HOLD_ACTIVE over HTTP', async () => {
      const del = await reqJson(baseUrl, 'DELETE', '/api/documents/doc-dl-001', {
        headers: { Authorization: `Bearer ${supToken}`, 'X-CSRF-Token': supCsrf },
      });
      assert.equal(del.status, 423);
      assert.equal(del.json.code, 'LEGAL_HOLD_ACTIVE');
    });

    await check('Approved court-ready .zip bundle passes standalone verify.mjs, and 1-byte tampers fail non-zero', async () => {
      // Prosecutor cannot export BEFORE supervisor approves req-pending-export-01
      const deniedExport = await reqJson(baseUrl, 'POST', '/api/bundles/export', {
        headers: nonceHeaders(prosCsrf, prosToken),
        body: { docId: 'doc-dl-002', purpose: 'Patiala House court bundle submission' },
      });
      assert.equal(deniedExport.status, 403);
      assert.equal(deniedExport.json.code, 'EXPORT_APPROVAL_REQUIRED');

      // Rotate KEK BEFORE export to confirm INGEST_SEAL still verifies offline after KEK rotation!
      const rot = await reqJson(baseUrl, 'POST', '/api/admin/rotate-kek', {
        headers: nonceHeaders(admCsrf, admToken),
        body: {},
      });
      assert.equal(rot.status, 200);
      assert.equal(rot.json.newKekId, 'kek-v2');

      // Supervisor approves req-pending-export-01
      const approved = await reqJson(baseUrl, 'POST', '/api/approvals/req-pending-export-01/decide', {
        headers: nonceHeaders(supCsrf, supToken),
        body: { decision: 'APPROVED', reason: 'Verified court filing schedule' },
      });
      assert.equal(approved.status, 200);

      // Prosecutor now exports court-ready .zip bundle
      const exported = await reqJson(baseUrl, 'POST', '/api/bundles/export', {
        headers: nonceHeaders(prosCsrf, prosToken),
        body: { docId: 'doc-dl-002', purpose: 'Patiala House court bundle submission' },
      });
      assert.equal(exported.status, 200);
      assert.equal(exported.headers.get('content-type'), 'application/zip');

      const entries = readZipEntries(exported.buffer);
      assert.ok(entries.has('manifest.json'));
      assert.ok(entries.has('manifest.sig'));
      assert.ok(entries.has('custody_log.json'));
      assert.ok(entries.has('verify.mjs'));
      const artifactKey = [...entries.keys()].find((k) => k.startsWith('files/'));
      assert.ok(artifactKey, 'bundle must include files/ artifact');

      // Extract to temp dir and run REAL node verify.mjs CLI
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nyayavault-verify-'));
      try {
        for (const [entryPath, data] of entries.entries()) {
          const full = path.join(tmpDir, entryPath);
          fs.mkdirSync(path.dirname(full), { recursive: true });
          fs.writeFileSync(full, data);
        }

        // Clean bundle must exit 0
        const cleanOut = execFileSync(process.execPath, [path.join(tmpDir, 'verify.mjs'), tmpDir], { encoding: 'utf8' });
        const cleanParsed = JSON.parse(cleanOut) as { valid: boolean; verified_artifacts: number; verified_checkpoints: number };
        assert.equal(cleanParsed.valid, true);
        assert.equal(cleanParsed.verified_artifacts, 1);
        assert.equal(cleanParsed.verified_checkpoints, 3);

        // Tamper 1 byte in artifact file -> must fail non-zero
        const artPath = path.join(tmpDir, artifactKey);
        const origArt = fs.readFileSync(artPath);
        const tamArt = Buffer.from(origArt);
        tamArt[tamArt.length - 1] ^= 0x01;
        fs.writeFileSync(artPath, tamArt);
        assert.throws(
          () => execFileSync(process.execPath, [path.join(tmpDir, 'verify.mjs'), tmpDir], { stdio: 'pipe' }),
          (e: { status?: number; stderr?: Buffer }) =>
            (e.status ?? 0) !== 0 && (e.stderr?.toString('utf8') ?? '').includes('ARTIFACT_HASH_MISMATCH'),
        );
        fs.writeFileSync(artPath, origArt);

        // Tamper 1 byte in manifest.json -> must fail non-zero
        const manPath = path.join(tmpDir, 'manifest.json');
        const origMan = fs.readFileSync(manPath, 'utf8');
        fs.writeFileSync(manPath, origMan.replace('Patiala House', 'Patiala H0use'));
        assert.throws(
          () => execFileSync(process.execPath, [path.join(tmpDir, 'verify.mjs'), tmpDir], { stdio: 'pipe' }),
          (e: { status?: number; stderr?: Buffer }) =>
            (e.status ?? 0) !== 0 && (e.stderr?.toString('utf8') ?? '').includes('MANIFEST_HASH_MISMATCH'),
        );
        fs.writeFileSync(manPath, origMan);

        // Tamper 1 byte in custody_log.json -> must fail non-zero
        const logPath = path.join(tmpDir, 'custody_log.json');
        const origLog = fs.readFileSync(logPath, 'utf8');
        fs.writeFileSync(logPath, origLog.replace('"INFO"', '"ALRT"'));
        assert.throws(
          () => execFileSync(process.execPath, [path.join(tmpDir, 'verify.mjs'), tmpDir], { stdio: 'pipe' }),
          (e: { status?: number; stderr?: Buffer }) =>
            (e.status ?? 0) !== 0 && (e.stderr?.toString('utf8') ?? '').includes('CUSTODY_LOG_HASH_MISMATCH'),
        );
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });

    console.log(`\nALL ${passed} GATE 2 VERIFICATION CHECKS PASSED`);
  } finally {
    server.close();
  }
}

run().catch((err) => {
  console.error('GATE 2 TEST FAILED:', err);
  process.exit(1);
});
