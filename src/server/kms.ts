/**
 * Server-side KMS Boundary & Domain-Separated Cryptography for NyayaVault.
 * - Never returns KEK, DEK, or private signing keys outside server memory.
 * - Envelope encryption: per-version 256-bit DEK + 96-bit IV, AES-256-GCM,
 *   AAD = tenant_id|case_id|doc_id|version_id|mime_class.
 * - Versioned tenant KEKs with rotation & DEK re-wrapping (no payload re-encryption).
 * - Strictly domain-separated Ed25519 signing keys via HKDF-SHA256:
 *     (a) INGEST_SEAL      (sig-ingest-v1)
 *     (b) AUDIT_CHECKPOINT (sig-checkpoint-v1)
 *     (c) MANIFEST_SIG     (sig-manifest-v1)
 */
import crypto from 'node:crypto';
import { canonicalize, nowUtcIso, sha256Hex } from './canonical.ts';
import type { VaultDb } from './db.ts';
import {
  createSecurityError,
  type AuthenticatedActor,
  type MimeClass,
  type PublicKeyEntry,
  type SigningDomain,
} from './types.ts';

// DER prefix for Ed25519 PKCS#8 private key wrapping a 32-byte seed (RFC 8410).
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

// Process-lifetime root secret fallback when NYAYAVAULT_MASTER_KEY is unset in dev/test.
let ephemeralRootSecret: Buffer | null = null;

function getRootMasterKey(): Buffer {
  const configured = process.env.NYAYAVAULT_MASTER_KEY?.trim();
  if (configured && configured.length > 0) {
    if (!/^[0-9a-fA-F]{64}$/.test(configured)) {
      throw createSecurityError(
        'KMS_INVALID_MASTER_KEY',
        'NYAYAVAULT_MASTER_KEY must be exactly 64 hex characters (32 bytes).',
        500,
      );
    }
    return Buffer.from(configured, 'hex');
  }
  if (!ephemeralRootSecret) {
    ephemeralRootSecret = crypto.randomBytes(32);
  }
  return ephemeralRootSecret;
}

// Unforgeable in-process decrypt grant minted exclusively by abac.ts
export interface DecryptCapability {
  readonly __brand: 'NyayaVaultDecryptCapability';
  readonly actorId: string;
  readonly role: AuthenticatedActor['role'];
  readonly tenantId: string;
  readonly caseId: string;
  readonly docId: string;
  readonly versionId: string;
  readonly issuedAtMs: number;
}

const VALID_GRANTS = new WeakSet<DecryptCapability>();
const GRANT_TTL_MS = 30_000;

export function registerDecryptCapability(
  actor: AuthenticatedActor,
  target: { tenantId: string; caseId: string; docId: string; versionId: string },
): DecryptCapability {
  if (actor.role === 'ADMIN') {
    throw createSecurityError(
      'ADMIN_DECRYPT_FORBIDDEN',
      'Separation of Duties: ADMIN role is strictly prohibited from document decryption.',
      403,
    );
  }
  const cap: DecryptCapability = Object.freeze({
    __brand: 'NyayaVaultDecryptCapability' as const,
    actorId: actor.userId,
    role: actor.role,
    tenantId: target.tenantId,
    caseId: target.caseId,
    docId: target.docId,
    versionId: target.versionId,
    issuedAtMs: Date.now(),
  });
  VALID_GRANTS.add(cap);
  return cap;
}

function assertValidGrant(
  grant: DecryptCapability,
  expected: { tenantId: string; caseId: string; docId: string; versionId: string },
): void {
  if (!VALID_GRANTS.has(grant)) {
    throw createSecurityError('INVALID_DECRYPT_CAPABILITY', 'Forged or invalid decryption capability.', 403);
  }
  if (grant.role === 'ADMIN') {
    throw createSecurityError('ADMIN_DECRYPT_FORBIDDEN', 'ADMIN cannot decrypt evidence payloads.', 403);
  }
  if (Date.now() - grant.issuedAtMs > GRANT_TTL_MS) {
    throw createSecurityError('DECRYPT_CAPABILITY_EXPIRED', 'Decryption capability expired.', 403);
  }
  if (
    grant.tenantId !== expected.tenantId ||
    grant.caseId !== expected.caseId ||
    grant.docId !== expected.docId ||
    grant.versionId !== expected.versionId
  ) {
    throw createSecurityError(
      'DECRYPT_CAPABILITY_SCOPE_MISMATCH',
      'Decryption capability scope does not match target version.',
      403,
    );
  }
}

export function buildDocumentAad(
  tenantId: string,
  caseId: string,
  docId: string,
  versionId: string,
  mimeClass: MimeClass,
): string {
  return `${tenantId}|${caseId}|${docId}|${versionId}|${mimeClass}`;
}

function buildDekWrapAad(tenantId: string, docId: string, versionId: string, kekId: string): string {
  return `${tenantId}|${docId}|${versionId}|dek-wrap|${kekId}`;
}

function deriveKekBytes(tenantId: string, kekId: string, saltHex: string): Buffer {
  const master = getRootMasterKey();
  const salt = Buffer.from(saltHex, 'hex');
  const info = Buffer.from(`nyayavault:enc:kek:${tenantId}:${kekId}`, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', master, salt, info, 32));
}

function deriveSigningKeyPair(
  tenantId: string,
  domain: SigningDomain,
  kid: string,
  saltHex: string,
): { privateKey: crypto.KeyObject; publicKey: crypto.KeyObject; publicKeyPem: string } {
  const master = getRootMasterKey();
  const salt = Buffer.from(saltHex, 'hex');
  const info = Buffer.from(`nyayavault:sig:${domain}:${tenantId}:${kid}`, 'utf8');
  const seed = Buffer.from(crypto.hkdfSync('sha256', master, salt, info, 32));
  try {
    const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    const privateKey = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    const publicKey = crypto.createPublicKey(privateKey);
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    return { privateKey, publicKey, publicKeyPem };
  } finally {
    seed.fill(0);
  }
}

const DOMAIN_KEY_PREFIX: Record<SigningDomain, string> = {
  INGEST_SEAL: 'sig-ingest',
  AUDIT_CHECKPOINT: 'sig-checkpoint',
  MANIFEST_SIG: 'sig-manifest',
};

/**
 * Ensures the tenant has an active KEK and all three domain-separated Ed25519 signing keys.
 */
export function ensureTenantKeyRing(db: VaultDb, tenantId: string): void {
  const existingKek = db
    .prepare("SELECT kid FROM KEY_RING WHERE tenant_id = ? AND purpose = 'KEK' AND status = 'ACTIVE' LIMIT 1")
    .get(tenantId) as { kid: string } | undefined;

  if (!existingKek) {
    const kekId = 'kek-v1';
    const saltHex = crypto.randomBytes(32).toString('hex');
    db.prepare(
      `INSERT INTO KEY_RING (kid, tenant_id, purpose, algorithm, key_version, hkdf_salt_hex, public_key_pem, status, created_at_utc, rotated_at_utc)
       VALUES (?, ?, 'KEK', 'AES-256-GCM', 1, ?, NULL, 'ACTIVE', ?, NULL)`,
    ).run(kekId, tenantId, saltHex, nowUtcIso());
  }

  const domains: SigningDomain[] = ['INGEST_SEAL', 'AUDIT_CHECKPOINT', 'MANIFEST_SIG'];
  for (const domain of domains) {
    const existing = db
      .prepare("SELECT kid FROM KEY_RING WHERE tenant_id = ? AND purpose = ? AND status = 'ACTIVE' LIMIT 1")
      .get(tenantId, domain) as { kid: string } | undefined;
    if (!existing) {
      const kid = `${DOMAIN_KEY_PREFIX[domain]}-v1`;
      const saltHex = crypto.randomBytes(32).toString('hex');
      const { publicKeyPem } = deriveSigningKeyPair(tenantId, domain, kid, saltHex);
      db.prepare(
        `INSERT INTO KEY_RING (kid, tenant_id, purpose, algorithm, key_version, hkdf_salt_hex, public_key_pem, status, created_at_utc, rotated_at_utc)
         VALUES (?, ?, ?, 'Ed25519', 1, ?, ?, 'ACTIVE', ?, NULL)`,
      ).run(kid, tenantId, domain, saltHex, publicKeyPem, nowUtcIso());
    }
  }
}

interface KeyRingRow {
  kid: string;
  tenant_id: string;
  purpose: 'KEK' | SigningDomain;
  algorithm: 'AES-256-GCM' | 'Ed25519';
  key_version: number;
  hkdf_salt_hex: string;
  public_key_pem: string | null;
  status: 'ACTIVE' | 'RETIRED' | 'COMPROMISED';
  created_at_utc: string;
  rotated_at_utc: string | null;
}

function getActiveKekRow(db: VaultDb, tenantId: string): KeyRingRow {
  const row = db
    .prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND purpose = 'KEK' AND status = 'ACTIVE' ORDER BY key_version DESC LIMIT 1")
    .get(tenantId) as KeyRingRow | undefined;
  if (!row) {
    throw createSecurityError('KMS_NO_ACTIVE_KEK', `No active KEK found for tenant ${tenantId}.`, 500);
  }
  return row;
}

function getKekRowById(db: VaultDb, tenantId: string, kekId: string): KeyRingRow {
  const row = db
    .prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND kid = ? AND purpose = 'KEK'")
    .get(tenantId, kekId) as KeyRingRow | undefined;
  if (!row) {
    throw createSecurityError('KMS_KEK_NOT_FOUND', `KEK ${kekId} not found for tenant ${tenantId}.`, 500);
  }
  if (row.status === 'COMPROMISED') {
    throw createSecurityError('KMS_KEK_COMPROMISED', `KEK ${kekId} is marked COMPROMISED.`, 500);
  }
  return row;
}

function aesGcmEncrypt(key: Buffer, plaintext: Buffer, aad: string): { ciphertext: Buffer; iv: Buffer; tag: Buffer } {
  const iv = crypto.randomBytes(12); // 96-bit IV
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext, iv, tag };
}

function aesGcmDecrypt(key: Buffer, ciphertext: Buffer, iv: Buffer, tag: Buffer, aad: string): Buffer {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export interface EncryptedEnvelope {
  ciphertextB64: string;
  ivB64: string;
  authTagB64: string;
  wrappedDekB64: string;
  dekWrapIvB64: string;
  dekWrapTagB64: string;
  dekKekId: string;
  aadString: string;
}

export function encryptDocumentPayload(
  db: VaultDb,
  params: {
    tenantId: string;
    caseId: string;
    docId: string;
    versionId: string;
    mimeClass: MimeClass;
    plaintext: Buffer;
  },
): EncryptedEnvelope {
  const kekRow = getActiveKekRow(db, params.tenantId);
  const kek = deriveKekBytes(params.tenantId, kekRow.kid, kekRow.hkdf_salt_hex);
  const dek = crypto.randomBytes(32); // 256-bit DEK
  try {
    const aadString = buildDocumentAad(
      params.tenantId,
      params.caseId,
      params.docId,
      params.versionId,
      params.mimeClass,
    );
    const enc = aesGcmEncrypt(dek, params.plaintext, aadString);
    const wrapAad = buildDekWrapAad(params.tenantId, params.docId, params.versionId, kekRow.kid);
    const wrap = aesGcmEncrypt(kek, dek, wrapAad);
    return {
      ciphertextB64: enc.ciphertext.toString('base64'),
      ivB64: enc.iv.toString('base64'),
      authTagB64: enc.tag.toString('base64'),
      wrappedDekB64: wrap.ciphertext.toString('base64'),
      dekWrapIvB64: wrap.iv.toString('base64'),
      dekWrapTagB64: wrap.tag.toString('base64'),
      dekKekId: kekRow.kid,
      aadString,
    };
  } finally {
    dek.fill(0);
    kek.fill(0);
  }
}

export function encryptAuxTextWithVersionDek(
  db: VaultDb,
  params: {
    tenantId: string;
    docId: string;
    versionId: string;
    dekKekId: string;
    wrappedDekB64: string;
    dekWrapIvB64: string;
    dekWrapTagB64: string;
    text: string;
  },
): { ocrCiphertextB64: string; ocrIvB64: string; ocrTagB64: string } {
  const kekRow = getKekRowById(db, params.tenantId, params.dekKekId);
  const kek = deriveKekBytes(params.tenantId, kekRow.kid, kekRow.hkdf_salt_hex);
  const wrapAad = buildDekWrapAad(params.tenantId, params.docId, params.versionId, kekRow.kid);
  const dek = aesGcmDecrypt(
    kek,
    Buffer.from(params.wrappedDekB64, 'base64'),
    Buffer.from(params.dekWrapIvB64, 'base64'),
    Buffer.from(params.dekWrapTagB64, 'base64'),
    wrapAad,
  );
  try {
    const ocrAad = `${params.tenantId}|${params.docId}|${params.versionId}|ocr-text`;
    const enc = aesGcmEncrypt(dek, Buffer.from(params.text, 'utf8'), ocrAad);
    return {
      ocrCiphertextB64: enc.ciphertext.toString('base64'),
      ocrIvB64: enc.iv.toString('base64'),
      ocrTagB64: enc.tag.toString('base64'),
    };
  } finally {
    dek.fill(0);
    kek.fill(0);
  }
}

export interface StoredVersionCipherRow {
  tenant_id: string;
  case_id: string;
  doc_id: string;
  version_id: string;
  mime_class: MimeClass;
  ciphertext_b64: string;
  iv_b64: string;
  auth_tag_b64: string;
  wrapped_dek_b64: string;
  dek_wrap_iv_b64: string;
  dek_wrap_tag_b64: string;
  dek_kek_id: string;
  aad_string: string;
  ocr_text_ciphertext_b64: string | null;
  ocr_iv_b64: string | null;
  ocr_tag_b64: string | null;
}

export function decryptDocumentVersion(
  db: VaultDb,
  grant: DecryptCapability,
  row: StoredVersionCipherRow,
): { plaintext: Buffer; ocrText: string | null } {
  assertValidGrant(grant, {
    tenantId: row.tenant_id,
    caseId: row.case_id,
    docId: row.doc_id,
    versionId: row.version_id,
  });

  const expectedAad = buildDocumentAad(row.tenant_id, row.case_id, row.doc_id, row.version_id, row.mime_class);
  if (row.aad_string !== expectedAad) {
    throw createSecurityError(
      'AAD_MISMATCH',
      'Stored AAD binding does not match row identity tuple.',
      409,
    );
  }

  const kekRow = getKekRowById(db, row.tenant_id, row.dek_kek_id);
  const kek = deriveKekBytes(row.tenant_id, kekRow.kid, kekRow.hkdf_salt_hex);
  const wrapAad = buildDekWrapAad(row.tenant_id, row.doc_id, row.version_id, kekRow.kid);
  let dek: Buffer | null = null;
  try {
    dek = aesGcmDecrypt(
      kek,
      Buffer.from(row.wrapped_dek_b64, 'base64'),
      Buffer.from(row.dek_wrap_iv_b64, 'base64'),
      Buffer.from(row.dek_wrap_tag_b64, 'base64'),
      wrapAad,
    );

    const plaintext = aesGcmDecrypt(
      dek,
      Buffer.from(row.ciphertext_b64, 'base64'),
      Buffer.from(row.iv_b64, 'base64'),
      Buffer.from(row.auth_tag_b64, 'base64'),
      expectedAad,
    );

    let ocrText: string | null = null;
    if (row.ocr_text_ciphertext_b64 && row.ocr_iv_b64 && row.ocr_tag_b64) {
      const ocrAad = `${row.tenant_id}|${row.doc_id}|${row.version_id}|ocr-text`;
      const ocrBuf = aesGcmDecrypt(
        dek,
        Buffer.from(row.ocr_text_ciphertext_b64, 'base64'),
        Buffer.from(row.ocr_iv_b64, 'base64'),
        Buffer.from(row.ocr_tag_b64, 'base64'),
        ocrAad,
      );
      ocrText = ocrBuf.toString('utf8');
    }
    return { plaintext, ocrText };
  } catch (err) {
    if ((err as { name?: string }).name === 'SecurityError') {
      throw err;
    }
    throw createSecurityError(
      'GCM_AUTH_FAILED',
      'AES-256-GCM authentication failed (ciphertext, IV, authTag, DEK, or AAD tampered).',
      500,
    );
  } finally {
    if (dek) dek.fill(0);
    kek.fill(0);
  }
}

/**
 * Rotates the tenant's active KEK to kek-v(N+1) and re-wraps all DOC_VERSIONS DEKs
 * without decrypting or modifying any document ciphertext.
 */
export function rotateTenantKek(
  db: VaultDb,
  tenantId: string,
): { previousKekId: string; newKekId: string; rewrappedVersions: number; rotatedAtUtc: string } {
  const current = getActiveKekRow(db, tenantId);
  const nextVersion = current.key_version + 1;
  const newKekId = `kek-v${nextVersion}`;
  const newSaltHex = crypto.randomBytes(32).toString('hex');
  const rotatedAtUtc = nowUtcIso();

  db.prepare("UPDATE KEY_RING SET status = 'RETIRED', rotated_at_utc = ? WHERE kid = ? AND tenant_id = ?").run(
    rotatedAtUtc,
    current.kid,
    tenantId,
  );
  db.prepare(
    `INSERT INTO KEY_RING (kid, tenant_id, purpose, algorithm, key_version, hkdf_salt_hex, public_key_pem, status, created_at_utc, rotated_at_utc)
     VALUES (?, ?, 'KEK', 'AES-256-GCM', ?, ?, NULL, 'ACTIVE', ?, NULL)`,
  ).run(newKekId, tenantId, nextVersion, newSaltHex, rotatedAtUtc);

  const newKek = deriveKekBytes(tenantId, newKekId, newSaltHex);
  const versions = db
    .prepare(
      `SELECT version_id, doc_id, tenant_id, dek_kek_id, wrapped_dek_b64, dek_wrap_iv_b64, dek_wrap_tag_b64
       FROM DOC_VERSIONS WHERE tenant_id = ?`,
    )
    .all(tenantId) as Array<{
    version_id: string;
    doc_id: string;
    tenant_id: string;
    dek_kek_id: string;
    wrapped_dek_b64: string;
    dek_wrap_iv_b64: string;
    dek_wrap_tag_b64: string;
  }>;

  let rewrappedVersions = 0;
  try {
    for (const v of versions) {
      const oldKekRow = getKekRowById(db, tenantId, v.dek_kek_id);
      const oldKek = deriveKekBytes(tenantId, oldKekRow.kid, oldKekRow.hkdf_salt_hex);
      let dek: Buffer | null = null;
      try {
        const oldWrapAad = buildDekWrapAad(v.tenant_id, v.doc_id, v.version_id, oldKekRow.kid);
        dek = aesGcmDecrypt(
          oldKek,
          Buffer.from(v.wrapped_dek_b64, 'base64'),
          Buffer.from(v.dek_wrap_iv_b64, 'base64'),
          Buffer.from(v.dek_wrap_tag_b64, 'base64'),
          oldWrapAad,
        );
        const newWrapAad = buildDekWrapAad(v.tenant_id, v.doc_id, v.version_id, newKekId);
        const rewrapped = aesGcmEncrypt(newKek, dek, newWrapAad);
        db.prepare(
          `UPDATE DOC_VERSIONS
           SET wrapped_dek_b64 = ?, dek_wrap_iv_b64 = ?, dek_wrap_tag_b64 = ?, dek_kek_id = ?
           WHERE version_id = ?`,
        ).run(
          rewrapped.ciphertext.toString('base64'),
          rewrapped.iv.toString('base64'),
          rewrapped.tag.toString('base64'),
          newKekId,
          v.version_id,
        );
        rewrappedVersions++;
      } finally {
        if (dek) dek.fill(0);
        oldKek.fill(0);
      }
    }
  } finally {
    newKek.fill(0);
  }

  return { previousKekId: current.kid, newKekId, rewrappedVersions, rotatedAtUtc };
}

/**
 * Signs canonicalized data with a strictly domain-separated Ed25519 key
 * and records an immutable row in SIGNATURES.
 */
export function signCanonicalPayload(
  db: VaultDb,
  params: {
    tenantId: string;
    domain: SigningDomain;
    payload: unknown;
    refType: string;
    refId: string;
    signedAtUtc?: string;
  },
): { sigId: string; kid: string; signatureB64: string; publicKeyPem: string; canonicalPayloadHash: string; signedAtUtc: string } {
  const keyRow = db
    .prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND purpose = ? AND status = 'ACTIVE' ORDER BY key_version DESC LIMIT 1")
    .get(params.tenantId, params.domain) as KeyRingRow | undefined;

  if (!keyRow) {
    throw createSecurityError('KMS_SIGNING_KEY_MISSING', `No active signing key for domain ${params.domain}.`, 500);
  }

  const canonical = canonicalize(params.payload);
  const canonicalPayloadHash = sha256Hex(canonical);
  const { privateKey, publicKeyPem } = deriveSigningKeyPair(
    params.tenantId,
    params.domain,
    keyRow.kid,
    keyRow.hkdf_salt_hex,
  );
  // Domain-prefix message bytes so raw signatures cannot transfer across domains even hypothetically.
  const domainTaggedBytes = Buffer.from(`NYAYAVAULT:${params.domain}:${canonical}`, 'utf8');
  const signatureB64 = crypto.sign(null, domainTaggedBytes, privateKey).toString('base64');
  const sigId = `sig_${crypto.randomUUID().replace(/-/g, '')}`;
  const signedAtUtc = params.signedAtUtc ?? nowUtcIso();

  db.prepare(
    `INSERT INTO SIGNATURES (sig_id, tenant_id, domain, kid, algorithm, canonical_payload_hash, signature_b64, public_key_pem, ref_type, ref_id, signed_at_utc)
     VALUES (?, ?, ?, ?, 'Ed25519', ?, ?, ?, ?, ?, ?)`,
  ).run(
    sigId,
    params.tenantId,
    params.domain,
    keyRow.kid,
    canonicalPayloadHash,
    signatureB64,
    publicKeyPem,
    params.refType,
    params.refId,
    signedAtUtc,
  );

  return { sigId, kid: keyRow.kid, signatureB64, publicKeyPem, canonicalPayloadHash, signedAtUtc };
}

export function verifyDomainSignature(
  db: VaultDb,
  params: {
    tenantId: string;
    expectedDomain: SigningDomain;
    kid: string;
    payload: unknown;
    signatureB64: string;
  },
): { valid: boolean; reason?: string } {
  const keyRow = db
    .prepare('SELECT * FROM KEY_RING WHERE tenant_id = ? AND kid = ?')
    .get(params.tenantId, params.kid) as KeyRingRow | undefined;

  if (!keyRow) {
    return { valid: false, reason: `UNKNOWN_KID:${params.kid}` };
  }
  if (keyRow.purpose !== params.expectedDomain) {
    return { valid: false, reason: `KEY_DOMAIN_MISMATCH:expected=${params.expectedDomain},actual=${keyRow.purpose}` };
  }
  if (!keyRow.public_key_pem) {
    return { valid: false, reason: 'MISSING_PUBLIC_KEY' };
  }
  try {
    const canonical = canonicalize(params.payload);
    const domainTaggedBytes = Buffer.from(`NYAYAVAULT:${params.expectedDomain}:${canonical}`, 'utf8');
    const pubKey = crypto.createPublicKey(keyRow.public_key_pem);
    const ok = crypto.verify(null, domainTaggedBytes, pubKey, Buffer.from(params.signatureB64, 'base64'));
    return ok ? { valid: true } : { valid: false, reason: 'ED25519_VERIFY_FAILED' };
  } catch (err) {
    return { valid: false, reason: `VERIFY_EXCEPTION:${(err as Error).message}` };
  }
}

/**
 * Safe metadata-only registry export. Never leaks KEK bytes, DEK bytes, HKDF salts, or private keys.
 */
export function getPublicKeyRegistry(db: VaultDb, tenantId: string): PublicKeyEntry[] {
  const rows = db
    .prepare(
      `SELECT kid, purpose, algorithm, status, public_key_pem, created_at_utc, rotated_at_utc
       FROM KEY_RING WHERE tenant_id = ? ORDER BY purpose, key_version DESC`,
    )
    .all(tenantId) as Array<{
    kid: string;
    purpose: 'KEK' | SigningDomain;
    algorithm: 'AES-256-GCM' | 'Ed25519';
    status: 'ACTIVE' | 'RETIRED' | 'COMPROMISED';
    public_key_pem: string | null;
    created_at_utc: string;
    rotated_at_utc: string | null;
  }>;

  return rows.map((r) => ({
    kid: r.kid,
    purpose: r.purpose,
    algorithm: r.algorithm,
    status: r.status,
    publicKeyPem: r.public_key_pem,
    createdAtUtc: r.created_at_utc,
    rotatedAtUtc: r.rotated_at_utc,
  }));
}

/**
 * Envelope-encrypts a sanitized login verification snapshot (JPEG/PNG)
 * using a fresh 256-bit DEK + 96-bit IV bound to tenant_id|user_id|session_id_hash|login-snapshot.
 */
export function encryptLoginSnapshot(
  db: VaultDb,
  params: {
    tenantId: string;
    userId: string;
    sessionIdHash: string;
    plaintext: Buffer;
  },
): {
  ciphertextB64: string;
  ivB64: string;
  authTagB64: string;
  wrappedDekB64: string;
  dekWrapIvB64: string;
  dekWrapTagB64: string;
  dekKekId: string;
  aadString: string;
} {
  const kekRow = getActiveKekRow(db, params.tenantId);
  const kek = deriveKekBytes(params.tenantId, kekRow.kid, kekRow.hkdf_salt_hex);
  const dek = crypto.randomBytes(32);
  try {
    const aadString = `${params.tenantId}|${params.userId}|${params.sessionIdHash}|login-snapshot`;
    const enc = aesGcmEncrypt(dek, params.plaintext, aadString);
    const wrapAad = `${params.tenantId}|${params.userId}|${params.sessionIdHash}|snapshot-dek-wrap|${kekRow.kid}`;
    const wrap = aesGcmEncrypt(kek, dek, wrapAad);
    return {
      ciphertextB64: enc.ciphertext.toString('base64'),
      ivB64: enc.iv.toString('base64'),
      authTagB64: enc.tag.toString('base64'),
      wrappedDekB64: wrap.ciphertext.toString('base64'),
      dekWrapIvB64: wrap.iv.toString('base64'),
      dekWrapTagB64: wrap.tag.toString('base64'),
      dekKekId: kekRow.kid,
      aadString,
    };
  } finally {
    dek.fill(0);
    kek.fill(0);
  }
}

export function decryptLoginSnapshot(
  db: VaultDb,
  row: {
    tenant_id: string;
    user_id: string;
    session_id_hash: string;
    ciphertext_b64: string;
    iv_b64: string;
    auth_tag_b64: string;
    wrapped_dek_b64: string;
    dek_wrap_iv_b64: string;
    dek_wrap_tag_b64: string;
    dek_kek_id: string;
    aad_string: string;
  },
): Buffer {
  const expectedAad = `${row.tenant_id}|${row.user_id}|${row.session_id_hash}|login-snapshot`;
  if (row.aad_string !== expectedAad) {
    throw createSecurityError('SNAPSHOT_AAD_MISMATCH', 'Snapshot AAD binding mismatch.', 409);
  }
  const kekRow = getKekRowById(db, row.tenant_id, row.dek_kek_id);
  const kek = deriveKekBytes(row.tenant_id, kekRow.kid, kekRow.hkdf_salt_hex);
  const wrapAad = `${row.tenant_id}|${row.user_id}|${row.session_id_hash}|snapshot-dek-wrap|${kekRow.kid}`;
  let dek: Buffer | null = null;
  try {
    dek = aesGcmDecrypt(
      kek,
      Buffer.from(row.wrapped_dek_b64, 'base64'),
      Buffer.from(row.dek_wrap_iv_b64, 'base64'),
      Buffer.from(row.dek_wrap_tag_b64, 'base64'),
      wrapAad,
    );
    return aesGcmDecrypt(
      dek,
      Buffer.from(row.ciphertext_b64, 'base64'),
      Buffer.from(row.iv_b64, 'base64'),
      Buffer.from(row.auth_tag_b64, 'base64'),
      expectedAad,
    );
  } finally {
    if (dek) dek.fill(0);
    kek.fill(0);
  }
}

