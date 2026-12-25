// server.ts
import "dotenv/config";
import fs3 from "node:fs";
import path3 from "node:path";
import express2 from "express";
import { createServer as createViteServer } from "vite";

// src/server/app.ts
import crypto8 from "node:crypto";
import express from "express";
import { z } from "zod";

// src/server/canonical.ts
import crypto from "node:crypto";
function serializeNumber(n) {
  if (!Number.isFinite(n)) {
    throw new TypeError(`RFC8785_NON_FINITE_NUMBER: ${String(n)}`);
  }
  if (Object.is(n, -0) || n === 0) {
    return "0";
  }
  return JSON.stringify(n);
}
function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}
function canonicalize(value) {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    return serializeNumber(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) {
      throw new TypeError("RFC8785_INVALID_DATE");
    }
    return JSON.stringify(value.toISOString());
  }
  if (Array.isArray(value)) {
    const items = [];
    for (let i = 0; i < value.length; i++) {
      const el = value[i];
      if (el === void 0) {
        throw new TypeError(`RFC8785_UNDEFINED_ARRAY_ELEMENT at index ${i}`);
      }
      items.push(canonicalize(el));
    }
    return "[" + items.join(",") + "]";
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError("RFC8785_UNSUPPORTED_OBJECT_TYPE");
    }
    const record = value;
    const keys = Object.keys(record).sort(compareUtf16CodeUnits);
    const pairs = [];
    for (const key of keys) {
      const propVal = record[key];
      if (propVal === void 0) {
        continue;
      }
      pairs.push(JSON.stringify(key) + ":" + canonicalize(propVal));
    }
    return "{" + pairs.join(",") + "}";
  }
  throw new TypeError(`RFC8785_UNSUPPORTED_TYPE: ${typeof value}`);
}
function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}
function nowUtcIso() {
  return (/* @__PURE__ */ new Date()).toISOString();
}
function computeMerkleRootHex(leafHashesHex) {
  if (leafHashesHex.length === 0) {
    return sha256Hex("NYAYAVAULT_EMPTY_MERKLE_ROOT");
  }
  let level = leafHashesHex.map((h) => h.toLowerCase());
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(Buffer.from(`${left}:${right}`, "utf8")));
    }
    level = next;
  }
  return level[0];
}

// src/server/kms.ts
import crypto2 from "node:crypto";

// src/server/types.ts
var CLASSIFICATION_RANK = {
  STANDARD: 1,
  CONFIDENTIAL: 2,
  RESTRICTED: 3,
  SECRET: 4
};
function createSecurityError(code, message, statusCode = 403, details) {
  const err = new Error(message);
  err.name = "SecurityError";
  err.code = code;
  err.statusCode = statusCode;
  err.details = details;
  return err;
}

// src/server/kms.ts
var ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
var ephemeralRootSecret = null;
function getRootMasterKey() {
  const configured = process.env.NYAYAVAULT_MASTER_KEY?.trim();
  if (configured && configured.length > 0) {
    if (!/^[0-9a-fA-F]{64}$/.test(configured)) {
      throw createSecurityError(
        "KMS_INVALID_MASTER_KEY",
        "NYAYAVAULT_MASTER_KEY must be exactly 64 hex characters (32 bytes).",
        500
      );
    }
    return Buffer.from(configured, "hex");
  }
  if (!ephemeralRootSecret) {
    ephemeralRootSecret = crypto2.randomBytes(32);
  }
  return ephemeralRootSecret;
}
var VALID_GRANTS = /* @__PURE__ */ new WeakSet();
var GRANT_TTL_MS = 3e4;
function registerDecryptCapability(actor, target) {
  if (actor.role === "ADMIN") {
    throw createSecurityError(
      "ADMIN_DECRYPT_FORBIDDEN",
      "Separation of Duties: ADMIN role is strictly prohibited from document decryption.",
      403
    );
  }
  const cap = Object.freeze({
    __brand: "NyayaVaultDecryptCapability",
    actorId: actor.userId,
    role: actor.role,
    tenantId: target.tenantId,
    caseId: target.caseId,
    docId: target.docId,
    versionId: target.versionId,
    issuedAtMs: Date.now()
  });
  VALID_GRANTS.add(cap);
  return cap;
}
function assertValidGrant(grant, expected) {
  if (!VALID_GRANTS.has(grant)) {
    throw createSecurityError("INVALID_DECRYPT_CAPABILITY", "Forged or invalid decryption capability.", 403);
  }
  if (grant.role === "ADMIN") {
    throw createSecurityError("ADMIN_DECRYPT_FORBIDDEN", "ADMIN cannot decrypt evidence payloads.", 403);
  }
  if (Date.now() - grant.issuedAtMs > GRANT_TTL_MS) {
    throw createSecurityError("DECRYPT_CAPABILITY_EXPIRED", "Decryption capability expired.", 403);
  }
  if (grant.tenantId !== expected.tenantId || grant.caseId !== expected.caseId || grant.docId !== expected.docId || grant.versionId !== expected.versionId) {
    throw createSecurityError(
      "DECRYPT_CAPABILITY_SCOPE_MISMATCH",
      "Decryption capability scope does not match target version.",
      403
    );
  }
}
function buildDocumentAad(tenantId, caseId, docId, versionId, mimeClass) {
  return `${tenantId}|${caseId}|${docId}|${versionId}|${mimeClass}`;
}
function buildDekWrapAad(tenantId, docId, versionId, kekId) {
  return `${tenantId}|${docId}|${versionId}|dek-wrap|${kekId}`;
}
function deriveKekBytes(tenantId, kekId, saltHex) {
  const master = getRootMasterKey();
  const salt = Buffer.from(saltHex, "hex");
  const info = Buffer.from(`nyayavault:enc:kek:${tenantId}:${kekId}`, "utf8");
  return Buffer.from(crypto2.hkdfSync("sha256", master, salt, info, 32));
}
function deriveSigningKeyPair(tenantId, domain, kid, saltHex) {
  const master = getRootMasterKey();
  const salt = Buffer.from(saltHex, "hex");
  const info = Buffer.from(`nyayavault:sig:${domain}:${tenantId}:${kid}`, "utf8");
  const seed = Buffer.from(crypto2.hkdfSync("sha256", master, salt, info, 32));
  try {
    const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    const privateKey = crypto2.createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
    const publicKey = crypto2.createPublicKey(privateKey);
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    return { privateKey, publicKey, publicKeyPem };
  } finally {
    seed.fill(0);
  }
}
var DOMAIN_KEY_PREFIX = {
  INGEST_SEAL: "sig-ingest",
  AUDIT_CHECKPOINT: "sig-checkpoint",
  MANIFEST_SIG: "sig-manifest"
};
function ensureTenantKeyRing(db, tenantId) {
  const existingKek = db.prepare("SELECT kid FROM KEY_RING WHERE tenant_id = ? AND purpose = 'KEK' AND status = 'ACTIVE' LIMIT 1").get(tenantId);
  if (!existingKek) {
    const kekId = "kek-v1";
    const saltHex = crypto2.randomBytes(32).toString("hex");
    db.prepare(
      `INSERT INTO KEY_RING (kid, tenant_id, purpose, algorithm, key_version, hkdf_salt_hex, public_key_pem, status, created_at_utc, rotated_at_utc)
       VALUES (?, ?, 'KEK', 'AES-256-GCM', 1, ?, NULL, 'ACTIVE', ?, NULL)`
    ).run(kekId, tenantId, saltHex, nowUtcIso());
  }
  const domains = ["INGEST_SEAL", "AUDIT_CHECKPOINT", "MANIFEST_SIG"];
  for (const domain of domains) {
    const existing = db.prepare("SELECT kid FROM KEY_RING WHERE tenant_id = ? AND purpose = ? AND status = 'ACTIVE' LIMIT 1").get(tenantId, domain);
    if (!existing) {
      const kid = `${DOMAIN_KEY_PREFIX[domain]}-v1`;
      const saltHex = crypto2.randomBytes(32).toString("hex");
      const { publicKeyPem } = deriveSigningKeyPair(tenantId, domain, kid, saltHex);
      db.prepare(
        `INSERT INTO KEY_RING (kid, tenant_id, purpose, algorithm, key_version, hkdf_salt_hex, public_key_pem, status, created_at_utc, rotated_at_utc)
         VALUES (?, ?, ?, 'Ed25519', 1, ?, ?, 'ACTIVE', ?, NULL)`
      ).run(kid, tenantId, domain, saltHex, publicKeyPem, nowUtcIso());
    }
  }
}
function getActiveKekRow(db, tenantId) {
  const row = db.prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND purpose = 'KEK' AND status = 'ACTIVE' ORDER BY key_version DESC LIMIT 1").get(tenantId);
  if (!row) {
    throw createSecurityError("KMS_NO_ACTIVE_KEK", `No active KEK found for tenant ${tenantId}.`, 500);
  }
  return row;
}
function getKekRowById(db, tenantId, kekId) {
  const row = db.prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND kid = ? AND purpose = 'KEK'").get(tenantId, kekId);
  if (!row) {
    throw createSecurityError("KMS_KEK_NOT_FOUND", `KEK ${kekId} not found for tenant ${tenantId}.`, 500);
  }
  if (row.status === "COMPROMISED") {
    throw createSecurityError("KMS_KEK_COMPROMISED", `KEK ${kekId} is marked COMPROMISED.`, 500);
  }
  return row;
}
function aesGcmEncrypt(key, plaintext, aad) {
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext, iv, tag };
}
function aesGcmDecrypt(key, ciphertext, iv, tag, aad) {
  const decipher = crypto2.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
function encryptDocumentPayload(db, params) {
  const kekRow = getActiveKekRow(db, params.tenantId);
  const kek = deriveKekBytes(params.tenantId, kekRow.kid, kekRow.hkdf_salt_hex);
  const dek = crypto2.randomBytes(32);
  try {
    const aadString = buildDocumentAad(
      params.tenantId,
      params.caseId,
      params.docId,
      params.versionId,
      params.mimeClass
    );
    const enc = aesGcmEncrypt(dek, params.plaintext, aadString);
    const wrapAad = buildDekWrapAad(params.tenantId, params.docId, params.versionId, kekRow.kid);
    const wrap = aesGcmEncrypt(kek, dek, wrapAad);
    return {
      ciphertextB64: enc.ciphertext.toString("base64"),
      ivB64: enc.iv.toString("base64"),
      authTagB64: enc.tag.toString("base64"),
      wrappedDekB64: wrap.ciphertext.toString("base64"),
      dekWrapIvB64: wrap.iv.toString("base64"),
      dekWrapTagB64: wrap.tag.toString("base64"),
      dekKekId: kekRow.kid,
      aadString
    };
  } finally {
    dek.fill(0);
    kek.fill(0);
  }
}
function encryptAuxTextWithVersionDek(db, params) {
  const kekRow = getKekRowById(db, params.tenantId, params.dekKekId);
  const kek = deriveKekBytes(params.tenantId, kekRow.kid, kekRow.hkdf_salt_hex);
  const wrapAad = buildDekWrapAad(params.tenantId, params.docId, params.versionId, kekRow.kid);
  const dek = aesGcmDecrypt(
    kek,
    Buffer.from(params.wrappedDekB64, "base64"),
    Buffer.from(params.dekWrapIvB64, "base64"),
    Buffer.from(params.dekWrapTagB64, "base64"),
    wrapAad
  );
  try {
    const ocrAad = `${params.tenantId}|${params.docId}|${params.versionId}|ocr-text`;
    const enc = aesGcmEncrypt(dek, Buffer.from(params.text, "utf8"), ocrAad);
    return {
      ocrCiphertextB64: enc.ciphertext.toString("base64"),
      ocrIvB64: enc.iv.toString("base64"),
      ocrTagB64: enc.tag.toString("base64")
    };
  } finally {
    dek.fill(0);
    kek.fill(0);
  }
}
function decryptDocumentVersion(db, grant, row) {
  assertValidGrant(grant, {
    tenantId: row.tenant_id,
    caseId: row.case_id,
    docId: row.doc_id,
    versionId: row.version_id
  });
  const expectedAad = buildDocumentAad(row.tenant_id, row.case_id, row.doc_id, row.version_id, row.mime_class);
  if (row.aad_string !== expectedAad) {
    throw createSecurityError(
      "AAD_MISMATCH",
      "Stored AAD binding does not match row identity tuple.",
      409
    );
  }
  const kekRow = getKekRowById(db, row.tenant_id, row.dek_kek_id);
  const kek = deriveKekBytes(row.tenant_id, kekRow.kid, kekRow.hkdf_salt_hex);
  const wrapAad = buildDekWrapAad(row.tenant_id, row.doc_id, row.version_id, kekRow.kid);
  let dek = null;
  try {
    dek = aesGcmDecrypt(
      kek,
      Buffer.from(row.wrapped_dek_b64, "base64"),
      Buffer.from(row.dek_wrap_iv_b64, "base64"),
      Buffer.from(row.dek_wrap_tag_b64, "base64"),
      wrapAad
    );
    const plaintext = aesGcmDecrypt(
      dek,
      Buffer.from(row.ciphertext_b64, "base64"),
      Buffer.from(row.iv_b64, "base64"),
      Buffer.from(row.auth_tag_b64, "base64"),
      expectedAad
    );
    let ocrText = null;
    if (row.ocr_text_ciphertext_b64 && row.ocr_iv_b64 && row.ocr_tag_b64) {
      const ocrAad = `${row.tenant_id}|${row.doc_id}|${row.version_id}|ocr-text`;
      const ocrBuf = aesGcmDecrypt(
        dek,
        Buffer.from(row.ocr_text_ciphertext_b64, "base64"),
        Buffer.from(row.ocr_iv_b64, "base64"),
        Buffer.from(row.ocr_tag_b64, "base64"),
        ocrAad
      );
      ocrText = ocrBuf.toString("utf8");
    }
    return { plaintext, ocrText };
  } catch (err) {
    if (err.name === "SecurityError") {
      throw err;
    }
    throw createSecurityError(
      "GCM_AUTH_FAILED",
      "AES-256-GCM authentication failed (ciphertext, IV, authTag, DEK, or AAD tampered).",
      500
    );
  } finally {
    if (dek) dek.fill(0);
    kek.fill(0);
  }
}
function rotateTenantKek(db, tenantId) {
  const current = getActiveKekRow(db, tenantId);
  const nextVersion = current.key_version + 1;
  const newKekId = `kek-v${nextVersion}`;
  const newSaltHex = crypto2.randomBytes(32).toString("hex");
  const rotatedAtUtc = nowUtcIso();
  db.prepare("UPDATE KEY_RING SET status = 'RETIRED', rotated_at_utc = ? WHERE kid = ? AND tenant_id = ?").run(
    rotatedAtUtc,
    current.kid,
    tenantId
  );
  db.prepare(
    `INSERT INTO KEY_RING (kid, tenant_id, purpose, algorithm, key_version, hkdf_salt_hex, public_key_pem, status, created_at_utc, rotated_at_utc)
     VALUES (?, ?, 'KEK', 'AES-256-GCM', ?, ?, NULL, 'ACTIVE', ?, NULL)`
  ).run(newKekId, tenantId, nextVersion, newSaltHex, rotatedAtUtc);
  const newKek = deriveKekBytes(tenantId, newKekId, newSaltHex);
  const versions = db.prepare(
    `SELECT version_id, doc_id, tenant_id, dek_kek_id, wrapped_dek_b64, dek_wrap_iv_b64, dek_wrap_tag_b64
       FROM DOC_VERSIONS WHERE tenant_id = ?`
  ).all(tenantId);
  let rewrappedVersions = 0;
  try {
    for (const v of versions) {
      const oldKekRow = getKekRowById(db, tenantId, v.dek_kek_id);
      const oldKek = deriveKekBytes(tenantId, oldKekRow.kid, oldKekRow.hkdf_salt_hex);
      let dek = null;
      try {
        const oldWrapAad = buildDekWrapAad(v.tenant_id, v.doc_id, v.version_id, oldKekRow.kid);
        dek = aesGcmDecrypt(
          oldKek,
          Buffer.from(v.wrapped_dek_b64, "base64"),
          Buffer.from(v.dek_wrap_iv_b64, "base64"),
          Buffer.from(v.dek_wrap_tag_b64, "base64"),
          oldWrapAad
        );
        const newWrapAad = buildDekWrapAad(v.tenant_id, v.doc_id, v.version_id, newKekId);
        const rewrapped = aesGcmEncrypt(newKek, dek, newWrapAad);
        db.prepare(
          `UPDATE DOC_VERSIONS
           SET wrapped_dek_b64 = ?, dek_wrap_iv_b64 = ?, dek_wrap_tag_b64 = ?, dek_kek_id = ?
           WHERE version_id = ?`
        ).run(
          rewrapped.ciphertext.toString("base64"),
          rewrapped.iv.toString("base64"),
          rewrapped.tag.toString("base64"),
          newKekId,
          v.version_id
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
function signCanonicalPayload(db, params) {
  const keyRow = db.prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND purpose = ? AND status = 'ACTIVE' ORDER BY key_version DESC LIMIT 1").get(params.tenantId, params.domain);
  if (!keyRow) {
    throw createSecurityError("KMS_SIGNING_KEY_MISSING", `No active signing key for domain ${params.domain}.`, 500);
  }
  const canonical = canonicalize(params.payload);
  const canonicalPayloadHash = sha256Hex(canonical);
  const { privateKey, publicKeyPem } = deriveSigningKeyPair(
    params.tenantId,
    params.domain,
    keyRow.kid,
    keyRow.hkdf_salt_hex
  );
  const domainTaggedBytes = Buffer.from(`NYAYAVAULT:${params.domain}:${canonical}`, "utf8");
  const signatureB64 = crypto2.sign(null, domainTaggedBytes, privateKey).toString("base64");
  const sigId = `sig_${crypto2.randomUUID().replace(/-/g, "")}`;
  const signedAtUtc = params.signedAtUtc ?? nowUtcIso();
  db.prepare(
    `INSERT INTO SIGNATURES (sig_id, tenant_id, domain, kid, algorithm, canonical_payload_hash, signature_b64, public_key_pem, ref_type, ref_id, signed_at_utc)
     VALUES (?, ?, ?, ?, 'Ed25519', ?, ?, ?, ?, ?, ?)`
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
    signedAtUtc
  );
  return { sigId, kid: keyRow.kid, signatureB64, publicKeyPem, canonicalPayloadHash, signedAtUtc };
}
function verifyDomainSignature(db, params) {
  const keyRow = db.prepare("SELECT * FROM KEY_RING WHERE tenant_id = ? AND kid = ?").get(params.tenantId, params.kid);
  if (!keyRow) {
    return { valid: false, reason: `UNKNOWN_KID:${params.kid}` };
  }
  if (keyRow.purpose !== params.expectedDomain) {
    return { valid: false, reason: `KEY_DOMAIN_MISMATCH:expected=${params.expectedDomain},actual=${keyRow.purpose}` };
  }
  if (!keyRow.public_key_pem) {
    return { valid: false, reason: "MISSING_PUBLIC_KEY" };
  }
  try {
    const canonical = canonicalize(params.payload);
    const domainTaggedBytes = Buffer.from(`NYAYAVAULT:${params.expectedDomain}:${canonical}`, "utf8");
    const pubKey = crypto2.createPublicKey(keyRow.public_key_pem);
    const ok = crypto2.verify(null, domainTaggedBytes, pubKey, Buffer.from(params.signatureB64, "base64"));
    return ok ? { valid: true } : { valid: false, reason: "ED25519_VERIFY_FAILED" };
  } catch (err) {
    return { valid: false, reason: `VERIFY_EXCEPTION:${err.message}` };
  }
}
function getPublicKeyRegistry(db, tenantId) {
  const rows = db.prepare(
    `SELECT kid, purpose, algorithm, status, public_key_pem, created_at_utc, rotated_at_utc
       FROM KEY_RING WHERE tenant_id = ? ORDER BY purpose, key_version DESC`
  ).all(tenantId);
  return rows.map((r) => ({
    kid: r.kid,
    purpose: r.purpose,
    algorithm: r.algorithm,
    status: r.status,
    publicKeyPem: r.public_key_pem,
    createdAtUtc: r.created_at_utc,
    rotatedAtUtc: r.rotated_at_utc
  }));
}
function encryptLoginSnapshot(db, params) {
  const kekRow = getActiveKekRow(db, params.tenantId);
  const kek = deriveKekBytes(params.tenantId, kekRow.kid, kekRow.hkdf_salt_hex);
  const dek = crypto2.randomBytes(32);
  try {
    const aadString = `${params.tenantId}|${params.userId}|${params.sessionIdHash}|login-snapshot`;
    const enc = aesGcmEncrypt(dek, params.plaintext, aadString);
    const wrapAad = `${params.tenantId}|${params.userId}|${params.sessionIdHash}|snapshot-dek-wrap|${kekRow.kid}`;
    const wrap = aesGcmEncrypt(kek, dek, wrapAad);
    return {
      ciphertextB64: enc.ciphertext.toString("base64"),
      ivB64: enc.iv.toString("base64"),
      authTagB64: enc.tag.toString("base64"),
      wrappedDekB64: wrap.ciphertext.toString("base64"),
      dekWrapIvB64: wrap.iv.toString("base64"),
      dekWrapTagB64: wrap.tag.toString("base64"),
      dekKekId: kekRow.kid,
      aadString
    };
  } finally {
    dek.fill(0);
    kek.fill(0);
  }
}
function decryptLoginSnapshot(db, row) {
  const expectedAad = `${row.tenant_id}|${row.user_id}|${row.session_id_hash}|login-snapshot`;
  if (row.aad_string !== expectedAad) {
    throw createSecurityError("SNAPSHOT_AAD_MISMATCH", "Snapshot AAD binding mismatch.", 409);
  }
  const kekRow = getKekRowById(db, row.tenant_id, row.dek_kek_id);
  const kek = deriveKekBytes(row.tenant_id, kekRow.kid, kekRow.hkdf_salt_hex);
  const wrapAad = `${row.tenant_id}|${row.user_id}|${row.session_id_hash}|snapshot-dek-wrap|${kekRow.kid}`;
  let dek = null;
  try {
    dek = aesGcmDecrypt(
      kek,
      Buffer.from(row.wrapped_dek_b64, "base64"),
      Buffer.from(row.dek_wrap_iv_b64, "base64"),
      Buffer.from(row.dek_wrap_tag_b64, "base64"),
      wrapAad
    );
    return aesGcmDecrypt(
      dek,
      Buffer.from(row.ciphertext_b64, "base64"),
      Buffer.from(row.iv_b64, "base64"),
      Buffer.from(row.auth_tag_b64, "base64"),
      expectedAad
    );
  } finally {
    if (dek) dek.fill(0);
    kek.fill(0);
  }
}

// src/server/abac.ts
function evaluateFourGateAbac(db, input) {
  const now = input.nowIso ?? nowUtcIso();
  const { actor, doc, action } = input;
  const purpose = (input.purpose ?? "").trim();
  const bgJust = (input.breakGlassJustification ?? "").trim();
  const isBreakGlass = action === "BREAK_GLASS" || bgJust.length > 0;
  const gates = [];
  let gate1Passed = true;
  let gate1Code = "IDENTITY_VERIFIED";
  let gate1Detail = `Active ${actor.role} (${actor.badgeNumber}) in tenant ${actor.tenantId}.`;
  if (actor.tenantId !== doc.tenant_id) {
    gate1Passed = false;
    gate1Code = "CROSS_TENANT_DENY";
    gate1Detail = `Actor tenant ${actor.tenantId} does not match document tenant ${doc.tenant_id}.`;
  } else if (actor.role === "ADMIN" && (action === "READ_PAYLOAD" || action === "EXPORT" || action === "BREAK_GLASS")) {
    gate1Passed = false;
    gate1Code = "ADMIN_DECRYPT_FORBIDDEN";
    gate1Detail = "Separation of Duties: ADMIN has zero document decryption or payload read capability.";
  } else if (actor.role === "ADMIN" && action === "INGEST") {
    gate1Passed = false;
    gate1Code = "ADMIN_INGEST_FORBIDDEN";
    gate1Detail = "Separation of Duties: ADMIN cannot ingest evidentiary artifacts.";
  } else if (actor.role === "AUDITOR" && action === "INGEST") {
    gate1Passed = false;
    gate1Code = "AUDITOR_READ_ONLY";
    gate1Detail = "AUDITOR role is strictly read/verify only and cannot ingest evidence.";
  }
  gates.push({
    gate: 1,
    nameEn: "Identity & Separation of Duties",
    nameHi: "\u092A\u0939\u091A\u093E\u0928 \u0914\u0930 \u0915\u0930\u094D\u0924\u0935\u094D\u092F \u092A\u0943\u0925\u0915\u094D\u0915\u0930\u0923",
    passed: gate1Passed,
    code: gate1Code,
    detail: gate1Detail
  });
  const assignment = db.prepare(
    `SELECT assignment_id, assignment_role, expires_at_utc, revoked_at_utc
       FROM CASE_ASSIGNMENTS
       WHERE tenant_id = ? AND user_id = ? AND case_id = ?
       ORDER BY expires_at_utc DESC LIMIT 1`
  ).get(actor.tenantId, actor.userId, doc.case_id);
  let gate2Passed = false;
  let gate2Code = "NO_CASE_ASSIGNMENT";
  let gate2Detail = `No active assignment found for case ${doc.case_id}.`;
  if (actor.role === "SUPERVISOR" && action === "READ_METADATA") {
    gate2Passed = true;
    gate2Code = "SUPERVISOR_METADATA_SCOPE";
    gate2Detail = "SUPERVISOR holds oversight metadata visibility within tenant.";
  } else if (actor.role === "AUDITOR" && action === "READ_METADATA") {
    gate2Passed = true;
    gate2Code = "AUDITOR_METADATA_SCOPE";
    gate2Detail = "AUDITOR holds oversight metadata visibility (payload remains gated).";
  } else if (actor.role === "ADMIN" && action === "READ_METADATA") {
    gate2Passed = true;
    gate2Code = "ADMIN_METADATA_ONLY";
    gate2Detail = "ADMIN may view non-content metadata only (zero plaintext).";
  } else if (!assignment) {
    gate2Passed = false;
    gate2Code = "CROSS_CASE_READ_DENY";
    gate2Detail = `Actor is not assigned to case ${doc.case_id} (cross-case access denied).`;
  } else if (assignment.revoked_at_utc !== null) {
    gate2Passed = false;
    gate2Code = "ASSIGNMENT_REVOKED";
    gate2Detail = `Case assignment was revoked at ${assignment.revoked_at_utc}.`;
  } else if (assignment.expires_at_utc <= now) {
    gate2Passed = false;
    gate2Code = "ASSIGNMENT_EXPIRED";
    gate2Detail = `Case assignment expired at ${assignment.expires_at_utc}.`;
  } else {
    gate2Passed = true;
    gate2Code = "ASSIGNMENT_ACTIVE";
    gate2Detail = `Active ${assignment.assignment_role} assignment valid until ${assignment.expires_at_utc}.`;
  }
  gates.push({
    gate: 2,
    nameEn: "Case Assignment & Time Scope",
    nameHi: "\u092E\u093E\u092E\u0932\u093E \u0928\u093F\u092F\u0941\u0915\u094D\u0924\u093F \u0914\u0930 \u0938\u092E\u092F \u0938\u0940\u092E\u093E",
    passed: gate2Passed,
    code: gate2Code,
    detail: gate2Detail
  });
  const docRank = CLASSIFICATION_RANK[doc.classification];
  let gate3Passed = true;
  let gate3Code = "PURPOSE_AND_CLEARANCE_OK";
  let gate3Detail = `Clearance L${actor.clearanceLevel} satisfies ${doc.classification} (L${docRank}) with stated purpose.`;
  if (purpose.length < 8) {
    gate3Passed = false;
    gate3Code = "PURPOSE_MISSING_OR_EMPTY";
    gate3Detail = "Explicit investigative/legal purpose (>= 8 chars) is mandatory (DPDP Act 2023 \xA76).";
  } else if (isBreakGlass) {
    if (actor.role === "ADMIN") {
      gate3Passed = false;
      gate3Code = "ADMIN_DECRYPT_FORBIDDEN";
      gate3Detail = "ADMIN cannot invoke BREAK_GLASS to decrypt evidence.";
    } else if (bgJust.length < 25) {
      gate3Passed = false;
      gate3Code = "BREAK_GLASS_JUSTIFICATION_TOO_SHORT";
      gate3Detail = `BREAK_GLASS requires justification >= 25 characters (received ${bgJust.length}).`;
    } else {
      gate3Passed = true;
      gate3Code = "BREAK_GLASS_JUSTIFIED";
      gate3Detail = "Emergency BREAK_GLASS justified; flagged for mandatory Supervisor + Auditor review.";
    }
  } else if (actor.clearanceLevel < docRank && action !== "READ_METADATA") {
    gate3Passed = false;
    gate3Code = "INSUFFICIENT_CLEARANCE";
    gate3Detail = `Clearance L${actor.clearanceLevel} is below required ${doc.classification} (L${docRank}).`;
  }
  gates.push({
    gate: 3,
    nameEn: "Purpose & Clearance",
    nameHi: "\u0909\u0926\u094D\u0926\u0947\u0936\u094D\u092F \u0914\u0930 \u0938\u0941\u0930\u0915\u094D\u0937\u093E \u0938\u094D\u0924\u0930",
    passed: gate3Passed,
    code: gate3Code,
    detail: gate3Detail
  });
  let gate4Passed = true;
  let gate4Code = "CONTROL_GATE_SATISFIED";
  let gate4Detail = "Watermarked access authorized; direct unwatermarked binary download blocked.";
  let approvalRequestId;
  if (action === "DELETE") {
    if (doc.legal_hold === 1) {
      gate4Passed = false;
      gate4Code = "LEGAL_HOLD_ACTIVE";
      gate4Detail = "Deletion unconditionally blocked: document is under active LEGAL_HOLD.";
    } else if (doc.worm_locked_until_utc > now) {
      gate4Passed = false;
      gate4Code = "WORM_LOCK_ACTIVE";
      gate4Detail = `Deletion blocked: WORM retention lock active until ${doc.worm_locked_until_utc}.`;
    } else {
      gate4Passed = false;
      gate4Code = "DESTRUCTION_REQUIRES_COURT_ORDER";
      gate4Detail = "Default deny: evidentiary deletion requires separate judicial disposal workflow.";
    }
  } else if (action === "EXPORT" || action === "READ_PAYLOAD" && doc.classification === "SECRET" && !isBreakGlass) {
    const approved = db.prepare(
      `SELECT request_id, approver_id, expires_at_utc
         FROM ACCESS_REQUESTS
         WHERE tenant_id = ? AND case_id = ? AND doc_id = ? AND requester_id = ?
           AND status = 'APPROVED' AND approver_id IS NOT NULL AND approver_id != requester_id
           AND expires_at_utc > ?
           AND request_type IN ('EXPORT', 'READ')
         ORDER BY decided_at_utc DESC LIMIT 1`
    ).get(actor.tenantId, doc.case_id, doc.doc_id, actor.userId, now);
    if (!approved) {
      gate4Passed = false;
      gate4Code = action === "EXPORT" ? "EXPORT_APPROVAL_REQUIRED" : "DUAL_APPROVAL_REQUIRED";
      gate4Detail = action === "EXPORT" ? "Court bundle/evidence export requires an active APPROVED ACCESS_REQUEST (approver != requester)." : "SECRET classification payload access requires APPROVED ACCESS_REQUEST or justified BREAK_GLASS.";
    } else {
      approvalRequestId = approved.request_id;
      gate4Passed = true;
      gate4Code = "APPROVED_REQUEST_VERIFIED";
      gate4Detail = `Verified non-self approval (${approved.request_id}) valid until ${approved.expires_at_utc}.`;
    }
  } else if (isBreakGlass && gate1Passed && gate3Passed) {
    gate4Passed = true;
    gate4Code = "BREAK_GLASS_ALERT_ISSUED";
    gate4Detail = "Emergency access allowed with watermark; Supervisor + Auditor review mandatory.";
  } else if (action === "READ_METADATA") {
    gate4Passed = true;
    gate4Code = "METADATA_ONLY_NO_PLAINTEXT";
    gate4Detail = "Metadata envelope inspected without decrypting document payload.";
  } else if (action === "INGEST") {
    gate4Passed = true;
    gate4Code = "INGEST_SEAL_READY";
    gate4Detail = "Intake passes policy gate; dual-hash + Ed25519 seal + WORM lock will apply.";
  }
  gates.push({
    gate: 4,
    nameEn: "Approval, Hold & Watermark",
    nameHi: "\u0938\u094D\u0935\u0940\u0915\u0943\u0924\u093F, \u0939\u094B\u0932\u094D\u0921 \u0914\u0930 \u0935\u0949\u091F\u0930\u092E\u093E\u0930\u094D\u0915",
    passed: gate4Passed,
    code: gate4Code,
    detail: gate4Detail
  });
  const effectiveAllowed = isBreakGlass ? gate1Passed && gate3Passed && gate4Passed : gate1Passed && gate2Passed && gate3Passed && gate4Passed;
  const firstFailed = isBreakGlass && !gate3Passed ? gates[2] : gates.find((g) => !g.passed);
  const reasonCode = effectiveAllowed ? isBreakGlass ? "ALLOW_BREAK_GLASS" : "ALLOW_ALL_GATES" : firstFailed?.code ?? "DEFAULT_DENY";
  const decision = {
    allowed: effectiveAllowed,
    reasonCode,
    gates,
    requiresWatermark: action === "READ_PAYLOAD" || action === "EXPORT" || action === "BREAK_GLASS",
    isBreakGlass: effectiveAllowed && isBreakGlass,
    reviewStatus: effectiveAllowed && isBreakGlass ? "PENDING_SUPERVISOR_AUDITOR" : "NOT_REQUIRED",
    approvalRequestId
  };
  let grant;
  const targetVersionId = input.versionId ?? doc.current_version_id;
  if (effectiveAllowed && targetVersionId && (action === "READ_PAYLOAD" || action === "EXPORT" || action === "BREAK_GLASS")) {
    grant = registerDecryptCapability(actor, {
      tenantId: doc.tenant_id,
      caseId: doc.case_id,
      docId: doc.doc_id,
      versionId: targetVersionId
    });
  }
  return { decision, grant };
}

// src/server/audit.ts
import crypto3 from "node:crypto";

// src/server/db.ts
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
var SCHEMA_SQL = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS TENANTS (
  tenant_id TEXT PRIMARY KEY,
  name_en TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS KEY_RING (
  kid TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('KEK', 'INGEST_SEAL', 'AUDIT_CHECKPOINT', 'MANIFEST_SIG')),
  algorithm TEXT NOT NULL CHECK (algorithm IN ('AES-256-GCM', 'Ed25519')),
  key_version INTEGER NOT NULL,
  hkdf_salt_hex TEXT NOT NULL,
  public_key_pem TEXT,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED', 'COMPROMISED')),
  created_at_utc TEXT NOT NULL,
  rotated_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS USERS (
  user_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  name_en TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('IO', 'PROSECUTOR', 'FORENSIC', 'SUPERVISOR', 'AUDITOR', 'ADMIN')),
  badge_number TEXT NOT NULL,
  department_en TEXT NOT NULL,
  department_hi TEXT NOT NULL,
  clearance_level INTEGER NOT NULL CHECK (clearance_level BETWEEN 1 AND 4),
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED')),
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS RETENTION_RULES (
  rule_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name_en TEXT NOT NULL,
  name_hi TEXT NOT NULL,
  statute_ref TEXT NOT NULL,
  min_retention_days INTEGER NOT NULL CHECK (min_retention_days >= 1),
  worm_lock_required INTEGER NOT NULL CHECK (worm_lock_required IN (0, 1)),
  legal_hold_override INTEGER NOT NULL CHECK (legal_hold_override IN (0, 1)),
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS CASES (
  case_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  case_number TEXT NOT NULL UNIQUE,
  title_en TEXT NOT NULL,
  title_hi TEXT NOT NULL,
  summary_en TEXT NOT NULL,
  summary_hi TEXT NOT NULL,
  court_station TEXT NOT NULL,
  statutes_json TEXT NOT NULL,
  classification TEXT NOT NULL CHECK (classification IN ('STANDARD', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET')),
  legal_hold INTEGER NOT NULL DEFAULT 1 CHECK (legal_hold IN (0, 1)),
  retention_rule_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'UNDER_INVESTIGATION', 'TRIAL', 'CLOSED', 'ARCHIVED')),
  lead_io_id TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (retention_rule_id) REFERENCES RETENTION_RULES(rule_id) ON DELETE RESTRICT,
  FOREIGN KEY (lead_io_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS CASE_ASSIGNMENTS (
  assignment_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  assignment_role TEXT NOT NULL CHECK (assignment_role IN ('IO', 'PROSECUTOR', 'FORENSIC', 'SUPERVISOR', 'AUDITOR')),
  granted_by TEXT NOT NULL,
  granted_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  revoked_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (granted_by) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_case_assignments_lookup
  ON CASE_ASSIGNMENTS (tenant_id, user_id, case_id);

CREATE TABLE IF NOT EXISTS SIGNATURES (
  sig_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  domain TEXT NOT NULL CHECK (domain IN ('INGEST_SEAL', 'AUDIT_CHECKPOINT', 'MANIFEST_SIG')),
  kid TEXT NOT NULL,
  algorithm TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
  canonical_payload_hash TEXT NOT NULL,
  signature_b64 TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  ref_type TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  signed_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (kid) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS DOCUMENTS (
  doc_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  title_en TEXT NOT NULL,
  title_hi TEXT NOT NULL,
  doc_type TEXT NOT NULL,
  mime_class TEXT NOT NULL CHECK (mime_class IN ('PDF', 'IMAGE', 'TEXT', 'JSON', 'AUDIO', 'ARCHIVE')),
  classification TEXT NOT NULL CHECK (classification IN ('STANDARD', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET')),
  legal_hold INTEGER NOT NULL DEFAULT 1 CHECK (legal_hold IN (0, 1)),
  worm_locked_until_utc TEXT NOT NULL,
  retention_rule_id TEXT NOT NULL,
  evidence_tag TEXT NOT NULL,
  source_device TEXT NOT NULL,
  created_by TEXT NOT NULL,
  current_version_id TEXT,
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (retention_rule_id) REFERENCES RETENTION_RULES(rule_id) ON DELETE RESTRICT,
  FOREIGN KEY (created_by) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS DOC_VERSIONS (
  version_id TEXT PRIMARY KEY,
  doc_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  version_no INTEGER NOT NULL CHECK (version_no >= 1),
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  mime_class TEXT NOT NULL CHECK (mime_class IN ('PDF', 'IMAGE', 'TEXT', 'JSON', 'AUDIO', 'ARCHIVE')),
  size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
  raw_sha256 TEXT NOT NULL CHECK (length(raw_sha256) = 64),
  sanitized_sha256 TEXT NOT NULL CHECK (length(sanitized_sha256) = 64),
  sanitized_meta_json TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  auth_tag_b64 TEXT NOT NULL,
  wrapped_dek_b64 TEXT NOT NULL,
  dek_wrap_iv_b64 TEXT NOT NULL,
  dek_wrap_tag_b64 TEXT NOT NULL,
  dek_kek_id TEXT NOT NULL,
  aad_string TEXT NOT NULL,
  ocr_text_ciphertext_b64 TEXT,
  ocr_iv_b64 TEXT,
  ocr_tag_b64 TEXT,
  ocr_confidence REAL CHECK (ocr_confidence IS NULL OR (ocr_confidence >= 0 AND ocr_confidence <= 1)),
  ocr_confirmed_by TEXT,
  ocr_confirmed_at_utc TEXT,
  ingest_seal_sig_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  UNIQUE (doc_id, version_no),
  FOREIGN KEY (doc_id) REFERENCES DOCUMENTS(doc_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT,
  FOREIGN KEY (ingest_seal_sig_id) REFERENCES SIGNATURES(sig_id) ON DELETE RESTRICT,
  FOREIGN KEY (created_by) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (ocr_confirmed_by) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS ACCESS_REQUESTS (
  request_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  version_id TEXT,
  requester_id TEXT NOT NULL,
  request_type TEXT NOT NULL CHECK (request_type IN ('READ', 'EXPORT', 'BREAK_GLASS', 'LEGAL_HOLD_RELEASE')),
  purpose TEXT NOT NULL CHECK (length(trim(purpose)) >= 8),
  justification TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED')),
  approver_id TEXT,
  decision_reason TEXT,
  decided_at_utc TEXT,
  review_status TEXT NOT NULL CHECK (review_status IN ('NOT_REQUIRED', 'PENDING_SUPERVISOR_AUDITOR', 'REVIEWED')),
  supervisor_reviewed_by TEXT,
  auditor_reviewed_by TEXT,
  lock_version INTEGER NOT NULL DEFAULT 1,
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  CHECK (approver_id IS NULL OR approver_id != requester_id),
  CHECK (request_type != 'BREAK_GLASS' OR length(trim(justification)) >= 25),
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (case_id) REFERENCES CASES(case_id) ON DELETE RESTRICT,
  FOREIGN KEY (doc_id) REFERENCES DOCUMENTS(doc_id) ON DELETE RESTRICT,
  FOREIGN KEY (version_id) REFERENCES DOC_VERSIONS(version_id) ON DELETE RESTRICT,
  FOREIGN KEY (requester_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (approver_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS AUDIT_EVENTS (
  seq_no INTEGER PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL,
  case_id TEXT,
  actor_id TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('ALLOW', 'DENY', 'ALERT', 'INFO')),
  reason_code TEXT NOT NULL,
  payload_canonical_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64),
  event_hash TEXT NOT NULL CHECK (length(event_hash) = 64),
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_audit_events_case ON AUDIT_EVENTS (tenant_id, case_id, seq_no);

CREATE TABLE IF NOT EXISTS AUDIT_CHECKPOINTS (
  checkpoint_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  from_seq INTEGER NOT NULL CHECK (from_seq >= 1),
  to_seq INTEGER NOT NULL CHECK (to_seq >= from_seq),
  event_count INTEGER NOT NULL CHECK (event_count = (to_seq - from_seq + 1)),
  root_event_hash TEXT NOT NULL CHECK (length(root_event_hash) = 64),
  merkle_root_sha256 TEXT NOT NULL CHECK (length(merkle_root_sha256) = 64),
  prev_checkpoint_hash TEXT NOT NULL CHECK (length(prev_checkpoint_hash) = 64),
  checkpoint_hash TEXT NOT NULL CHECK (length(checkpoint_hash) = 64),
  signature_id TEXT NOT NULL UNIQUE,
  kid TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (signature_id) REFERENCES SIGNATURES(sig_id) ON DELETE RESTRICT,
  FOREIGN KEY (kid) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS NONCES (
  nonce TEXT PRIMARY KEY CHECK (length(nonce) >= 16),
  tenant_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  route_key TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  payload_hash TEXT NOT NULL CHECK (length(payload_hash) = 64),
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  consumed_at_utc TEXT NOT NULL,
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS SESSIONS (
  session_id_hash TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  csrf_token_hash TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  revoked_at_utc TEXT,
  last_seen_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS PASSWORD_RESET_TOKENS (
  token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  used_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS LOGIN_SNAPSHOTS (
  snapshot_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  session_id_hash TEXT NOT NULL,
  mime_type TEXT NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png')),
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  auth_tag_b64 TEXT NOT NULL,
  wrapped_dek_b64 TEXT NOT NULL,
  dek_wrap_iv_b64 TEXT NOT NULL,
  dek_wrap_tag_b64 TEXT NOT NULL,
  dek_kek_id TEXT NOT NULL,
  aad_string TEXT NOT NULL,
  captured_at_utc TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (session_id_hash) REFERENCES SESSIONS(session_id_hash) ON DELETE RESTRICT,
  FOREIGN KEY (dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TRIGGER IF NOT EXISTS trg_login_snapshots_no_update
BEFORE UPDATE ON LOGIN_SNAPSHOTS
BEGIN
  SELECT RAISE(ABORT, 'LOGIN_SNAPSHOTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_login_snapshots_no_delete
BEFORE DELETE ON LOGIN_SNAPSHOTS
BEGIN
  SELECT RAISE(ABORT, 'LOGIN_SNAPSHOTS_IMMUTABLE');
END;

CREATE TABLE IF NOT EXISTS LOGIN_OTP_CHALLENGES (
  challenge_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  otp_hash TEXT NOT NULL CHECK (length(otp_hash) = 64),
  otp_salt TEXT NOT NULL CHECK (length(otp_salt) = 32),
  pending_snapshot_ciphertext_b64 TEXT NOT NULL,
  pending_snapshot_iv_b64 TEXT NOT NULL,
  pending_snapshot_auth_tag_b64 TEXT NOT NULL,
  pending_snapshot_wrapped_dek_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_iv_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_tag_b64 TEXT NOT NULL,
  pending_snapshot_dek_kek_id TEXT NOT NULL,
  pending_snapshot_aad_string TEXT NOT NULL,
  pending_snapshot_mime_type TEXT NOT NULL CHECK (pending_snapshot_mime_type IN ('image/jpeg', 'image/png')),
  pending_snapshot_size_bytes INTEGER NOT NULL CHECK (pending_snapshot_size_bytes > 0),
  pending_snapshot_sha256 TEXT NOT NULL CHECK (length(pending_snapshot_sha256) = 64),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5,
  created_at_utc TEXT NOT NULL,
  last_sent_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  consumed_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT,
  FOREIGN KEY (pending_snapshot_dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS PENDING_REGISTRATIONS (
  challenge_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  department TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  otp_hash TEXT NOT NULL CHECK (length(otp_hash) = 64),
  otp_salt TEXT NOT NULL CHECK (length(otp_salt) = 32),
  pending_snapshot_ciphertext_b64 TEXT NOT NULL,
  pending_snapshot_iv_b64 TEXT NOT NULL,
  pending_snapshot_auth_tag_b64 TEXT NOT NULL,
  pending_snapshot_wrapped_dek_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_iv_b64 TEXT NOT NULL,
  pending_snapshot_dek_wrap_tag_b64 TEXT NOT NULL,
  pending_snapshot_dek_kek_id TEXT NOT NULL,
  pending_snapshot_aad_string TEXT NOT NULL,
  pending_snapshot_mime_type TEXT NOT NULL CHECK (pending_snapshot_mime_type IN ('image/jpeg', 'image/png')),
  pending_snapshot_size_bytes INTEGER NOT NULL CHECK (pending_snapshot_size_bytes > 0),
  pending_snapshot_sha256 TEXT NOT NULL CHECK (length(pending_snapshot_sha256) = 64),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5,
  created_at_utc TEXT NOT NULL,
  last_sent_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  consumed_at_utc TEXT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (pending_snapshot_dek_kek_id) REFERENCES KEY_RING(kid) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS SESSION_ACTIVITY (
  activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id_hash TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  activity_type TEXT NOT NULL CHECK (activity_type IN ('PAGE_VIEW', 'ACTION')),
  route_or_action TEXT NOT NULL,
  detail TEXT,
  occurred_at_utc TEXT NOT NULL,
  FOREIGN KEY (session_id_hash) REFERENCES SESSIONS(session_id_hash) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id) REFERENCES TENANTS(tenant_id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES USERS(user_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_session_activity_session
  ON SESSION_ACTIVITY (session_id_hash, occurred_at_utc);

-- Strict append-only triggers
CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON AUDIT_EVENTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON AUDIT_EVENTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_checkpoints_no_update
BEFORE UPDATE ON AUDIT_CHECKPOINTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_CHECKPOINTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_checkpoints_no_delete
BEFORE DELETE ON AUDIT_CHECKPOINTS
BEGIN
  SELECT RAISE(ABORT, 'AUDIT_CHECKPOINTS_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_signatures_no_update
BEFORE UPDATE ON SIGNATURES
BEGIN
  SELECT RAISE(ABORT, 'SIGNATURES_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS trg_signatures_no_delete
BEFORE DELETE ON SIGNATURES
BEGIN
  SELECT RAISE(ABORT, 'SIGNATURES_IMMUTABLE');
END;

-- Legal hold & WORM deletion protection triggers
CREATE TRIGGER IF NOT EXISTS trg_documents_legal_hold_delete
BEFORE DELETE ON DOCUMENTS
WHEN OLD.legal_hold = 1
BEGIN
  SELECT RAISE(ABORT, 'LEGAL_HOLD_ACTIVE');
END;

CREATE TRIGGER IF NOT EXISTS trg_documents_worm_delete
BEFORE DELETE ON DOCUMENTS
WHEN OLD.legal_hold = 0 AND OLD.worm_locked_until_utc > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
BEGIN
  SELECT RAISE(ABORT, 'WORM_LOCK_ACTIVE');
END;

CREATE TRIGGER IF NOT EXISTS trg_doc_versions_no_delete
BEFORE DELETE ON DOC_VERSIONS
BEGIN
  SELECT RAISE(ABORT, 'DOC_VERSIONS_WORM_PROTECTED');
END;

-- Immutable cryptographic columns on DOC_VERSIONS; only DEK re-wrap (KEK rotation) and one-time OCR confirm allowed.
CREATE TRIGGER IF NOT EXISTS trg_doc_versions_immutable_crypto
BEFORE UPDATE ON DOC_VERSIONS
WHEN
  NEW.raw_sha256 != OLD.raw_sha256 OR
  NEW.sanitized_sha256 != OLD.sanitized_sha256 OR
  NEW.ciphertext_b64 != OLD.ciphertext_b64 OR
  NEW.iv_b64 != OLD.iv_b64 OR
  NEW.auth_tag_b64 != OLD.auth_tag_b64 OR
  NEW.aad_string != OLD.aad_string OR
  NEW.ingest_seal_sig_id != OLD.ingest_seal_sig_id OR
  NEW.doc_id != OLD.doc_id OR
  NEW.case_id != OLD.case_id OR
  NEW.tenant_id != OLD.tenant_id OR
  NEW.version_no != OLD.version_no OR
  (OLD.ocr_confirmed_at_utc IS NOT NULL AND NEW.ocr_confirmed_at_utc != OLD.ocr_confirmed_at_utc)
BEGIN
  SELECT RAISE(ABORT, 'DOC_VERSION_CRYPTO_FIELDS_IMMUTABLE');
END;
`;
function ensureColumn(db, table, column, definition) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition};`);
  }
}
function openVaultDb(dbPath) {
  const resolved = dbPath ?? process.env.NYAYAVAULT_DB_PATH ?? "./data/nyayavault.sqlite";
  if (resolved !== ":memory:") {
    const absPath = path.resolve(resolved);
    const parent = path.dirname(absPath);
    if (!fs.existsSync(parent)) {
      fs.mkdirSync(parent, { recursive: true });
    }
  }
  const db = new DatabaseSync(resolved);
  db.exec("PRAGMA foreign_keys = ON;");
  if (resolved !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("PRAGMA synchronous = FULL;");
  }
  db.exec("PRAGMA busy_timeout = 5000;");
  db.exec(SCHEMA_SQL);
  ensureColumn(db, "SESSIONS", "ended_reason", "TEXT");
  return db;
}
function withImmediateTransaction(db, fn) {
  db.exec("BEGIN IMMEDIATE;");
  try {
    const result = fn();
    db.exec("COMMIT;");
    return result;
  } catch (err) {
    try {
      db.exec("ROLLBACK;");
    } catch {
    }
    throw err;
  }
}
function __devOnlyUnsafeTamperForTesting(db, options) {
  if (process.env.NODE_ENV === "production") {
    throw createSecurityError(
      "TAMPER_SIMULATOR_FORBIDDEN_IN_PROD",
      "Tamper simulation is strictly disabled in production mode.",
      403
    );
  }
  if (!options.confirmDevTamper) {
    throw createSecurityError("TAMPER_CONFIRM_REQUIRED", "Explicit dev tamper confirmation required.", 400);
  }
  return withImmediateTransaction(db, () => {
    const row = db.prepare("SELECT seq_no, payload_canonical_json, event_hash FROM AUDIT_EVENTS WHERE seq_no = ?").get(options.seqNo);
    if (!row) {
      throw createSecurityError("AUDIT_EVENT_NOT_FOUND", `Audit event seq_no=${options.seqNo} not found.`, 404);
    }
    db.exec("DROP TRIGGER IF EXISTS trg_audit_events_no_update;");
    try {
      if (options.target === "AUDIT_EVENT_PAYLOAD") {
        const mutated = row.payload_canonical_json.endsWith("}") ? row.payload_canonical_json.slice(0, -1) + ',"__tamper":1}' : row.payload_canonical_json + " ";
        db.prepare("UPDATE AUDIT_EVENTS SET payload_canonical_json = ? WHERE seq_no = ?").run(mutated, options.seqNo);
        return {
          seqNo: options.seqNo,
          mutatedColumn: "payload_canonical_json",
          previousValue: row.payload_canonical_json,
          newValue: mutated
        };
      }
      const flippedChar = row.event_hash[0] === "0" ? "1" : "0";
      const mutatedHash = flippedChar + row.event_hash.slice(1);
      db.prepare("UPDATE AUDIT_EVENTS SET event_hash = ? WHERE seq_no = ?").run(mutatedHash, options.seqNo);
      return {
        seqNo: options.seqNo,
        mutatedColumn: "event_hash",
        previousValue: row.event_hash,
        newValue: mutatedHash
      };
    } finally {
      db.exec(`
        CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
        BEFORE UPDATE ON AUDIT_EVENTS
        BEGIN
          SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
        END;
      `);
    }
  });
}
function __devOnlyRestoreAuditEventForTesting(db, snapshot) {
  if (process.env.NODE_ENV === "production") {
    throw createSecurityError("RESTORE_FORBIDDEN_IN_PROD", "Forbidden in production.", 403);
  }
  withImmediateTransaction(db, () => {
    db.exec("DROP TRIGGER IF EXISTS trg_audit_events_no_update;");
    try {
      if (snapshot.mutatedColumn === "payload_canonical_json") {
        db.prepare("UPDATE AUDIT_EVENTS SET payload_canonical_json = ? WHERE seq_no = ?").run(
          snapshot.previousValue,
          snapshot.seqNo
        );
      } else if (snapshot.mutatedColumn === "event_hash") {
        db.prepare("UPDATE AUDIT_EVENTS SET event_hash = ? WHERE seq_no = ?").run(
          snapshot.previousValue,
          snapshot.seqNo
        );
      }
    } finally {
      db.exec(`
        CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
        BEFORE UPDATE ON AUDIT_EVENTS
        BEGIN
          SELECT RAISE(ABORT, 'AUDIT_EVENTS_IMMUTABLE');
        END;
      `);
    }
  });
}

// src/server/audit.ts
var GENESIS_PREV_HASH = "0".repeat(64);
function computeEventHash(row) {
  return sha256Hex(canonicalize(row));
}
function computeCheckpointDescriptor(cp) {
  return {
    checkpoint_id: cp.checkpoint_id,
    created_at_utc: cp.created_at_utc,
    event_count: cp.event_count,
    from_seq: cp.from_seq,
    merkle_root_sha256: cp.merkle_root_sha256,
    prev_checkpoint_hash: cp.prev_checkpoint_hash,
    root_event_hash: cp.root_event_hash,
    tenant_id: cp.tenant_id,
    to_seq: cp.to_seq
  };
}
function appendAuditEventInTx(db, input) {
  const prev = db.prepare("SELECT seq_no, event_hash FROM AUDIT_EVENTS ORDER BY seq_no DESC LIMIT 1").get();
  const seqNo = prev ? prev.seq_no + 1 : 1;
  const prevHash = prev ? prev.event_hash : GENESIS_PREV_HASH;
  const eventId = `evt_${crypto3.randomUUID().replace(/-/g, "")}`;
  const createdAtUtc = input.createdAtUtc ?? nowUtcIso();
  const payloadCanonicalJson = canonicalize(input.payload);
  const payloadSha256 = sha256Hex(Buffer.from(payloadCanonicalJson, "utf8"));
  const eventHash = computeEventHash({
    seq_no: seqNo,
    event_id: eventId,
    tenant_id: input.tenantId,
    case_id: input.caseId ?? null,
    actor_id: input.actorId,
    actor_role: input.actorRole,
    action: input.action,
    target_type: input.targetType,
    target_id: input.targetId,
    outcome: input.outcome,
    reason_code: input.reasonCode,
    payload_sha256: payloadSha256,
    prev_hash: prevHash,
    created_at_utc: createdAtUtc
  });
  db.prepare(
    `INSERT INTO AUDIT_EVENTS (
      seq_no, event_id, tenant_id, case_id, actor_id, actor_role,
      action, target_type, target_id, outcome, reason_code,
      payload_canonical_json, payload_sha256, prev_hash, event_hash, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    seqNo,
    eventId,
    input.tenantId,
    input.caseId ?? null,
    input.actorId,
    input.actorRole,
    input.action,
    input.targetType,
    input.targetId,
    input.outcome,
    input.reasonCode,
    payloadCanonicalJson,
    payloadSha256,
    prevHash,
    eventHash,
    createdAtUtc
  );
  return {
    seq_no: seqNo,
    event_id: eventId,
    tenant_id: input.tenantId,
    case_id: input.caseId ?? null,
    actor_id: input.actorId,
    actor_role: input.actorRole,
    action: input.action,
    target_type: input.targetType,
    target_id: input.targetId,
    outcome: input.outcome,
    reason_code: input.reasonCode,
    payload_canonical_json: payloadCanonicalJson,
    payload_sha256: payloadSha256,
    prev_hash: prevHash,
    event_hash: eventHash,
    created_at_utc: createdAtUtc
  };
}
function appendAuditEvent(db, input) {
  return withImmediateTransaction(db, () => appendAuditEventInTx(db, input));
}
function createAuditCheckpointInTx(db, tenantId, createdAtUtc) {
  const prevCp = db.prepare("SELECT * FROM AUDIT_CHECKPOINTS WHERE tenant_id = ? ORDER BY to_seq DESC LIMIT 1").get(tenantId);
  const fromSeq = prevCp ? prevCp.to_seq + 1 : 1;
  const events = db.prepare("SELECT seq_no, event_hash FROM AUDIT_EVENTS WHERE seq_no >= ? ORDER BY seq_no ASC").all(fromSeq);
  if (events.length === 0) {
    throw createSecurityError(
      "CHECKPOINT_NO_NEW_EVENTS",
      "No new audit events available to checkpoint.",
      409
    );
  }
  const toSeq = events[events.length - 1].seq_no;
  const expectedCount = toSeq - fromSeq + 1;
  if (events.length !== expectedCount) {
    throw createSecurityError(
      "AUDIT_CHAIN_GAP_DETECTED",
      `Cannot checkpoint across sequence gap: expected ${expectedCount}, found ${events.length}.`,
      500
    );
  }
  const rootEventHash = events[events.length - 1].event_hash;
  const merkleRootSha256 = computeMerkleRootHex(events.map((e) => e.event_hash));
  const prevCheckpointHash = prevCp ? prevCp.checkpoint_hash : GENESIS_PREV_HASH;
  const checkpointId = `ckpt_${crypto3.randomUUID().replace(/-/g, "")}`;
  const ts = createdAtUtc ?? nowUtcIso();
  const descriptor = computeCheckpointDescriptor({
    checkpoint_id: checkpointId,
    tenant_id: tenantId,
    from_seq: fromSeq,
    to_seq: toSeq,
    event_count: events.length,
    root_event_hash: rootEventHash,
    merkle_root_sha256: merkleRootSha256,
    prev_checkpoint_hash: prevCheckpointHash,
    created_at_utc: ts
  });
  const checkpointHash = sha256Hex(canonicalize(descriptor));
  const sig = signCanonicalPayload(db, {
    tenantId,
    domain: "AUDIT_CHECKPOINT",
    payload: { ...descriptor, checkpoint_hash: checkpointHash },
    refType: "AUDIT_CHECKPOINT",
    refId: checkpointId,
    signedAtUtc: ts
  });
  db.prepare(
    `INSERT INTO AUDIT_CHECKPOINTS (
      checkpoint_id, tenant_id, from_seq, to_seq, event_count,
      root_event_hash, merkle_root_sha256, prev_checkpoint_hash,
      checkpoint_hash, signature_id, kid, created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    checkpointId,
    tenantId,
    fromSeq,
    toSeq,
    events.length,
    rootEventHash,
    merkleRootSha256,
    prevCheckpointHash,
    checkpointHash,
    sig.sigId,
    sig.kid,
    ts
  );
  return {
    checkpoint_id: checkpointId,
    tenant_id: tenantId,
    from_seq: fromSeq,
    to_seq: toSeq,
    event_count: events.length,
    root_event_hash: rootEventHash,
    merkle_root_sha256: merkleRootSha256,
    prev_checkpoint_hash: prevCheckpointHash,
    checkpoint_hash: checkpointHash,
    signature_id: sig.sigId,
    kid: sig.kid,
    created_at_utc: ts
  };
}
function createAuditCheckpoint(db, tenantId) {
  return withImmediateTransaction(db, () => createAuditCheckpointInTx(db, tenantId));
}
function verifyAuditChain(db, tenantId) {
  const verifiedAtUtc = nowUtcIso();
  const events = db.prepare("SELECT * FROM AUDIT_EVENTS ORDER BY seq_no ASC").all();
  const eventMap = /* @__PURE__ */ new Map();
  let expectedPrevHash = GENESIS_PREV_HASH;
  let expectedSeq = 1;
  for (const ev of events) {
    if (ev.seq_no !== expectedSeq) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "SEQ_GAP",
          seqNo: ev.seq_no,
          expected: String(expectedSeq),
          actual: String(ev.seq_no),
          reason: `Sequence gap or out-of-order row at seq_no=${ev.seq_no} (expected ${expectedSeq}).`
        },
        verifiedAtUtc
      };
    }
    if (ev.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: expectedSeq === 1 ? "GENESIS_HASH" : "PREV_HASH",
          seqNo: ev.seq_no,
          expected: expectedPrevHash,
          actual: ev.prev_hash,
          reason: `Hash chain break at seq_no=${ev.seq_no}: prev_hash mismatch.`
        },
        verifiedAtUtc
      };
    }
    const recomputedPayloadHash = sha256Hex(Buffer.from(ev.payload_canonical_json, "utf8"));
    if (recomputedPayloadHash !== ev.payload_sha256) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "PAYLOAD_HASH",
          seqNo: ev.seq_no,
          expected: ev.payload_sha256,
          actual: recomputedPayloadHash,
          reason: `Payload mutation detected at seq_no=${ev.seq_no}: payload_sha256 mismatch.`
        },
        verifiedAtUtc
      };
    }
    const recomputedEventHash = computeEventHash({
      seq_no: ev.seq_no,
      event_id: ev.event_id,
      tenant_id: ev.tenant_id,
      case_id: ev.case_id,
      actor_id: ev.actor_id,
      actor_role: ev.actor_role,
      action: ev.action,
      target_type: ev.target_type,
      target_id: ev.target_id,
      outcome: ev.outcome,
      reason_code: ev.reason_code,
      payload_sha256: ev.payload_sha256,
      prev_hash: ev.prev_hash,
      created_at_utc: ev.created_at_utc
    });
    if (recomputedEventHash !== ev.event_hash) {
      return {
        valid: false,
        checkedEvents: expectedSeq - 1,
        checkedCheckpoints: 0,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "EVENT_HASH",
          seqNo: ev.seq_no,
          expected: ev.event_hash,
          actual: recomputedEventHash,
          reason: `Event hash mismatch at seq_no=${ev.seq_no}.`
        },
        verifiedAtUtc
      };
    }
    eventMap.set(ev.seq_no, ev);
    expectedPrevHash = ev.event_hash;
    expectedSeq++;
  }
  const checkpoints = db.prepare("SELECT * FROM AUDIT_CHECKPOINTS WHERE tenant_id = ? ORDER BY from_seq ASC").all(tenantId);
  let expectedPrevCpHash = GENESIS_PREV_HASH;
  let checkedCheckpoints = 0;
  for (const cp of checkpoints) {
    if (cp.prev_checkpoint_hash !== expectedPrevCpHash) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "CHECKPOINT_LINK",
          checkpointId: cp.checkpoint_id,
          expected: expectedPrevCpHash,
          actual: cp.prev_checkpoint_hash,
          reason: `Checkpoint chain break at ${cp.checkpoint_id}.`
        },
        verifiedAtUtc
      };
    }
    const sliceHashes = [];
    for (let s = cp.from_seq; s <= cp.to_seq; s++) {
      const ev = eventMap.get(s);
      if (!ev) {
        return {
          valid: false,
          checkedEvents: events.length,
          checkedCheckpoints,
          headSeqNo: events[events.length - 1]?.seq_no ?? 0,
          headEventHash: events[events.length - 1]?.event_hash ?? null,
          firstFailure: {
            type: "CHECKPOINT_RANGE",
            checkpointId: cp.checkpoint_id,
            seqNo: s,
            expected: `event ${s}`,
            actual: "MISSING",
            reason: `Checkpoint ${cp.checkpoint_id} references missing event seq_no=${s}.`
          },
          verifiedAtUtc
        };
      }
      sliceHashes.push(ev.event_hash);
    }
    const merkle = computeMerkleRootHex(sliceHashes);
    if (merkle !== cp.merkle_root_sha256) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "CHECKPOINT_MERKLE",
          checkpointId: cp.checkpoint_id,
          expected: cp.merkle_root_sha256,
          actual: merkle,
          reason: `Checkpoint ${cp.checkpoint_id} Merkle root mismatch.`
        },
        verifiedAtUtc
      };
    }
    const lastEvHash = sliceHashes[sliceHashes.length - 1];
    if (lastEvHash !== cp.root_event_hash) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "CHECKPOINT_MERKLE",
          checkpointId: cp.checkpoint_id,
          expected: cp.root_event_hash,
          actual: lastEvHash,
          reason: `Checkpoint ${cp.checkpoint_id} root_event_hash mismatch.`
        },
        verifiedAtUtc
      };
    }
    const descriptor = computeCheckpointDescriptor(cp);
    const recomputedCpHash = sha256Hex(canonicalize(descriptor));
    if (recomputedCpHash !== cp.checkpoint_hash) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "CHECKPOINT_HASH",
          checkpointId: cp.checkpoint_id,
          expected: cp.checkpoint_hash,
          actual: recomputedCpHash,
          reason: `Checkpoint ${cp.checkpoint_id} descriptor hash mismatch.`
        },
        verifiedAtUtc
      };
    }
    const sigRow = db.prepare("SELECT domain, kid, signature_b64 FROM SIGNATURES WHERE sig_id = ?").get(cp.signature_id);
    if (!sigRow || sigRow.domain !== "AUDIT_CHECKPOINT" || sigRow.kid !== cp.kid) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "CHECKPOINT_KEY_DOMAIN",
          checkpointId: cp.checkpoint_id,
          expected: "AUDIT_CHECKPOINT",
          actual: sigRow?.domain ?? "MISSING",
          reason: `Checkpoint ${cp.checkpoint_id} signature domain/kid mismatch.`
        },
        verifiedAtUtc
      };
    }
    const verify = verifyDomainSignature(db, {
      tenantId,
      expectedDomain: "AUDIT_CHECKPOINT",
      kid: cp.kid,
      payload: { ...descriptor, checkpoint_hash: cp.checkpoint_hash },
      signatureB64: sigRow.signature_b64
    });
    if (!verify.valid) {
      return {
        valid: false,
        checkedEvents: events.length,
        checkedCheckpoints,
        headSeqNo: events[events.length - 1]?.seq_no ?? 0,
        headEventHash: events[events.length - 1]?.event_hash ?? null,
        firstFailure: {
          type: "CHECKPOINT_SIG",
          checkpointId: cp.checkpoint_id,
          expected: "VALID_ED25519",
          actual: verify.reason ?? "INVALID",
          reason: `Checkpoint ${cp.checkpoint_id} Ed25519 signature invalid: ${verify.reason}.`
        },
        verifiedAtUtc
      };
    }
    expectedPrevCpHash = cp.checkpoint_hash;
    checkedCheckpoints++;
  }
  return {
    valid: true,
    checkedEvents: events.length,
    checkedCheckpoints,
    headSeqNo: events[events.length - 1]?.seq_no ?? 0,
    headEventHash: events[events.length - 1]?.event_hash ?? null,
    firstFailure: null,
    verifiedAtUtc
  };
}

// src/server/bundle.ts
import crypto4 from "node:crypto";

// src/server/sanitizer.ts
var MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
var MAX_JSON_DEPTH = 16;
function sanitizeFilename(name) {
  const base = name.replace(/[/\\]/g, "_").replace(/[^\w.\- ]/g, "").trim();
  return base.length > 0 ? base.slice(0, 120) : "evidence_artifact.bin";
}
function detectBlockedExecutableHeader(buf) {
  if (buf.length >= 2 && buf[0] === 77 && buf[1] === 90) return "PE_EXECUTABLE_MZ";
  if (buf.length >= 4 && buf[0] === 127 && buf[1] === 69 && buf[2] === 76 && buf[3] === 70) return "ELF_BINARY";
  if (buf.length >= 4 && buf[0] === 202 && buf[1] === 254 && buf[2] === 186 && buf[3] === 190) return "MACHO_FAT_BINARY";
  if (buf.length >= 2 && buf[0] === 35 && buf[1] === 33) return "SHELL_SHEBANG_SCRIPT";
  return null;
}
function stripPngMetadataChunks(buf) {
  const removed = [];
  const sig = buf.subarray(0, 8);
  const chunks = [sig];
  let offset = 8;
  const STRIP_TYPES = /* @__PURE__ */ new Set(["tEXt", "zTXt", "iTXt", "eXIf", "tIME", "pHYs"]);
  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    if (length > MAX_UPLOAD_BYTES || offset + 12 + length > buf.length) {
      throw createSecurityError("MALFORMED_PNG_CHUNK", "PNG chunk length exceeds buffer bounds.", 400);
    }
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const chunkEnd = offset + 12 + length;
    if (STRIP_TYPES.has(type)) {
      removed.push(`PNG:${type}(${length}B)`);
    } else {
      chunks.push(buf.subarray(offset, chunkEnd));
    }
    offset = chunkEnd;
    if (type === "IEND") break;
  }
  return { sanitized: Buffer.concat(chunks), removed };
}
function stripJpegMetadataMarkers(buf) {
  const removed = [];
  const out = [Buffer.from([255, 216])];
  let offset = 2;
  while (offset < buf.length) {
    if (buf[offset] !== 255) {
      throw createSecurityError("MALFORMED_JPEG_MARKER", "Invalid JPEG marker boundary.", 400);
    }
    const marker = buf[offset + 1];
    if (marker === 218) {
      out.push(buf.subarray(offset));
      break;
    }
    if (marker === 217) {
      out.push(Buffer.from([255, 217]));
      break;
    }
    if (marker >= 208 && marker <= 215) {
      out.push(buf.subarray(offset, offset + 2));
      offset += 2;
      continue;
    }
    if (offset + 4 > buf.length) {
      throw createSecurityError("MALFORMED_JPEG_LENGTH", "Truncated JPEG segment length.", 400);
    }
    const segLen = buf.readUInt16BE(offset + 2);
    if (segLen < 2 || offset + 2 + segLen > buf.length) {
      throw createSecurityError("MALFORMED_JPEG_SEGMENT", "JPEG segment length out of bounds.", 400);
    }
    const isAppMeta = marker >= 225 && marker <= 239;
    const isComment = marker === 254;
    if (isAppMeta || isComment) {
      removed.push(isComment ? `JPEG:COM(${segLen}B)` : `JPEG:APP${marker - 224}(${segLen}B)`);
    } else {
      out.push(buf.subarray(offset, offset + 2 + segLen));
    }
    offset += 2 + segLen;
  }
  return { sanitized: Buffer.concat(out), removed };
}
function scrubJsonObject(value, depth, removed, pathPrefix) {
  if (depth > MAX_JSON_DEPTH) {
    throw createSecurityError("JSON_DEPTH_EXCEEDED", `JSON nesting exceeds max depth (${MAX_JSON_DEPTH}).`, 400);
  }
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => scrubJsonObject(item, depth + 1, removed, `${pathPrefix}[${idx}]`));
  }
  if (typeof value === "object") {
    const obj = value;
    const clean = {};
    const FORBIDDEN_KEYS = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
    const STRIP_KEYS = /* @__PURE__ */ new Set(["__meta", "__debughost", "exif", "gps", "internalip", "exportedby"]);
    for (const [k, v] of Object.entries(obj)) {
      const lower = k.toLowerCase();
      if (FORBIDDEN_KEYS.has(lower)) {
        throw createSecurityError("JSON_PROTOTYPE_POLLUTION_KEY", `Forbidden JSON key rejected: ${k}`, 400);
      }
      if (STRIP_KEYS.has(lower) || lower.startsWith("__debug")) {
        removed.push(`JSON:${pathPrefix}${k}`);
        continue;
      }
      clean[k] = scrubJsonObject(v, depth + 1, removed, `${pathPrefix}${k}.`);
    }
    return clean;
  }
  throw createSecurityError("JSON_UNSUPPORTED_VALUE", "Unsupported JSON value type.", 400);
}
function sanitizePdfBuffer(buf) {
  const removed = [];
  const warnings = [];
  const asLatin1 = buf.toString("latin1");
  const dangerous = ["/JavaScript", "/JS ", "/JS(", "/OpenAction", "/Launch", "/EmbeddedFile", "/SubmitForm"];
  for (const token of dangerous) {
    if (asLatin1.includes(token)) {
      throw createSecurityError(
        "PDF_ACTIVE_CONTENT_BLOCKED",
        `Rejected PDF containing disallowed active token: ${token.trim()}`,
        400
      );
    }
  }
  let cleaned = asLatin1;
  const xmpPattern = /<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/gi;
  if (xmpPattern.test(cleaned)) {
    cleaned = cleaned.replace(xmpPattern, "");
    removed.push("PDF:XMP_PACKET");
  }
  for (const key of ["Author", "Creator", "Producer", "Keywords"]) {
    const re = new RegExp(`\\/${key}\\s*\\([^)]*\\)`, "g");
    if (re.test(cleaned)) {
      cleaned = cleaned.replace(re, `/${key} ()`);
      removed.push(`PDF:Info:${key}`);
    }
  }
  const textMatches = cleaned.match(/\(([A-Za-z0-9 ,.:;\-_/()]{4,})\)/g) ?? [];
  const extractedText = textMatches.map((m) => m.slice(1, -1).trim()).filter((s) => s.length > 0 && !s.startsWith("D:")).slice(0, 40).join("\n");
  if (extractedText.length === 0) {
    warnings.push("No plain PDF text objects found; manual OCR review required.");
  }
  return {
    sanitized: Buffer.from(cleaned, "latin1"),
    removed,
    warnings,
    extractedText: extractedText || "Binary/scanned PDF stream detected \u2014 verify exhibit metadata manually before sealing."
  };
}
function sanitizeTextBuffer(buf) {
  if (buf.includes(0)) {
    throw createSecurityError("TEXT_CONTAINS_NUL_BYTES", "Plaintext artifact rejected due to NUL bytes.", 400);
  }
  const text = buf.toString("utf8");
  if (/<script[\s>]/i.test(text) || /javascript:/i.test(text)) {
    throw createSecurityError("TEXT_ACTIVE_SCRIPT_BLOCKED", "Rejected upload containing active script tags.", 400);
  }
  const removed = [];
  const warnings = [];
  const STRIP_PREFIXES = ["EXIF-GPS:", "Author:", "Creator:", "Producer:", "XMP-Tool:", "Operator-Note:", "X-Internal-"];
  const keptLines = [];
  for (const line of text.split(/\r?\n/)) {
    const matched = STRIP_PREFIXES.find((p) => line.trimStart().startsWith(p));
    if (matched) {
      removed.push(`HEADER:${matched.slice(0, -1)}`);
    } else {
      keptLines.push(line);
    }
  }
  const sanitizedText = keptLines.join("\n").trim();
  if (sanitizedText.length === 0) {
    throw createSecurityError("EMPTY_SANITIZED_PAYLOAD", "Payload is empty after metadata stripping.", 400);
  }
  return {
    sanitized: Buffer.from(sanitizedText, "utf8"),
    removed,
    warnings,
    extractedText: sanitizedText.slice(0, 1200)
  };
}
function validateAndSanitizeIntake(input) {
  const originalFilename = sanitizeFilename(input.filename);
  const rawBytes = input.rawBytes;
  if (!Buffer.isBuffer(rawBytes) || rawBytes.length === 0) {
    throw createSecurityError("EMPTY_UPLOAD", "Uploaded artifact is empty.", 400);
  }
  if (rawBytes.length > MAX_UPLOAD_BYTES) {
    throw createSecurityError(
      "UPLOAD_SIZE_CAP_EXCEEDED",
      `Artifact exceeds maximum allowed size of ${MAX_UPLOAD_BYTES} bytes.`,
      413
    );
  }
  const execHeader = detectBlockedExecutableHeader(rawBytes);
  if (execHeader) {
    throw createSecurityError(
      "EXECUTABLE_CONTENT_BLOCKED",
      `Fail-closed intake rejected executable header: ${execHeader}.`,
      400
    );
  }
  const magicBytesHex = rawBytes.subarray(0, 8).toString("hex");
  const rawSha256 = sha256Hex(rawBytes);
  const ext = originalFilename.split(".").pop()?.toLowerCase() ?? "";
  const declared = (input.declaredMimeType ?? "").toLowerCase();
  const isPdfMagic = rawBytes.subarray(0, 5).toString("ascii") === "%PDF-";
  const isPngMagic = rawBytes.length >= 8 && rawBytes[0] === 137 && rawBytes[1] === 80 && rawBytes[2] === 78 && rawBytes[3] === 71 && rawBytes[4] === 13 && rawBytes[5] === 10 && rawBytes[6] === 26 && rawBytes[7] === 10;
  const isJpegMagic = rawBytes.length >= 3 && rawBytes[0] === 255 && rawBytes[1] === 216 && rawBytes[2] === 255;
  const isZipMagic = rawBytes.length >= 4 && rawBytes[0] === 80 && rawBytes[1] === 75 && rawBytes[2] === 3 && rawBytes[3] === 4;
  if (isZipMagic) {
    throw createSecurityError(
      "ARCHIVE_UPLOAD_BLOCKED",
      "Direct ZIP/archive intake is blocked to prevent decompression-bomb attacks.",
      400
    );
  }
  if (ext === "pdf" && !isPdfMagic) {
    throw createSecurityError("MIME_MAGIC_MISMATCH", "File extension .pdf does not match PDF magic bytes (%PDF-).", 400);
  }
  if ((ext === "png" || declared === "image/png") && !isPngMagic) {
    throw createSecurityError("MIME_MAGIC_MISMATCH", "Declared PNG file does not match PNG magic bytes.", 400);
  }
  if ((ext === "jpg" || ext === "jpeg" || declared === "image/jpeg") && !isJpegMagic) {
    throw createSecurityError("MIME_MAGIC_MISMATCH", "Declared JPEG file does not match JPEG magic bytes.", 400);
  }
  let mimeClass;
  let mimeType;
  let sanitizedBytes;
  let removedItems = [];
  let warnings = [];
  let parser = "";
  let extractedOcrText = "";
  let ocrConfidence = 0.9;
  if (isPdfMagic) {
    mimeClass = "PDF";
    mimeType = "application/pdf";
    parser = "strict-pdf-sanitizer-v1";
    const res = sanitizePdfBuffer(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    warnings = res.warnings;
    extractedOcrText = res.extractedText;
    ocrConfidence = res.warnings.length > 0 ? 0.64 : 0.88;
  } else if (isPngMagic) {
    mimeClass = "IMAGE";
    mimeType = "image/png";
    parser = "strict-png-chunk-stripper-v1";
    const res = stripPngMetadataChunks(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    extractedOcrText = `PNG exhibit verified (${sanitizedBytes.length} bytes after stripping ${removedItems.length} metadata chunks). Confirm human OCR summary before sealing.`;
    ocrConfidence = 0.62;
  } else if (isJpegMagic) {
    mimeClass = "IMAGE";
    mimeType = "image/jpeg";
    parser = "strict-jpeg-exif-stripper-v1";
    const res = stripJpegMetadataMarkers(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    extractedOcrText = `JPEG exhibit verified (${sanitizedBytes.length} bytes after stripping ${removedItems.length} EXIF/APP/COM segments). Confirm human OCR summary before sealing.`;
    ocrConfidence = 0.61;
  } else if (ext === "json" || declared.includes("json")) {
    mimeClass = "JSON";
    mimeType = "application/json";
    parser = "strict-json-rfc8785-v1";
    let parsed;
    try {
      parsed = JSON.parse(rawBytes.toString("utf8"));
    } catch {
      throw createSecurityError("MALFORMED_JSON", "Uploaded JSON failed strict parsing.", 400);
    }
    const scrubbed = scrubJsonObject(parsed, 0, removedItems, "");
    const canon = canonicalize(scrubbed);
    sanitizedBytes = Buffer.from(canon, "utf8");
    extractedOcrText = canon.slice(0, 1200);
    ocrConfidence = 0.99;
  } else if (ext === "txt" || ext === "csv" || ext === "log" || declared.startsWith("text/")) {
    mimeClass = "TEXT";
    mimeType = "text/plain";
    parser = "strict-text-sanitizer-v1";
    const res = sanitizeTextBuffer(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    warnings = res.warnings;
    extractedOcrText = res.extractedText;
    ocrConfidence = 0.96;
  } else {
    throw createSecurityError(
      "UNSUPPORTED_MIME_TYPE",
      `Fail-closed intake rejected unsupported file format (magic=${magicBytesHex}, ext=.${ext}).`,
      400
    );
  }
  const sanitizedSha256 = sha256Hex(sanitizedBytes);
  return {
    mimeClass,
    mimeType,
    originalFilename,
    rawSizeBytes: rawBytes.length,
    sanitizedSizeBytes: sanitizedBytes.length,
    rawSha256,
    sanitizedSha256,
    sanitizedBytes,
    strippedMetadata: {
      parser,
      removedItems,
      magicBytesHex,
      warnings
    },
    extractedOcrText,
    ocrConfidence
  };
}
function applyForensicWatermark(params) {
  const purposeHash = sha256Hex(params.purpose).slice(0, 16);
  const watermarkLine = `NYAYAVAULT WATERMARK | CASE:${params.caseNumber} | DOC:${params.docId}/${params.versionId} | VIEWER:${params.actorBadge} (${params.actorRole}) | PURPOSE_SHA:${purposeHash} | UTC:${params.exportedAtUtc}`;
  const banner = [
    "================================================================================",
    watermarkLine,
    `RAW_SHA256: ${params.rawSha256}`,
    `SANITIZED_SHA256: ${params.sanitizedSha256}`,
    "================================================================================"
  ].join("\n");
  if (params.mimeClass === "TEXT" || params.mimeClass === "JSON") {
    const body = params.sanitizedBytes.toString("utf8");
    const combined = `${banner}

${body}

--- END WATERMARKED EXHIBIT (${params.actorBadge} @ ${params.exportedAtUtc}) ---
`;
    const watermarkedBytes2 = Buffer.from(combined, "utf8");
    return {
      watermarkedBytes: watermarkedBytes2,
      watermarkDigest: sha256Hex(watermarkLine),
      previewText: combined
    };
  }
  const trailerText = `
% ${watermarkLine}
`;
  const watermarkedBytes = Buffer.concat([params.sanitizedBytes, Buffer.from(trailerText, "utf8")]);
  const previewText = `${banner}

[Binary ${params.mimeClass} exhibit \u2014 ${params.sanitizedBytes.length} sanitized bytes with embedded trailing forensic attribution]
`;
  return {
    watermarkedBytes,
    watermarkDigest: sha256Hex(watermarkLine),
    previewText
  };
}

// src/server/verifyTemplate.ts
var VERIFY_MJS_SOURCE = `#!/usr/bin/env node
/**
 * NyayaVault Court-Ready Offline Evidence Bundle Verifier (Zero Dependencies)
 * Usage: node verify.mjs [bundle_dir]
 * Checks:
 *   1. Detached Ed25519 manifest signature (domain: MANIFEST_SIG)
 *   2. Exact SHA-256 of every artifact under files/ (with path confinement)
 *   3. AAD tuple consistency (tenant_id|case_id|doc_id|version_id|mime_class)
 *   4. Per-version Ed25519 INGEST_SEAL signature
 *   5. Custody log event sequence continuity, payload_sha256, prev_hash & event_hash
 *   6. Signed AUDIT_CHECKPOINTS Merkle root, link chain & Ed25519 signature
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const GENESIS_PREV_HASH = '0'.repeat(64);

function compareUtf16(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function canonicalize(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('NON_FINITE_NUMBER');
    return Object.is(value, -0) || value === 0 ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort(compareUtf16);
    const pairs = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      pairs.push(JSON.stringify(k) + ':' + canonicalize(value[k]));
    }
    return '{' + pairs.join(',') + '}';
  }
  throw new TypeError('UNSUPPORTED_TYPE:' + typeof value);
}

function sha256Hex(bufOrStr) {
  return crypto.createHash('sha256').update(bufOrStr).digest('hex');
}

function computeMerkleRootHex(hashes) {
  if (hashes.length === 0) return sha256Hex('NYAYAVAULT_EMPTY_MERKLE_ROOT');
  let level = hashes.map((h) => h.toLowerCase());
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Hex(Buffer.from(left + ':' + right, 'utf8')));
    }
    level = next;
  }
  return level[0];
}

function fail(code, exitCode, reason) {
  console.error(JSON.stringify({ valid: false, code, reason }, null, 2));
  process.exit(exitCode);
}

const bundleDir = path.resolve(process.argv[2] ?? '.');
const filesRoot = path.resolve(bundleDir, 'files');

for (const required of ['manifest.json', 'manifest.sig', 'custody_log.json']) {
  const full = path.join(bundleDir, required);
  if (!fs.existsSync(full)) {
    fail('MISSING_REQUIRED_FILE', 2, 'Required bundle file missing: ' + required);
  }
}

let manifest;
let manifestSig;
let custodyLog;
try {
  manifest = JSON.parse(fs.readFileSync(path.join(bundleDir, 'manifest.json'), 'utf8'));
  manifestSig = JSON.parse(fs.readFileSync(path.join(bundleDir, 'manifest.sig'), 'utf8'));
  custodyLog = JSON.parse(fs.readFileSync(path.join(bundleDir, 'custody_log.json'), 'utf8'));
} catch (err) {
  fail('MALFORMED_JSON', 2, 'Failed to parse bundle JSON: ' + err.message);
}

// 1. Verify manifest schema & detached MANIFEST_SIG
if (manifest.schema_version !== 'nyayavault.manifest.v1') {
  fail('UNSUPPORTED_MANIFEST_SCHEMA', 3, 'Unexpected schema_version: ' + manifest.schema_version);
}
if (manifestSig.domain !== 'MANIFEST_SIG' || manifestSig.algorithm !== 'Ed25519') {
  fail('INVALID_MANIFEST_SIG_DOMAIN', 3, 'manifest.sig must use domain MANIFEST_SIG with Ed25519');
}
if (manifestSig.kid !== manifest.signing?.kid) {
  fail('MANIFEST_KID_MISMATCH', 3, 'manifest.sig kid does not match manifest.signing.kid');
}

const manifestCanonical = canonicalize(manifest);
const manifestHash = sha256Hex(Buffer.from(manifestCanonical, 'utf8'));
if (manifestSig.canonical_manifest_sha256 !== manifestHash) {
  fail('MANIFEST_HASH_MISMATCH', 3, 'manifest.json canonical SHA-256 differs from manifest.sig');
}
try {
  const manifestPub = crypto.createPublicKey(manifestSig.public_key_pem);
  const signedBytes = Buffer.from('NYAYAVAULT:MANIFEST_SIG:' + manifestCanonical, 'utf8');
  const sigOk = crypto.verify(null, signedBytes, manifestPub, Buffer.from(manifestSig.signature_b64, 'base64'));
  if (!sigOk) {
    fail('MANIFEST_SIGNATURE_INVALID', 3, 'Ed25519 verification failed for manifest.json');
  }
} catch (err) {
  fail('MANIFEST_SIG_VERIFY_ERROR', 3, err.message);
}

// 2. Verify custody_log binding & every artifact inside files/
if (manifest.custody_log_sha256 !== sha256Hex(Buffer.from(canonicalize(custodyLog), 'utf8'))) {
  fail('CUSTODY_LOG_HASH_MISMATCH', 4, 'custody_log.json does not match SHA-256 sealed in manifest.json');
}

const keyMap = new Map();
for (const entry of manifest.public_keys ?? []) {
  keyMap.set(entry.kid, entry);
}

for (const art of manifest.artifacts ?? []) {
  if (!art.bundle_path || !art.bundle_path.startsWith('files/')) {
    fail('INVALID_ARTIFACT_PATH', 4, 'Artifact path must reside inside files/: ' + art.bundle_path);
  }
  const resolved = path.resolve(bundleDir, art.bundle_path);
  if (!resolved.startsWith(filesRoot + path.sep)) {
    fail('PATH_TRAVERSAL_BLOCKED', 4, 'Artifact path escapes files/: ' + art.bundle_path);
  }
  if (!fs.existsSync(resolved)) {
    fail('MISSING_ARTIFACT_FILE', 4, 'Artifact file missing: ' + art.bundle_path);
  }
  const bytes = fs.readFileSync(resolved);
  const actualSha = sha256Hex(bytes);
  if (actualSha !== art.exported_sha256) {
    fail(
      'ARTIFACT_HASH_MISMATCH',
      4,
      '1-byte tamper detected in ' + art.bundle_path + ' (expected ' + art.exported_sha256 + ', got ' + actualSha + ')',
    );
  }

  const expectedAad = [art.tenant_id, art.case_id, art.doc_id, art.version_id, art.mime_class].join('|');
  if (art.aad_string !== expectedAad) {
    fail('AAD_TUPLE_MISMATCH', 4, 'AAD mismatch for ' + art.version_id + ': expected ' + expectedAad + ', got ' + art.aad_string);
  }

  if (!art.raw_sha256 || !art.sanitized_sha256 || !art.kek_id) {
    fail('ARTIFACT_METADATA_INCOMPLETE', 4, 'Missing raw_sha256, sanitized_sha256, or kek_id on ' + art.version_id);
  }

  // Verify INGEST_SEAL detached Ed25519 signature
  const seal = art.ingest_seal;
  const sealKey = keyMap.get(seal?.kid);
  if (!seal || seal.domain !== 'INGEST_SEAL' || !sealKey || sealKey.purpose !== 'INGEST_SEAL') {
    fail('INGEST_SEAL_KEY_DOMAIN_INVALID', 4, 'Invalid INGEST_SEAL key/domain for ' + art.version_id);
  }
  const sealPayload = canonicalize({
    aad: art.aad_string,
    case_id: art.case_id,
    doc_id: art.doc_id,
    kek_id: seal.sealed_kek_id,
    mime_class: art.mime_class,
    raw_sha256: art.raw_sha256,
    sanitized_sha256: art.sanitized_sha256,
    sealed_at_utc: seal.signed_at_utc,
    tenant_id: art.tenant_id,
    version_id: art.version_id,
  });
  const sealOk = crypto.verify(
    null,
    Buffer.from('NYAYAVAULT:INGEST_SEAL:' + sealPayload, 'utf8'),
    crypto.createPublicKey(sealKey.publicKeyPem),
    Buffer.from(seal.signature_b64, 'base64'),
  );
  if (!sealOk) {
    fail('INGEST_SEAL_INVALID', 4, 'INGEST_SEAL Ed25519 verification failed for ' + art.version_id);
  }
}

// 3. Verify custody_log full event hash chain & sequence continuity
const events = custodyLog.events ?? [];
if (events.length === 0) {
  fail('EMPTY_CUSTODY_LOG', 5, 'custody_log.json contains zero audit events');
}
const eventMap = new Map();
let expectedPrev = GENESIS_PREV_HASH;
let expectedSeq = 1;
for (const ev of events) {
  if (ev.seq_no !== expectedSeq) {
    fail('AUDIT_SEQ_GAP', 5, 'Audit seq_no gap at ' + ev.seq_no + ' (expected ' + expectedSeq + ')');
  }
  if (ev.prev_hash !== expectedPrev) {
    fail('AUDIT_PREV_HASH_MISMATCH', 5, 'Audit chain break at seq_no=' + ev.seq_no);
  }
  const recomputedPayloadHash = sha256Hex(Buffer.from(ev.payload_canonical_json, 'utf8'));
  if (recomputedPayloadHash !== ev.payload_sha256) {
    fail('AUDIT_PAYLOAD_TAMPERED', 5, 'Audit payload_sha256 mismatch at seq_no=' + ev.seq_no);
  }
  const recomputedEventHash = sha256Hex(
    canonicalize({
      action: ev.action,
      actor_id: ev.actor_id,
      actor_role: ev.actor_role,
      case_id: ev.case_id ?? null,
      created_at_utc: ev.created_at_utc,
      event_id: ev.event_id,
      outcome: ev.outcome,
      payload_sha256: ev.payload_sha256,
      prev_hash: ev.prev_hash,
      reason_code: ev.reason_code,
      seq_no: ev.seq_no,
      target_id: ev.target_id,
      target_type: ev.target_type,
      tenant_id: ev.tenant_id,
    }),
  );
  if (recomputedEventHash !== ev.event_hash) {
    fail('AUDIT_EVENT_HASH_MISMATCH', 5, 'Audit event_hash mismatch at seq_no=' + ev.seq_no);
  }
  eventMap.set(ev.seq_no, ev);
  expectedPrev = ev.event_hash;
  expectedSeq++;
}

// 4. Verify all signed AUDIT_CHECKPOINTS
const checkpoints = custodyLog.checkpoints ?? [];
let expectedPrevCp = GENESIS_PREV_HASH;
for (const cp of checkpoints) {
  if (cp.prev_checkpoint_hash !== expectedPrevCp) {
    fail('CHECKPOINT_CHAIN_BREAK', 6, 'Checkpoint prev_checkpoint_hash mismatch at ' + cp.checkpoint_id);
  }
  const sliceHashes = [];
  for (let s = cp.from_seq; s <= cp.to_seq; s++) {
    const ev = eventMap.get(s);
    if (!ev) fail('CHECKPOINT_EVENT_MISSING', 6, 'Missing seq_no=' + s + ' for checkpoint ' + cp.checkpoint_id);
    sliceHashes.push(ev.event_hash);
  }
  const merkle = computeMerkleRootHex(sliceHashes);
  if (merkle !== cp.merkle_root_sha256) {
    fail('CHECKPOINT_MERKLE_MISMATCH', 6, 'Merkle root mismatch at checkpoint ' + cp.checkpoint_id);
  }
  const lastHash = sliceHashes[sliceHashes.length - 1];
  if (lastHash !== cp.root_event_hash) {
    fail('CHECKPOINT_ROOT_HASH_MISMATCH', 6, 'root_event_hash mismatch at checkpoint ' + cp.checkpoint_id);
  }
  const desc = {
    checkpoint_id: cp.checkpoint_id,
    created_at_utc: cp.created_at_utc,
    event_count: cp.event_count,
    from_seq: cp.from_seq,
    merkle_root_sha256: cp.merkle_root_sha256,
    prev_checkpoint_hash: cp.prev_checkpoint_hash,
    root_event_hash: cp.root_event_hash,
    tenant_id: cp.tenant_id,
    to_seq: cp.to_seq,
  };
  const cpHash = sha256Hex(canonicalize(desc));
  if (cpHash !== cp.checkpoint_hash) {
    fail('CHECKPOINT_HASH_MISMATCH', 6, 'checkpoint_hash mismatch at ' + cp.checkpoint_id);
  }
  const cpKey = keyMap.get(cp.kid);
  if (!cpKey || cpKey.purpose !== 'AUDIT_CHECKPOINT') {
    fail('CHECKPOINT_KEY_DOMAIN_INVALID', 6, 'Checkpoint key domain invalid for ' + cp.checkpoint_id);
  }
  const cpSigOk = crypto.verify(
    null,
    Buffer.from('NYAYAVAULT:AUDIT_CHECKPOINT:' + canonicalize({ ...desc, checkpoint_hash: cp.checkpoint_hash }), 'utf8'),
    crypto.createPublicKey(cpKey.publicKeyPem),
    Buffer.from(cp.signature_b64, 'base64'),
  );
  if (!cpSigOk) {
    fail('CHECKPOINT_SIGNATURE_INVALID', 6, 'Ed25519 signature invalid at checkpoint ' + cp.checkpoint_id);
  }
  expectedPrevCp = cp.checkpoint_hash;
}

console.log(
  JSON.stringify(
    {
      valid: true,
      schema: manifest.schema_version,
      bundle_id: manifest.bundle_id,
      case_number: manifest.case_number,
      verified_artifacts: (manifest.artifacts ?? []).length,
      verified_audit_events: events.length,
      verified_checkpoints: checkpoints.length,
      manifest_kid: manifestSig.kid,
      manifest_sha256: manifestHash,
    },
    null,
    2,
  ),
);
process.exit(0);
`;

// src/server/zip.ts
import zlib from "node:zlib";
var CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 3988292384 ^ c >>> 1 : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();
function crc32(buf) {
  let c = 4294967295;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 255] ^ c >>> 8;
  }
  return (c ^ 4294967295) >>> 0;
}
function validateEntryPath(rawPath) {
  if (!rawPath || rawPath.startsWith("/") || rawPath.startsWith("\\") || rawPath.includes("\0")) {
    throw createSecurityError("ZIP_UNSAFE_PATH", `Unsafe ZIP entry path rejected: ${rawPath}`, 400);
  }
  const normalized = rawPath.replace(/\\/g, "/");
  const parts = normalized.split("/");
  if (parts.some((p) => p === ".." || p === "." || p.length === 0)) {
    throw createSecurityError("ZIP_TRAVERSAL_PATH", `Path traversal rejected in ZIP entry: ${rawPath}`, 400);
  }
  return normalized;
}
function buildDeterministicZip(entries) {
  const sorted = [...entries].map((e) => ({ path: validateEntryPath(e.path), data: e.data })).sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  const dosTime = 0;
  const dosDate = 2026 - 1980 << 9 | 1 << 5 | 1;
  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.path, "utf8");
    const uncompressed = entry.data;
    const crc = crc32(uncompressed);
    const compressed = zlib.deflateRawSync(uncompressed, { level: 6 });
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(67324752, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(2048, 6);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, compressed);
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(33639248, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(2048, 8);
    cdh.writeUInt16LE(8, 10);
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressed.length;
  }
  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(101010256, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

// src/server/bundle.ts
function buildEvidenceBundle(db, params) {
  const purpose = params.purpose.trim();
  const docRow = db.prepare(
    `SELECT d.doc_id, d.tenant_id, d.case_id, d.classification, d.legal_hold,
              d.worm_locked_until_utc, d.current_version_id, d.title_en, d.evidence_tag,
              c.case_number, c.court_station
       FROM DOCUMENTS d
       JOIN CASES c ON c.case_id = d.case_id
       WHERE d.doc_id = ? AND d.tenant_id = ?`
  ).get(params.docId, params.actor.tenantId);
  if (!docRow) {
    throw createSecurityError("DOCUMENT_NOT_FOUND", `Document ${params.docId} not found.`, 404);
  }
  const targetVersionId = params.versionId ?? docRow.current_version_id;
  if (!targetVersionId) {
    throw createSecurityError("VERSION_NOT_FOUND", "No sealed version available for export.", 404);
  }
  const { decision, grant } = evaluateFourGateAbac(db, {
    actor: params.actor,
    doc: docRow,
    versionId: targetVersionId,
    action: "EXPORT",
    purpose
  });
  if (!decision.allowed || !grant) {
    appendAuditEvent(db, {
      tenantId: params.actor.tenantId,
      caseId: docRow.case_id,
      actorId: params.actor.userId,
      actorRole: params.actor.role,
      action: "EVIDENCE_BUNDLE_EXPORT_DENIED",
      targetType: "DOC_VERSION",
      targetId: targetVersionId,
      outcome: "DENY",
      reasonCode: decision.reasonCode,
      payload: { docId: docRow.doc_id, purpose }
    });
    throw createSecurityError(
      decision.reasonCode,
      decision.gates.find((g) => !g.passed)?.detail ?? "Export denied by ABAC policy.",
      403,
      { gates: decision.gates }
    );
  }
  const versionRow = db.prepare(
    `SELECT v.*, s.domain as seal_domain, s.kid as seal_kid, s.signature_b64 as seal_sig_b64,
              s.signed_at_utc as seal_signed_at_utc, s.sig_id as seal_sig_id
       FROM DOC_VERSIONS v
       JOIN SIGNATURES s ON s.sig_id = v.ingest_seal_sig_id
       WHERE v.version_id = ? AND v.doc_id = ? AND v.tenant_id = ?`
  ).get(targetVersionId, docRow.doc_id, params.actor.tenantId);
  if (!versionRow) {
    throw createSecurityError("VERSION_NOT_FOUND", `Version ${targetVersionId} not found.`, 404);
  }
  const { plaintext } = decryptDocumentVersion(db, grant, versionRow);
  const exportedAtUtc = nowUtcIso();
  const safeBaseName = versionRow.original_filename.replace(/[^A-Za-z0-9._-]/g, "_");
  const bundleArtifactPath = `files/${docRow.evidence_tag}_v${versionRow.version_no}_${safeBaseName}`;
  const wm = applyForensicWatermark({
    sanitizedBytes: plaintext,
    mimeClass: versionRow.mime_class,
    caseNumber: docRow.case_number,
    docId: docRow.doc_id,
    versionId: versionRow.version_id,
    actorBadge: params.actor.badgeNumber,
    actorRole: params.actor.role,
    purpose,
    exportedAtUtc,
    rawSha256: versionRow.raw_sha256,
    sanitizedSha256: versionRow.sanitized_sha256
  });
  const exportedSha256 = sha256Hex(wm.watermarkedBytes);
  const events = db.prepare("SELECT * FROM AUDIT_EVENTS WHERE tenant_id = ? ORDER BY seq_no ASC").all(params.actor.tenantId);
  const checkpoints = db.prepare(
    `SELECT c.*, s.signature_b64
       FROM AUDIT_CHECKPOINTS c
       JOIN SIGNATURES s ON s.sig_id = c.signature_id
       WHERE c.tenant_id = ?
       ORDER BY c.from_seq ASC`
  ).all(params.actor.tenantId);
  const custodyLog = {
    schema_version: "nyayavault.custody_log.v1",
    case_id: docRow.case_id,
    case_number: docRow.case_number,
    exported_at_utc: exportedAtUtc,
    case_event_count: events.filter((e) => e.case_id === docRow.case_id).length,
    events,
    checkpoints
  };
  const custodyLogCanonical = canonicalize(custodyLog);
  const custodyLogSha256 = sha256Hex(Buffer.from(custodyLogCanonical, "utf8"));
  const publicKeys = getPublicKeyRegistry(db, params.actor.tenantId).filter((k) => k.algorithm === "Ed25519" && k.publicKeyPem !== null).map((k) => ({
    kid: k.kid,
    purpose: k.purpose,
    algorithm: k.algorithm,
    status: k.status,
    publicKeyPem: k.publicKeyPem
  }));
  const sealedKekId = versionRow.dek_kek_id;
  const ingestEvt = db.prepare(
    `SELECT payload_canonical_json FROM AUDIT_EVENTS
       WHERE tenant_id = ? AND action = 'DOCUMENT_INGEST_SEALED' AND target_id = ?
       ORDER BY seq_no ASC LIMIT 1`
  ).get(params.actor.tenantId, versionRow.version_id);
  let originalSealedKekId = sealedKekId;
  if (ingestEvt) {
    try {
      const p = JSON.parse(ingestEvt.payload_canonical_json);
      if (p.kekId) originalSealedKekId = p.kekId;
    } catch {
    }
  }
  const bundleId = `bnd_${crypto4.randomUUID().replace(/-/g, "")}`;
  const manifestKey = publicKeys.find((k) => k.purpose === "MANIFEST_SIG" && k.status === "ACTIVE");
  if (!manifestKey) {
    throw createSecurityError("MANIFEST_KEY_MISSING", "Active MANIFEST_SIG key missing.", 500);
  }
  const manifest = {
    schema_version: "nyayavault.manifest.v1",
    bundle_id: bundleId,
    tenant_id: params.actor.tenantId,
    case_id: docRow.case_id,
    case_number: docRow.case_number,
    court_station: docRow.court_station,
    exported_at_utc: exportedAtUtc,
    exported_by: {
      user_id: params.actor.userId,
      role: params.actor.role,
      badge_number: params.actor.badgeNumber
    },
    approval_request_id: decision.approvalRequestId ?? null,
    purpose,
    watermark_digest: wm.watermarkDigest,
    custody_log_sha256: custodyLogSha256,
    signing: {
      domain: "MANIFEST_SIG",
      algorithm: "Ed25519",
      kid: manifestKey.kid
    },
    public_keys: publicKeys,
    artifacts: [
      {
        tenant_id: versionRow.tenant_id,
        case_id: versionRow.case_id,
        doc_id: versionRow.doc_id,
        version_id: versionRow.version_id,
        version_no: versionRow.version_no,
        evidence_tag: docRow.evidence_tag,
        mime_class: versionRow.mime_class,
        bundle_path: bundleArtifactPath,
        raw_sha256: versionRow.raw_sha256,
        sanitized_sha256: versionRow.sanitized_sha256,
        exported_sha256: exportedSha256,
        kek_id: versionRow.dek_kek_id,
        aad_string: versionRow.aad_string,
        ingest_seal: {
          sig_id: versionRow.seal_sig_id,
          domain: versionRow.seal_domain,
          kid: versionRow.seal_kid,
          signed_at_utc: versionRow.seal_signed_at_utc,
          signature_b64: versionRow.seal_sig_b64,
          sealed_kek_id: originalSealedKekId
        }
      }
    ]
  };
  const manifestSigRes = signCanonicalPayload(db, {
    tenantId: params.actor.tenantId,
    domain: "MANIFEST_SIG",
    payload: manifest,
    refType: "EVIDENCE_BUNDLE",
    refId: bundleId,
    signedAtUtc: exportedAtUtc
  });
  const manifestSig = {
    schema_version: "nyayavault.manifest_sig.v1",
    bundle_id: bundleId,
    domain: "MANIFEST_SIG",
    algorithm: "Ed25519",
    kid: manifestSigRes.kid,
    sig_id: manifestSigRes.sigId,
    signed_at_utc: manifestSigRes.signedAtUtc,
    canonical_manifest_sha256: manifestSigRes.canonicalPayloadHash,
    public_key_pem: manifestSigRes.publicKeyPem,
    signature_b64: manifestSigRes.signatureB64
  };
  const zipBuffer = buildDeterministicZip([
    { path: bundleArtifactPath, data: wm.watermarkedBytes },
    { path: "manifest.json", data: Buffer.from(JSON.stringify(manifest, null, 2), "utf8") },
    { path: "manifest.sig", data: Buffer.from(JSON.stringify(manifestSig, null, 2), "utf8") },
    { path: "custody_log.json", data: Buffer.from(JSON.stringify(custodyLog, null, 2), "utf8") },
    { path: "verify.mjs", data: Buffer.from(VERIFY_MJS_SOURCE, "utf8") }
  ]);
  appendAuditEvent(db, {
    tenantId: params.actor.tenantId,
    caseId: docRow.case_id,
    actorId: params.actor.userId,
    actorRole: params.actor.role,
    action: "EVIDENCE_BUNDLE_EXPORTED",
    targetType: "EVIDENCE_BUNDLE",
    targetId: bundleId,
    outcome: "ALLOW",
    reasonCode: "COURT_BUNDLE_SIGNED_AND_WATERMARKED",
    payload: {
      docId: docRow.doc_id,
      versionId: targetVersionId,
      approvalRequestId: decision.approvalRequestId ?? null,
      manifestSha256: manifestSigRes.canonicalPayloadHash,
      sigId: manifestSigRes.sigId,
      kid: manifestSigRes.kid,
      exportedSha256
    }
  });
  return {
    bundleId,
    filename: `NyayaVault_${docRow.case_number}_${docRow.evidence_tag}.zip`,
    zipBuffer,
    manifestSha256: manifestSigRes.canonicalPayloadHash,
    sigId: manifestSigRes.sigId,
    kid: manifestSigRes.kid,
    artifactCount: 1,
    eventCount: events.length,
    checkpointCount: checkpoints.length
  };
}

// src/server/guards.ts
import crypto5 from "node:crypto";
var MAX_NONCE_TTL_SECONDS = 300;
var SESSION_TTL_SECONDS = 8 * 60 * 60;
function hashPassword(password) {
  const salt = crypto5.randomBytes(16).toString("hex");
  const hash = crypto5.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${hash}`;
}
function verifyPassword(password, stored) {
  const parts = stored.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hexHash] = parts;
  const expected = Buffer.from(hexHash, "hex");
  const derived = crypto5.scryptSync(password, salt, expected.length);
  if (derived.length !== expected.length) return false;
  return crypto5.timingSafeEqual(derived, expected);
}
function constantTimeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  return crypto5.timingSafeEqual(bufA, bufB);
}
function createSession(db, userId, tenantId) {
  const rawSessionToken = crypto5.randomBytes(32).toString("base64url");
  const rawCsrfToken = crypto5.randomBytes(24).toString("base64url");
  const sessionIdHash = sha256Hex(rawSessionToken);
  const csrfTokenHash = sha256Hex(rawCsrfToken);
  const createdAtUtc = nowUtcIso();
  const expiresAtUtc = new Date(Date.now() + SESSION_TTL_SECONDS * 1e3).toISOString();
  db.prepare(
    `INSERT INTO SESSIONS (session_id_hash, tenant_id, user_id, csrf_token_hash, created_at_utc, expires_at_utc, revoked_at_utc, last_seen_at_utc)
     VALUES (?, ?, ?, ?, ?, ?, NULL, ?)`
  ).run(sessionIdHash, tenantId, userId, csrfTokenHash, createdAtUtc, expiresAtUtc, createdAtUtc);
  return { rawSessionToken, rawCsrfToken, expiresAtUtc };
}
function lookupSession(db, rawSessionToken) {
  if (!rawSessionToken || rawSessionToken.length < 24) return null;
  const sessionIdHash = sha256Hex(rawSessionToken);
  const row = db.prepare(
    `SELECT s.session_id_hash, s.tenant_id, s.csrf_token_hash, s.expires_at_utc, s.revoked_at_utc,
              u.user_id, u.role, u.clearance_level, u.name_en, u.name_hi, u.email, u.badge_number, u.status
       FROM SESSIONS s
       JOIN USERS u ON u.user_id = s.user_id
       WHERE s.session_id_hash = ?`
  ).get(sessionIdHash);
  if (!row) return null;
  if (row.revoked_at_utc !== null) return null;
  if (row.status !== "ACTIVE") return null;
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
      sessionIdHash: row.session_id_hash
    },
    csrfTokenHash: row.csrf_token_hash
  };
}
function revokeSession(db, sessionIdHash, reason = "LOGOUT") {
  const now = nowUtcIso();
  db.prepare(
    "UPDATE SESSIONS SET revoked_at_utc = ?, last_seen_at_utc = ?, ended_reason = ? WHERE session_id_hash = ? AND revoked_at_utc IS NULL"
  ).run(now, now, reason, sessionIdHash);
}
function rotateCsrfTokenForSession(db, sessionIdHash) {
  const rawCsrfToken = crypto5.randomBytes(24).toString("base64url");
  const csrfTokenHash = sha256Hex(rawCsrfToken);
  db.prepare("UPDATE SESSIONS SET csrf_token_hash = ?, last_seen_at_utc = ? WHERE session_id_hash = ?").run(
    csrfTokenHash,
    nowUtcIso(),
    sessionIdHash
  );
  return rawCsrfToken;
}
function revokeAllUserSessions(db, userId, reason = "PASSWORD_RESET") {
  const now = nowUtcIso();
  db.prepare(
    "UPDATE SESSIONS SET revoked_at_utc = ?, last_seen_at_utc = ?, ended_reason = ? WHERE user_id = ? AND revoked_at_utc IS NULL"
  ).run(now, now, reason, userId);
}
function recordSessionActivity(db, params) {
  const now = nowUtcIso();
  db.prepare("UPDATE SESSIONS SET last_seen_at_utc = ? WHERE session_id_hash = ?").run(now, params.sessionIdHash);
  if (params.activityType === "PAGE_VIEW") {
    const last = db.prepare(
      "SELECT route_or_action FROM SESSION_ACTIVITY WHERE session_id_hash = ? AND activity_type = ? ORDER BY activity_id DESC LIMIT 1"
    ).get(params.sessionIdHash, "PAGE_VIEW");
    if (last && last.route_or_action === params.routeOrAction) {
      return;
    }
  }
  db.prepare(
    `INSERT INTO SESSION_ACTIVITY (session_id_hash, tenant_id, user_id, activity_type, route_or_action, detail, occurred_at_utc)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    params.sessionIdHash,
    params.tenantId,
    params.userId,
    params.activityType,
    params.routeOrAction.slice(0, 160),
    params.detail ? params.detail.slice(0, 240) : null,
    now
  );
}
function reserveNonceAndIdempotency(db, params) {
  const nonce = params.nonce?.trim() ?? "";
  const idempotencyKey = params.idempotencyKey?.trim() ?? "";
  const ttl = params.ttlSeconds ?? 120;
  if (nonce.length < 16 || !/^[A-Za-z0-9._-]+$/.test(nonce)) {
    throw createSecurityError(
      "INVALID_NONCE",
      "Request nonce must be at least 16 URL-safe characters.",
      400
    );
  }
  if (idempotencyKey.length < 8 || !/^[A-Za-z0-9._-]+$/.test(idempotencyKey)) {
    throw createSecurityError(
      "INVALID_IDEMPOTENCY_KEY",
      "Idempotency-Key must be at least 8 URL-safe characters.",
      400
    );
  }
  if (ttl < 5 || ttl > MAX_NONCE_TTL_SECONDS) {
    throw createSecurityError(
      "INVALID_NONCE_TTL",
      `Nonce TTL must be between 5 and ${MAX_NONCE_TTL_SECONDS} seconds.`,
      400
    );
  }
  return withImmediateTransaction(db, () => {
    const existingNonce = db.prepare("SELECT nonce, route_key, actor_id FROM NONCES WHERE nonce = ?").get(nonce);
    if (existingNonce) {
      appendAuditEventInTx(db, {
        tenantId: params.tenantId,
        actorId: params.actorId,
        actorRole: params.actorRole,
        action: "NONCE_REPLAY_BLOCKED",
        targetType: "ROUTE",
        targetId: params.routeKey,
        outcome: "DENY",
        reasonCode: "REPLAY_DETECTED",
        payload: { routeKey: params.routeKey, nonceHash: sha256Hex(nonce) }
      });
      throw createSecurityError("REPLAY_DETECTED", "Nonce has already been consumed (replay blocked).", 409);
    }
    const existingIdem = db.prepare("SELECT idempotency_key FROM NONCES WHERE tenant_id = ? AND idempotency_key = ?").get(params.tenantId, idempotencyKey);
    if (existingIdem) {
      appendAuditEventInTx(db, {
        tenantId: params.tenantId,
        actorId: params.actorId,
        actorRole: params.actorRole,
        action: "IDEMPOTENCY_COLLISION_BLOCKED",
        targetType: "ROUTE",
        targetId: params.routeKey,
        outcome: "DENY",
        reasonCode: "IDEMPOTENCY_CONFLICT",
        payload: { routeKey: params.routeKey, idempotencyKeyHash: sha256Hex(idempotencyKey) }
      });
      throw createSecurityError(
        "IDEMPOTENCY_CONFLICT",
        "Idempotency key has already been processed.",
        409
      );
    }
    const now = nowUtcIso();
    const expiresAtUtc = new Date(Date.now() + ttl * 1e3).toISOString();
    db.prepare(
      `INSERT INTO NONCES (nonce, tenant_id, actor_id, route_key, idempotency_key, payload_hash, created_at_utc, expires_at_utc, consumed_at_utc)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(nonce, params.tenantId, params.actorId, params.routeKey, idempotencyKey, params.payloadHash, now, expiresAtUtc, now);
    return { nonce, idempotencyKey, expiresAtUtc };
  });
}
function createAccessRequest(db, params) {
  const purpose = params.purpose.trim();
  const justification = params.justification.trim();
  if (purpose.length < 8) {
    throw createSecurityError("INVALID_PURPOSE", "Purpose must be at least 8 characters.", 400);
  }
  if (params.requestType === "BREAK_GLASS" && justification.length < 25) {
    throw createSecurityError(
      "BREAK_GLASS_JUSTIFICATION_TOO_SHORT",
      "BREAK_GLASS requests require justification of at least 25 characters.",
      400
    );
  }
  return withImmediateTransaction(db, () => {
    const doc = db.prepare("SELECT doc_id, case_id, tenant_id FROM DOCUMENTS WHERE doc_id = ? AND tenant_id = ?").get(params.docId, params.actor.tenantId);
    if (!doc || doc.case_id !== params.caseId) {
      throw createSecurityError("DOCUMENT_CASE_MISMATCH", "Document does not belong to specified case.", 404);
    }
    const requestId = `req_${crypto5.randomUUID().replace(/-/g, "")}`;
    const createdAtUtc = nowUtcIso();
    const expiresAtUtc = new Date(Date.now() + (params.ttlHours ?? 24) * 3600 * 1e3).toISOString();
    const reviewStatus = params.requestType === "BREAK_GLASS" ? "PENDING_SUPERVISOR_AUDITOR" : "NOT_REQUIRED";
    db.prepare(
      `INSERT INTO ACCESS_REQUESTS (
        request_id, tenant_id, case_id, doc_id, version_id, requester_id,
        request_type, purpose, justification, status, approver_id, decision_reason,
        decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
        lock_version, created_at_utc, expires_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL, NULL, NULL, ?, NULL, NULL, 1, ?, ?)`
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
      expiresAtUtc
    );
    appendAuditEventInTx(db, {
      tenantId: params.actor.tenantId,
      caseId: params.caseId,
      actorId: params.actor.userId,
      actorRole: params.actor.role,
      action: params.requestType === "BREAK_GLASS" ? "BREAK_GLASS_REQUESTED" : "ACCESS_REQUEST_CREATED",
      targetType: "ACCESS_REQUEST",
      targetId: requestId,
      outcome: params.requestType === "BREAK_GLASS" ? "ALERT" : "INFO",
      reasonCode: params.requestType === "BREAK_GLASS" ? "MANDATORY_DUAL_REVIEW_FLAGGED" : "PENDING_APPROVAL",
      payload: {
        docId: params.docId,
        requestType: params.requestType,
        purpose,
        justificationLength: justification.length,
        reviewStatus
      }
    });
    return { requestId, status: "PENDING", reviewStatus };
  });
}
function decideAccessRequest(db, params) {
  const reason = params.reason.trim();
  if (reason.length < 5) {
    throw createSecurityError("INVALID_DECISION_REASON", "Decision reason must be at least 5 characters.", 400);
  }
  if (params.approver.role !== "SUPERVISOR" && params.approver.role !== "AUDITOR") {
    throw createSecurityError(
      "APPROVER_ROLE_FORBIDDEN",
      `Role ${params.approver.role} is not authorized to approve or deny access requests.`,
      403
    );
  }
  return withImmediateTransaction(db, () => {
    const req = db.prepare("SELECT * FROM ACCESS_REQUESTS WHERE request_id = ? AND tenant_id = ?").get(params.requestId, params.approver.tenantId);
    if (!req) {
      throw createSecurityError("ACCESS_REQUEST_NOT_FOUND", "Access request not found.", 404);
    }
    if (req.requester_id === params.approver.userId) {
      appendAuditEventInTx(db, {
        tenantId: params.approver.tenantId,
        caseId: req.case_id,
        actorId: params.approver.userId,
        actorRole: params.approver.role,
        action: "ACCESS_REQUEST_DECISION",
        targetType: "ACCESS_REQUEST",
        targetId: req.request_id,
        outcome: "DENY",
        reasonCode: "SELF_APPROVAL_FORBIDDEN",
        payload: { attemptedDecision: params.decision }
      });
      throw createSecurityError(
        "SELF_APPROVAL_FORBIDDEN",
        "Separation of Duties: requester cannot approve or deny their own request.",
        403
      );
    }
    if (req.status !== "PENDING") {
      appendAuditEventInTx(db, {
        tenantId: params.approver.tenantId,
        caseId: req.case_id,
        actorId: params.approver.userId,
        actorRole: params.approver.role,
        action: "ACCESS_REQUEST_DECISION",
        targetType: "ACCESS_REQUEST",
        targetId: req.request_id,
        outcome: "DENY",
        reasonCode: "ALREADY_TERMINAL_STATE",
        payload: { currentStatus: req.status, attemptedDecision: params.decision }
      });
      throw createSecurityError(
        "REQUEST_ALREADY_DECIDED",
        `Access request is already in terminal state: ${req.status}.`,
        409
      );
    }
    if (req.expires_at_utc <= nowUtcIso()) {
      db.prepare(
        "UPDATE ACCESS_REQUESTS SET status = 'EXPIRED', lock_version = lock_version + 1 WHERE request_id = ? AND status = 'PENDING' AND lock_version = ?"
      ).run(req.request_id, req.lock_version);
      throw createSecurityError("REQUEST_EXPIRED", "Access request has expired.", 409);
    }
    const decidedAtUtc = nowUtcIso();
    const res = db.prepare(
      `UPDATE ACCESS_REQUESTS
         SET status = ?, approver_id = ?, decision_reason = ?, decided_at_utc = ?, lock_version = lock_version + 1
         WHERE request_id = ? AND status = 'PENDING' AND lock_version = ? AND requester_id != ?`
    ).run(
      params.decision,
      params.approver.userId,
      reason,
      decidedAtUtc,
      req.request_id,
      req.lock_version,
      params.approver.userId
    );
    if (Number(res.changes) !== 1) {
      throw createSecurityError(
        "CONCURRENT_STATE_CONFLICT",
        "Concurrent modification blocked: request already transitioned.",
        409
      );
    }
    appendAuditEventInTx(db, {
      tenantId: params.approver.tenantId,
      caseId: req.case_id,
      actorId: params.approver.userId,
      actorRole: params.approver.role,
      action: params.decision === "APPROVED" ? "ACCESS_REQUEST_APPROVED" : "ACCESS_REQUEST_DENIED",
      targetType: "ACCESS_REQUEST",
      targetId: req.request_id,
      outcome: params.decision === "APPROVED" ? "ALLOW" : "DENY",
      reasonCode: params.decision === "APPROVED" ? "APPROVED_BY_AUTHORIZED_OFFICER" : "DENIED_BY_AUTHORIZED_OFFICER",
      payload: {
        docId: req.doc_id,
        requesterId: req.requester_id,
        requestType: req.request_type,
        reason,
        newLockVersion: req.lock_version + 1
      }
    });
    return {
      requestId: req.request_id,
      status: params.decision,
      decidedAtUtc,
      lockVersion: req.lock_version + 1
    };
  });
}
function recordBreakGlassReview(db, params) {
  if (params.reviewer.role !== "SUPERVISOR" && params.reviewer.role !== "AUDITOR") {
    throw createSecurityError("REVIEW_ROLE_FORBIDDEN", "Only SUPERVISOR or AUDITOR may complete break-glass review.", 403);
  }
  return withImmediateTransaction(db, () => {
    const req = db.prepare("SELECT request_id, case_id, request_type, supervisor_reviewed_by, auditor_reviewed_by, review_status FROM ACCESS_REQUESTS WHERE request_id = ? AND tenant_id = ?").get(params.requestId, params.reviewer.tenantId);
    if (!req || req.request_type !== "BREAK_GLASS") {
      throw createSecurityError("BREAK_GLASS_NOT_FOUND", "Break-glass request not found.", 404);
    }
    const sup = params.reviewer.role === "SUPERVISOR" ? params.reviewer.userId : req.supervisor_reviewed_by;
    const aud = params.reviewer.role === "AUDITOR" ? params.reviewer.userId : req.auditor_reviewed_by;
    const nextStatus = sup && aud ? "REVIEWED" : "PENDING_SUPERVISOR_AUDITOR";
    db.prepare(
      "UPDATE ACCESS_REQUESTS SET supervisor_reviewed_by = ?, auditor_reviewed_by = ?, review_status = ?, lock_version = lock_version + 1 WHERE request_id = ?"
    ).run(sup, aud, nextStatus, req.request_id);
    appendAuditEventInTx(db, {
      tenantId: params.reviewer.tenantId,
      caseId: req.case_id,
      actorId: params.reviewer.userId,
      actorRole: params.reviewer.role,
      action: "BREAK_GLASS_REVIEWED",
      targetType: "ACCESS_REQUEST",
      targetId: req.request_id,
      outcome: "INFO",
      reasonCode: nextStatus === "REVIEWED" ? "DUAL_REVIEW_COMPLETE" : "PARTIAL_REVIEW_RECORDED",
      payload: { reviewerRole: params.reviewer.role, notes: params.notes.trim(), reviewStatus: nextStatus }
    });
    return { reviewStatus: nextStatus };
  });
}

// src/server/googleAuth.ts
import crypto6 from "node:crypto";
import fs2 from "node:fs";
import path2 from "node:path";
var GOOGLE_CERTS_URL = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";
var EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
var testTokenVerifier = null;
var certCache = null;
var cachedProjectId;
function getGoogleProjectId() {
  if (process.env.FIREBASE_PROJECT_ID?.trim()) {
    return process.env.FIREBASE_PROJECT_ID.trim();
  }
  if (cachedProjectId !== void 0) return cachedProjectId;
  try {
    const cfgPath = path2.resolve(process.cwd(), "firebase-applet-config.json");
    if (!fs2.existsSync(cfgPath)) {
      cachedProjectId = null;
      return null;
    }
    const raw = JSON.parse(fs2.readFileSync(cfgPath, "utf8"));
    cachedProjectId = typeof raw.projectId === "string" && raw.projectId.trim() && typeof raw.apiKey === "string" && raw.apiKey.trim() ? raw.projectId.trim() : null;
    return cachedProjectId;
  } catch {
    cachedProjectId = null;
    return null;
  }
}
function isGoogleAuthConfigured() {
  return Boolean(testTokenVerifier && process.env.NODE_ENV !== "production" || getGoogleProjectId());
}
function decodeBase64Url(segment) {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  return Buffer.from(padded, "base64");
}
async function fetchGooglePublicCerts(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && certCache && certCache.expiresAtMs > now) {
    return certCache.certs;
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 1e4);
  try {
    const res = await fetch(GOOGLE_CERTS_URL, { signal: controller.signal });
    if (!res.ok) {
      throw createSecurityError(
        "GOOGLE_CERTS_UNAVAILABLE",
        "Could not fetch Google signing certificates to verify identity.",
        503
      );
    }
    const certs = await res.json();
    const cc = res.headers.get("cache-control") ?? "";
    const maxAgeMatch = cc.match(/max-age=(\d+)/i);
    const maxAgeSec = maxAgeMatch ? Math.min(3600 * 6, Math.max(60, Number(maxAgeMatch[1]))) : 3600;
    certCache = {
      certs,
      expiresAtMs: now + maxAgeSec * 1e3
    };
    return certs;
  } catch (err) {
    if (err && typeof err === "object" && "code" in err && err.name === "SecurityError") {
      throw err;
    }
    throw createSecurityError(
      "GOOGLE_CERTS_UNAVAILABLE",
      "Could not reach Google identity verification service. Please try again.",
      503
    );
  } finally {
    clearTimeout(timeout);
  }
}
async function verifyFirebaseIdToken(idToken) {
  const trimmed = idToken.trim();
  if (!trimmed) {
    throw createSecurityError("GOOGLE_TOKEN_MISSING", "Missing Google identity token.", 401);
  }
  if (testTokenVerifier && process.env.NODE_ENV !== "production") {
    const verified = await testTokenVerifier(trimmed);
    if (!verified.email || !EMAIL_RE.test(verified.email)) {
      throw createSecurityError("GOOGLE_EMAIL_INVALID", "Google account did not return a valid email address.", 401);
    }
    if (!verified.emailVerified) {
      throw createSecurityError(
        "GOOGLE_EMAIL_NOT_VERIFIED",
        "Your Google email address is not verified. Verify it with Google before signing in.",
        403
      );
    }
    return {
      ...verified,
      email: verified.email.toLowerCase().trim()
    };
  }
  const projectId = getGoogleProjectId();
  if (!projectId) {
    throw createSecurityError(
      "GOOGLE_AUTH_NOT_CONFIGURED",
      "Google Sign-In is not configured on this server.",
      503
    );
  }
  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    throw createSecurityError("GOOGLE_TOKEN_MALFORMED", "Google identity token is malformed.", 401);
  }
  let header;
  let payload;
  let signature;
  try {
    header = JSON.parse(decodeBase64Url(parts[0]).toString("utf8"));
    payload = JSON.parse(decodeBase64Url(parts[1]).toString("utf8"));
    signature = decodeBase64Url(parts[2]);
  } catch {
    throw createSecurityError("GOOGLE_TOKEN_MALFORMED", "Google identity token could not be decoded.", 401);
  }
  if (header.alg !== "RS256" || !header.kid || typeof header.kid !== "string") {
    throw createSecurityError("GOOGLE_TOKEN_INVALID_ALG", "Unsupported Google identity token algorithm.", 401);
  }
  let certs = await fetchGooglePublicCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await fetchGooglePublicCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw createSecurityError("GOOGLE_TOKEN_UNKNOWN_KID", "Google identity token signing key is unknown.", 401);
  }
  const signingInput = `${parts[0]}.${parts[1]}`;
  const verifier = crypto6.createVerify("RSA-SHA256");
  verifier.update(signingInput);
  verifier.end();
  const sigValid = verifier.verify(certPem, signature);
  if (!sigValid) {
    throw createSecurityError("GOOGLE_TOKEN_INVALID_SIG", "Google identity token signature verification failed.", 401);
  }
  const nowSec = Math.floor(Date.now() / 1e3);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;
  const iss = String(payload.iss ?? "");
  const aud = String(payload.aud ?? "");
  const sub = String(payload.sub ?? "").trim();
  const exp = Number(payload.exp ?? 0);
  const iat = Number(payload.iat ?? 0);
  const authTime = Number(payload.auth_time ?? 0);
  if (aud !== projectId || iss !== expectedIssuer || !sub || sub.length > 128) {
    throw createSecurityError("GOOGLE_TOKEN_INVALID_CLAIMS", "Google identity token claims do not match this app.", 401);
  }
  if (!Number.isFinite(exp) || exp <= nowSec) {
    throw createSecurityError("GOOGLE_TOKEN_EXPIRED", "Google sign-in token expired. Please try again.", 401);
  }
  if (!Number.isFinite(iat) || iat > nowSec + 60 || !Number.isFinite(authTime) || authTime > nowSec + 60) {
    throw createSecurityError("GOOGLE_TOKEN_INVALID_TIME", "Google identity token timestamps are invalid.", 401);
  }
  const email = String(payload.email ?? "").toLowerCase().trim();
  const emailVerified = payload.email_verified === true;
  if (!email || !EMAIL_RE.test(email)) {
    throw createSecurityError("GOOGLE_EMAIL_MISSING", "Google account did not supply a valid email address.", 401);
  }
  if (!emailVerified) {
    throw createSecurityError(
      "GOOGLE_EMAIL_NOT_VERIFIED",
      "Your Google email address is not verified. Verify it with Google before signing in.",
      403
    );
  }
  const firebaseClaims = payload.firebase && typeof payload.firebase === "object" ? payload.firebase : {};
  const provider = String(firebaseClaims.sign_in_provider ?? "google.com");
  const rawName = String(payload.name ?? "").trim();
  const fallbackName = email.split("@")[0].replace(/[._-]+/g, " ").trim();
  const name = (rawName || fallbackName || "Verified Officer").slice(0, 120);
  const picture = typeof payload.picture === "string" ? payload.picture : void 0;
  return {
    uid: sub,
    email,
    emailVerified: true,
    name,
    picture,
    provider
  };
}

// src/server/mailer.ts
import nodemailer from "nodemailer";
var testMailSender = null;
var EMAIL_RE2 = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
var HOST_RE = /^[A-Za-z0-9.-]+$/;
function sanitizeHeaderValue(value, fallback = "") {
  const cleaned = value.replace(/[\r\n"<>\\]/g, "").trim();
  return cleaned.length > 0 ? cleaned.slice(0, 80) : fallback;
}
function validateSmtpEnv() {
  const host = process.env.SMTP_HOST?.trim() ?? "";
  const portRaw = process.env.SMTP_PORT?.trim() || "587";
  const user = process.env.SMTP_USER?.trim() ?? "";
  const password = process.env.SMTP_PASSWORD ?? process.env.SMTP_PASS ?? "";
  const fromEmail = (process.env.SMTP_FROM_EMAIL ?? process.env.SMTP_FROM ?? "").trim();
  const fromName = sanitizeHeaderValue(process.env.SMTP_FROM_NAME ?? "", "NyayaVault");
  const missingFields = [];
  const invalidFields = [];
  if (!host) {
    missingFields.push("SMTP_HOST");
  } else if (!HOST_RE.test(host) || host.includes("..")) {
    invalidFields.push("SMTP_HOST");
  }
  const port = Number(portRaw);
  if (!/^\d+$/.test(portRaw) || !Number.isInteger(port) || port < 1 || port > 65535) {
    invalidFields.push("SMTP_PORT");
  }
  if (!user) {
    missingFields.push("SMTP_USER");
  } else if (/[\r\n]/.test(user)) {
    invalidFields.push("SMTP_USER");
  }
  if (!password) {
    missingFields.push("SMTP_PASSWORD");
  }
  if (!fromEmail) {
    missingFields.push("SMTP_FROM_EMAIL");
  } else if (!EMAIL_RE2.test(fromEmail)) {
    invalidFields.push("SMTP_FROM_EMAIL");
  }
  if (missingFields.length > 0 || invalidFields.length > 0) {
    return {
      configured: false,
      missingFields,
      invalidFields,
      config: null
    };
  }
  const secureEnv = process.env.SMTP_SECURE?.trim().toLowerCase();
  const secure = secureEnv === "true" ? true : secureEnv === "false" ? false : port === 465;
  return {
    configured: true,
    missingFields: [],
    invalidFields: [],
    config: {
      host,
      port,
      secure,
      user,
      password,
      fromEmail,
      fromName,
      fromHeader: `"${fromName}" <${fromEmail}>`
    }
  };
}
function isSmtpConfigured() {
  return Boolean(testMailSender && process.env.NODE_ENV !== "production") || validateSmtpEnv().configured;
}
function maskEmail(email) {
  const at = email.indexOf("@");
  if (at <= 1) return email;
  const local = email.slice(0, at);
  const domain = email.slice(at);
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${"*".repeat(Math.max(2, local.length - visible.length))}${domain}`;
}
function classifySmtpError(err) {
  const e = err && typeof err === "object" ? err : {};
  const code = String(e.code ?? "").toUpperCase();
  const responseCode = Number(e.responseCode ?? 0);
  const msg = String(e.message ?? "").toLowerCase();
  if (code === "EAUTH" || responseCode === 535 || responseCode === 534 || msg.includes("auth") || msg.includes("invalid login")) {
    return {
      code: "SMTP_AUTH_FAILED",
      message: "SMTP authentication failed. Verify SMTP_USER and SMTP_PASSWORD (use a Gmail App Password for Gmail)."
    };
  }
  if (code === "ECONNREFUSED" || msg.includes("econnrefused") || msg.includes("connection refused")) {
    return {
      code: "SMTP_CONNECTION_REFUSED",
      message: "Could not connect to the SMTP server (connection refused). Check SMTP_HOST and SMTP_PORT."
    };
  }
  if (code === "ENOTFOUND" || code === "EAI_AGAIN" || msg.includes("enotfound") || msg.includes("eai_again")) {
    return {
      code: "SMTP_DNS_LOOKUP_FAILED",
      message: "SMTP host could not be resolved. Verify SMTP_HOST."
    };
  }
  if (code.includes("TLS") || code.includes("CERT") || msg.includes("certificate") || msg.includes("ssl") || msg.includes("tls")) {
    return {
      code: "SMTP_TLS_ERROR",
      message: "TLS/SSL handshake failed with SMTP server. Check SMTP_PORT and SMTP_SECURE settings."
    };
  }
  if (code === "ETIMEDOUT" || code === "ESOCKET" || msg.includes("timeout")) {
    return {
      code: "SMTP_CONNECTION_TIMEOUT",
      message: "SMTP server connection timed out. Verify network access, SMTP_PORT, and SMTP_SECURE."
    };
  }
  return {
    code: "SMTP_DELIVERY_FAILED",
    message: "Could not send email via configured SMTP server. Verify SMTP settings and try again."
  };
}
function createTransporter(cfg) {
  return nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    auth: {
      user: cfg.user,
      pass: cfg.password
    },
    tls: {
      rejectUnauthorized: process.env.SMTP_ALLOW_SELF_SIGNED !== "true",
      minVersion: "TLSv1.2"
    },
    connectionTimeout: 1e4,
    greetingTimeout: 1e4,
    socketTimeout: 15e3
  });
}
async function verifySmtpConnection() {
  const start = Date.now();
  const validation = validateSmtpEnv();
  if (!validation.configured || !validation.config) {
    return {
      ok: false,
      code: "SMTP_NOT_CONFIGURED",
      message: "SMTP configuration is incomplete or invalid.",
      latencyMs: Date.now() - start,
      missingFields: validation.missingFields,
      invalidFields: validation.invalidFields
    };
  }
  const transporter = createTransporter(validation.config);
  try {
    await transporter.verify();
    return {
      ok: true,
      code: "SMTP_CONNECTED",
      message: "SMTP connection and authentication succeeded.",
      latencyMs: Date.now() - start
    };
  } catch (err) {
    const classified = classifySmtpError(err);
    return {
      ok: false,
      code: classified.code,
      message: classified.message,
      latencyMs: Date.now() - start
    };
  } finally {
    transporter.close();
  }
}
function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (ch) => {
    const map = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    };
    return map[ch] ?? ch;
  });
}
async function deliverEmail(mail) {
  if (testMailSender && process.env.NODE_ENV !== "production") {
    await testMailSender(mail);
    return;
  }
  const validation = validateSmtpEnv();
  if (!validation.configured || !validation.config) {
    const err = new Error("SMTP is not configured");
    err.code = "SMTP_NOT_CONFIGURED";
    throw err;
  }
  const transporter = createTransporter(validation.config);
  try {
    await transporter.sendMail({
      from: validation.config.fromHeader,
      to: mail.to,
      subject: sanitizeHeaderValue(mail.subject, "NyayaVault Notification"),
      text: mail.text,
      html: mail.html
    });
  } finally {
    transporter.close();
  }
}
async function sendLoginOtpEmail(params) {
  const safeName = escapeHtml(params.officerName);
  const text = [
    `NyayaVault Login Verification Code`,
    ``,
    `Officer: ${params.officerName}`,
    `Your one-time verification code (OTP) is: ${params.code}`,
    `Valid for: ${params.expiresMinutes} minutes (single use only)`,
    `Challenge ID: ${params.challengeId}`,
    ``,
    `If you did not initiate this sign-in with your camera snapshot, do not share this code.`,
    ``,
    `\u0928\u094D\u092F\u093E\u092F\u0935\u0949\u0932\u094D\u091F \u0932\u0949\u0917\u093F\u0928 \u0938\u0924\u094D\u092F\u093E\u092A\u0928 \u0915\u094B\u0921: ${params.code} (${params.expiresMinutes} \u092E\u093F\u0928\u091F \u0915\u0947 \u0932\u093F\u090F \u092E\u093E\u0928\u094D\u092F)`
  ].join("\n");
  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 520px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 8px; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 8px 0; font-size: 18px;">NyayaVault Login OTP</h2>
      <p style="margin: 0 0 16px 0; font-size: 14px; color: #334155;">Hello ${safeName}, use this one-time verification code to complete your camera-verified sign-in:</p>
      <div style="font-family: 'IBM Plex Mono', monospace; font-size: 32px; font-weight: 700; letter-spacing: 6px; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px 18px; text-align: center; color: #0f172a;">
        ${params.code}
      </div>
      <p style="margin: 16px 0 4px 0; font-size: 12px; color: #475569;">Valid for ${params.expiresMinutes} minutes \xB7 Single use only \xB7 Challenge: <code>${escapeHtml(params.challengeId)}</code></p>
      <p style="margin: 8px 0 0 0; font-size: 12px; color: #64748b;">\u0928\u094D\u092F\u093E\u092F\u0935\u0949\u0932\u094D\u091F \u0932\u0949\u0917\u093F\u0928 \u0938\u0924\u094D\u092F\u093E\u092A\u0928 \u0915\u094B\u0921 (${params.expiresMinutes} \u092E\u093F\u0928\u091F \u0915\u0947 \u0932\u093F\u090F \u092E\u093E\u0928\u094D\u092F)\u0964 \u0915\u093F\u0938\u0940 \u0915\u0947 \u0938\u093E\u0925 \u0938\u093E\u091D\u093E \u0928 \u0915\u0930\u0947\u0902\u0964</p>
    </div>
  `;
  await deliverEmail({
    to: params.to,
    subject: `NyayaVault Login OTP: ${params.code}`,
    text,
    html
  });
}
async function sendRegistrationOtpEmail(params) {
  const safeName = escapeHtml(params.officerName);
  const text = [
    `NyayaVault Account Verification Code`,
    ``,
    `Hello ${params.officerName},`,
    `Verify your email address to create your NyayaVault account.`,
    `Your one-time verification code (OTP) is: ${params.code}`,
    `Valid for: ${params.expiresMinutes} minutes (single use only)`,
    `Challenge ID: ${params.challengeId}`,
    ``,
    `Your account will NOT be created until you enter this code.`,
    ``,
    `\u0928\u094D\u092F\u093E\u092F\u0935\u0949\u0932\u094D\u091F \u0916\u093E\u0924\u093E \u0938\u0924\u094D\u092F\u093E\u092A\u0928 \u0915\u094B\u0921: ${params.code} (${params.expiresMinutes} \u092E\u093F\u0928\u091F \u0915\u0947 \u0932\u093F\u090F \u092E\u093E\u0928\u094D\u092F)`
  ].join("\n");
  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 520px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 8px; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 8px 0; font-size: 18px;">Verify Your Email \u2014 NyayaVault</h2>
      <p style="margin: 0 0 16px 0; font-size: 14px; color: #334155;">Hello ${safeName}, enter this one-time code to verify your email address and create your account:</p>
      <div style="font-family: 'IBM Plex Mono', monospace; font-size: 32px; font-weight: 700; letter-spacing: 6px; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px 18px; text-align: center; color: #0f172a;">
        ${params.code}
      </div>
      <p style="margin: 16px 0 4px 0; font-size: 12px; color: #475569;">Valid for ${params.expiresMinutes} minutes \xB7 Your account will not be created without this OTP.</p>
      <p style="margin: 8px 0 0 0; font-size: 12px; color: #64748b;">\u0928\u094D\u092F\u093E\u092F\u0935\u0949\u0932\u094D\u091F \u0916\u093E\u0924\u093E \u0938\u0924\u094D\u092F\u093E\u092A\u0928 \u0915\u094B\u0921 (${params.expiresMinutes} \u092E\u093F\u0928\u091F \u0915\u0947 \u0932\u093F\u090F \u092E\u093E\u0928\u094D\u092F)\u0964</p>
    </div>
  `;
  await deliverEmail({
    to: params.to,
    subject: `NyayaVault Verify Your Email: ${params.code}`,
    text,
    html
  });
}
async function sendPasswordResetEmail(params) {
  const safeName = escapeHtml(params.officerName);
  const safeToken = escapeHtml(params.token);
  const text = [
    `NyayaVault Password Reset`,
    ``,
    `Hello ${params.officerName},`,
    `Use this single-use token to reset your NyayaVault password:`,
    `${params.token}`,
    ``,
    `Valid for: ${params.expiresMinutes} minutes.`,
    `If you did not request a password reset, ignore this email.`
  ].join("\n");
  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 520px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 8px; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 8px 0; font-size: 18px;">NyayaVault Password Reset</h2>
      <p style="margin: 0 0 16px 0; font-size: 14px; color: #334155;">Hello ${safeName}, use this single-use recovery token to set a new password:</p>
      <div style="font-family: 'IBM Plex Mono', monospace; font-size: 14px; word-break: break-all; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px 14px; color: #0f172a;">
        ${safeToken}
      </div>
      <p style="margin: 16px 0 0 0; font-size: 12px; color: #475569;">Valid for ${params.expiresMinutes} minutes \xB7 Single use only. Completing reset revokes all active sessions.</p>
    </div>
  `;
  await deliverEmail({
    to: params.to,
    subject: "NyayaVault Password Reset Token",
    text,
    html
  });
}

// src/server/seed.ts
import crypto7 from "node:crypto";
var DEFAULT_TENANT_ID = "tenant-ind-01";
function getSeedAccountPassword() {
  return process.env.NYAYAVAULT_SEED_PASSWORD ?? "NyayaVault#2026!";
}
var SEED_USERS = [
  {
    userId: "usr-io-01",
    email: "arjun.deshmukh@nyayavault.gov.in",
    nameEn: "Insp. Arjun Deshmukh",
    nameHi: "\u0928\u093F\u0930\u0940. \u0905\u0930\u094D\u091C\u0941\u0928 \u0926\u0947\u0936\u092E\u0941\u0916",
    role: "IO",
    badgeNumber: "DL-CYB-4419",
    departmentEn: "Cyber Crime Investigation Cell",
    departmentHi: "\u0938\u093E\u0907\u092C\u0930 \u0905\u092A\u0930\u093E\u0927 \u091C\u093E\u0902\u091A \u092A\u094D\u0930\u0915\u094B\u0937\u094D\u0920",
    clearanceLevel: 3
  },
  {
    userId: "usr-prosecutor-01",
    email: "meera.iyer@nyayavault.gov.in",
    nameEn: "Adv. Meera Iyer",
    nameHi: "\u0905\u0927\u093F. \u092E\u0940\u0930\u093E \u0905\u092F\u094D\u092F\u0930",
    role: "PROSECUTOR",
    badgeNumber: "SPP-DEL-0912",
    departmentEn: "Special Public Prosecutor Office",
    departmentHi: "\u0935\u093F\u0936\u0947\u0937 \u0932\u094B\u0915 \u0905\u092D\u093F\u092F\u094B\u091C\u0915 \u0915\u093E\u0930\u094D\u092F\u093E\u0932\u092F",
    clearanceLevel: 3
  },
  {
    userId: "usr-forensic-01",
    email: "dr.vikram.nair@nyayavault.gov.in",
    nameEn: "Dr. Vikram Nair",
    nameHi: "\u0921\u0949. \u0935\u093F\u0915\u094D\u0930\u092E \u0928\u093E\u092F\u0930",
    role: "FORENSIC",
    badgeNumber: "CFSL-IND-2088",
    departmentEn: "Central Forensic Science Lab",
    departmentHi: "\u0915\u0947\u0902\u0926\u094D\u0930\u0940\u092F \u092B\u094B\u0930\u0947\u0902\u0938\u093F\u0915 \u0935\u093F\u091C\u094D\u091E\u093E\u0928 \u092A\u094D\u0930\u092F\u094B\u0917\u0936\u093E\u0932\u093E",
    clearanceLevel: 4
  },
  {
    userId: "usr-supervisor-01",
    email: "acp.kavita.rao@nyayavault.gov.in",
    nameEn: "ACP Kavita Rao",
    nameHi: "\u090F\u0938\u0940\u092A\u0940 \u0915\u0935\u093F\u0924\u093E \u0930\u093E\u0935",
    role: "SUPERVISOR",
    badgeNumber: "IPS-MH-1104",
    departmentEn: "Supervisory Oversight Directorate",
    departmentHi: "\u092A\u0930\u094D\u092F\u0935\u0947\u0915\u094D\u0937\u0940 \u0928\u093F\u0917\u0930\u093E\u0928\u0940 \u0928\u093F\u0926\u0947\u0936\u093E\u0932\u092F",
    clearanceLevel: 4
  },
  {
    userId: "usr-auditor-01",
    email: "rohit.kulkarni@nyayavault.gov.in",
    nameEn: "Rohit Kulkarni",
    nameHi: "\u0930\u094B\u0939\u093F\u0924 \u0915\u0941\u0932\u0915\u0930\u094D\u0923\u0940",
    role: "AUDITOR",
    badgeNumber: "CAG-EVD-0341",
    departmentEn: "Independent Forensic Audit Wing",
    departmentHi: "\u0938\u094D\u0935\u0924\u0902\u0924\u094D\u0930 \u092B\u094B\u0930\u0947\u0902\u0938\u093F\u0915 \u0911\u0921\u093F\u091F \u0935\u093F\u0902\u0917",
    clearanceLevel: 3
  },
  {
    userId: "usr-admin-01",
    email: "sanjay.verma@nyayavault.gov.in",
    nameEn: "Sanjay Verma",
    nameHi: "\u0938\u0902\u091C\u092F \u0935\u0930\u094D\u092E\u093E",
    role: "ADMIN",
    badgeNumber: "SYS-ADM-0007",
    departmentEn: "Vault Key & Platform Operations",
    departmentHi: "\u0935\u0949\u0932\u094D\u091F \u0915\u0941\u0902\u091C\u0940 \u090F\u0935\u0902 \u092A\u094D\u0932\u0947\u091F\u092B\u093C\u0949\u0930\u094D\u092E \u0938\u0902\u091A\u093E\u0932\u0928",
    clearanceLevel: 1
  }
];
var SEED_DOCS = [
  {
    docId: "doc-dl-001",
    caseId: "case-dl-0419",
    titleEn: "First Information Report & Seizure Memo",
    titleHi: "\u092A\u094D\u0930\u0925\u092E \u0938\u0942\u091A\u0928\u093E \u0930\u093F\u092A\u094B\u0930\u094D\u091F \u090F\u0935\u0902 \u091C\u092C\u094D\u0924\u0940 \u091C\u094D\u091E\u093E\u092A\u0928",
    docType: "FIR_MEMO",
    mimeClass: "TEXT",
    classification: "CONFIDENTIAL",
    evidenceTag: "EVD-DL-0419-A1",
    sourceDevice: "CCTNS Terminal #04, Lodhi Road PS",
    retentionRuleId: "rule-bnss-193",
    versions: [
      {
        versionId: "ver-dl-001-v1",
        versionNo: 1,
        filename: "FIR_0419_2026_seizure_v1.txt",
        mimeType: "text/plain",
        rawBody: "NYAYAVAULT RAW INTAKE\nEXIF-GPS: 28.5916N,77.2273E\nAuthor: CCTNS-Export\nFIR: FIR-2026-DL-0419\nSections: BNS 318(4), IT Act 66D\nInitial seizure of 2 hardware wallets and 1 laptop from Connaught Place.",
        sanitizedBody: "FIR: FIR-2026-DL-0419\nSections: BNS 318(4), IT Act 66D\nInitial seizure of 2 hardware wallets and 1 laptop from Connaught Place.\nWitnesses: Two independent panchas present under BNSS Section 105.",
        strippedMeta: { removedHeaders: ["EXIF-GPS", "Author"], parser: "strict-text-v1" },
        ocrText: "FIR-2026-DL-0419 registered under BNS 318(4) & IT Act 66D. Seizure memo executed under BNSS Sec 105.",
        ocrConfidence: 0.96,
        createdBy: "usr-io-01"
      },
      {
        versionId: "ver-dl-001-v2",
        versionNo: 2,
        filename: "FIR_0419_2026_seizure_v2.txt",
        mimeType: "text/plain",
        rawBody: "Producer: Scanner-FW-4.1\nFIR: FIR-2026-DL-0419 (Addendum v2)\nSections: BNS 318(4), IT Act 66D, PMLA 3\nAdded bank freeze order references for 14 mule accounts across NCR.",
        sanitizedBody: "FIR: FIR-2026-DL-0419 (Addendum v2)\nSections: BNS 318(4), IT Act 66D, PMLA 3\nAdded bank freeze order references for 14 mule accounts across NCR.",
        strippedMeta: { removedHeaders: ["Producer"], parser: "strict-text-v1" },
        ocrText: "Addendum v2 includes freeze orders for 14 mule accounts totaling INR 4.82 Crore.",
        ocrConfidence: 0.94,
        createdBy: "usr-io-01"
      }
    ]
  },
  {
    docId: "doc-dl-002",
    caseId: "case-dl-0419",
    titleEn: "UPI Transaction Trail & Mule Graph",
    titleHi: "\u092F\u0942\u092A\u0940\u0906\u0908 \u0932\u0947\u0928\u0926\u0947\u0928 \u0935\u093F\u0935\u0930\u0923 \u090F\u0935\u0902 \u0916\u093E\u0924\u093E \u0917\u094D\u0930\u093E\u092B",
    docType: "FINANCIAL_LEDGER",
    mimeClass: "JSON",
    classification: "RESTRICTED",
    evidenceTag: "EVD-DL-0419-B2",
    sourceDevice: "NPCI Forensic Export Bridge",
    retentionRuleId: "rule-bsa-63",
    versions: [
      {
        versionId: "ver-dl-002-v1",
        versionNo: 1,
        filename: "upi_mule_trail_0419.json",
        mimeType: "application/json",
        rawBody: JSON.stringify(
          {
            __meta: { exportedBy: "internal-bridge-debug", ip: "10.4.2.19" },
            caseNumber: "FIR-2026-DL-0419",
            totalAmountInr: 48215e3,
            hops: 6,
            flaggedAccounts: 14,
            statutoryCertificate: "BSA 2023 Section 63(4)"
          },
          null,
          2
        ),
        sanitizedBody: canonicalize({
          caseNumber: "FIR-2026-DL-0419",
          flaggedAccounts: 14,
          hops: 6,
          statutoryCertificate: "BSA 2023 Section 63(4)",
          totalAmountInr: 48215e3
        }),
        strippedMeta: { removedKeys: ["__meta"], parser: "strict-json-v1" },
        ocrText: "NPCI trail spans 6 layering hops across 14 flagged UPI handles; total INR 4,82,15,000.",
        ocrConfidence: 0.99,
        createdBy: "usr-forensic-01"
      }
    ]
  },
  {
    docId: "doc-dl-003",
    caseId: "case-dl-0419",
    titleEn: "Section 63 BSA Hash Certificate",
    titleHi: "\u0927\u093E\u0930\u093E 63 \u092C\u0940\u090F\u0938\u090F \u0939\u0948\u0936 \u092A\u094D\u0930\u092E\u093E\u0923\u092A\u0924\u094D\u0930",
    docType: "BSA_CERT",
    mimeClass: "TEXT",
    classification: "RESTRICTED",
    evidenceTag: "EVD-DL-0419-C1",
    sourceDevice: "CFSL Signing Workstation",
    retentionRuleId: "rule-bsa-63",
    versions: [
      {
        versionId: "ver-dl-003-v1",
        versionNo: 1,
        filename: "bsa_sec63_cert_dl0419.txt",
        mimeType: "text/plain",
        rawBody: "XMP-Tool: OfficeExport\nCERTIFICATE UNDER SECTION 63(4) BSA 2023\nCertified that electronic records extracted from Exhibit W-01 were acquired using write-blocked imaging.",
        sanitizedBody: "CERTIFICATE UNDER SECTION 63(4) BSA 2023\nCertified that electronic records extracted from Exhibit W-01 were acquired using write-blocked imaging.",
        strippedMeta: { removedHeaders: ["XMP-Tool"], parser: "strict-text-v1" },
        ocrText: "Section 63(4) BSA 2023 electronic evidence certificate executed by Dr. Vikram Nair, CFSL.",
        ocrConfidence: 0.98,
        createdBy: "usr-forensic-01"
      }
    ]
  },
  {
    docId: "doc-mh-001",
    caseId: "case-mh-0182",
    titleEn: "Forged Digital Contract Forensic Diff",
    titleHi: "\u091C\u093E\u0932\u0940 \u0921\u093F\u091C\u093F\u091F\u0932 \u0905\u0928\u0941\u092C\u0902\u0927 \u092B\u094B\u0930\u0947\u0902\u0938\u093F\u0915 \u0905\u0902\u0924\u0930 \u0930\u093F\u092A\u094B\u0930\u094D\u091F",
    docType: "FORENSIC_REPORT",
    mimeClass: "TEXT",
    classification: "CONFIDENTIAL",
    evidenceTag: "EVD-MH-0182-A1",
    sourceDevice: "CFSL Mumbai Document Lab",
    retentionRuleId: "rule-bsa-63",
    versions: [
      {
        versionId: "ver-mh-001-v1",
        versionNo: 1,
        filename: "contract_diff_mh0182_v1.txt",
        mimeType: "text/plain",
        rawBody: "Creator: PyPDF-Forge\nEXHIBIT MH-0182-A1\nIncremental PDF revision altered Clause 9 indemnity cap from INR 50 Lakh to INR 50 Crore post-signing.",
        sanitizedBody: "EXHIBIT MH-0182-A1\nIncremental PDF revision altered Clause 9 indemnity cap from INR 50 Lakh to INR 50 Crore post-signing.",
        strippedMeta: { removedHeaders: ["Creator"], parser: "strict-text-v1" },
        ocrText: "Post-signature incremental byte append detected on page 14, Clause 9 indemnity amount.",
        ocrConfidence: 0.92,
        createdBy: "usr-forensic-01"
      },
      {
        versionId: "ver-mh-001-v2",
        versionNo: 2,
        filename: "contract_diff_mh0182_v2.txt",
        mimeType: "text/plain",
        rawBody: "Producer: LabTool-v2\nEXHIBIT MH-0182-A1 (Peer Reviewed)\nConfirmed DSC timestamp skew of +11 days 4 hours against CCA root CRL.",
        sanitizedBody: "EXHIBIT MH-0182-A1 (Peer Reviewed)\nConfirmed DSC timestamp skew of +11 days 4 hours against CCA root CRL.",
        strippedMeta: { removedHeaders: ["Producer"], parser: "strict-text-v1" },
        ocrText: "Peer review validates +11d 4h DSC timestamp skew contradicting signatory hardware token logs.",
        ocrConfidence: 0.95,
        createdBy: "usr-forensic-01"
      }
    ]
  },
  {
    docId: "doc-mh-002",
    caseId: "case-mh-0182",
    titleEn: "Draft Chargesheet & Witness Matrix",
    titleHi: "\u0906\u0930\u094B\u092A\u092A\u0924\u094D\u0930 \u092E\u0938\u094C\u0926\u093E \u090F\u0935\u0902 \u0917\u0935\u093E\u0939 \u0938\u0942\u091A\u0940",
    docType: "CHARGESHEET",
    mimeClass: "TEXT",
    classification: "RESTRICTED",
    evidenceTag: "EVD-MH-0182-B1",
    sourceDevice: "SPP Drafting Terminal",
    retentionRuleId: "rule-bnss-193",
    versions: [
      {
        versionId: "ver-mh-002-v1",
        versionNo: 1,
        filename: "chargesheet_mh0182_draft.txt",
        mimeType: "text/plain",
        rawBody: "Author: DraftUser\nFINAL REPORT UNDER BNSS SECTION 193\nCase: FIR-2026-MH-0182\nWitnesses redacted per DPDP Act 2023 minimization.",
        sanitizedBody: "FINAL REPORT UNDER BNSS SECTION 193\nCase: FIR-2026-MH-0182\nWitnesses redacted per DPDP Act 2023 minimization.",
        strippedMeta: { removedHeaders: ["Author"], parser: "strict-text-v1" },
        ocrText: "BNSS Sec 193 draft report lists 8 protected witnesses and 4 digital exhibits.",
        ocrConfidence: 0.91,
        createdBy: "usr-prosecutor-01"
      }
    ]
  },
  {
    docId: "doc-ka-001",
    caseId: "case-ka-0077",
    titleEn: "SCADA Firewall PCAP Summary",
    titleHi: "\u0938\u094D\u0915\u093E\u0921\u093E \u092B\u093C\u093E\u092F\u0930\u0935\u0949\u0932 \u092A\u0948\u0915\u0947\u091F \u0935\u093F\u0936\u094D\u0932\u0947\u0937\u0923 \u0938\u093E\u0930\u093E\u0902\u0936",
    docType: "NETWORK_LOG",
    mimeClass: "JSON",
    classification: "SECRET",
    evidenceTag: "EVD-KA-0077-S1",
    sourceDevice: "CERT-In Airgapped Collector",
    retentionRuleId: "rule-dpdp-08",
    versions: [
      {
        versionId: "ver-ka-001-v1",
        versionNo: 1,
        filename: "scada_beacon_ka0077.json",
        mimeType: "application/json",
        rawBody: JSON.stringify(
          {
            __debugHost: "sensor-blr-09.local",
            caseNumber: "FIR-2026-KA-0077",
            c2Indicators: ["198.51.100.44", "203.0.113.18"],
            protocolAnomaly: "Modbus/TCP unauthorized write coil 0x05",
            severity: "CRITICAL"
          },
          null,
          2
        ),
        sanitizedBody: canonicalize({
          c2Indicators: ["198.51.100.44", "203.0.113.18"],
          caseNumber: "FIR-2026-KA-0077",
          protocolAnomaly: "Modbus/TCP unauthorized write coil 0x05",
          severity: "CRITICAL"
        }),
        strippedMeta: { removedKeys: ["__debugHost"], parser: "strict-json-v1" },
        ocrText: "Unauthorized Modbus/TCP coil write attempts traced to two external relay endpoints.",
        ocrConfidence: 0.97,
        createdBy: "usr-forensic-01"
      }
    ]
  },
  {
    docId: "doc-ka-002",
    caseId: "case-ka-0077",
    titleEn: "Volatile RAM Dump Artifact Notes",
    titleHi: "\u0930\u0948\u092E \u0921\u0902\u092A \u092B\u094B\u0930\u0947\u0902\u0938\u093F\u0915 \u0905\u0935\u0932\u094B\u0915\u0928 \u0928\u094B\u091F\u094D\u0938",
    docType: "FORENSIC_REPORT",
    mimeClass: "TEXT",
    classification: "SECRET",
    evidenceTag: "EVD-KA-0077-S2",
    sourceDevice: "CFSL Bengaluru Incident Van",
    retentionRuleId: "rule-bsa-63",
    versions: [
      {
        versionId: "ver-ka-002-v1",
        versionNo: 1,
        filename: "ram_analysis_ka0077_v1.txt",
        mimeType: "text/plain",
        rawBody: "Operator-Note: temp\nVOLATILE MEMORY TRIAGE\nIdentified fileless loader injected into telemetry daemon PID 4812.",
        sanitizedBody: "VOLATILE MEMORY TRIAGE\nIdentified fileless loader injected into telemetry daemon PID 4812.",
        strippedMeta: { removedHeaders: ["Operator-Note"], parser: "strict-text-v1" },
        ocrText: "Fileless memory-resident loader detected inside PID 4812; hashes extracted for court exhibit.",
        ocrConfidence: 0.93,
        createdBy: "usr-forensic-01"
      },
      {
        versionId: "ver-ka-002-v2",
        versionNo: 2,
        filename: "ram_analysis_ka0077_v2.txt",
        mimeType: "text/plain",
        rawBody: "Operator-Note: temp2\nVOLATILE MEMORY TRIAGE (Corroborated)\nCross-matched shellcode mutex with prior infrastructure intrusion report.",
        sanitizedBody: "VOLATILE MEMORY TRIAGE (Corroborated)\nCross-matched shellcode mutex with prior infrastructure intrusion report.",
        strippedMeta: { removedHeaders: ["Operator-Note"], parser: "strict-text-v1" },
        ocrText: "Corroborated mutex attribution across two independent telemetry relays.",
        ocrConfidence: 0.95,
        createdBy: "usr-forensic-01"
      }
    ]
  }
];
function seedDatabaseIfEmpty(db) {
  const existing = db.prepare("SELECT COUNT(*) as cnt FROM TENANTS").get();
  if (existing.cnt > 0) {
    ensureTenantKeyRing(db, DEFAULT_TENANT_ID);
    return { seeded: false };
  }
  const baseTime = Date.parse("2026-11-10T06:00:00.000Z");
  const ts = (offsetMinutes) => new Date(baseTime + offsetMinutes * 6e4).toISOString();
  const futureDate = (daysAhead) => new Date(Date.now() + daysAhead * 864e5).toISOString();
  const pastDate = (daysAgo) => new Date(Date.now() - daysAgo * 864e5).toISOString();
  withImmediateTransaction(db, () => {
    db.prepare(
      `INSERT INTO TENANTS (tenant_id, name_en, name_hi, jurisdiction, created_at_utc)
       VALUES (?, ?, ?, ?, ?)`
    ).run(
      DEFAULT_TENANT_ID,
      "National Digital Forensics Registry",
      "\u0930\u093E\u0937\u094D\u091F\u094D\u0930\u0940\u092F \u0921\u093F\u091C\u093F\u091F\u0932 \u092B\u094B\u0930\u0947\u0902\u0938\u093F\u0915 \u0930\u091C\u093F\u0938\u094D\u091F\u094D\u0930\u0940",
      "India (BNSS 2023 / BSA 2023 / IT Act 2000 / DPDP Act 2023)",
      ts(0)
    );
    ensureTenantKeyRing(db, DEFAULT_TENANT_ID);
    const passwordHash = hashPassword(getSeedAccountPassword());
    for (const u of SEED_USERS) {
      db.prepare(
        `INSERT INTO USERS (user_id, tenant_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, password_hash, status, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`
      ).run(
        u.userId,
        DEFAULT_TENANT_ID,
        u.email,
        u.nameEn,
        u.nameHi,
        u.role,
        u.badgeNumber,
        u.departmentEn,
        u.departmentHi,
        u.clearanceLevel,
        passwordHash,
        ts(1)
      );
    }
    const rules = [
      {
        ruleId: "rule-bnss-193",
        nameEn: "BNSS Section 193 Trial Retention",
        nameHi: "\u092C\u0940\u090F\u0928\u090F\u0938\u090F\u0938 \u0927\u093E\u0930\u093E 193 \u092A\u0930\u0940\u0915\u094D\u0937\u0923 \u0938\u0902\u0930\u0915\u094D\u0937\u0923",
        statuteRef: "BNSS 2023 \xA7193 / \xA7105",
        days: 3650
      },
      {
        ruleId: "rule-bsa-63",
        nameEn: "BSA Section 63 Electronic Seal Lock",
        nameHi: "\u092C\u0940\u090F\u0938\u090F \u0927\u093E\u0930\u093E 63 \u0907\u0932\u0947\u0915\u094D\u091F\u094D\u0930\u0949\u0928\u093F\u0915 \u0938\u0940\u0932 \u0932\u0949\u0915",
        statuteRef: "BSA 2023 \xA763(4)",
        days: 5475
      },
      {
        ruleId: "rule-dpdp-08",
        nameEn: "DPDP Purpose-Limited Forensic Hold",
        nameHi: "\u0921\u0940\u092A\u0940\u0921\u0940\u092A\u0940 \u0909\u0926\u094D\u0926\u0947\u0936\u094D\u092F-\u0938\u0940\u092E\u093F\u0924 \u092B\u094B\u0930\u0947\u0902\u0938\u093F\u0915 \u0939\u094B\u0932\u094D\u0921",
        statuteRef: "DPDP Act 2023 \xA78 & \xA717",
        days: 1825
      }
    ];
    for (const r of rules) {
      db.prepare(
        `INSERT INTO RETENTION_RULES (rule_id, tenant_id, name_en, name_hi, statute_ref, min_retention_days, worm_lock_required, legal_hold_override, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)`
      ).run(r.ruleId, DEFAULT_TENANT_ID, r.nameEn, r.nameHi, r.statuteRef, r.days, ts(2));
    }
    const cases = [
      {
        caseId: "case-dl-0419",
        caseNumber: "FIR-2026-DL-0419",
        titleEn: "NCR Multi-Hop UPI Syndicated Fraud",
        titleHi: "\u090F\u0928\u0938\u0940\u0906\u0930 \u092E\u0932\u094D\u091F\u0940-\u0939\u0949\u092A \u092F\u0942\u092A\u0940\u0906\u0908 \u0938\u0902\u0917\u0920\u093F\u0924 \u0927\u094B\u0916\u093E\u0927\u0921\u093C\u0940",
        summaryEn: "Coordinated cyber-enabled mule account laundering spanning 14 bank nodes and hardware wallets.",
        summaryHi: "14 \u092C\u0948\u0902\u0915 \u0916\u093E\u0924\u094B\u0902 \u0914\u0930 \u0939\u093E\u0930\u094D\u0921\u0935\u0947\u092F\u0930 \u0935\u0949\u0932\u0947\u091F \u0915\u0947 \u092E\u093E\u0927\u094D\u092F\u092E \u0938\u0947 \u0938\u0902\u0917\u0920\u093F\u0924 \u0938\u093E\u0907\u092C\u0930 \u0935\u093F\u0924\u094D\u0924\u0940\u092F \u0927\u094B\u0916\u093E\u0927\u0921\u093C\u0940\u0964",
        courtStation: "Special Court (Patiala House), New Delhi",
        statutes: ["BNS 318(4)", "IT Act 66D", "BNSS 105", "BSA 63(4)"],
        classification: "RESTRICTED",
        retentionRuleId: "rule-bnss-193",
        status: "UNDER_INVESTIGATION",
        leadIoId: "usr-io-01"
      },
      {
        caseId: "case-mh-0182",
        caseNumber: "FIR-2026-MH-0182",
        titleEn: "Post-Signature Digital Contract Forgery",
        titleHi: "\u0939\u0938\u094D\u0924\u093E\u0915\u094D\u0937\u0930 \u0909\u092A\u0930\u093E\u0902\u0924 \u0921\u093F\u091C\u093F\u091F\u0932 \u0905\u0928\u0941\u092C\u0902\u0927 \u091C\u093E\u0932\u0938\u093E\u091C\u0940",
        summaryEn: "Incremental PDF manipulation and backdated DSC timestamping altering commercial indemnity clauses.",
        summaryHi: "\u0905\u0928\u0941\u092C\u0902\u0927 \u0936\u0930\u094D\u0924\u094B\u0902 \u092E\u0947\u0902 \u0939\u0947\u0930\u092B\u0947\u0930 \u0939\u0947\u0924\u0941 \u092A\u0940\u0921\u0940\u090F\u092B \u0938\u0902\u0936\u094B\u0927\u0928 \u0914\u0930 \u0921\u0940\u090F\u0938\u0938\u0940 \u091F\u093E\u0907\u092E\u0938\u094D\u091F\u0948\u092E\u094D\u092A \u092E\u0947\u0902 \u091B\u0947\u0921\u093C\u091B\u093E\u0921\u093C\u0964",
        courtStation: "Sessions Court (Fort), Mumbai",
        statutes: ["BNS 336", "IT Act 65", "BSA 63(4)", "BNSS 193"],
        classification: "CONFIDENTIAL",
        retentionRuleId: "rule-bsa-63",
        status: "TRIAL",
        leadIoId: "usr-io-01"
      },
      {
        caseId: "case-ka-0077",
        caseNumber: "FIR-2026-KA-0077",
        titleEn: "Power Grid SCADA Intrusion Inquiry",
        titleHi: "\u092A\u093E\u0935\u0930 \u0917\u094D\u0930\u093F\u0921 \u0938\u094D\u0915\u093E\u0921\u093E \u0918\u0941\u0938\u092A\u0948\u0920 \u091C\u093E\u0902\u091A",
        summaryEn: "Unauthorized Modbus/TCP control commands and volatile memory loader recovered from regional substation.",
        summaryHi: "\u0915\u094D\u0937\u0947\u0924\u094D\u0930\u0940\u092F \u0938\u092C\u0938\u094D\u091F\u0947\u0936\u0928 \u092E\u0947\u0902 \u0905\u0928\u0927\u093F\u0915\u0943\u0924 \u092E\u094B\u0921\u092C\u0938 \u0915\u092E\u093E\u0902\u0921 \u0914\u0930 \u092E\u0947\u092E\u094B\u0930\u0940-\u0928\u093F\u0935\u093E\u0938\u0940 \u0932\u094B\u0921\u0930 \u0915\u0940 \u092C\u0930\u093E\u092E\u0926\u0917\u0940\u0964",
        courtStation: "Special Cyber Court, Bengaluru",
        statutes: ["IT Act 70", "IT Act 66F", "DPDP Act 17", "BSA 63(4)"],
        classification: "SECRET",
        retentionRuleId: "rule-dpdp-08",
        status: "OPEN",
        leadIoId: "usr-io-01"
      }
    ];
    for (const c of cases) {
      db.prepare(
        `INSERT INTO CASES (
          case_id, tenant_id, case_number, title_en, title_hi, summary_en, summary_hi,
          court_station, statutes_json, classification, legal_hold, retention_rule_id, status, lead_io_id, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`
      ).run(
        c.caseId,
        DEFAULT_TENANT_ID,
        c.caseNumber,
        c.titleEn,
        c.titleHi,
        c.summaryEn,
        c.summaryHi,
        c.courtStation,
        canonicalize(c.statutes),
        c.classification,
        c.retentionRuleId,
        c.status,
        c.leadIoId,
        ts(5)
      );
    }
    const assignments = [
      // case-dl-0419
      { id: "asgn-01", userId: "usr-io-01", caseId: "case-dl-0419", role: "IO", expires: futureDate(180) },
      { id: "asgn-02", userId: "usr-prosecutor-01", caseId: "case-dl-0419", role: "PROSECUTOR", expires: futureDate(180) },
      { id: "asgn-03", userId: "usr-forensic-01", caseId: "case-dl-0419", role: "FORENSIC", expires: futureDate(180) },
      { id: "asgn-04", userId: "usr-supervisor-01", caseId: "case-dl-0419", role: "SUPERVISOR", expires: futureDate(365) },
      { id: "asgn-05", userId: "usr-auditor-01", caseId: "case-dl-0419", role: "AUDITOR", expires: futureDate(365) },
      // case-mh-0182
      { id: "asgn-06", userId: "usr-io-01", caseId: "case-mh-0182", role: "IO", expires: futureDate(120) },
      { id: "asgn-07", userId: "usr-prosecutor-01", caseId: "case-mh-0182", role: "PROSECUTOR", expires: futureDate(120) },
      { id: "asgn-08", userId: "usr-forensic-01", caseId: "case-mh-0182", role: "FORENSIC", expires: futureDate(120) },
      { id: "asgn-09", userId: "usr-supervisor-01", caseId: "case-mh-0182", role: "SUPERVISOR", expires: futureDate(365) },
      // case-ka-0077 (restricted: IO NOT assigned; Prosecutor assignment EXPIRED)
      { id: "asgn-10", userId: "usr-forensic-01", caseId: "case-ka-0077", role: "FORENSIC", expires: futureDate(90) },
      { id: "asgn-11", userId: "usr-supervisor-01", caseId: "case-ka-0077", role: "SUPERVISOR", expires: futureDate(365) },
      { id: "asgn-12", userId: "usr-prosecutor-01", caseId: "case-ka-0077", role: "PROSECUTOR", expires: pastDate(10) }
    ];
    for (const a of assignments) {
      db.prepare(
        `INSERT INTO CASE_ASSIGNMENTS (assignment_id, tenant_id, user_id, case_id, assignment_role, granted_by, granted_at_utc, expires_at_utc, revoked_at_utc)
         VALUES (?, ?, ?, ?, ?, 'usr-supervisor-01', ?, ?, NULL)`
      ).run(a.id, DEFAULT_TENANT_ID, a.userId, a.caseId, a.role, ts(8), a.expires);
    }
    let auditOffset = 15;
    let versionCount = 0;
    appendAuditEventInTx(db, {
      tenantId: DEFAULT_TENANT_ID,
      actorId: "usr-admin-01",
      actorRole: "ADMIN",
      action: "TENANT_KEYRING_INITIALIZED",
      targetType: "KEY_RING",
      targetId: "kek-v1",
      outcome: "INFO",
      reasonCode: "DOMAIN_SEPARATED_KEYS_ACTIVE",
      payload: {
        kekId: "kek-v1",
        signingKids: ["sig-ingest-v1", "sig-checkpoint-v1", "sig-manifest-v1"]
      },
      createdAtUtc: ts(10)
    });
    for (const spec of SEED_DOCS) {
      const wormUntil = futureDate(3650);
      db.prepare(
        `INSERT INTO DOCUMENTS (
          doc_id, tenant_id, case_id, title_en, title_hi, doc_type, mime_class,
          classification, legal_hold, worm_locked_until_utc, retention_rule_id,
          evidence_tag, source_device, created_by, current_version_id, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, ?)`
      ).run(
        spec.docId,
        DEFAULT_TENANT_ID,
        spec.caseId,
        spec.titleEn,
        spec.titleHi,
        spec.docType,
        spec.mimeClass,
        spec.classification,
        wormUntil,
        spec.retentionRuleId,
        spec.evidenceTag,
        spec.sourceDevice,
        spec.versions[0].createdBy,
        ts(auditOffset)
      );
      let latestVersionId = "";
      for (const v of spec.versions) {
        const rawBytes = Buffer.from(v.rawBody, "utf8");
        const sanitizedBytes = Buffer.from(v.sanitizedBody, "utf8");
        const rawSha256 = sha256Hex(rawBytes);
        const sanitizedSha256 = sha256Hex(sanitizedBytes);
        const env = encryptDocumentPayload(db, {
          tenantId: DEFAULT_TENANT_ID,
          caseId: spec.caseId,
          docId: spec.docId,
          versionId: v.versionId,
          mimeClass: spec.mimeClass,
          plaintext: sanitizedBytes
        });
        const ocrEnc = encryptAuxTextWithVersionDek(db, {
          tenantId: DEFAULT_TENANT_ID,
          docId: spec.docId,
          versionId: v.versionId,
          dekKekId: env.dekKekId,
          wrappedDekB64: env.wrappedDekB64,
          dekWrapIvB64: env.dekWrapIvB64,
          dekWrapTagB64: env.dekWrapTagB64,
          text: v.ocrText
        });
        const sealedAt = ts(auditOffset);
        const seal = signCanonicalPayload(db, {
          tenantId: DEFAULT_TENANT_ID,
          domain: "INGEST_SEAL",
          payload: {
            aad: env.aadString,
            case_id: spec.caseId,
            doc_id: spec.docId,
            kek_id: env.dekKekId,
            mime_class: spec.mimeClass,
            raw_sha256: rawSha256,
            sanitized_sha256: sanitizedSha256,
            sealed_at_utc: sealedAt,
            tenant_id: DEFAULT_TENANT_ID,
            version_id: v.versionId
          },
          refType: "DOC_VERSION",
          refId: v.versionId,
          signedAtUtc: sealedAt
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
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          v.versionId,
          spec.docId,
          DEFAULT_TENANT_ID,
          spec.caseId,
          v.versionNo,
          v.filename,
          v.mimeType,
          spec.mimeClass,
          sanitizedBytes.length,
          rawSha256,
          sanitizedSha256,
          canonicalize(v.strippedMeta),
          env.ciphertextB64,
          env.ivB64,
          env.authTagB64,
          env.wrappedDekB64,
          env.dekWrapIvB64,
          env.dekWrapTagB64,
          env.dekKekId,
          env.aadString,
          ocrEnc.ocrCiphertextB64,
          ocrEnc.ocrIvB64,
          ocrEnc.ocrTagB64,
          v.ocrConfidence,
          v.createdBy,
          sealedAt,
          seal.sigId,
          v.createdBy,
          sealedAt
        );
        latestVersionId = v.versionId;
        versionCount++;
        appendAuditEventInTx(db, {
          tenantId: DEFAULT_TENANT_ID,
          caseId: spec.caseId,
          actorId: v.createdBy,
          actorRole: v.createdBy === "usr-forensic-01" ? "FORENSIC" : v.createdBy === "usr-prosecutor-01" ? "PROSECUTOR" : "IO",
          action: "DOCUMENT_INGEST_SEALED",
          targetType: "DOC_VERSION",
          targetId: v.versionId,
          outcome: "ALLOW",
          reasonCode: "DUAL_HASH_AND_ED25519_SEAL_VERIFIED",
          payload: {
            docId: spec.docId,
            versionNo: v.versionNo,
            rawSha256,
            sanitizedSha256,
            kekId: env.dekKekId,
            ingestSealSigId: seal.sigId
          },
          createdAtUtc: sealedAt
        });
        if (versionCount === 4) {
          createAuditCheckpointInTx(db, DEFAULT_TENANT_ID, ts(auditOffset + 1));
        } else if (versionCount === 8) {
          createAuditCheckpointInTx(db, DEFAULT_TENANT_ID, ts(auditOffset + 1));
        }
        auditOffset += 4;
      }
      db.prepare("UPDATE DOCUMENTS SET current_version_id = ? WHERE doc_id = ?").run(latestVersionId, spec.docId);
    }
    const extraEvents = [
      {
        caseId: "case-dl-0419",
        actorId: "usr-prosecutor-01",
        actorRole: "PROSECUTOR",
        action: "DOCUMENT_WATERMARKED_PREVIEW",
        targetType: "DOC_VERSION",
        targetId: "ver-dl-002-v1",
        outcome: "ALLOW",
        reasonCode: "ALLOW_ALL_GATES",
        payload: { purpose: "Chargesheet evidentiary review under BNSS 193" }
      },
      {
        caseId: "case-ka-0077",
        actorId: "usr-io-01",
        actorRole: "IO",
        action: "ABAC_POLICY_EVALUATION",
        targetType: "DOC_VERSION",
        targetId: "ver-ka-001-v1",
        outcome: "DENY",
        reasonCode: "CROSS_CASE_READ_DENY",
        payload: { attemptedAction: "READ_PAYLOAD", reason: "Unassigned to FIR-2026-KA-0077" }
      },
      {
        caseId: "case-dl-0419",
        actorId: "usr-admin-01",
        actorRole: "ADMIN",
        action: "PAYLOAD_DECRYPT_ATTEMPT",
        targetType: "DOC_VERSION",
        targetId: "ver-dl-001-v2",
        outcome: "DENY",
        reasonCode: "ADMIN_DECRYPT_FORBIDDEN",
        payload: { enforcedInvariant: "SEPARATION_OF_DUTIES" }
      },
      {
        caseId: "case-mh-0182",
        actorId: "usr-forensic-01",
        actorRole: "FORENSIC",
        action: "LEGAL_HOLD_VERIFIED",
        targetType: "DOCUMENT",
        targetId: "doc-mh-001",
        outcome: "INFO",
        reasonCode: "WORM_RETENTION_ACTIVE",
        payload: { statute: "BSA 2023 \xA763(4)" }
      }
    ];
    for (const ev of extraEvents) {
      appendAuditEventInTx(db, {
        tenantId: DEFAULT_TENANT_ID,
        ...ev,
        createdAtUtc: ts(auditOffset)
      });
      auditOffset += 3;
    }
    db.prepare(
      `INSERT INTO ACCESS_REQUESTS (
        request_id, tenant_id, case_id, doc_id, version_id, requester_id,
        request_type, purpose, justification, status, approver_id, decision_reason,
        decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
        lock_version, created_at_utc, expires_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, 'EXPORT', ?, ?, 'PENDING', NULL, NULL, NULL, 'NOT_REQUIRED', NULL, NULL, 1, ?, ?)`
    ).run(
      "req-pending-export-01",
      DEFAULT_TENANT_ID,
      "case-dl-0419",
      "doc-dl-002",
      "ver-dl-002-v1",
      "usr-prosecutor-01",
      "Court submission bundle for Patiala House remand hearing",
      "Required for certified filing alongside BSA 63(4) certificate.",
      ts(auditOffset),
      futureDate(14)
    );
    db.prepare(
      `INSERT INTO ACCESS_REQUESTS (
        request_id, tenant_id, case_id, doc_id, version_id, requester_id,
        request_type, purpose, justification, status, approver_id, decision_reason,
        decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
        lock_version, created_at_utc, expires_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, 'BREAK_GLASS', ?, ?, 'PENDING', NULL, NULL, NULL, 'PENDING_SUPERVISOR_AUDITOR', NULL, NULL, 1, ?, ?)`
    ).run(
      "req-pending-bg-02",
      DEFAULT_TENANT_ID,
      "case-ka-0077",
      "doc-ka-001",
      "ver-ka-001-v1",
      "usr-io-01",
      "Urgent threat correlation across NCR and Bengaluru substations",
      "Active grid containment requires immediate review of SCADA Modbus IOC payload prior to court recess.",
      ts(auditOffset + 1),
      futureDate(7)
    );
    appendAuditEventInTx(db, {
      tenantId: DEFAULT_TENANT_ID,
      caseId: "case-ka-0077",
      actorId: "usr-io-01",
      actorRole: "IO",
      action: "BREAK_GLASS_REQUESTED",
      targetType: "ACCESS_REQUEST",
      targetId: "req-pending-bg-02",
      outcome: "ALERT",
      reasonCode: "MANDATORY_DUAL_REVIEW_FLAGGED",
      payload: { docId: "doc-ka-001", reviewStatus: "PENDING_SUPERVISOR_AUDITOR" },
      createdAtUtc: ts(auditOffset + 2)
    });
    createAuditCheckpointInTx(db, DEFAULT_TENANT_ID, ts(auditOffset + 3));
  });
  void nowUtcIso;
  void crypto7;
  return { seeded: true };
}

// src/server/app.ts
function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const pair of cookieHeader.split(";")) {
    const idx = pair.indexOf("=");
    if (idx <= 0) continue;
    const key = pair.slice(0, idx).trim();
    const val = decodeURIComponent(pair.slice(idx + 1).trim());
    out[key] = val;
  }
  return out;
}
function setSessionCookie(res, rawToken) {
  res.setHeader(
    "Set-Cookie",
    `nv_session=${encodeURIComponent(rawToken)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL_SECONDS}`
  );
}
function clearSessionCookie(res) {
  res.setHeader(
    "Set-Cookie",
    "nv_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
  );
}
function getClientErrorPayload(err) {
  if (err && typeof err === "object" && "statusCode" in err && "code" in err) {
    const se = err;
    return {
      status: se.statusCode || 500,
      body: {
        error: se.message,
        code: se.code,
        ...se.details ? { details: se.details } : {}
      }
    };
  }
  if (err instanceof z.ZodError) {
    return {
      status: 400,
      body: {
        error: "Request validation failed.",
        code: "VALIDATION_ERROR",
        issues: err.issues.map((i) => ({ path: i.path.join("."), message: i.message }))
      }
    };
  }
  const message = err instanceof Error ? err.message : "Internal server error";
  if (message.includes("LEGAL_HOLD_ACTIVE")) {
    return { status: 423, body: { error: "Deletion blocked: LEGAL_HOLD is active.", code: "LEGAL_HOLD_ACTIVE" } };
  }
  if (message.includes("WORM_LOCK_ACTIVE") || message.includes("DOC_VERSIONS_WORM_PROTECTED")) {
    return { status: 423, body: { error: "Deletion blocked: WORM retention lock active.", code: "WORM_LOCK_ACTIVE" } };
  }
  return { status: 500, body: { error: message, code: "INTERNAL_ERROR" } };
}
function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res)).catch(next);
  };
}
var activeTamperSnapshot = null;
function createNyayaVaultApp(db) {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  const googleProjectId = getGoogleProjectId();
  const firebaseOrigin = googleProjectId ? `https://${googleProjectId}.firebaseapp.com` : "";
  app.use((req, res, next) => {
    const scriptSrc = [
      "'self'",
      "'unsafe-inline'",
      "https://apis.google.com",
      "https://accounts.google.com"
    ].join(" ");
    const connectSrc = [
      "'self'",
      "https://identitytoolkit.googleapis.com",
      "https://securetoken.googleapis.com",
      "https://www.googleapis.com",
      "https://accounts.google.com",
      "https://apis.google.com",
      firebaseOrigin
    ].filter(Boolean).join(" ");
    const frameSrc = ["'self'", "https://accounts.google.com", firebaseOrigin].filter(Boolean).join(" ");
    res.setHeader(
      "Content-Security-Policy",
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
        "form-action 'self'"
      ].join("; ")
    );
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "camera=(self), microphone=(), geolocation=(), interest-cohort=()");
    if (req.path.startsWith("/api/")) {
      res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
      res.setHeader("Pragma", "no-cache");
    }
    next();
  });
  app.use(express.json({ limit: "8mb" }));
  function verifyOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return;
    try {
      const originHost = new URL(origin).host.toLowerCase();
      const forwardedHost = String(req.headers["x-forwarded-host"] ?? "").split(",")[0].trim().toLowerCase();
      const host = String(req.headers.host ?? "").toLowerCase();
      if (originHost !== host && (!forwardedHost || originHost !== forwardedHost)) {
        throw createSecurityError("ORIGIN_MISMATCH", `Cross-origin request rejected (${originHost}).`, 403);
      }
    } catch (err) {
      if (err.name === "SecurityError") throw err;
      throw createSecurityError("INVALID_ORIGIN", "Malformed Origin header.", 403);
    }
  }
  function extractRawSession(req) {
    const cookies = parseCookies(req.headers.cookie);
    if (cookies.nv_session) return cookies.nv_session;
    const auth = req.headers.authorization;
    if (auth && auth.startsWith("Bearer ")) {
      return auth.slice(7).trim();
    }
    return null;
  }
  const SKIP_ACTION_PATHS = /* @__PURE__ */ new Set([
    "/api/auth/session-ping",
    "/api/auth/me",
    "/api/auth/sessions",
    "/api/auth/login-history",
    "/api/auth/logout",
    "/api/health"
  ]);
  function requireAuth(req, res, next) {
    const raw = extractRawSession(req);
    if (!raw) {
      next(createSecurityError("UNAUTHENTICATED", "Authentication required.", 401));
      return;
    }
    const session = lookupSession(db, raw);
    if (!session) {
      next(createSecurityError("SESSION_INVALID_OR_EXPIRED", "Session is invalid, expired, or revoked.", 401));
      return;
    }
    req.vaultActor = session.actor;
    req.vaultCsrfHash = session.csrfTokenHash;
    req.vaultSessionRaw = raw;
    const reqPath = req.path;
    const reqMethod = req.method;
    if (!SKIP_ACTION_PATHS.has(reqPath)) {
      res.on("finish", () => {
        try {
          recordSessionActivity(db, {
            sessionIdHash: session.actor.sessionIdHash,
            tenantId: session.actor.tenantId,
            userId: session.actor.userId,
            activityType: "ACTION",
            routeOrAction: `${reqMethod} ${reqPath}`,
            detail: `status=${res.statusCode}`
          });
        } catch {
        }
      });
    }
    next();
  }
  function requireCsrfAndOrigin(req, _res, next) {
    try {
      verifyOrigin(req);
      const token = String(req.headers["x-csrf-token"] ?? "");
      if (!token || !req.vaultCsrfHash || !constantTimeEqualHex(sha256Hex(token), req.vaultCsrfHash)) {
        throw createSecurityError("CSRF_TOKEN_INVALID", "Missing or invalid X-CSRF-Token header.", 403);
      }
      next();
    } catch (err) {
      next(err);
    }
  }
  function enforceReplayGuard(req, routeKey, bodyObj) {
    const actor = req.vaultActor;
    const nonce = String(req.headers["x-request-nonce"] ?? "");
    const idempotencyKey = String(req.headers["idempotency-key"] ?? "");
    reserveNonceAndIdempotency(db, {
      nonce,
      tenantId: actor.tenantId,
      actorId: actor.userId,
      actorRole: actor.role,
      routeKey,
      idempotencyKey,
      payloadHash: sha256Hex(canonicalize(bodyObj ?? {})),
      ttlSeconds: 120
    });
  }
  function getDirectoryUsers(tenantId) {
    return db.prepare(
      `SELECT user_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, status
         FROM USERS WHERE tenant_id = ? ORDER BY clearance_level DESC, role ASC`
    ).all(tenantId);
  }
  app.get("/api/health", (_req, res) => {
    res.json({
      ok: true,
      service: "NyayaVault",
      nodeEnv: process.env.NODE_ENV ?? "development",
      devTamperEnabled: process.env.NODE_ENV !== "production",
      timestampUtc: nowUtcIso()
    });
  });
  function sanitizeMandatorySnapshot(snapshotBase64, snapshotMimeType) {
    const b64 = snapshotBase64?.trim();
    if (!b64) {
      throw createSecurityError(
        "CAMERA_REQUIRED",
        "A live camera verification photo is mandatory to sign in or register.",
        400
      );
    }
    const rawBuf = Buffer.from(b64.replace(/^data:image\/(jpeg|png);base64,/, ""), "base64");
    if (rawBuf.length === 0 || rawBuf.length > 12e5) {
      throw createSecurityError("INVALID_SNAPSHOT_SIZE", "Camera snapshot must be between 1 byte and 1.2 MB.", 400);
    }
    const isPng = rawBuf.length >= 8 && rawBuf[0] === 137 && rawBuf[1] === 80 && rawBuf[2] === 78 && rawBuf[3] === 71;
    const ext = isPng ? "png" : "jpg";
    const declaredMime = snapshotMimeType === "image/png" || isPng ? "image/png" : "image/jpeg";
    const clean = validateAndSanitizeIntake({
      filename: `login_capture.${ext}`,
      declaredMimeType: declaredMime,
      rawBytes: rawBuf
    });
    if (clean.mimeClass !== "IMAGE") {
      throw createSecurityError("INVALID_SNAPSHOT_TYPE", "Camera snapshot must be a valid JPEG or PNG image.", 400);
    }
    return clean;
  }
  function insertEncryptedLoginSnapshot(params) {
    const sessionIdHash = sha256Hex(params.sessionToken);
    const enc = encryptLoginSnapshot(db, {
      tenantId: params.tenantId,
      userId: params.userId,
      sessionIdHash,
      plaintext: params.plaintext
    });
    const snapshotId = `snp_${crypto8.randomUUID().replace(/-/g, "").slice(0, 14)}`;
    db.prepare(
      `INSERT INTO LOGIN_SNAPSHOTS (
        snapshot_id, tenant_id, user_id, session_id_hash, mime_type, size_bytes, sha256,
        ciphertext_b64, iv_b64, auth_tag_b64, wrapped_dek_b64, dek_wrap_iv_b64, dek_wrap_tag_b64,
        dek_kek_id, aad_string, captured_at_utc
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
      nowUtcIso()
    );
    return { snapshotId, sha256: params.sha256, mimeType: params.mimeType };
  }
  function computeOtpHash(challengeId, otpSalt, otp) {
    return sha256Hex(`${challengeId}:${otpSalt}:${otp}`);
  }
  app.get("/api/auth/email-status", (_req, res) => {
    const validation = validateSmtpEnv();
    const configured = isSmtpConfigured();
    res.json({
      smtpConfigured: configured,
      googleAuthEnabled: isGoogleAuthConfigured(),
      missingFields: configured ? [] : validation.missingFields,
      invalidFields: configured ? [] : validation.invalidFields
    });
  });
  app.post(
    "/api/auth/google",
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({
        idToken: z.string().min(10).max(8192),
        department: z.string().min(2).max(120).optional(),
        snapshotBase64: z.string().optional(),
        snapshotMimeType: z.enum(["image/jpeg", "image/png"]).optional()
      }).parse(req.body);
      const cleanSnap = sanitizeMandatorySnapshot(parsed.snapshotBase64, parsed.snapshotMimeType);
      const identity = await verifyFirebaseIdToken(parsed.idToken);
      const now = nowUtcIso();
      const dept = (parsed.department?.trim() || "Investigation Unit").slice(0, 120);
      const outcome = withImmediateTransaction(db, () => {
        let user = db.prepare("SELECT user_id, tenant_id, role, clearance_level, name_en, name_hi, email, badge_number, status FROM USERS WHERE email = ?").get(identity.email);
        let isNewUser = false;
        if (user) {
          if (user.status !== "ACTIVE") {
            return { error: createSecurityError("USER_NOT_ACTIVE", "Account is not active.", 403) };
          }
        } else {
          isNewUser = true;
          const userId = `usr_${crypto8.randomUUID().replace(/-/g, "").slice(0, 12)}`;
          const badge = `OFF-G${crypto8.randomBytes(2).toString("hex").toUpperCase()}-${(/* @__PURE__ */ new Date()).getFullYear()}`;
          const randomPasswordHash = hashPassword(crypto8.randomBytes(32).toString("base64url"));
          db.prepare(
            `INSERT INTO USERS (user_id, tenant_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, password_hash, status, created_at_utc)
             VALUES (?, ?, ?, ?, ?, 'IO', ?, ?, ?, 2, ?, 'ACTIVE', ?)`
          ).run(userId, DEFAULT_TENANT_ID, identity.email, identity.name, identity.name, badge, dept, dept, randomPasswordHash, now);
          user = {
            user_id: userId,
            tenant_id: DEFAULT_TENANT_ID,
            role: "IO",
            clearance_level: 2,
            name_en: identity.name,
            name_hi: identity.name,
            email: identity.email,
            badge_number: badge,
            status: "ACTIVE"
          };
        }
        const sess = createSession(db, user.user_id, user.tenant_id);
        const snap = insertEncryptedLoginSnapshot({
          tenantId: user.tenant_id,
          userId: user.user_id,
          sessionToken: sess.rawSessionToken,
          plaintext: cleanSnap.sanitizedBytes,
          mimeType: cleanSnap.mimeType === "image/png" ? "image/png" : "image/jpeg",
          sizeBytes: cleanSnap.sanitizedSizeBytes,
          sha256: cleanSnap.sanitizedSha256
        });
        return { ok: true, user, isNewUser, sess, snap };
      });
      if ("error" in outcome && outcome.error) {
        throw outcome.error;
      }
      setSessionCookie(res, outcome.sess.rawSessionToken);
      if (outcome.isNewUser) {
        appendAuditEvent(db, {
          tenantId: outcome.user.tenant_id,
          actorId: outcome.user.user_id,
          actorRole: outcome.user.role,
          action: "GOOGLE_USER_REGISTERED",
          targetType: "USER",
          targetId: outcome.user.user_id,
          outcome: "ALLOW",
          reasonCode: "GOOGLE_VERIFIED_SIGNUP",
          payload: {
            email: outcome.user.email,
            provider: identity.provider,
            snapshotId: outcome.snap.snapshotId,
            hasCameraCapture: true
          }
        });
      }
      appendAuditEvent(db, {
        tenantId: outcome.user.tenant_id,
        actorId: outcome.user.user_id,
        actorRole: outcome.user.role,
        action: "SESSION_LOGIN",
        targetType: "USER",
        targetId: outcome.user.user_id,
        outcome: "ALLOW",
        reasonCode: "GOOGLE_VERIFIED_AND_CAMERA_OK",
        payload: {
          email: outcome.user.email,
          provider: identity.provider,
          snapshotId: outcome.snap.snapshotId,
          snapshotSha256: outcome.snap.sha256,
          isNewUser: outcome.isNewUser,
          hasCameraCapture: true
        }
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
          badgeNumber: outcome.user.badge_number
        },
        csrfToken: outcome.sess.rawCsrfToken,
        sessionToken: outcome.sess.rawSessionToken,
        snapshotId: outcome.snap.snapshotId,
        isNewUser: outcome.isNewUser,
        authMethod: "GOOGLE"
      });
    })
  );
  app.post(
    "/api/admin/smtp/verify",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler(async (req, res) => {
      const actor = req.vaultActor;
      if (actor.role !== "ADMIN") {
        throw createSecurityError("ADMIN_ROLE_REQUIRED", "Only ADMIN may run the SMTP connection check.", 403);
      }
      const result = await verifySmtpConnection();
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "SMTP_CONNECTION_CHECK",
        targetType: "SYSTEM",
        targetId: "SMTP",
        outcome: result.ok ? "ALLOW" : "DENY",
        reasonCode: result.code,
        payload: { latencyMs: result.latencyMs, missingFields: result.missingFields ?? [], invalidFields: result.invalidFields ?? [] }
      });
      res.status(result.ok ? 200 : 503).json(result);
    })
  );
  app.post(
    "/api/auth/login",
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({
        email: z.string().email(),
        password: z.string().min(1),
        snapshotBase64: z.string().optional(),
        snapshotMimeType: z.enum(["image/jpeg", "image/png"]).optional()
      }).parse(req.body);
      const normalizedEmail = parsed.email.toLowerCase().trim();
      const user = db.prepare("SELECT * FROM USERS WHERE email = ? AND status = ?").get(normalizedEmail, "ACTIVE");
      if (!parsed.snapshotBase64?.trim()) {
        appendAuditEvent(db, {
          tenantId: user?.tenant_id ?? DEFAULT_TENANT_ID,
          actorId: user?.user_id ?? "unknown",
          actorRole: user?.role ?? "SYSTEM",
          action: "SESSION_LOGIN_FAILED",
          targetType: "USER",
          targetId: normalizedEmail,
          outcome: "DENY",
          reasonCode: "CAMERA_SNAPSHOT_REQUIRED",
          payload: { email: normalizedEmail, hasCameraCapture: false }
        });
        throw createSecurityError(
          "CAMERA_REQUIRED",
          "A live camera verification photo is mandatory to sign in.",
          400
        );
      }
      if (!user || !verifyPassword(parsed.password, user.password_hash)) {
        appendAuditEvent(db, {
          tenantId: user?.tenant_id ?? DEFAULT_TENANT_ID,
          actorId: user?.user_id ?? "unknown",
          actorRole: user?.role ?? "SYSTEM",
          action: "SESSION_LOGIN_FAILED",
          targetType: "USER",
          targetId: normalizedEmail,
          outcome: "DENY",
          reasonCode: "INVALID_CREDENTIALS",
          payload: { email: normalizedEmail, hasCameraCapture: true }
        });
        throw createSecurityError("INVALID_CREDENTIALS", "Invalid email or password.", 401);
      }
      const cleanSnap = sanitizeMandatorySnapshot(parsed.snapshotBase64, parsed.snapshotMimeType);
      const challengeId = `otp_${crypto8.randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const otpSalt = crypto8.randomBytes(16).toString("hex");
      const otpCode = String(crypto8.randomInt(1e5, 1e6));
      const otpHash = computeOtpHash(challengeId, otpSalt, otpCode);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 6e4).toISOString();
      const pendingEnc = encryptLoginSnapshot(db, {
        tenantId: user.tenant_id,
        userId: user.user_id,
        sessionIdHash: challengeId,
        plaintext: cleanSnap.sanitizedBytes
      });
      const smtpReady = isSmtpConfigured();
      if (!smtpReady) {
        appendAuditEvent(db, {
          tenantId: user.tenant_id,
          actorId: user.user_id,
          actorRole: user.role,
          action: "LOGIN_OTP_FAILED",
          targetType: "USER",
          targetId: user.user_id,
          outcome: "DENY",
          reasonCode: "SMTP_NOT_CONFIGURED",
          payload: { email: user.email, hasCameraCapture: true }
        });
        throw createSecurityError(
          "SMTP_NOT_CONFIGURED",
          "Real email OTP server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, SMTP_FROM_NAME) is not configured. Login is blocked until SMTP is configured.",
          503
        );
      }
      try {
        await sendLoginOtpEmail({
          to: user.email,
          code: otpCode,
          officerName: user.name_en,
          expiresMinutes: 5,
          challengeId
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        appendAuditEvent(db, {
          tenantId: user.tenant_id,
          actorId: user.user_id,
          actorRole: user.role,
          action: "LOGIN_OTP_FAILED",
          targetType: "USER",
          targetId: user.user_id,
          outcome: "DENY",
          reasonCode: classified.code,
          payload: { email: user.email, challengeId }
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
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 5, ?, ?, ?, NULL)`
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
        expiresAtUtc
      );
      appendAuditEvent(db, {
        tenantId: user.tenant_id,
        actorId: user.user_id,
        actorRole: user.role,
        action: "LOGIN_OTP_ISSUED",
        targetType: "USER",
        targetId: user.user_id,
        outcome: "INFO",
        reasonCode: "OTP_SENT_SMTP",
        payload: {
          email: user.email,
          challengeId,
          delivery: "SMTP",
          hasCameraCapture: true,
          snapshotSha256: cleanSnap.sanitizedSha256,
          expiresAtUtc
        }
      });
      res.json({
        otpRequired: true,
        challengeId,
        maskedEmail: maskEmail(user.email),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: "SMTP"
      });
    })
  );
  app.post(
    "/api/auth/login/verify-otp",
    asyncHandler((req, res) => {
      verifyOrigin(req);
      const parsed = z.object({
        challengeId: z.string().min(8),
        otp: z.string().regex(/^\d{6}$/, "OTP must be a 6-digit number.")
      }).parse(req.body);
      const now = nowUtcIso();
      const outcome = withImmediateTransaction(db, () => {
        const ch = db.prepare("SELECT * FROM LOGIN_OTP_CHALLENGES WHERE challenge_id = ?").get(parsed.challengeId);
        if (!ch) {
          return { error: createSecurityError("OTP_CHALLENGE_NOT_FOUND", "OTP challenge not found.", 400) };
        }
        if (ch.consumed_at_utc !== null) {
          return { error: createSecurityError("OTP_ALREADY_USED", "This OTP challenge was already used.", 409) };
        }
        if (ch.expires_at_utc <= now) {
          return { error: createSecurityError("OTP_EXPIRED", "OTP has expired. Please sign in again.", 409) };
        }
        if (ch.attempts >= ch.max_attempts) {
          return { error: createSecurityError("OTP_MAX_ATTEMPTS", "Too many invalid OTP attempts. Please restart login.", 429) };
        }
        const expected = computeOtpHash(ch.challenge_id, ch.otp_salt, parsed.otp);
        if (!constantTimeEqualHex(expected, ch.otp_hash)) {
          const nextAttempts = ch.attempts + 1;
          db.prepare("UPDATE LOGIN_OTP_CHALLENGES SET attempts = ? WHERE challenge_id = ?").run(
            nextAttempts,
            ch.challenge_id
          );
          return {
            mismatch: true,
            challenge: ch,
            remainingAttempts: Math.max(0, ch.max_attempts - nextAttempts)
          };
        }
        const user = db.prepare("SELECT * FROM USERS WHERE user_id = ? AND status = 'ACTIVE'").get(ch.user_id);
        if (!user) {
          return { error: createSecurityError("USER_NOT_ACTIVE", "Account is not active.", 403) };
        }
        db.prepare("UPDATE LOGIN_OTP_CHALLENGES SET consumed_at_utc = ? WHERE challenge_id = ? AND consumed_at_utc IS NULL").run(
          now,
          ch.challenge_id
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
          aad_string: ch.pending_snapshot_aad_string
        });
        let snap;
        try {
          snap = insertEncryptedLoginSnapshot({
            tenantId: user.tenant_id,
            userId: user.user_id,
            sessionToken: sess.rawSessionToken,
            plaintext: plainSnap,
            mimeType: ch.pending_snapshot_mime_type,
            sizeBytes: ch.pending_snapshot_size_bytes,
            sha256: ch.pending_snapshot_sha256
          });
        } finally {
          plainSnap.fill(0);
        }
        return { ok: true, user, sess, snap, challengeId: ch.challenge_id };
      });
      if ("error" in outcome && outcome.error) {
        throw outcome.error;
      }
      if ("mismatch" in outcome && outcome.mismatch) {
        appendAuditEvent(db, {
          tenantId: outcome.challenge.tenant_id,
          actorId: outcome.challenge.user_id,
          actorRole: "SYSTEM",
          action: "LOGIN_OTP_FAILED",
          targetType: "USER",
          targetId: outcome.challenge.user_id,
          outcome: "DENY",
          reasonCode: "INVALID_OTP",
          payload: {
            email: outcome.challenge.email,
            challengeId: outcome.challenge.challenge_id,
            remainingAttempts: outcome.remainingAttempts
          }
        });
        throw createSecurityError(
          "INVALID_OTP",
          `Invalid 6-digit OTP. ${outcome.remainingAttempts} attempt(s) remaining.`,
          401,
          { remainingAttempts: outcome.remainingAttempts }
        );
      }
      setSessionCookie(res, outcome.sess.rawSessionToken);
      appendAuditEvent(db, {
        tenantId: outcome.user.tenant_id,
        actorId: outcome.user.user_id,
        actorRole: outcome.user.role,
        action: "SESSION_LOGIN",
        targetType: "USER",
        targetId: outcome.user.user_id,
        outcome: "INFO",
        reasonCode: "SCRYPT_CAMERA_OTP_VERIFIED",
        payload: {
          email: outcome.user.email,
          badge: outcome.user.badge_number,
          challengeId: outcome.challengeId,
          hasCameraCapture: true,
          snapshotId: outcome.snap.snapshotId,
          snapshotSha256: outcome.snap.sha256
        }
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
          badgeNumber: outcome.user.badge_number
        },
        csrfToken: outcome.sess.rawCsrfToken,
        sessionToken: outcome.sess.rawSessionToken,
        expiresAtUtc: outcome.sess.expiresAtUtc,
        snapshotId: outcome.snap.snapshotId,
        directory: getDirectoryUsers(outcome.user.tenant_id)
      });
    })
  );
  app.post(
    "/api/auth/login/resend-otp",
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({ challengeId: z.string().min(8) }).parse(req.body);
      const ch = db.prepare("SELECT challenge_id, tenant_id, user_id, email, last_sent_at_utc, consumed_at_utc FROM LOGIN_OTP_CHALLENGES WHERE challenge_id = ?").get(parsed.challengeId);
      if (!ch || ch.consumed_at_utc !== null) {
        throw createSecurityError("OTP_CHALLENGE_INVALID", "OTP challenge is invalid or already used.", 400);
      }
      const elapsedMs = Date.now() - new Date(ch.last_sent_at_utc).getTime();
      if (elapsedMs < 3e4) {
        const waitSec = Math.ceil((3e4 - elapsedMs) / 1e3);
        throw createSecurityError("OTP_RESEND_COOLDOWN", `Please wait ${waitSec}s before requesting another OTP.`, 429);
      }
      const user = db.prepare("SELECT name_en, role FROM USERS WHERE user_id = ?").get(ch.user_id);
      const otpSalt = crypto8.randomBytes(16).toString("hex");
      const otpCode = String(crypto8.randomInt(1e5, 1e6));
      const otpHash = computeOtpHash(ch.challenge_id, otpSalt, otpCode);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 6e4).toISOString();
      const smtpReady = isSmtpConfigured();
      if (!smtpReady) {
        throw createSecurityError(
          "SMTP_NOT_CONFIGURED",
          "Real email OTP server is not configured. OTP cannot be resent.",
          503
        );
      }
      try {
        await sendLoginOtpEmail({
          to: ch.email,
          code: otpCode,
          officerName: user?.name_en ?? "Officer",
          expiresMinutes: 5,
          challengeId: ch.challenge_id
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        throw createSecurityError(classified.code, classified.message, 502);
      }
      db.prepare(
        "UPDATE LOGIN_OTP_CHALLENGES SET otp_hash = ?, otp_salt = ?, attempts = 0, last_sent_at_utc = ?, expires_at_utc = ? WHERE challenge_id = ?"
      ).run(otpHash, otpSalt, now, expiresAtUtc, ch.challenge_id);
      appendAuditEvent(db, {
        tenantId: ch.tenant_id,
        actorId: ch.user_id,
        actorRole: user?.role ?? "SYSTEM",
        action: "LOGIN_OTP_RESENT",
        targetType: "USER",
        targetId: ch.user_id,
        outcome: "INFO",
        reasonCode: "OTP_RESENT_SMTP",
        payload: { email: ch.email, challengeId: ch.challenge_id, expiresAtUtc }
      });
      res.json({
        ok: true,
        challengeId: ch.challenge_id,
        maskedEmail: maskEmail(ch.email),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: "SMTP"
      });
    })
  );
  app.post(
    "/api/auth/register",
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({
        name: z.string().min(2).max(120),
        email: z.string().email(),
        password: z.string().min(8).max(128),
        department: z.string().min(2).max(120).optional(),
        snapshotBase64: z.string().optional(),
        snapshotMimeType: z.enum(["image/jpeg", "image/png"]).optional()
      }).parse(req.body);
      const normalizedEmail = parsed.email.toLowerCase().trim();
      const existing = db.prepare("SELECT user_id FROM USERS WHERE email = ?").get(normalizedEmail);
      if (existing) {
        throw createSecurityError("EMAIL_EXISTS", "An account with this email ID already exists.", 409);
      }
      const cleanSnap = sanitizeMandatorySnapshot(parsed.snapshotBase64, parsed.snapshotMimeType);
      if (!isSmtpConfigured()) {
        const validation = validateSmtpEnv();
        throw createSecurityError(
          "SMTP_NOT_CONFIGURED",
          "Real email OTP server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, SMTP_FROM_NAME) is not configured. Account creation is blocked until SMTP is configured.",
          503,
          { missingFields: validation.missingFields, invalidFields: validation.invalidFields }
        );
      }
      const challengeId = `reg_${crypto8.randomUUID().replace(/-/g, "").slice(0, 16)}`;
      const otpSalt = crypto8.randomBytes(16).toString("hex");
      const otpCode = String(crypto8.randomInt(1e5, 1e6));
      const otpHash = computeOtpHash(challengeId, otpSalt, otpCode);
      const passwordHash = hashPassword(parsed.password);
      const dept = (parsed.department?.trim() || "Investigation Unit").slice(0, 120);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 6e4).toISOString();
      const pendingEnc = encryptLoginSnapshot(db, {
        tenantId: DEFAULT_TENANT_ID,
        userId: challengeId,
        sessionIdHash: challengeId,
        plaintext: cleanSnap.sanitizedBytes
      });
      try {
        await sendRegistrationOtpEmail({
          to: normalizedEmail,
          code: otpCode,
          officerName: parsed.name.trim(),
          expiresMinutes: 5,
          challengeId
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        appendAuditEvent(db, {
          tenantId: DEFAULT_TENANT_ID,
          actorId: "unknown",
          actorRole: "SYSTEM",
          action: "REGISTER_OTP_FAILED",
          targetType: "USER",
          targetId: normalizedEmail,
          outcome: "DENY",
          reasonCode: classified.code,
          payload: { email: normalizedEmail }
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
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 5, ?, ?, ?, NULL)`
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
        expiresAtUtc
      );
      appendAuditEvent(db, {
        tenantId: DEFAULT_TENANT_ID,
        actorId: "unknown",
        actorRole: "SYSTEM",
        action: "REGISTER_OTP_ISSUED",
        targetType: "USER",
        targetId: normalizedEmail,
        outcome: "INFO",
        reasonCode: "OTP_SENT_SMTP",
        payload: { email: normalizedEmail, challengeId, hasCameraCapture: true, expiresAtUtc }
      });
      res.json({
        otpRequired: true,
        challengeId,
        maskedEmail: maskEmail(normalizedEmail),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: "SMTP"
      });
    })
  );
  app.post(
    "/api/auth/register/verify-otp",
    asyncHandler((req, res) => {
      verifyOrigin(req);
      const parsed = z.object({
        challengeId: z.string().min(8),
        otp: z.string().regex(/^\d{6}$/, "OTP must be a 6-digit number.")
      }).parse(req.body);
      const now = nowUtcIso();
      const outcome = withImmediateTransaction(db, () => {
        const ch = db.prepare("SELECT * FROM PENDING_REGISTRATIONS WHERE challenge_id = ?").get(parsed.challengeId);
        if (!ch) {
          return { error: createSecurityError("OTP_CHALLENGE_NOT_FOUND", "Verification challenge not found.", 400) };
        }
        if (ch.consumed_at_utc !== null) {
          return { error: createSecurityError("OTP_ALREADY_USED", "This verification code was already used.", 409) };
        }
        if (ch.expires_at_utc <= now) {
          return { error: createSecurityError("OTP_EXPIRED", "Verification OTP expired. Please restart registration.", 409) };
        }
        if (ch.attempts >= ch.max_attempts) {
          return { error: createSecurityError("OTP_MAX_ATTEMPTS", "Too many invalid OTP attempts. Please restart registration.", 429) };
        }
        const expected = computeOtpHash(ch.challenge_id, ch.otp_salt, parsed.otp);
        if (!constantTimeEqualHex(expected, ch.otp_hash)) {
          const nextAttempts = ch.attempts + 1;
          db.prepare("UPDATE PENDING_REGISTRATIONS SET attempts = ? WHERE challenge_id = ?").run(
            nextAttempts,
            ch.challenge_id
          );
          return {
            mismatch: true,
            challenge: ch,
            remainingAttempts: Math.max(0, ch.max_attempts - nextAttempts)
          };
        }
        const existing = db.prepare("SELECT user_id FROM USERS WHERE email = ?").get(ch.email);
        if (existing) {
          return { error: createSecurityError("EMAIL_EXISTS", "An account with this email ID already exists.", 409) };
        }
        db.prepare("UPDATE PENDING_REGISTRATIONS SET consumed_at_utc = ? WHERE challenge_id = ? AND consumed_at_utc IS NULL").run(
          now,
          ch.challenge_id
        );
        const userId = `usr_${crypto8.randomUUID().replace(/-/g, "").slice(0, 12)}`;
        const badge = `OFF-${crypto8.randomBytes(2).toString("hex").toUpperCase()}-${(/* @__PURE__ */ new Date()).getFullYear()}`;
        db.prepare(
          `INSERT INTO USERS (user_id, tenant_id, email, name_en, name_hi, role, badge_number, department_en, department_hi, clearance_level, password_hash, status, created_at_utc)
           VALUES (?, ?, ?, ?, ?, 'IO', ?, ?, ?, 2, ?, 'ACTIVE', ?)`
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
          aad_string: ch.pending_snapshot_aad_string
        });
        let snap;
        try {
          snap = insertEncryptedLoginSnapshot({
            tenantId: ch.tenant_id,
            userId,
            sessionToken: sess.rawSessionToken,
            plaintext: plainSnap,
            mimeType: ch.pending_snapshot_mime_type,
            sizeBytes: ch.pending_snapshot_size_bytes,
            sha256: ch.pending_snapshot_sha256
          });
        } finally {
          plainSnap.fill(0);
        }
        return { ok: true, userId, badge, ch, sess, snap };
      });
      if ("error" in outcome && outcome.error) {
        throw outcome.error;
      }
      if ("mismatch" in outcome && outcome.mismatch) {
        appendAuditEvent(db, {
          tenantId: outcome.challenge.tenant_id,
          actorId: "unknown",
          actorRole: "SYSTEM",
          action: "REGISTER_OTP_FAILED",
          targetType: "USER",
          targetId: outcome.challenge.email,
          outcome: "DENY",
          reasonCode: "INVALID_OTP",
          payload: {
            email: outcome.challenge.email,
            challengeId: outcome.challenge.challenge_id,
            remainingAttempts: outcome.remainingAttempts
          }
        });
        throw createSecurityError(
          "INVALID_OTP",
          `Invalid 6-digit OTP. ${outcome.remainingAttempts} attempt(s) remaining.`,
          401,
          { remainingAttempts: outcome.remainingAttempts }
        );
      }
      setSessionCookie(res, outcome.sess.rawSessionToken);
      appendAuditEvent(db, {
        tenantId: outcome.ch.tenant_id,
        actorId: outcome.userId,
        actorRole: "IO",
        action: "USER_REGISTERED",
        targetType: "USER",
        targetId: outcome.userId,
        outcome: "INFO",
        reasonCode: "EMAIL_OTP_CAMERA_VERIFIED",
        payload: {
          email: outcome.ch.email,
          badge: outcome.badge,
          assignedRole: "IO",
          hasCameraCapture: true,
          snapshotId: outcome.snap.snapshotId,
          snapshotSha256: outcome.snap.sha256
        }
      });
      res.status(201).json({
        user: {
          userId: outcome.userId,
          tenantId: outcome.ch.tenant_id,
          role: "IO",
          clearanceLevel: 2,
          nameEn: outcome.ch.name,
          nameHi: outcome.ch.name,
          email: outcome.ch.email,
          badgeNumber: outcome.badge
        },
        csrfToken: outcome.sess.rawCsrfToken,
        sessionToken: outcome.sess.rawSessionToken,
        expiresAtUtc: outcome.sess.expiresAtUtc,
        snapshotId: outcome.snap.snapshotId,
        directory: getDirectoryUsers(outcome.ch.tenant_id)
      });
    })
  );
  app.post(
    "/api/auth/register/resend-otp",
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({ challengeId: z.string().min(8) }).parse(req.body);
      const ch = db.prepare("SELECT challenge_id, tenant_id, name, email, last_sent_at_utc, consumed_at_utc FROM PENDING_REGISTRATIONS WHERE challenge_id = ?").get(parsed.challengeId);
      if (!ch || ch.consumed_at_utc !== null) {
        throw createSecurityError("OTP_CHALLENGE_INVALID", "Registration challenge is invalid or already used.", 400);
      }
      const elapsedMs = Date.now() - new Date(ch.last_sent_at_utc).getTime();
      if (elapsedMs < 3e4) {
        const waitSec = Math.ceil((3e4 - elapsedMs) / 1e3);
        throw createSecurityError("OTP_RESEND_COOLDOWN", `Please wait ${waitSec}s before requesting another OTP.`, 429);
      }
      if (!isSmtpConfigured()) {
        throw createSecurityError("SMTP_NOT_CONFIGURED", "Real email OTP server is not configured.", 503);
      }
      const otpSalt = crypto8.randomBytes(16).toString("hex");
      const otpCode = String(crypto8.randomInt(1e5, 1e6));
      const otpHash = computeOtpHash(ch.challenge_id, otpSalt, otpCode);
      const now = nowUtcIso();
      const expiresAtUtc = new Date(Date.now() + 5 * 6e4).toISOString();
      try {
        await sendRegistrationOtpEmail({
          to: ch.email,
          code: otpCode,
          officerName: ch.name,
          expiresMinutes: 5,
          challengeId: ch.challenge_id
        });
      } catch (err) {
        const classified = classifySmtpError(err);
        throw createSecurityError(classified.code, classified.message, 502);
      }
      db.prepare(
        "UPDATE PENDING_REGISTRATIONS SET otp_hash = ?, otp_salt = ?, attempts = 0, last_sent_at_utc = ?, expires_at_utc = ? WHERE challenge_id = ?"
      ).run(otpHash, otpSalt, now, expiresAtUtc, ch.challenge_id);
      res.json({
        ok: true,
        challengeId: ch.challenge_id,
        maskedEmail: maskEmail(ch.email),
        expiresAtUtc,
        smtpConfigured: true,
        delivery: "SMTP"
      });
    })
  );
  app.post(
    "/api/auth/forgot-password",
    asyncHandler(async (req, res) => {
      verifyOrigin(req);
      const parsed = z.object({ email: z.string().email() }).parse(req.body);
      const normalizedEmail = parsed.email.toLowerCase().trim();
      if (!isSmtpConfigured()) {
        throw createSecurityError(
          "SMTP_NOT_CONFIGURED",
          "Real email server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM_EMAIL, SMTP_FROM_NAME) is not configured. Password reset email cannot be sent.",
          503
        );
      }
      const user = db.prepare("SELECT user_id, tenant_id, role, name_en FROM USERS WHERE email = ? AND status = 'ACTIVE'").get(normalizedEmail);
      if (user) {
        const rawToken = crypto8.randomBytes(24).toString("base64url");
        const tokenHash = sha256Hex(rawToken);
        const now = nowUtcIso();
        const expires = new Date(Date.now() + 15 * 6e4).toISOString();
        try {
          await sendPasswordResetEmail({
            to: normalizedEmail,
            token: rawToken,
            officerName: user.name_en,
            expiresMinutes: 15
          });
        } catch (err) {
          const classified = classifySmtpError(err);
          throw createSecurityError(classified.code, classified.message, 502);
        }
        db.prepare(
          `INSERT INTO PASSWORD_RESET_TOKENS (token_hash, tenant_id, user_id, created_at_utc, expires_at_utc, used_at_utc)
           VALUES (?, ?, ?, ?, ?, NULL)`
        ).run(tokenHash, user.tenant_id, user.user_id, now, expires);
        appendAuditEvent(db, {
          tenantId: user.tenant_id,
          actorId: user.user_id,
          actorRole: user.role,
          action: "PASSWORD_RESET_REQUESTED",
          targetType: "USER",
          targetId: user.user_id,
          outcome: "INFO",
          reasonCode: "RESET_TOKEN_SENT_SMTP_15M",
          payload: { email: normalizedEmail, expiresAtUtc: expires }
        });
      }
      res.json({
        ok: true,
        message: "If this email ID is registered, a one-time 15-minute reset token has been sent to your email inbox.",
        smtpConfigured: true
      });
    })
  );
  app.post(
    "/api/auth/reset-password",
    asyncHandler((req, res) => {
      verifyOrigin(req);
      const parsed = z.object({
        token: z.string().min(16),
        newPassword: z.string().min(8).max(128)
      }).parse(req.body);
      const tokenHash = sha256Hex(parsed.token.trim());
      const now = nowUtcIso();
      const updatedUser = withImmediateTransaction(db, () => {
        const row = db.prepare(
          `SELECT t.token_hash, t.tenant_id, t.user_id, t.expires_at_utc, t.used_at_utc, u.role, u.email
             FROM PASSWORD_RESET_TOKENS t
             JOIN USERS u ON u.user_id = t.user_id
             WHERE t.token_hash = ?`
        ).get(tokenHash);
        if (!row) {
          throw createSecurityError("INVALID_RESET_TOKEN", "Reset token is invalid.", 400);
        }
        if (row.used_at_utc !== null) {
          throw createSecurityError("RESET_TOKEN_ALREADY_USED", "Reset token has already been used.", 409);
        }
        if (row.expires_at_utc <= now) {
          throw createSecurityError("RESET_TOKEN_EXPIRED", "Reset token has expired (15-min limit).", 409);
        }
        const newHash = hashPassword(parsed.newPassword);
        db.prepare("UPDATE USERS SET password_hash = ? WHERE user_id = ?").run(newHash, row.user_id);
        db.prepare("UPDATE PASSWORD_RESET_TOKENS SET used_at_utc = ? WHERE token_hash = ? AND used_at_utc IS NULL").run(
          now,
          tokenHash
        );
        revokeAllUserSessions(db, row.user_id);
        return row;
      });
      appendAuditEvent(db, {
        tenantId: updatedUser.tenant_id,
        actorId: updatedUser.user_id,
        actorRole: updatedUser.role,
        action: "PASSWORD_RESET_COMPLETED",
        targetType: "USER",
        targetId: updatedUser.user_id,
        outcome: "INFO",
        reasonCode: "PASSWORD_ROTATED_SESSIONS_REVOKED",
        payload: { email: updatedUser.email }
      });
      res.json({ ok: true, message: "Password updated and all previous sessions revoked. Please sign in." });
    })
  );
  app.post(
    "/api/auth/switch-role",
    asyncHandler((req, res) => {
      verifyOrigin(req);
      if (process.env.NODE_ENV === "production") {
        throw createSecurityError(
          "ROLE_SWITCHER_DISABLED_IN_PROD",
          "Passwordless role switching is disabled in production.",
          403
        );
      }
      const parsed = z.object({
        role: z.enum(["IO", "PROSECUTOR", "FORENSIC", "SUPERVISOR", "AUDITOR", "ADMIN"]).optional(),
        userId: z.string().min(1).optional()
      }).refine((v) => v.role || v.userId, "Provide role or userId").parse(req.body);
      const user = parsed.userId ? db.prepare("SELECT * FROM USERS WHERE user_id = ? AND status = 'ACTIVE'").get(parsed.userId) : db.prepare("SELECT * FROM USERS WHERE tenant_id = ? AND role = ? AND status = 'ACTIVE' LIMIT 1").get(DEFAULT_TENANT_ID, String(parsed.role));
      if (!user) {
        throw createSecurityError("USER_NOT_FOUND", "Requested evaluator user not found.", 404);
      }
      const prevRaw = extractRawSession(req);
      const prevSess = prevRaw ? lookupSession(db, prevRaw) : null;
      if (prevSess) {
        revokeSession(db, prevSess.actor.sessionIdHash, "ROLE_SWITCH");
      }
      const sess = createSession(db, user.user_id, user.tenant_id);
      setSessionCookie(res, sess.rawSessionToken);
      appendAuditEvent(db, {
        tenantId: user.tenant_id,
        actorId: user.user_id,
        actorRole: user.role,
        action: "SESSION_ROLE_SWITCHED",
        targetType: "USER",
        targetId: user.user_id,
        outcome: "INFO",
        reasonCode: "EVALUATOR_SWITCH",
        payload: { previousUserId: prevSess?.actor.userId ?? null, newRole: user.role }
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
          badgeNumber: user.badge_number
        },
        csrfToken: sess.rawCsrfToken,
        sessionToken: sess.rawSessionToken,
        expiresAtUtc: sess.expiresAtUtc,
        directory: getDirectoryUsers(user.tenant_id)
      });
    })
  );
  app.post(
    "/api/auth/logout",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const a = req.vaultActor;
      revokeSession(db, a.sessionIdHash, "LOGOUT");
      clearSessionCookie(res);
      appendAuditEvent(db, {
        tenantId: a.tenantId,
        actorId: a.userId,
        actorRole: a.role,
        action: "SESSION_LOGOUT",
        targetType: "USER",
        targetId: a.userId,
        outcome: "INFO",
        reasonCode: "USER_INITIATED_LOGOUT",
        payload: { email: a.email, badge: a.badgeNumber }
      });
      res.json({ ok: true });
    })
  );
  app.get(
    "/api/auth/me",
    requireAuth,
    asyncHandler((req, res) => {
      const a = req.vaultActor;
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
          badgeNumber: a.badgeNumber
        },
        csrfToken,
        devMode: process.env.NODE_ENV !== "production",
        directory: getDirectoryUsers(a.tenantId)
      });
    })
  );
  app.post(
    "/api/auth/session-ping",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const a = req.vaultActor;
      const parsed = z.object({
        page: z.string().min(1).max(160)
      }).parse(req.body);
      recordSessionActivity(db, {
        sessionIdHash: a.sessionIdHash,
        tenantId: a.tenantId,
        userId: a.userId,
        activityType: "PAGE_VIEW",
        routeOrAction: parsed.page.trim(),
        detail: null
      });
      res.json({ ok: true, serverTimeUtc: nowUtcIso() });
    })
  );
  app.get(
    "/api/auth/sessions",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const nowIso = nowUtcIso();
      const nowMs = Date.now();
      const sessionRows = db.prepare(
        `SELECT s.session_id_hash, s.user_id, s.created_at_utc, s.expires_at_utc,
                  s.revoked_at_utc, s.last_seen_at_utc, s.ended_reason,
                  u.email, u.name_en, u.name_hi, u.role, u.badge_number, u.department_en,
                  sn.snapshot_id, sn.sha256 AS snapshot_sha256, sn.captured_at_utc AS snapshot_captured_at_utc
           FROM SESSIONS s
           JOIN USERS u ON u.user_id = s.user_id
           LEFT JOIN LOGIN_SNAPSHOTS sn ON sn.session_id_hash = s.session_id_hash
           WHERE s.tenant_id = ?
           ORDER BY s.created_at_utc DESC
           LIMIT 50`
      ).all(actor.tenantId);
      const activityStmt = db.prepare(
        `SELECT activity_id, activity_type, route_or_action, detail, occurred_at_utc
         FROM SESSION_ACTIVITY
         WHERE session_id_hash = ?
         ORDER BY activity_id DESC
         LIMIT 60`
      );
      const sessions = sessionRows.map((row) => {
        const activities = activityStmt.all(row.session_id_hash);
        const startMs = Date.parse(row.created_at_utc);
        const endIso = row.revoked_at_utc ?? row.last_seen_at_utc ?? row.created_at_utc;
        const rawEndMs = Date.parse(endIso);
        const isActive = row.revoked_at_utc === null && row.expires_at_utc > nowIso;
        const effectiveEndMs = isActive ? Math.max(rawEndMs, nowMs) : rawEndMs;
        const durationSeconds = Number.isFinite(startMs) && Number.isFinite(effectiveEndMs) ? Math.max(0, Math.round((effectiveEndMs - startMs) / 1e3)) : 0;
        let status;
        if (isActive) {
          status = "ACTIVE";
        } else if (row.ended_reason === "LOGOUT") {
          status = "LOGGED_OUT";
        } else if (row.ended_reason === "ROLE_SWITCH") {
          status = "ROLE_SWITCH";
        } else if (row.ended_reason === "PASSWORD_RESET") {
          status = "PASSWORD_RESET";
        } else if (row.revoked_at_utc === null && row.expires_at_utc <= nowIso) {
          status = "EXPIRED";
        } else {
          status = "REVOKED";
        }
        const seenPages = /* @__PURE__ */ new Set();
        const pagesVisited = [];
        let actionsCount = 0;
        for (let i = activities.length - 1; i >= 0; i -= 1) {
          const act = activities[i];
          if (act.activity_type === "PAGE_VIEW") {
            if (!seenPages.has(act.route_or_action)) {
              seenPages.add(act.route_or_action);
              pagesVisited.push(act.route_or_action);
            }
          } else {
            actionsCount += 1;
          }
        }
        const canViewSnapshot = Boolean(row.snapshot_id) && (row.user_id === actor.userId || actor.role === "SUPERVISOR" || actor.role === "AUDITOR");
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
            occurredAtUtc: act.occurred_at_utc
          }))
        };
      });
      res.json({ sessions });
    })
  );
  app.get(
    "/api/auth/login-history",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const rows = db.prepare(
        `SELECT seq_no, actor_id, actor_role, action, target_id, outcome, reason_code, payload_canonical_json, created_at_utc
           FROM AUDIT_EVENTS
           WHERE tenant_id = ?
             AND action IN ('SESSION_LOGIN', 'SESSION_LOGIN_FAILED', 'LOGIN_OTP_ISSUED', 'LOGIN_OTP_FAILED', 'LOGIN_OTP_RESENT', 'SESSION_ROLE_SWITCHED', 'SESSION_LOGOUT', 'USER_REGISTERED', 'PASSWORD_RESET_REQUESTED', 'PASSWORD_RESET_COMPLETED')
           ORDER BY seq_no DESC LIMIT 100`
      ).all(actor.tenantId);
      const userRows = db.prepare("SELECT user_id, email, name_en, name_hi, badge_number FROM USERS WHERE tenant_id = ?").all(actor.tenantId);
      const userMap = new Map(userRows.map((u) => [u.user_id, u]));
      const entries = rows.map((r) => {
        let payload = {};
        try {
          payload = JSON.parse(r.payload_canonical_json);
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
          email: payload.email ?? u?.email ?? r.target_id,
          nameEn: u?.name_en ?? "Unknown / Unauthenticated",
          nameHi: u?.name_hi ?? "\u0905\u091C\u094D\u091E\u093E\u0924",
          badgeNumber: u?.badge_number ?? "\u2014",
          hasCameraCapture: Boolean(payload.hasCameraCapture),
          snapshotId: payload.snapshotId ?? null,
          snapshotSha256: payload.snapshotSha256 ?? null,
          createdAtUtc: r.created_at_utc
        };
      });
      res.json({ entries });
    })
  );
  app.get(
    "/api/auth/login-snapshots/:snapshotId",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const snapshotId = String(req.params.snapshotId);
      const row = db.prepare("SELECT * FROM LOGIN_SNAPSHOTS WHERE snapshot_id = ? AND tenant_id = ?").get(snapshotId, actor.tenantId);
      if (!row) {
        throw createSecurityError("SNAPSHOT_NOT_FOUND", "Login snapshot not found.", 404);
      }
      if (row.user_id !== actor.userId && actor.role !== "SUPERVISOR" && actor.role !== "AUDITOR") {
        throw createSecurityError(
          "SNAPSHOT_ACCESS_DENIED",
          "Only the account owner, SUPERVISOR, or AUDITOR may inspect login snapshots.",
          403
        );
      }
      const plain = decryptLoginSnapshot(db, row);
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "LOGIN_SNAPSHOT_VIEWED",
        targetType: "LOGIN_SNAPSHOT",
        targetId: row.snapshot_id,
        outcome: "ALLOW",
        reasonCode: "AUTHORIZED_IDENTITY_REVIEW",
        payload: { ownerUserId: row.user_id, sha256: row.sha256 }
      });
      res.json({
        snapshotId: row.snapshot_id,
        mimeType: row.mime_type,
        sha256: row.sha256,
        capturedAtUtc: row.captured_at_utc,
        dataUrl: `data:${row.mime_type};base64,${plain.toString("base64")}`
      });
    })
  );
  app.get(
    "/api/dashboard",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const counts = {
        cases: db.prepare("SELECT COUNT(*) as c FROM CASES WHERE tenant_id = ?").get(actor.tenantId).c,
        documents: db.prepare("SELECT COUNT(*) as c FROM DOCUMENTS WHERE tenant_id = ?").get(actor.tenantId).c,
        versions: db.prepare("SELECT COUNT(*) as c FROM DOC_VERSIONS WHERE tenant_id = ?").get(actor.tenantId).c,
        pendingApprovals: db.prepare("SELECT COUNT(*) as c FROM ACCESS_REQUESTS WHERE tenant_id = ? AND status = 'PENDING'").get(actor.tenantId).c,
        breakGlassAlerts: db.prepare("SELECT COUNT(*) as c FROM ACCESS_REQUESTS WHERE tenant_id = ? AND request_type = 'BREAK_GLASS' AND review_status = 'PENDING_SUPERVISOR_AUDITOR'").get(actor.tenantId).c,
        auditEvents: db.prepare("SELECT COUNT(*) as c FROM AUDIT_EVENTS WHERE tenant_id = ?").get(actor.tenantId).c,
        checkpoints: db.prepare("SELECT COUNT(*) as c FROM AUDIT_CHECKPOINTS WHERE tenant_id = ?").get(actor.tenantId).c,
        noncesConsumed: db.prepare("SELECT COUNT(*) as c FROM NONCES WHERE tenant_id = ?").get(actor.tenantId).c
      };
      const cases = db.prepare(
        `SELECT c.*, r.statute_ref,
                  (SELECT COUNT(*) FROM DOCUMENTS d WHERE d.case_id = c.case_id) as doc_count,
                  (SELECT COUNT(*) FROM DOC_VERSIONS v WHERE v.case_id = c.case_id) as version_count,
                  (SELECT expires_at_utc FROM CASE_ASSIGNMENTS a WHERE a.case_id = c.case_id AND a.user_id = ? AND a.revoked_at_utc IS NULL ORDER BY expires_at_utc DESC LIMIT 1) as actor_assignment_expires
           FROM CASES c
           JOIN RETENTION_RULES r ON r.rule_id = c.retention_rule_id
           WHERE c.tenant_id = ?
           ORDER BY c.case_number ASC`
      ).all(actor.userId, actor.tenantId);
      const recentEvents = db.prepare("SELECT seq_no, event_id, case_id, actor_id, actor_role, action, target_type, target_id, outcome, reason_code, event_hash, prev_hash, created_at_utc FROM AUDIT_EVENTS WHERE tenant_id = ? ORDER BY seq_no DESC LIMIT 8").all(actor.tenantId);
      const alerts = db.prepare(
        `SELECT ar.request_id, ar.case_id, ar.doc_id, ar.request_type, ar.purpose, ar.justification, ar.status, ar.review_status, ar.created_at_utc,
                  u.name_en as requester_name, u.role as requester_role, c.case_number
           FROM ACCESS_REQUESTS ar
           JOIN USERS u ON u.user_id = ar.requester_id
           JOIN CASES c ON c.case_id = ar.case_id
           WHERE ar.tenant_id = ? AND (ar.status = 'PENDING' OR ar.review_status = 'PENDING_SUPERVISOR_AUDITOR')
           ORDER BY ar.created_at_utc DESC`
      ).all(actor.tenantId);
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
          firstFailure: verify.firstFailure
        },
        activeKek: keys.find((k) => k.purpose === "KEK" && k.status === "ACTIVE")?.kid ?? null,
        cases: cases.map((c) => ({
          ...c,
          statutes: JSON.parse(String(c.statutes_json ?? "[]")),
          actorAssignmentActive: Boolean(c.actor_assignment_expires && String(c.actor_assignment_expires) > nowUtcIso())
        })),
        alerts,
        recentEvents,
        devTamperActive: Boolean(activeTamperSnapshot)
      });
    })
  );
  app.get(
    "/api/cases",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const rows = db.prepare(
        `SELECT c.*, r.statute_ref,
                  (SELECT COUNT(*) FROM DOCUMENTS d WHERE d.case_id = c.case_id) as doc_count,
                  (SELECT COUNT(*) FROM DOC_VERSIONS v WHERE v.case_id = c.case_id) as version_count,
                  (SELECT expires_at_utc FROM CASE_ASSIGNMENTS a WHERE a.case_id = c.case_id AND a.user_id = ? AND a.revoked_at_utc IS NULL ORDER BY expires_at_utc DESC LIMIT 1) as actor_assignment_expires
           FROM CASES c
           JOIN RETENTION_RULES r ON r.rule_id = c.retention_rule_id
           WHERE c.tenant_id = ?
           ORDER BY c.case_number ASC`
      ).all(actor.userId, actor.tenantId);
      res.json({
        cases: rows.map((c) => ({
          ...c,
          statutes: JSON.parse(String(c.statutes_json ?? "[]")),
          actorAssignmentActive: Boolean(c.actor_assignment_expires && String(c.actor_assignment_expires) > nowUtcIso())
        }))
      });
    })
  );
  app.post(
    "/api/cases",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      if (actor.role === "ADMIN" || actor.role === "AUDITOR") {
        throw createSecurityError(
          actor.role === "ADMIN" ? "ADMIN_CASE_CREATE_FORBIDDEN" : "AUDITOR_READ_ONLY",
          `Role ${actor.role} cannot create investigation cases.`,
          403
        );
      }
      const parsed = z.object({
        caseNumber: z.string().trim().min(3).max(40).optional(),
        titleEn: z.string().trim().min(3).max(160),
        titleHi: z.string().trim().min(1).max(160).optional(),
        summaryEn: z.string().trim().max(500).optional(),
        courtStation: z.string().trim().min(2).max(160).default("Cyber Crime Cell"),
        statutes: z.array(z.string().trim().min(1).max(40)).max(8).optional(),
        classification: z.enum(["STANDARD", "CONFIDENTIAL", "RESTRICTED", "SECRET"]).default("CONFIDENTIAL")
      }).parse(req.body);
      const classLevelMap = {
        STANDARD: 1,
        CONFIDENTIAL: 2,
        RESTRICTED: 3,
        SECRET: 4
      };
      if (classLevelMap[parsed.classification] > actor.clearanceLevel) {
        throw createSecurityError(
          "CLEARANCE_EXCEEDED",
          `Case classification ${parsed.classification} exceeds your clearance level (L${actor.clearanceLevel}).`,
          403
        );
      }
      const safeCaseNumber = parsed.caseNumber?.toUpperCase().replace(/[^A-Z0-9/-]/g, "-") || `FIR-${(/* @__PURE__ */ new Date()).getFullYear()}-NV-${crypto8.randomBytes(2).toString("hex").toUpperCase()}`;
      enforceReplayGuard(req, "POST:/api/cases", {
        caseNumber: safeCaseNumber,
        titleEn: parsed.titleEn
      });
      const dup = db.prepare("SELECT case_id FROM CASES WHERE case_number = ?").get(safeCaseNumber);
      if (dup) {
        throw createSecurityError("CASE_NUMBER_EXISTS", `Case number ${safeCaseNumber} already exists.`, 409);
      }
      const rule = db.prepare("SELECT rule_id FROM RETENTION_RULES WHERE tenant_id = ? ORDER BY min_retention_days DESC LIMIT 1").get(actor.tenantId);
      if (!rule) {
        throw createSecurityError("RETENTION_RULE_MISSING", "No retention rule configured for tenant.", 500);
      }
      const caseId = `case-${crypto8.randomUUID().replace(/-/g, "").slice(0, 8)}`;
      const assignmentId = `asg-${crypto8.randomUUID().replace(/-/g, "").slice(0, 10)}`;
      const now = nowUtcIso();
      const expiresAt = new Date(Date.now() + 365 * 864e5).toISOString();
      const titleHi = parsed.titleHi?.trim() || parsed.titleEn;
      const summary = parsed.summaryEn?.trim() || "Investigation case file created by assigned officer.";
      const statutes = parsed.statutes && parsed.statutes.length > 0 ? parsed.statutes : ["BNSS 2023 s.105", "BSA 2023 s.63(4)"];
      const assignmentRole = actor.role === "IO" || actor.role === "PROSECUTOR" || actor.role === "FORENSIC" || actor.role === "SUPERVISOR" ? actor.role : "IO";
      withImmediateTransaction(db, () => {
        db.prepare(
          `INSERT INTO CASES (
            case_id, tenant_id, case_number, title_en, title_hi, summary_en, summary_hi,
            court_station, statutes_json, classification, legal_hold, retention_rule_id, status, lead_io_id, created_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'OPEN', ?, ?)`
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
          now
        );
        db.prepare(
          `INSERT INTO CASE_ASSIGNMENTS (
            assignment_id, tenant_id, user_id, case_id, assignment_role, granted_by, granted_at_utc, expires_at_utc, revoked_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`
        ).run(assignmentId, actor.tenantId, actor.userId, caseId, assignmentRole, actor.userId, now, expiresAt);
      });
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "CASE_CREATED",
        targetType: "CASE",
        targetId: caseId,
        outcome: "ALLOW",
        reasonCode: "CASE_OPENED_AND_LEAD_ASSIGNED",
        payload: {
          caseNumber: safeCaseNumber,
          classification: parsed.classification,
          assignmentId,
          expiresAtUtc: expiresAt
        }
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
          status: "OPEN",
          actorAssignmentActive: true,
          actorAssignmentExpires: expiresAt
        }
      });
    })
  );
  app.post(
    "/api/cases/:id/assign",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      if (actor.role !== "SUPERVISOR" && actor.role !== "ADMIN") {
        throw createSecurityError(
          "ASSIGNMENT_PRIVILEGE_REQUIRED",
          "Only SUPERVISOR or ADMIN can assign officers to a case.",
          403
        );
      }
      const caseId = String(req.params.id);
      const parsed = z.object({
        userId: z.string().min(1),
        daysValid: z.number().int().min(1).max(365).default(180)
      }).parse(req.body);
      const caseRow = db.prepare("SELECT case_id, case_number FROM CASES WHERE case_id = ? AND tenant_id = ?").get(caseId, actor.tenantId);
      if (!caseRow) {
        throw createSecurityError("CASE_NOT_FOUND", `Case ${caseId} not found.`, 404);
      }
      const targetUser = db.prepare("SELECT user_id, role, name_en FROM USERS WHERE user_id = ? AND tenant_id = ? AND status = 'ACTIVE'").get(parsed.userId, actor.tenantId);
      if (!targetUser) {
        throw createSecurityError("USER_NOT_FOUND", "Target active user not found.", 404);
      }
      if (targetUser.role === "ADMIN") {
        throw createSecurityError("ADMIN_CASE_ASSIGN_FORBIDDEN", "ADMIN cannot be assigned operational case access.", 403);
      }
      const assignmentId = `asg-${crypto8.randomUUID().replace(/-/g, "").slice(0, 10)}`;
      const now = nowUtcIso();
      const expiresAt = new Date(Date.now() + parsed.daysValid * 864e5).toISOString();
      db.prepare(
        `INSERT INTO CASE_ASSIGNMENTS (
          assignment_id, tenant_id, user_id, case_id, assignment_role, granted_by, granted_at_utc, expires_at_utc, revoked_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`
      ).run(assignmentId, actor.tenantId, targetUser.user_id, caseId, targetUser.role, actor.userId, now, expiresAt);
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "CASE_ASSIGNMENT_GRANTED",
        targetType: "CASE_ASSIGNMENT",
        targetId: assignmentId,
        outcome: "ALLOW",
        reasonCode: "SUPERVISOR_OR_ADMIN_ASSIGNED",
        payload: { assignedUserId: targetUser.user_id, assignedRole: targetUser.role, expiresAtUtc: expiresAt }
      });
      res.status(201).json({
        assignmentId,
        caseId,
        userId: targetUser.user_id,
        role: targetUser.role,
        expiresAtUtc: expiresAt
      });
    })
  );
  app.get(
    "/api/cases/:id",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const caseId = String(req.params.id);
      const caseRow = db.prepare(
        `SELECT c.*, r.name_en as retention_name_en, r.name_hi as retention_name_hi, r.statute_ref, r.min_retention_days
           FROM CASES c
           JOIN RETENTION_RULES r ON r.rule_id = c.retention_rule_id
           WHERE c.case_id = ? AND c.tenant_id = ?`
      ).get(caseId, actor.tenantId);
      if (!caseRow) {
        throw createSecurityError("CASE_NOT_FOUND", `Case ${caseId} not found.`, 404);
      }
      const assignments = db.prepare(
        `SELECT a.assignment_id, a.assignment_role, a.granted_at_utc, a.expires_at_utc, a.revoked_at_utc,
                  u.user_id, u.name_en, u.name_hi, u.badge_number, u.role
           FROM CASE_ASSIGNMENTS a
           JOIN USERS u ON u.user_id = a.user_id
           WHERE a.case_id = ? AND a.tenant_id = ?
           ORDER BY a.expires_at_utc DESC`
      ).all(caseId, actor.tenantId);
      const docs = db.prepare(
        `SELECT d.doc_id, d.case_id, d.title_en, d.title_hi, d.doc_type, d.mime_class, d.classification,
                  d.legal_hold, d.worm_locked_until_utc, d.evidence_tag, d.source_device, d.current_version_id, d.created_at_utc,
                  v.version_no, v.raw_sha256, v.sanitized_sha256, v.dek_kek_id, v.ocr_confidence, v.ocr_confirmed_at_utc, v.size_bytes,
                  (SELECT COUNT(*) FROM DOC_VERSIONS dv WHERE dv.doc_id = d.doc_id) as version_count
           FROM DOCUMENTS d
           LEFT JOIN DOC_VERSIONS v ON v.version_id = d.current_version_id
           WHERE d.case_id = ? AND d.tenant_id = ?
           ORDER BY d.evidence_tag ASC`
      ).all(caseId, actor.tenantId);
      const actorAssignment = assignments.find(
        (a) => a.user_id === actor.userId && a.revoked_at_utc === null
      );
      const isActorAssignedActive = Boolean(
        actorAssignment && String(actorAssignment.expires_at_utc) > nowUtcIso()
      );
      res.json({
        case: {
          ...caseRow,
          statutes: JSON.parse(String(caseRow.statutes_json ?? "[]")),
          actorAssignmentActive: isActorAssignedActive,
          actorAssignmentExpires: actorAssignment?.expires_at_utc ?? null
        },
        assignments,
        documents: docs
      });
    })
  );
  app.post(
    "/api/ingest/preview",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      if (actor.role === "ADMIN" || actor.role === "AUDITOR") {
        throw createSecurityError(
          actor.role === "ADMIN" ? "ADMIN_INGEST_FORBIDDEN" : "AUDITOR_READ_ONLY",
          `Role ${actor.role} cannot ingest evidence artifacts.`,
          403
        );
      }
      const parsed = z.object({
        filename: z.string().min(1).max(160),
        mimeType: z.string().optional(),
        contentBase64: z.string().min(1)
      }).parse(req.body);
      const rawBytes = Buffer.from(parsed.contentBase64, "base64");
      if (rawBytes.length > MAX_UPLOAD_BYTES) {
        throw createSecurityError("UPLOAD_SIZE_CAP_EXCEEDED", "Upload exceeds 5 MiB limit.", 413);
      }
      const result = validateAndSanitizeIntake({
        filename: parsed.filename,
        declaredMimeType: parsed.mimeType,
        rawBytes
      });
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
        requiresHumanConfirmation: true
      });
    })
  );
  app.post(
    "/api/ingest/commit",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const parsed = z.object({
        caseId: z.string().min(1),
        docId: z.string().optional(),
        titleEn: z.string().min(3).max(160),
        titleHi: z.string().min(1).max(160).optional(),
        docType: z.string().min(2).max(60).default("EXHIBIT"),
        classification: z.enum(["STANDARD", "CONFIDENTIAL", "RESTRICTED", "SECRET"]).default("CONFIDENTIAL"),
        evidenceTag: z.string().min(3).max(60),
        sourceDevice: z.string().min(3).max(120).default("Verified Intake Terminal"),
        purpose: z.string().min(8).max(400),
        filename: z.string().min(1).max(160),
        mimeType: z.string().optional(),
        contentBase64: z.string().min(1),
        ocrConfirmed: z.literal(true),
        ocrTextEdited: z.string().max(4e3).optional()
      }).parse(req.body);
      enforceReplayGuard(req, "POST:/api/ingest/commit", {
        caseId: parsed.caseId,
        filename: parsed.filename,
        evidenceTag: parsed.evidenceTag
      });
      const caseRow = db.prepare("SELECT case_id, tenant_id, retention_rule_id FROM CASES WHERE case_id = ? AND tenant_id = ?").get(parsed.caseId, actor.tenantId);
      if (!caseRow) {
        throw createSecurityError("CASE_NOT_FOUND", `Case ${parsed.caseId} not found.`, 404);
      }
      const abac = evaluateFourGateAbac(db, {
        actor,
        doc: {
          doc_id: parsed.docId ?? "new-doc",
          tenant_id: actor.tenantId,
          case_id: caseRow.case_id,
          classification: parsed.classification,
          legal_hold: 1,
          worm_locked_until_utc: new Date(Date.now() + 3650 * 864e5).toISOString(),
          current_version_id: null
        },
        action: "INGEST",
        purpose: parsed.purpose
      });
      if (!abac.decision.allowed) {
        appendAuditEvent(db, {
          tenantId: actor.tenantId,
          caseId: caseRow.case_id,
          actorId: actor.userId,
          actorRole: actor.role,
          action: "DOCUMENT_INGEST_DENIED",
          targetType: "CASE",
          targetId: caseRow.case_id,
          outcome: "DENY",
          reasonCode: abac.decision.reasonCode,
          payload: { filename: parsed.filename, purpose: parsed.purpose }
        });
        throw createSecurityError(abac.decision.reasonCode, abac.decision.gates.find((g) => !g.passed)?.detail ?? "Ingest denied.", 403, {
          gates: abac.decision.gates
        });
      }
      const sanitized = validateAndSanitizeIntake({
        filename: parsed.filename,
        declaredMimeType: parsed.mimeType,
        rawBytes: Buffer.from(parsed.contentBase64, "base64")
      });
      const created = withImmediateTransaction(db, () => {
        const now = nowUtcIso();
        const wormUntil = new Date(Date.now() + 3650 * 864e5).toISOString();
        let docId = parsed.docId?.trim();
        let nextVersionNo = 1;
        if (docId) {
          const existingDoc = db.prepare("SELECT doc_id, case_id FROM DOCUMENTS WHERE doc_id = ? AND tenant_id = ?").get(docId, actor.tenantId);
          if (!existingDoc || existingDoc.case_id !== caseRow.case_id) {
            throw createSecurityError("DOCUMENT_CASE_MISMATCH", "Target document not found in case.", 404);
          }
          const maxV = db.prepare("SELECT COALESCE(MAX(version_no), 0) as m FROM DOC_VERSIONS WHERE doc_id = ?").get(docId);
          nextVersionNo = maxV.m + 1;
        } else {
          docId = `doc_${crypto8.randomUUID().replace(/-/g, "").slice(0, 12)}`;
          db.prepare(
            `INSERT INTO DOCUMENTS (
              doc_id, tenant_id, case_id, title_en, title_hi, doc_type, mime_class,
              classification, legal_hold, worm_locked_until_utc, retention_rule_id,
              evidence_tag, source_device, created_by, current_version_id, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, ?)`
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
            now
          );
        }
        const versionId = `ver_${crypto8.randomUUID().replace(/-/g, "").slice(0, 12)}`;
        const envelope = encryptDocumentPayload(db, {
          tenantId: actor.tenantId,
          caseId: caseRow.case_id,
          docId,
          versionId,
          mimeClass: sanitized.mimeClass,
          plaintext: sanitized.sanitizedBytes
        });
        const confirmedOcr = (parsed.ocrTextEdited?.trim() || sanitized.extractedOcrText).slice(0, 4e3);
        const ocrEnc = encryptAuxTextWithVersionDek(db, {
          tenantId: actor.tenantId,
          docId,
          versionId,
          dekKekId: envelope.dekKekId,
          wrappedDekB64: envelope.wrappedDekB64,
          dekWrapIvB64: envelope.dekWrapIvB64,
          dekWrapTagB64: envelope.dekWrapTagB64,
          text: confirmedOcr
        });
        const seal = signCanonicalPayload(db, {
          tenantId: actor.tenantId,
          domain: "INGEST_SEAL",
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
            version_id: versionId
          },
          refType: "DOC_VERSION",
          refId: versionId,
          signedAtUtc: now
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
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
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
          now
        );
        db.prepare("UPDATE DOCUMENTS SET current_version_id = ? WHERE doc_id = ?").run(versionId, docId);
        db.prepare("SELECT 1").get();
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
          sealedAtUtc: now
        };
      });
      const evt = appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId: caseRow.case_id,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "DOCUMENT_INGEST_SEALED",
        targetType: "DOC_VERSION",
        targetId: created.versionId,
        outcome: "ALLOW",
        reasonCode: "HUMAN_CONFIRMED_OCR_AND_DUAL_HASH_SEAL",
        payload: {
          docId: created.docId,
          versionNo: created.versionNo,
          rawSha256: created.rawSha256,
          sanitizedSha256: created.sanitizedSha256,
          kekId: created.kekId,
          ingestSealSigId: created.sealSigId,
          ocrConfidence: created.ocrConfidence
        }
      });
      res.status(201).json({ ...created, auditSeqNo: evt.seq_no });
    })
  );
  app.get(
    "/api/documents/:id",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const docId = String(req.params.id);
      const docRow = db.prepare(
        `SELECT d.*, c.case_number, c.title_en as case_title_en, c.title_hi as case_title_hi, c.court_station,
                  r.name_en as retention_name_en, r.name_hi as retention_name_hi, r.statute_ref
           FROM DOCUMENTS d
           JOIN CASES c ON c.case_id = d.case_id
           JOIN RETENTION_RULES r ON r.rule_id = d.retention_rule_id
           WHERE d.doc_id = ? AND d.tenant_id = ?`
      ).get(docId, actor.tenantId);
      if (!docRow) {
        throw createSecurityError("DOCUMENT_NOT_FOUND", `Document ${docId} not found.`, 404);
      }
      const versions = db.prepare(
        `SELECT v.version_id, v.version_no, v.original_filename, v.mime_type, v.mime_class, v.size_bytes,
                  v.raw_sha256, v.sanitized_sha256, v.sanitized_meta_json, v.dek_kek_id, v.aad_string,
                  v.ocr_confidence, v.ocr_confirmed_by, v.ocr_confirmed_at_utc, v.created_at_utc,
                  s.sig_id as seal_sig_id, s.kid as seal_kid, s.domain as seal_domain, s.signed_at_utc as seal_signed_at_utc,
                  u.name_en as created_by_name
           FROM DOC_VERSIONS v
           JOIN SIGNATURES s ON s.sig_id = v.ingest_seal_sig_id
           JOIN USERS u ON u.user_id = v.created_by
           WHERE v.doc_id = ? AND v.tenant_id = ?
           ORDER BY v.version_no DESC`
      ).all(docId, actor.tenantId);
      const previewPurpose = String(req.query.purpose ?? "Evidentiary inspection review");
      const evalRead = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        action: "READ_PAYLOAD",
        purpose: previewPurpose
      });
      const evalExport = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        action: "EXPORT",
        purpose: previewPurpose
      });
      const docEvents = db.prepare(
        `SELECT seq_no, action, actor_id, actor_role, outcome, reason_code, created_at_utc, target_id
           FROM AUDIT_EVENTS
           WHERE tenant_id = ? AND (target_id = ? OR target_id IN (SELECT version_id FROM DOC_VERSIONS WHERE doc_id = ?))
           ORDER BY seq_no DESC LIMIT 20`
      ).all(actor.tenantId, docId, docId);
      res.json({
        document: docRow,
        versions: versions.map((v) => ({
          ...v,
          sanitized_meta: JSON.parse(String(v.sanitized_meta_json ?? "{}"))
        })),
        abacPreview: {
          readPayload: evalRead.decision,
          exportBundle: evalExport.decision
        },
        auditHistory: docEvents
      });
    })
  );
  app.post(
    "/api/documents/:id/preview",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const docId = String(req.params.id);
      const parsed = z.object({
        versionId: z.string().optional(),
        purpose: z.string().max(400),
        breakGlassJustification: z.string().max(600).optional()
      }).parse(req.body);
      const docRow = db.prepare(
        `SELECT d.*, c.case_number
           FROM DOCUMENTS d
           JOIN CASES c ON c.case_id = d.case_id
           WHERE d.doc_id = ? AND d.tenant_id = ?`
      ).get(docId, actor.tenantId);
      if (!docRow) {
        throw createSecurityError("DOCUMENT_NOT_FOUND", `Document ${docId} not found.`, 404);
      }
      const targetVersionId = parsed.versionId ?? docRow.current_version_id;
      if (!targetVersionId) {
        throw createSecurityError("VERSION_NOT_FOUND", "No sealed version found.", 404);
      }
      const action = parsed.breakGlassJustification?.trim() ? "BREAK_GLASS" : "READ_PAYLOAD";
      const { decision, grant } = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        versionId: targetVersionId,
        action,
        purpose: parsed.purpose,
        breakGlassJustification: parsed.breakGlassJustification
      });
      if (!decision.allowed || !grant) {
        appendAuditEvent(db, {
          tenantId: actor.tenantId,
          caseId: docRow.case_id,
          actorId: actor.userId,
          actorRole: actor.role,
          action: action === "BREAK_GLASS" ? "BREAK_GLASS_DENIED" : "PAYLOAD_DECRYPT_DENIED",
          targetType: "DOC_VERSION",
          targetId: targetVersionId,
          outcome: "DENY",
          reasonCode: decision.reasonCode,
          payload: { docId, purposeLength: parsed.purpose.trim().length }
        });
        throw createSecurityError(
          decision.reasonCode,
          decision.gates.find((g) => !g.passed)?.detail ?? "Access denied by 4-gate ABAC policy.",
          403,
          { gates: decision.gates }
        );
      }
      const versionRow = db.prepare("SELECT * FROM DOC_VERSIONS WHERE version_id = ? AND doc_id = ? AND tenant_id = ?").get(targetVersionId, docId, actor.tenantId);
      if (!versionRow) {
        throw createSecurityError("VERSION_NOT_FOUND", "Version not found.", 404);
      }
      const { plaintext, ocrText } = decryptDocumentVersion(db, grant, versionRow);
      const now = nowUtcIso();
      const wm = applyForensicWatermark({
        sanitizedBytes: plaintext,
        mimeClass: versionRow.mime_class,
        caseNumber: docRow.case_number,
        docId: docRow.doc_id,
        versionId: targetVersionId,
        actorBadge: actor.badgeNumber,
        actorRole: actor.role,
        purpose: parsed.purpose.trim(),
        exportedAtUtc: now,
        rawSha256: versionRow.raw_sha256,
        sanitizedSha256: versionRow.sanitized_sha256
      });
      if (decision.isBreakGlass) {
        const bgId = `bg_${crypto8.randomUUID().replace(/-/g, "").slice(0, 12)}`;
        db.prepare(
          `INSERT INTO ACCESS_REQUESTS (
            request_id, tenant_id, case_id, doc_id, version_id, requester_id,
            request_type, purpose, justification, status, approver_id, decision_reason,
            decided_at_utc, review_status, supervisor_reviewed_by, auditor_reviewed_by,
            lock_version, created_at_utc, expires_at_utc
          ) VALUES (?, ?, ?, ?, ?, ?, 'BREAK_GLASS', ?, ?, 'APPROVED', NULL, 'EMERGENCY_BREAK_GLASS_EXERCISED', ?, 'PENDING_SUPERVISOR_AUDITOR', NULL, NULL, 1, ?, ?)`
        ).run(
          bgId,
          actor.tenantId,
          docRow.case_id,
          docRow.doc_id,
          targetVersionId,
          actor.userId,
          parsed.purpose.trim(),
          parsed.breakGlassJustification.trim(),
          now,
          now,
          new Date(Date.now() + 864e5).toISOString()
        );
      }
      const evt = appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId: docRow.case_id,
        actorId: actor.userId,
        actorRole: actor.role,
        action: decision.isBreakGlass ? "BREAK_GLASS_PREVIEW_ALERT" : "DOCUMENT_WATERMARKED_PREVIEW",
        targetType: "DOC_VERSION",
        targetId: targetVersionId,
        outcome: decision.isBreakGlass ? "ALERT" : "ALLOW",
        reasonCode: decision.reasonCode,
        payload: {
          docId,
          watermarkDigest: wm.watermarkDigest,
          purposeHash: sha256Hex(parsed.purpose.trim()),
          reviewStatus: decision.reviewStatus
        }
      });
      res.json({
        allowed: true,
        decision,
        versionId: targetVersionId,
        watermarkDigest: wm.watermarkDigest,
        previewText: wm.previewText,
        ocrText,
        ocrConfidence: versionRow.ocr_confidence,
        auditSeqNo: evt.seq_no
      });
    })
  );
  app.get(
    "/api/documents/:id/download-raw",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const docId = String(req.params.id);
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "UNWATERMARKED_DOWNLOAD_BLOCKED",
        targetType: "DOCUMENT",
        targetId: docId,
        outcome: "DENY",
        reasonCode: "DIRECT_BINARY_EXFILTRATION_BLOCKED",
        payload: { route: req.path }
      });
      res.status(403).json({
        error: "Direct unwatermarked binary downloads are prohibited. Request an approved watermarked court bundle export.",
        code: "UNWATERMARKED_DOWNLOAD_BLOCKED"
      });
    })
  );
  app.delete(
    "/api/documents/:id",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const docId = String(req.params.id);
      const docRow = db.prepare("SELECT doc_id, tenant_id, case_id, classification, legal_hold, worm_locked_until_utc, current_version_id FROM DOCUMENTS WHERE doc_id = ? AND tenant_id = ?").get(docId, actor.tenantId);
      if (!docRow) {
        throw createSecurityError("DOCUMENT_NOT_FOUND", `Document ${docId} not found.`, 404);
      }
      const { decision } = evaluateFourGateAbac(db, {
        actor,
        doc: docRow,
        action: "DELETE",
        purpose: "Attempted evidentiary document deletion"
      });
      appendAuditEvent(db, {
        tenantId: actor.tenantId,
        caseId: docRow.case_id,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "DOCUMENT_DELETE_BLOCKED",
        targetType: "DOCUMENT",
        targetId: docId,
        outcome: "DENY",
        reasonCode: decision.reasonCode,
        payload: { legalHold: docRow.legal_hold === 1, wormLockedUntil: docRow.worm_locked_until_utc }
      });
      res.status(docRow.legal_hold === 1 ? 423 : 403).json({
        error: decision.gates.find((g) => !g.passed)?.detail ?? "Document deletion blocked.",
        code: decision.reasonCode,
        gates: decision.gates
      });
    })
  );
  app.get(
    "/api/approvals",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const rows = db.prepare(
        `SELECT ar.*, c.case_number, c.title_en as case_title_en, d.title_en as doc_title_en, d.evidence_tag,
                  u.name_en as requester_name, u.name_hi as requester_name_hi, u.role as requester_role, u.badge_number as requester_badge,
                  ap.name_en as approver_name, ap.role as approver_role
           FROM ACCESS_REQUESTS ar
           JOIN CASES c ON c.case_id = ar.case_id
           JOIN DOCUMENTS d ON d.doc_id = ar.doc_id
           JOIN USERS u ON u.user_id = ar.requester_id
           LEFT JOIN USERS ap ON ap.user_id = ar.approver_id
           WHERE ar.tenant_id = ?
           ORDER BY CASE ar.status WHEN 'PENDING' THEN 0 ELSE 1 END, ar.created_at_utc DESC`
      ).all(actor.tenantId);
      res.json({ requests: rows });
    })
  );
  app.post(
    "/api/approvals",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const parsed = z.object({
        caseId: z.string().min(1),
        docId: z.string().min(1),
        versionId: z.string().optional(),
        requestType: z.enum(["READ", "EXPORT", "BREAK_GLASS", "LEGAL_HOLD_RELEASE"]),
        purpose: z.string().min(8).max(400),
        justification: z.string().min(5).max(800)
      }).parse(req.body);
      enforceReplayGuard(req, "POST:/api/approvals", parsed);
      const created = createAccessRequest(db, {
        actor,
        caseId: parsed.caseId,
        docId: parsed.docId,
        versionId: parsed.versionId ?? null,
        requestType: parsed.requestType,
        purpose: parsed.purpose,
        justification: parsed.justification
      });
      res.status(201).json(created);
    })
  );
  app.post(
    "/api/approvals/:id/decide",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const requestId = String(req.params.id);
      const parsed = z.object({
        decision: z.enum(["APPROVED", "DENIED"]),
        reason: z.string().min(5).max(400)
      }).parse(req.body);
      enforceReplayGuard(req, `POST:/api/approvals/${requestId}/decide`, { requestId, ...parsed });
      const result = decideAccessRequest(db, {
        requestId,
        approver: actor,
        decision: parsed.decision,
        reason: parsed.reason
      });
      res.json(result);
    })
  );
  app.post(
    "/api/approvals/:id/review",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const requestId = String(req.params.id);
      const parsed = z.object({ notes: z.string().min(5).max(500) }).parse(req.body);
      enforceReplayGuard(req, `POST:/api/approvals/${requestId}/review`, { requestId, ...parsed });
      const result = recordBreakGlassReview(db, { requestId, reviewer: actor, notes: parsed.notes });
      res.json(result);
    })
  );
  app.post(
    "/api/bundles/export",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const parsed = z.object({
        docId: z.string().min(1),
        versionId: z.string().optional(),
        purpose: z.string().min(8).max(400)
      }).parse(req.body);
      enforceReplayGuard(req, "POST:/api/bundles/export", parsed);
      const bundle = buildEvidenceBundle(db, {
        actor,
        docId: parsed.docId,
        versionId: parsed.versionId,
        purpose: parsed.purpose
      });
      res.setHeader("Content-Type", "application/zip");
      res.setHeader("Content-Disposition", `attachment; filename="${bundle.filename}"`);
      res.setHeader("X-NyayaVault-Bundle-Id", bundle.bundleId);
      res.setHeader("X-NyayaVault-Manifest-Sha256", bundle.manifestSha256);
      res.setHeader("X-NyayaVault-Manifest-Kid", bundle.kid);
      res.send(bundle.zipBuffer);
    })
  );
  app.get(
    "/api/audit",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const caseFilter = typeof req.query.caseId === "string" && req.query.caseId !== "ALL" ? req.query.caseId : null;
      const outcomeFilter = typeof req.query.outcome === "string" && req.query.outcome !== "ALL" ? req.query.outcome : null;
      let sql = "SELECT * FROM AUDIT_EVENTS WHERE tenant_id = ?";
      const args = [actor.tenantId];
      if (caseFilter) {
        sql += " AND case_id = ?";
        args.push(caseFilter);
      }
      if (outcomeFilter) {
        sql += " AND outcome = ?";
        args.push(outcomeFilter);
      }
      sql += " ORDER BY seq_no DESC LIMIT 200";
      const events = db.prepare(sql).all(...args);
      const checkpoints = db.prepare(
        `SELECT c.*, s.domain, s.algorithm, s.signature_b64
           FROM AUDIT_CHECKPOINTS c
           JOIN SIGNATURES s ON s.sig_id = c.signature_id
           WHERE c.tenant_id = ?
           ORDER BY c.to_seq DESC`
      ).all(actor.tenantId);
      const verification = verifyAuditChain(db, actor.tenantId);
      res.json({
        events,
        checkpoints,
        verification,
        devTamperAllowed: process.env.NODE_ENV !== "production",
        activeTamperSnapshot: activeTamperSnapshot ? { seqNo: activeTamperSnapshot.seqNo, target: activeTamperSnapshot.target } : null
      });
    })
  );
  app.post(
    "/api/audit/verify",
    requireAuth,
    asyncHandler((req, res) => {
      const report = verifyAuditChain(db, req.vaultActor.tenantId);
      res.json(report);
    })
  );
  app.post(
    "/api/audit/checkpoint",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      if (actor.role !== "SUPERVISOR" && actor.role !== "AUDITOR" && actor.role !== "ADMIN") {
        throw createSecurityError("CHECKPOINT_ROLE_FORBIDDEN", "Only SUPERVISOR, AUDITOR, or ADMIN may anchor checkpoints.", 403);
      }
      enforceReplayGuard(req, "POST:/api/audit/checkpoint", { tenantId: actor.tenantId });
      const cp = createAuditCheckpoint(db, actor.tenantId);
      res.status(201).json(cp);
    })
  );
  app.post(
    "/api/audit/dev-tamper",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      if (process.env.NODE_ENV === "production") {
        throw createSecurityError(
          "TAMPER_SIMULATOR_FORBIDDEN_IN_PROD",
          "Simulate Tamper is permanently disabled in production.",
          403
        );
      }
      const parsed = z.object({
        mode: z.enum(["TAMPER", "RESTORE"]),
        seqNo: z.number().int().positive().default(3),
        target: z.enum(["AUDIT_EVENT_PAYLOAD", "AUDIT_EVENT_HASH"]).default("AUDIT_EVENT_PAYLOAD")
      }).parse(req.body);
      if (parsed.mode === "RESTORE") {
        if (!activeTamperSnapshot) {
          throw createSecurityError("NO_ACTIVE_TAMPER", "No active simulated tamper to restore.", 409);
        }
        __devOnlyRestoreAuditEventForTesting(db, activeTamperSnapshot);
        activeTamperSnapshot = null;
        res.json({ restored: true, verification: verifyAuditChain(db, req.vaultActor.tenantId) });
        return;
      }
      if (activeTamperSnapshot) {
        throw createSecurityError("TAMPER_ALREADY_ACTIVE", "Restore the active simulated tamper before mutating another row.", 409);
      }
      const snap = __devOnlyUnsafeTamperForTesting(db, {
        target: parsed.target,
        seqNo: parsed.seqNo,
        confirmDevTamper: true
      });
      activeTamperSnapshot = {
        seqNo: snap.seqNo,
        mutatedColumn: snap.mutatedColumn,
        previousValue: snap.previousValue,
        target: parsed.target
      };
      res.json({
        tampered: true,
        seqNo: snap.seqNo,
        mutatedColumn: snap.mutatedColumn,
        verification: verifyAuditChain(db, req.vaultActor.tenantId)
      });
    })
  );
  app.get(
    "/api/admin/overview",
    requireAuth,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      const keys = getPublicKeyRegistry(db, actor.tenantId);
      const retentionRules = db.prepare("SELECT * FROM RETENTION_RULES WHERE tenant_id = ? ORDER BY statute_ref ASC").all(actor.tenantId);
      const triggers = db.prepare("SELECT name, tbl_name FROM sqlite_master WHERE type = 'trigger' ORDER BY tbl_name, name").all();
      const users = getDirectoryUsers(actor.tenantId);
      const nonceCount = db.prepare("SELECT COUNT(*) as c FROM NONCES WHERE tenant_id = ?").get(actor.tenantId).c;
      const versionKekStats = db.prepare("SELECT dek_kek_id, COUNT(*) as count FROM DOC_VERSIONS WHERE tenant_id = ? GROUP BY dek_kek_id").all(actor.tenantId);
      res.json({
        keys,
        retentionRules,
        triggers,
        users,
        nonceCount,
        versionKekStats,
        separationOfDutiesNote: "ADMIN role holds zero document-decryption or payload-read capability."
      });
    })
  );
  app.post(
    "/api/admin/rotate-kek",
    requireAuth,
    requireCsrfAndOrigin,
    asyncHandler((req, res) => {
      const actor = req.vaultActor;
      if (actor.role !== "ADMIN" && actor.role !== "SUPERVISOR") {
        throw createSecurityError("KEK_ROTATE_FORBIDDEN", "Only ADMIN or SUPERVISOR may rotate tenant KEK.", 403);
      }
      enforceReplayGuard(req, "POST:/api/admin/rotate-kek", { tenantId: actor.tenantId });
      const result = withImmediateTransaction(db, () => rotateTenantKek(db, actor.tenantId));
      const evt = appendAuditEvent(db, {
        tenantId: actor.tenantId,
        actorId: actor.userId,
        actorRole: actor.role,
        action: "KEK_ROTATED_DEKS_REWRAPPED",
        targetType: "KEY_RING",
        targetId: result.newKekId,
        outcome: "INFO",
        reasonCode: "ZERO_PAYLOAD_REENCRYPTION_ROTATION",
        payload: result
      });
      res.json({ ...result, auditSeqNo: evt.seq_no });
    })
  );
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API route not found.", code: "NOT_FOUND" });
  });
  app.use((err, _req, res, _next) => {
    const { status, body } = getClientErrorPayload(err);
    res.status(status).json(body);
  });
  return app;
}

// server.ts
async function bootstrap() {
  const port = Number(process.env.PORT ?? 3e3);
  const isProd = process.env.NODE_ENV === "production";
  const db = openVaultDb();
  const seedStatus = seedDatabaseIfEmpty(db);
  const app = createNyayaVaultApp(db);
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path3.resolve(process.cwd(), "dist");
    app.use(express2.static(distDir));
    app.get("*", (_req, res) => {
      const indexFile = path3.join(distDir, "index.html");
      if (fs3.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send("Build output missing. Run npm run build.");
      }
    });
  }
  app.listen(port, "0.0.0.0", () => {
    console.log(`NyayaVault listening on http://0.0.0.0:${port} (env=${isProd ? "production" : "development"}, seeded=${seedStatus.seeded})`);
  });
}
bootstrap().catch((err) => {
  console.error("Failed to start NyayaVault server:", err);
  process.exit(1);
});
