/**
 * Generates the standalone zero-dependency offline CLI verifier (`verify.mjs`)
 * packaged inside every NyayaVault court-ready evidence bundle (.zip).
 * Exit code 0 = VALID; non-zero with exact forensic reason on ANY tamper.
 */
export const VERIFY_MJS_SOURCE = `#!/usr/bin/env node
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
