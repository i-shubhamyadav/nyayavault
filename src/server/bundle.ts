/**
 * Court-Ready Offline Evidence Bundle (.zip) Builder.
 * Packs:
 *   - files/<sanitized_watermarked_artifact>
 *   - manifest.json (v1 schema: raw_sha256, sanitized_sha256, exported_sha256, AAD, kek_id, ingest_seal)
 *   - manifest.sig  (detached Ed25519 signature with domain MANIFEST_SIG & kid)
 *   - custody_log.json (full hash-chained events + signed checkpoints + case slice metadata)
 *   - verify.mjs    (zero-dependency standalone CLI verifier)
 */
import crypto from 'node:crypto';
import { evaluateFourGateAbac, type AbacTargetDocument } from './abac.ts';
import { appendAuditEvent } from './audit.ts';
import { canonicalize, nowUtcIso, sha256Hex } from './canonical.ts';
import type { VaultDb } from './db.ts';
import {
  decryptDocumentVersion,
  getPublicKeyRegistry,
  signCanonicalPayload,
  type StoredVersionCipherRow,
} from './kms.ts';
import { applyForensicWatermark } from './sanitizer.ts';
import {
  createSecurityError,
  type AuthenticatedActor,
  type MimeClass,
} from './types.ts';
import { VERIFY_MJS_SOURCE } from './verifyTemplate.ts';
import { buildDeterministicZip } from './zip.ts';

export interface BuiltEvidenceBundle {
  bundleId: string;
  filename: string;
  zipBuffer: Buffer;
  manifestSha256: string;
  sigId: string;
  kid: string;
  artifactCount: number;
  eventCount: number;
  checkpointCount: number;
}

export function buildEvidenceBundle(
  db: VaultDb,
  params: {
    actor: AuthenticatedActor;
    docId: string;
    versionId?: string;
    purpose: string;
  },
): BuiltEvidenceBundle {
  const purpose = params.purpose.trim();
  const docRow = db
    .prepare(
      `SELECT d.doc_id, d.tenant_id, d.case_id, d.classification, d.legal_hold,
              d.worm_locked_until_utc, d.current_version_id, d.title_en, d.evidence_tag,
              c.case_number, c.court_station
       FROM DOCUMENTS d
       JOIN CASES c ON c.case_id = d.case_id
       WHERE d.doc_id = ? AND d.tenant_id = ?`,
    )
    .get(params.docId, params.actor.tenantId) as unknown as
    | (AbacTargetDocument & { title_en: string; evidence_tag: string; case_number: string; court_station: string })
    | undefined;

  if (!docRow) {
    throw createSecurityError('DOCUMENT_NOT_FOUND', `Document ${params.docId} not found.`, 404);
  }

  const targetVersionId = params.versionId ?? docRow.current_version_id;
  if (!targetVersionId) {
    throw createSecurityError('VERSION_NOT_FOUND', 'No sealed version available for export.', 404);
  }

  // Enforce Gate 1–4 ABAC for EXPORT (requires non-self APPROVED ACCESS_REQUEST, blocks ADMIN)
  const { decision, grant } = evaluateFourGateAbac(db, {
    actor: params.actor,
    doc: docRow,
    versionId: targetVersionId,
    action: 'EXPORT',
    purpose,
  });

  if (!decision.allowed || !grant) {
    appendAuditEvent(db, {
      tenantId: params.actor.tenantId,
      caseId: docRow.case_id,
      actorId: params.actor.userId,
      actorRole: params.actor.role,
      action: 'EVIDENCE_BUNDLE_EXPORT_DENIED',
      targetType: 'DOC_VERSION',
      targetId: targetVersionId,
      outcome: 'DENY',
      reasonCode: decision.reasonCode,
      payload: { docId: docRow.doc_id, purpose },
    });
    throw createSecurityError(
      decision.reasonCode,
      decision.gates.find((g) => !g.passed)?.detail ?? 'Export denied by ABAC policy.',
      403,
      { gates: decision.gates },
    );
  }

  const versionRow = db
    .prepare(
      `SELECT v.*, s.domain as seal_domain, s.kid as seal_kid, s.signature_b64 as seal_sig_b64,
              s.signed_at_utc as seal_signed_at_utc, s.sig_id as seal_sig_id
       FROM DOC_VERSIONS v
       JOIN SIGNATURES s ON s.sig_id = v.ingest_seal_sig_id
       WHERE v.version_id = ? AND v.doc_id = ? AND v.tenant_id = ?`,
    )
    .get(targetVersionId, docRow.doc_id, params.actor.tenantId) as unknown as
    | (StoredVersionCipherRow & {
        original_filename: string;
        raw_sha256: string;
        sanitized_sha256: string;
        version_no: number;
        created_at_utc: string;
        seal_domain: string;
        seal_kid: string;
        seal_sig_b64: string;
        seal_signed_at_utc: string;
        seal_sig_id: string;
      })
    | undefined;

  if (!versionRow) {
    throw createSecurityError('VERSION_NOT_FOUND', `Version ${targetVersionId} not found.`, 404);
  }

  // Decrypt solely inside server memory using unforgeable grant, then immediately watermark
  const { plaintext } = decryptDocumentVersion(db, grant, versionRow);
  const exportedAtUtc = nowUtcIso();
  const safeBaseName = versionRow.original_filename.replace(/[^A-Za-z0-9._-]/g, '_');
  const bundleArtifactPath = `files/${docRow.evidence_tag}_v${versionRow.version_no}_${safeBaseName}`;

  const wm = applyForensicWatermark({
    sanitizedBytes: plaintext,
    mimeClass: versionRow.mime_class as MimeClass,
    caseNumber: docRow.case_number,
    docId: docRow.doc_id,
    versionId: versionRow.version_id,
    actorBadge: params.actor.badgeNumber,
    actorRole: params.actor.role,
    purpose,
    exportedAtUtc,
    rawSha256: versionRow.raw_sha256,
    sanitizedSha256: versionRow.sanitized_sha256,
  });
  const exportedSha256 = sha256Hex(wm.watermarkedBytes);

  // Build custody_log.json (full chain from genesis + signed checkpoints so verify.mjs validates end-to-end offline)
  const events = db
    .prepare('SELECT * FROM AUDIT_EVENTS WHERE tenant_id = ? ORDER BY seq_no ASC')
    .all(params.actor.tenantId) as unknown as Array<Record<string, unknown>>;

  const checkpoints = db
    .prepare(
      `SELECT c.*, s.signature_b64
       FROM AUDIT_CHECKPOINTS c
       JOIN SIGNATURES s ON s.sig_id = c.signature_id
       WHERE c.tenant_id = ?
       ORDER BY c.from_seq ASC`,
    )
    .all(params.actor.tenantId) as unknown as Array<Record<string, unknown>>;

  const custodyLog = {
    schema_version: 'nyayavault.custody_log.v1',
    case_id: docRow.case_id,
    case_number: docRow.case_number,
    exported_at_utc: exportedAtUtc,
    case_event_count: events.filter((e) => e.case_id === docRow.case_id).length,
    events,
    checkpoints,
  };
  const custodyLogCanonical = canonicalize(custodyLog);
  const custodyLogSha256 = sha256Hex(Buffer.from(custodyLogCanonical, 'utf8'));

  // Public key registry (strictly public PEMs only, zero secret material)
  const publicKeys = getPublicKeyRegistry(db, params.actor.tenantId)
    .filter((k) => k.algorithm === 'Ed25519' && k.publicKeyPem !== null)
    .map((k) => ({
      kid: k.kid,
      purpose: k.purpose,
      algorithm: k.algorithm,
      status: k.status,
      publicKeyPem: k.publicKeyPem,
    }));

  // Note: sealed_kek_id preserves original KEK id under which INGEST_SEAL was originally signed
  const sealedKekId = versionRow.dek_kek_id;
  // Recover original sealed_kek_id from audit event payload if KEK rotated after ingest!
  const ingestEvt = db
    .prepare(
      `SELECT payload_canonical_json FROM AUDIT_EVENTS
       WHERE tenant_id = ? AND action = 'DOCUMENT_INGEST_SEALED' AND target_id = ?
       ORDER BY seq_no ASC LIMIT 1`,
    )
    .get(params.actor.tenantId, versionRow.version_id) as { payload_canonical_json: string } | undefined;

  let originalSealedKekId = sealedKekId;
  if (ingestEvt) {
    try {
      const p = JSON.parse(ingestEvt.payload_canonical_json) as { kekId?: string };
      if (p.kekId) originalSealedKekId = p.kekId;
    } catch {
      // fall back to current dek_kek_id
    }
  }

  const bundleId = `bnd_${crypto.randomUUID().replace(/-/g, '')}`;
  const manifestKey = publicKeys.find((k) => k.purpose === 'MANIFEST_SIG' && k.status === 'ACTIVE');
  if (!manifestKey) {
    throw createSecurityError('MANIFEST_KEY_MISSING', 'Active MANIFEST_SIG key missing.', 500);
  }

  const manifest = {
    schema_version: 'nyayavault.manifest.v1',
    bundle_id: bundleId,
    tenant_id: params.actor.tenantId,
    case_id: docRow.case_id,
    case_number: docRow.case_number,
    court_station: docRow.court_station,
    exported_at_utc: exportedAtUtc,
    exported_by: {
      user_id: params.actor.userId,
      role: params.actor.role,
      badge_number: params.actor.badgeNumber,
    },
    approval_request_id: decision.approvalRequestId ?? null,
    purpose,
    watermark_digest: wm.watermarkDigest,
    custody_log_sha256: custodyLogSha256,
    signing: {
      domain: 'MANIFEST_SIG',
      algorithm: 'Ed25519',
      kid: manifestKey.kid,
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
          sealed_kek_id: originalSealedKekId,
        },
      },
    ],
  };

  const manifestSigRes = signCanonicalPayload(db, {
    tenantId: params.actor.tenantId,
    domain: 'MANIFEST_SIG',
    payload: manifest,
    refType: 'EVIDENCE_BUNDLE',
    refId: bundleId,
    signedAtUtc: exportedAtUtc,
  });

  const manifestSig = {
    schema_version: 'nyayavault.manifest_sig.v1',
    bundle_id: bundleId,
    domain: 'MANIFEST_SIG',
    algorithm: 'Ed25519',
    kid: manifestSigRes.kid,
    sig_id: manifestSigRes.sigId,
    signed_at_utc: manifestSigRes.signedAtUtc,
    canonical_manifest_sha256: manifestSigRes.canonicalPayloadHash,
    public_key_pem: manifestSigRes.publicKeyPem,
    signature_b64: manifestSigRes.signatureB64,
  };

  const zipBuffer = buildDeterministicZip([
    { path: bundleArtifactPath, data: wm.watermarkedBytes },
    { path: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8') },
    { path: 'manifest.sig', data: Buffer.from(JSON.stringify(manifestSig, null, 2), 'utf8') },
    { path: 'custody_log.json', data: Buffer.from(JSON.stringify(custodyLog, null, 2), 'utf8') },
    { path: 'verify.mjs', data: Buffer.from(VERIFY_MJS_SOURCE, 'utf8') },
  ]);

  appendAuditEvent(db, {
    tenantId: params.actor.tenantId,
    caseId: docRow.case_id,
    actorId: params.actor.userId,
    actorRole: params.actor.role,
    action: 'EVIDENCE_BUNDLE_EXPORTED',
    targetType: 'EVIDENCE_BUNDLE',
    targetId: bundleId,
    outcome: 'ALLOW',
    reasonCode: 'COURT_BUNDLE_SIGNED_AND_WATERMARKED',
    payload: {
      docId: docRow.doc_id,
      versionId: targetVersionId,
      approvalRequestId: decision.approvalRequestId ?? null,
      manifestSha256: manifestSigRes.canonicalPayloadHash,
      sigId: manifestSigRes.sigId,
      kid: manifestSigRes.kid,
      exportedSha256,
    },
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
    checkpointCount: checkpoints.length,
  };
}
