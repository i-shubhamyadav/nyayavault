# NyayaVault Threat Model (`THREAT_MODEL.md`)

**Regulatory Alignment:** BNSS 2023 (§105, §193), BSA 2023 (§63(4) electronic record certification), IT Act 2000 (§65, §66D, §66F, §70), DPDP Act 2023 (§6 purpose limitation, §8 retention).

---

## 1. System Architecture & Trust Boundaries

```
[ Browser Client (Untrusted) ]
  - React 19 SPA (zero localStorage / sessionStorage / IndexedDB)
  - Holds CSRF token & optional iframe-fallback Bearer token in JS memory only
  - Sends X-CSRF-Token, X-Request-Nonce, Idempotency-Key
        |
        |  TB-1: HTTPS / Origin Check / Strict CSP / HttpOnly; Secure; SameSite=Strict Cookie
        v
[ Express API & Sanitizer Boundary (src/server/app.ts, sanitizer.ts) ]
  - Zod schema validation, magic-byte sniffing, PDF active-content block,
    PNG/JPEG/JSON/TEXT metadata stripping, dual SHA-256 (raw + sanitized)
  - 4-Gate ABAC Engine (src/server/abac.ts) -> unforgeable WeakSet DecryptCapability
  - Nonce + Idempotency + State-Machine Guards (src/server/guards.ts)
        |
        |  TB-2: Internal Capability & Key Separation Boundary
        +-------------------------------+-------------------------------+
        v                               v                               v
[ Server KMS (src/server/kms.ts) ]  [ SQLite WAL (src/server/db.ts) ]  [ Offline Bundle (.zip) ]
  - NYAYAVAULT_MASTER_KEY (env)       - FOREIGN_KEYS=ON                  - files/ (watermarked)
  - HKDF-SHA256 versioned KEKs        - BEGIN IMMEDIATE write lock       - manifest.json (v1)
  - Per-version 256-bit DEK + 96b IV  - Append-only triggers             - manifest.sig (Ed25519)
  - AES-256-GCM + AAD binding         - Legal-hold / WORM triggers       - custody_log.json
  - 3 isolated Ed25519 domains:                                          - verify.mjs (zero-dep)
      INGEST_SEAL | AUDIT_CHECKPOINT | MANIFEST_SIG
                                                                         TB-3: Courtroom / Air-gapped
```

---

## 2. Cryptographic Key Hierarchy & Domain Separation

| Key Class | Identifier | Algorithm | HKDF Info Label | Purpose | Exported? |
|---|---|---|---|---|---|
| Master Root Secret | `NYAYAVAULT_MASTER_KEY` | 256-bit secret | Env var (32-byte hex) | Derives KEKs and signing seeds | **Never** |
| Tenant KEK | `kek-v1`, `kek-v2`, … | `AES-256-GCM` | `nyayavault:enc:kek:{tenant}:{kekId}` | Wraps/unwraps per-version DEKs only | **Never** |
| Version DEK | Per-version ephemeral | `AES-256-GCM` (256-bit + 96-bit IV) | `crypto.randomBytes(32)` | Encrypts sanitized payload + OCR text | **Never** (zeroed in `finally`) |
| Ingest Seal Key | `sig-ingest-v1` | `Ed25519` | `nyayavault:sig:INGEST_SEAL:{tenant}:{kid}` | Signs dual-hash intake seal (`INGEST_SEAL`) | Public SPKI PEM only |
| Checkpoint Key | `sig-checkpoint-v1` | `Ed25519` | `nyayavault:sig:AUDIT_CHECKPOINT:{tenant}:{kid}` | Signs Merkle-rooted `AUDIT_CHECKPOINTS` | Public SPKI PEM only |
| Manifest Key | `sig-manifest-v1` | `Ed25519` | `nyayavault:sig:MANIFEST_SIG:{tenant}:{kid}` | Signs exported `manifest.json` (`MANIFEST_SIG`) | Public SPKI PEM only |

**AAD Binding:**
- Document payload ciphertext: `{tenant_id}|{case_id}|{doc_id}|{version_id}|{mime_class}`
- DEK wrap envelope: `{tenant_id}|{doc_id}|{version_id}|dek-wrap|{kek_id}`
- OCR summary ciphertext: `{tenant_id}|{doc_id}|{version_id}|ocr-text`
- Signature message prefix: `NYAYAVAULT:{DOMAIN}:{RFC8785_CANONICAL_JSON}`

---

## 3. STRIDE Threat Analysis & Mitigations

| STRIDE | Threat Scenario | Mitigation Enforced in Code | Residual Risk |
|---|---|---|---|
| **Spoofing** | Forged session, stolen cookie via XSS, cross-domain signature replay | `scrypt` + `timingSafeEqual` login; SHA-256 hashed session/CSRF tokens in `SESSIONS`; `HttpOnly; Secure; SameSite=Strict` cookies; `X-CSRF-Token` + `Origin` host match; `verifyDomainSignature` enforces `KEY_RING.purpose === expectedDomain` | Evaluator passwordless `/api/auth/switch-role` exists strictly when `NODE_ENV !== 'production'` (`403` in prod) |
| **Tampering** | Ciphertext/AAD swap, historical audit log edit, offline bundle 1-byte mutation | `AES-256-GCM` auth tags fail on swap (`GCM_AUTH_FAILED` / `AAD_MISMATCH`); SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers raise `ABORT` on `AUDIT_EVENTS`, `AUDIT_CHECKPOINTS`, `SIGNATURES`, and immutable `DOC_VERSIONS` columns; RFC 8785 canonical JSON; SHA-256 event chain + Merkle-rooted Ed25519 checkpoints; standalone `verify.mjs` | Host OS root / DBA with raw disk access can drop SQLite triggers; offline anchored checkpoints & court bundles expose such tampering |
| **Repudiation** | Officer denies viewing, exporting, or invoking emergency access | Serialized `BEGIN IMMEDIATE` `AUDIT_EVENTS` allocation (gapless `seq_no`, `prev_hash`); every preview/export/denial/break-glass writes an attributed row with `watermark_digest`, `purposeHash`, actor badge & UTC ISO-8601 | Without external RFC 3161 TSA or public ledger anchoring, whole-database rollback by a root operator cannot be detected solely from the DB |
| **Information Disclosure** | `ADMIN` reading plaintext, cross-case leaks, EXIF/GPS leaks, browser caching | Defense-in-depth `ADMIN` denial in both `abac.ts` and `kms.ts` (`WeakSet` capability); metadata-only list endpoints never return ciphertext/IV/DEK; `Cache-Control: no-store` on `/api/*`; zero `localStorage`/`sessionStorage`/`IndexedDB`; sanitizer strips PNG/JPEG/JSON/PDF metadata; raw unwatermarked downloads blocked (`403`) | Watermarked preview text is visible to authorized viewers (insider screen capture / camera risk remains) |
| **Denial of Service** | Oversized uploads, decompression bombs, deep JSON DoS, parallel race corruption | 5 MiB upload cap; direct ZIP intake blocked (`ARCHIVE_UPLOAD_BLOCKED`); JSON depth cap (`16`); prototype-pollution keys rejected; SQLite `busy_timeout = 5000` + `BEGIN IMMEDIATE` serialization | Single-node SQLite write throughput ceiling; no distributed IP rate limiter in prototype |
| **Elevation of Privilege** | Self-approval, concurrent double-approve, expired assignment reuse, `BREAK_GLASS` abuse | DB `CHECK (approver_id IS NULL OR approver_id != requester_id)` + `403 SELF_APPROVAL_FORBIDDEN`; optimistic `WHERE status = 'PENDING' AND lock_version = ?` (`409` on race losers); `expires_at_utc > now` enforced on every evaluation; `BREAK_GLASS` mandates `>= 25` char justification, emits immediate `ALERT`, and flags mandatory Supervisor + Auditor dual review | Dual review is post-incident (detective) rather than pre-incident for emergency `BREAK_GLASS` |

---

## 4. Explicit Non-Goals & Known Limitations

1. **Runtime Framework Deviation:** This workspace provides **React 19 + Vite + Express (`server.ts`)** rather than Next.js App Router; all requested routes (`/dashboard`, `/cases/:id`, `/documents/:id`, `/approvals`, `/audit`, `/admin`) and backend security boundaries are faithfully implemented on Express + History API routing.
2. **Database Engine:** Uses Node.js v22 built-in `node:sqlite` (`DatabaseSync`) with WAL mode, `synchronous = FULL`, and SQLite triggers. Node v22 logs an `ExperimentalWarning` for `node:sqlite`. Multi-region HA deployment would replace this with PostgreSQL + row-level security + external WORM object storage (e.g., S3 Object Lock).
3. **KMS / HSM Backing:** `NYAYAVAULT_MASTER_KEY` is derived in server memory via HKDF-SHA256. When unset in dev/test, a fresh ephemeral random 32-byte key is generated per process lifetime (never hardcoded or written to disk). Production deployments MUST inject a 64-hex-char secret via KMS/Vault/HSM (`process.env.NYAYAVAULT_MASTER_KEY`) and enforce hardware key custody.
4. **CSP Tightening:** The Express CSP header currently permits `'unsafe-inline'` in `script-src` solely to accommodate Vite development preamble injection. Production serving should tighten this to nonce- or hash-based `script-src 'self'`.
5. **External Anchoring:** Signed `AUDIT_CHECKPOINTS` are stored inside the same SQLite database and exported in court `.zip` bundles; they are not yet periodically pushed to an independent external witness (e.g., RFC 3161 TSA, transparency log, or separate write-only account).
6. **Binary OCR:** Real deterministic text extraction runs for `TEXT`, `JSON`, and text-stream `PDF` objects; scanned bitmap `PNG`/`JPEG` images require human transcription/confirmation in the Ingest modal rather than shipping an embedded Tesseract/vision engine.
7. **Single-Tenant Seed / No External IdP:** Pre-seeded with 1 tenant (`tenant-ind-01`) and 6 synthetic officers authenticated with `scrypt`. Production deployment should integrate government SSO/OIDC (e.g., Parichay/MeriPehchaan) with hardware MFA (FIDO2/WebAuthn).
8. **Dev-Only Helpers:** `/api/auth/switch-role` and `/api/audit/dev-tamper` are hard-gated to `process.env.NODE_ENV !== 'production'` and return `403` when `NODE_ENV === 'production'`.
