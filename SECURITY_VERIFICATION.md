# NyayaVault Security Verification Report (`SECURITY_VERIFICATION.md`)

**Verified Runtime:** Node.js `v22.24.0` · TypeScript `tsc --noEmit` · Vite + `esbuild` bundle · SQLite (`node:sqlite` WAL)

---

## 1. Exact Verification Commands

```bash
# TypeScript static verification
npm run lint

# Full production build (Vite SPA + esbuild Express server)
npm run build

# Gate 1: Core schema, RFC 8785, KMS/KEK rotation, triggers, ABAC, nonces & chain
npx tsx src/server/tests/gate1.test.ts

# Gate 2: Hardened sanitizer, Express HTTP security headers, bundle .zip & standalone verify.mjs
npx tsx src/server/tests/gate2.test.ts

# Gate 4: Mandatory Red-Team, concurrency races, prod-mode lockouts & bundle tamper matrix
npx tsx src/server/tests/redteam.test.ts

# Client browser-storage / raw-HTML sink audit
grep -rnIE 'localStorage|sessionStorage|indexedDB|dangerouslySetInnerHTML|innerHTML' src/
```

---

## 2. Observed Verbatim Results

### A. Gate 1 Invariant Suite (`12/12 PASSED`, exit code `0`)

```text
PASS [1] RFC 8785 canonicalizer produces identical hashes regardless of key order or whitespace
PASS [2] Seed counts match specification (3 cases, 6 users, 10 versions, 2 pending, 15+ events, 3 checkpoints)
PASS [3] Public key registry exposes zero private keys, salts, KEK, or DEK bytes
PASS [4] Domain-separated Ed25519 signing keys reject cross-domain signature replay
PASS [5] ABAC blocks ADMIN decrypt, cross-case read, expired assignment, empty purpose
PASS [6] KEK rotation re-wraps all 10 DEKs without re-encrypting ciphertext and decrypts cleanly
PASS [7] Ciphertext & AAD swap fail AES-256-GCM authentication
PASS [8] Append-only SQLite triggers reject UPDATE/DELETE on AUDIT_EVENTS, CHECKPOINTS, and LEGAL_HOLD DOCUMENTS
PASS [9] Nonce replay and duplicate idempotency key are rejected atomically (409)
PASS [10] Self-approval returns 403 and concurrent double-approve allows exactly one transition
PASS [11] Parallel audit appends produce gapless seq_no and intact hash chain
PASS [12] 1-byte mutation in historical AUDIT_EVENTS breaks both chain & checkpoint verification
ALL 12 GATE 1 INVARIANT CHECKS PASSED
```

### B. Gate 2 Sanitizer, API & Offline Verifier Suite (`6/6 PASSED`, exit code `0`)

```text
PASS [1] Sanitizer blocks PE executable header, spoofed PDF magic, ZIP archive, and active PDF JS
PASS [2] Sanitizer strips PNG tEXt GPS metadata and RFC 8785 canonicalizes JSON while stripping __meta
PASS [3] Direct unwatermarked download & ADMIN decrypt are blocked with 403 over HTTP
PASS [4] Human-confirmed ingest preview -> commit seals new version with dual hashes & blocks replay
PASS [5] Legal hold DELETE returns 423 LEGAL_HOLD_ACTIVE over HTTP
PASS [6] Approved court-ready .zip bundle passes standalone verify.mjs, and 1-byte tampers fail non-zero
ALL 6 GATE 2 VERIFICATION CHECKS PASSED
```

### C. Gate 4 Mandatory Red-Team & Concurrency Suite (`15/15 PASSED`, exit code `0`)

```text
PASS [01] 1A. Unauthenticated request blocked (401) & cookie flags strict
PASS [02] 1B. Cross-case read blocked (IO -> case-ka-0077 => 403 CROSS_CASE_READ_DENY)
PASS [03] 1C. Expired assignment blocked (PROSECUTOR -> case-ka-0077 => 403 ASSIGNMENT_EXPIRED)
PASS [04] 1D. ADMIN decrypt & export blocked (403 ADMIN_DECRYPT_FORBIDDEN)
PASS [05] 1E. Missing/empty purpose blocked (403 PURPOSE_MISSING_OR_EMPTY)
PASS [06] 1F. Replay nonce (409 REPLAY_DETECTED) & idempotency collision (409 IDEMPOTENCY_CONFLICT)
PASS [07] 1G. Missing CSRF token (403) & cross-origin Origin mismatch (403)
PASS [08] 1H. BREAK_GLASS enforces >=25 char justification, alerts, and completes dual review
PASS [09] 1I. NODE_ENV=production locks out switch-role & dev-tamper simulator (403)
PASS [10] 2A. Self-approval blocked (403 SELF_APPROVAL_FORBIDDEN)
PASS [11] 2B. 5-way concurrent double-approve HTTP race allows EXACTLY 1 transition
PASS [12] 3A. Ciphertext & AAD swap fail GCM; KEK rotation (kek-v1->v2->v3) preserves plaintext
PASS [13] 3B. 1-byte mutation in historical AUDIT_EVENTS breaks PAYLOAD_HASH, EVENT_HASH, and CHECKPOINT_MERKLE
PASS [14] 4. 50 parallel audit appends yield gapless seq_no and intact hash chain
PASS [15] 5. Offline bundle passes clean & fails non-zero on artifact, manifest.json, manifest.sig, and custody_log.json tampers
ALL 15 GATE 4 RED-TEAM & VERIFICATION CHECKS PASSED
```

### D. Browser Storage & DOM Sink Audit

```text
src/App.tsx:3: * Strictly zero localStorage/sessionStorage/IndexedDB usage:
src/lib/api.ts:3: * Strictly zero localStorage / sessionStorage / IndexedDB caching:
```

Zero executable references to `localStorage`, `sessionStorage`, `indexedDB`, `dangerouslySetInnerHTML`, or `innerHTML` exist under `src/`.

### E. Build & Static Type Check

- `tsc --noEmit`: passed with 0 errors.
- `vite build && esbuild server.ts ...`: succeeded.

---

## 3. Standalone Offline Bundle Verification Usage

After exporting any approved exhibit bundle (`.zip`) from `/documents/[id]` or `POST /api/bundles/export`:

```bash
unzip NyayaVault_FIR-2026-DL-0419_EVD-DL-0419-B2.zip -d ./bundle_check
node ./bundle_check/verify.mjs ./bundle_check
```

- **Clean bundle:** exits `0` with JSON summary (`valid: true`, `verified_artifacts`, `verified_audit_events`, `verified_checkpoints`, `manifest_kid`, `manifest_sha256`).
- **Tampered bundle:** exits non-zero (`2`–`6`) with exact forensic reason code (`ARTIFACT_HASH_MISMATCH`, `MANIFEST_HASH_MISMATCH`, `MANIFEST_SIGNATURE_INVALID`, `CUSTODY_LOG_HASH_MISMATCH`, `INGEST_SEAL_INVALID`, `AUDIT_PAYLOAD_TAMPERED`, `CHECKPOINT_MERKLE_MISMATCH`, etc.).

---

## 4. Defect Found & Remediated During Gate 4 Red-Team Testing

- **Finding:** During Test `1H`, an unassigned `IO` invoking `BREAK_GLASS` with a `< 25`-character justification was properly denied (`403`), but `abac.ts` reported Gate 2's `CROSS_CASE_READ_DENY` instead of the more specific `BREAK_GLASS_JUSTIFICATION_TOO_SHORT`.
- **Remediation:** Updated `src/server/abac.ts` to prioritize Gate 3's error code when `isBreakGlass && !gate3Passed`. Re-verified with `redteam.test.ts` (**15/15 passed**).
