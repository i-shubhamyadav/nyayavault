import React, { useEffect, useState } from 'react';
import { ArrowLeft, Download, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ApiError, apiDownloadZip, apiRequest, type SessionUser } from '../lib/api.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn, formatUtc, shortHash } from '../lib/utils.ts';

interface AbacGate {
  gate: number;
  nameEn: string;
  nameHi: string;
  passed: boolean;
  code: string;
  detail: string;
}

interface AbacDecision {
  allowed: boolean;
  reasonCode: string;
  gates: AbacGate[];
  requiresWatermark: boolean;
  isBreakGlass: boolean;
  reviewStatus: string;
  approvalRequestId?: string;
}

interface DocVersion {
  version_id: string;
  version_no: number;
  original_filename: string;
  mime_type: string;
  mime_class: string;
  size_bytes: number;
  raw_sha256: string;
  sanitized_sha256: string;
  sanitized_meta: Record<string, unknown>;
  dek_kek_id: string;
  aad_string: string;
  ocr_confidence: number | null;
  ocr_confirmed_at_utc: string | null;
  created_at_utc: string;
  seal_sig_id: string;
  seal_kid: string;
  seal_domain: string;
  seal_signed_at_utc: string;
  created_by_name: string;
}

interface DocDetailResponse {
  document: {
    doc_id: string;
    case_id: string;
    case_number: string;
    case_title_en: string;
    case_title_hi: string;
    title_en: string;
    title_hi: string;
    doc_type: string;
    mime_class: string;
    classification: string;
    legal_hold: number;
    worm_locked_until_utc: string;
    evidence_tag: string;
    source_device: string;
    statute_ref: string;
    current_version_id: string;
  };
  versions: DocVersion[];
  abacPreview: {
    readPayload: AbacDecision;
    exportBundle: AbacDecision;
  };
  auditHistory: Array<{
    seq_no: number;
    action: string;
    actor_role: string;
    outcome: string;
    reason_code: string;
    created_at_utc: string;
  }>;
}

interface Props {
  docId: string;
  user: SessionUser;
  lang: Lang;
  t: Dict;
  navigate: (path: string) => void;
  refreshKey: number;
}

export function DocumentDetailPage({ docId, user, lang, t, navigate, refreshKey }: Props) {
  const [data, setData] = useState<DocDetailResponse | null>(null);
  const [selectedVersionId, setSelectedVersionId] = useState<string>('');
  const [purpose, setPurpose] = useState('Evidentiary verification for court proceedings');
  const [breakGlassText, setBreakGlassText] = useState('');
  const [previewResult, setPreviewResult] = useState<{
    previewText: string;
    ocrText: string | null;
    watermarkDigest: string;
    auditSeqNo: number;
    decision: AbacDecision;
  } | null>(null);
  const [liveBanner, setLiveBanner] = useState<{ kind: 'ok' | 'err'; code?: string; message: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async (p?: string) => {
    try {
      const q = encodeURIComponent(p ?? purpose);
      const res = await apiRequest<DocDetailResponse>(`/api/documents/${encodeURIComponent(docId)}?purpose=${q}`);
      setData(res);
      if (!selectedVersionId && res.versions[0]) {
        setSelectedVersionId(res.versions[0].version_id);
      }
    } catch (err) {
      setLiveBanner({ kind: 'err', message: err instanceof Error ? err.message : String(err) });
    }
  };

  useEffect(() => {
    setPreviewResult(null);
    setLiveBanner(null);
    void load();
  }, [docId, refreshKey]);

  const handleWatermarkedPreview = async () => {
    setBusy(true);
    setLiveBanner(null);
    setPreviewResult(null);
    try {
      const res = await apiRequest<{
        allowed: boolean;
        decision: AbacDecision;
        watermarkDigest: string;
        previewText: string;
        ocrText: string | null;
        auditSeqNo: number;
      }>(`/api/documents/${encodeURIComponent(docId)}/preview`, {
        method: 'POST',
        body: {
          versionId: selectedVersionId || undefined,
          purpose,
          ...(breakGlassText.trim() ? { breakGlassJustification: breakGlassText.trim() } : {}),
        },
      });
      setPreviewResult(res);
      setLiveBanner({
        kind: 'ok',
        message: res.decision.isBreakGlass
          ? `Break-glass preview allowed (audit #${res.auditSeqNo}). Mandatory Supervisor + Auditor review flagged.`
          : `Watermarked preview decrypted in server memory (audit #${res.auditSeqNo}).`,
      });
      await load();
    } catch (err) {
      if (err instanceof ApiError) {
        setLiveBanner({ kind: 'err', code: err.code, message: err.message });
      } else {
        setLiveBanner({ kind: 'err', message: String(err) });
      }
      await load();
    } finally {
      setBusy(false);
    }
  };

  const handleRequestExportApproval = async () => {
    if (!data) return;
    setBusy(true);
    setLiveBanner(null);
    try {
      const res = await apiRequest<{ requestId: string }>('/api/approvals', {
        method: 'POST',
        withReplayGuard: true,
        body: {
          caseId: data.document.case_id,
          docId: data.document.doc_id,
          versionId: selectedVersionId || undefined,
          requestType: 'EXPORT',
          purpose,
          justification: `Certified court export requested by ${user.nameEn} (${user.badgeNumber}).`,
        },
      });
      setLiveBanner({ kind: 'ok', message: `Export approval request queued (${res.requestId}). Supervisor or Auditor must approve.` });
    } catch (err) {
      setLiveBanner({
        kind: 'err',
        code: err instanceof ApiError ? err.code : undefined,
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleExportBundle = async () => {
    setBusy(true);
    setLiveBanner(null);
    try {
      const bundle = await apiDownloadZip('/api/bundles/export', {
        docId,
        versionId: selectedVersionId || undefined,
        purpose,
      });
      const url = URL.createObjectURL(bundle.blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = bundle.filename;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setLiveBanner({
        kind: 'ok',
        message: `Signed evidence bundle downloaded (${bundle.filename}) · kid=${bundle.kid} · manifest=${shortHash(bundle.manifestSha256, 10, 6)}. Run: node verify.mjs`,
      });
      await load();
    } catch (err) {
      setLiveBanner({
        kind: 'err',
        code: err instanceof ApiError ? err.code : undefined,
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRawDownloadTest = async () => {
    try {
      await apiRequest(`/api/documents/${encodeURIComponent(docId)}/download-raw`);
    } catch (err) {
      setLiveBanner({
        kind: 'err',
        code: err instanceof ApiError ? err.code : 'BLOCKED',
        message: err instanceof Error ? err.message : String(err),
      });
      await load();
    }
  };

  const handleDeleteTest = async () => {
    try {
      await apiRequest(`/api/documents/${encodeURIComponent(docId)}`, { method: 'DELETE' });
    } catch (err) {
      setLiveBanner({
        kind: 'err',
        code: err instanceof ApiError ? err.code : 'BLOCKED',
        message: err instanceof Error ? err.message : String(err),
      });
      await load();
    }
  };

  if (!data) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  const doc = data.document;
  const activeVersion = data.versions.find((v) => v.version_id === selectedVersionId) ?? data.versions[0];
  const trace = previewResult?.decision ?? data.abacPreview.readPayload;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="space-y-1.5">
        <button
          onClick={() => navigate(`/cases/${doc.case_id}`)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>{t.backToCase} ({doc.case_number})</span>
        </button>
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <div className="flex flex-wrap items-baseline gap-2.5">
            <span className="font-mono text-sm font-semibold text-blue-700 dark:text-blue-400">
              {doc.evidence_tag}
            </span>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {lang === 'hi' ? doc.title_hi : doc.title_en}
            </h1>
          </div>
          <div className="flex items-center gap-2.5 font-mono text-xs text-slate-600 dark:text-slate-400">
            <span>{doc.classification}</span>
            <span>·</span>
            <span>{doc.mime_class}</span>
            {doc.legal_hold === 1 && (
              <>
                <span>·</span>
                <span className="inline-flex items-center gap-1 font-medium text-amber-700 dark:text-amber-400">
                  <Lock className="h-3 w-3" />
                  {t.legalHold}
                </span>
              </>
            )}
          </div>
        </div>
        <div className="text-xs text-slate-500 dark:text-slate-400">
          {doc.source_device} · {doc.statute_ref} · {t.wormLock}: {formatUtc(doc.worm_locked_until_utc)}
        </div>
      </div>

      {/* Status / Red-Team Feedback Banner */}
      {liveBanner && (
        <div
          className={cn(
            'rounded-md border px-4 py-3 text-xs',
            liveBanner.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200',
          )}
        >
          {liveBanner.code && <span className="font-mono font-semibold">{liveBanner.code}: </span>}
          <span>{liveBanner.message}</span>
        </div>
      )}

      {/* Cryptographic Envelope + Version Picker */}
      {activeVersion && (
        <section className="rounded-lg border nv-surface">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-100/70 px-5 py-3 dark:border-slate-800 dark:bg-[#0E131D]">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Cryptographic Envelope &amp; Seal
            </h2>
            <div className="flex items-center gap-1.5">
              {data.versions.map((v) => (
                <button
                  key={v.version_id}
                  onClick={() => {
                    setSelectedVersionId(v.version_id);
                    setPreviewResult(null);
                  }}
                  className={cn(
                    'rounded-md px-2.5 py-1 font-mono text-xs transition-colors',
                    v.version_id === activeVersion.version_id
                      ? 'bg-slate-900 text-white dark:bg-blue-600'
                      : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800',
                  )}
                >
                  v{v.version_no}
                </button>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-1 gap-x-8 gap-y-4 px-5 py-4 text-xs sm:grid-cols-2">
            <div>
              <div className="text-slate-500 dark:text-slate-400">{t.rawHash}</div>
              <div className="mt-0.5 break-all font-mono text-[11px] text-slate-800 dark:text-slate-200 tabular-nums">
                {activeVersion.raw_sha256}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">{t.sanitizedHash}</div>
              <div className="mt-0.5 break-all font-mono text-[11px] text-emerald-700 dark:text-emerald-400 tabular-nums">
                {activeVersion.sanitized_sha256}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">{t.aadBinding}</div>
              <div className="mt-0.5 break-all font-mono text-[11px] text-slate-800 dark:text-slate-200">
                {activeVersion.aad_string}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">{t.ingestSeal}</div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                {activeVersion.seal_kid} · {activeVersion.seal_domain} · {shortHash(activeVersion.seal_sig_id, 10, 6)}
              </div>
            </div>
            <div className="text-slate-600 dark:text-slate-400">
              KEK: <span className="font-mono text-slate-900 dark:text-slate-200">{activeVersion.dek_kek_id}</span>
              <span className="mx-2">·</span>
              Size: <span className="font-mono tabular-nums">{activeVersion.size_bytes} B</span>
              <span className="mx-2">·</span>
              OCR: <span className="font-mono tabular-nums">{activeVersion.ocr_confidence !== null ? `${Math.round(activeVersion.ocr_confidence * 100)}%` : '—'}</span>
            </div>
            <div className="text-slate-600 dark:text-slate-400">
              Sealed by {activeVersion.created_by_name} · {formatUtc(activeVersion.created_at_utc)}
            </div>
          </div>
        </section>
      )}

      {/* 4-Gate ABAC Policy Trace */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.abacTraceTitle}</h2>
          <span
            className={cn(
              'font-mono text-xs font-semibold',
              trace.allowed ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400',
            )}
          >
            {trace.allowed ? 'ALLOW' : 'DENY'} · {trace.reasonCode}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-300/80 bg-slate-200/90 shadow-[0_1px_2px_rgba(15,23,42,0.045)] sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800 dark:bg-slate-800 dark:shadow-none">
          {trace.gates.map((g) => (
            <div key={g.gate} className="bg-white p-4 dark:bg-[#111722]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  Gate {g.gate}
                </span>
                <span
                  className={cn(
                    'inline-flex items-center gap-1 font-mono text-[11px] font-semibold',
                    g.passed ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400',
                  )}
                >
                  {g.passed ? <ShieldCheck className="h-3.5 w-3.5" /> : <ShieldAlert className="h-3.5 w-3.5" />}
                  {g.passed ? 'PASS' : 'FAIL'}
                </span>
              </div>
              <div className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
                {lang === 'hi' ? g.nameHi : g.nameEn}
              </div>
              <div className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">{g.code}</div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">{g.detail}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Controls: Purpose, Optional Break-Glass, Preview, Export & Negative Checks */}
      <section className="space-y-4 rounded-lg border nv-surface p-5">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              {t.purpose} (min 8 chars · DPDP §6)
            </span>
            <input
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              {t.breakGlass} ({t.justification}, optional, min 25 chars)
            </span>
            <input
              value={breakGlassText}
              onChange={(e) => setBreakGlassText(e.target.value)}
              placeholder="Leave blank for standard ABAC preview"
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-amber-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 pt-1">
          <button
            disabled={busy}
            onClick={handleWatermarkedPreview}
            className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
          >
            {t.previewWatermarked}
          </button>
          <button
            disabled={busy}
            onClick={handleExportBundle}
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{t.exportBundle}</span>
          </button>
          <button
            disabled={busy}
            onClick={handleRequestExportApproval}
            className="rounded-md border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {t.requestApproval}
          </button>
          <span className="mx-1 text-slate-300 dark:text-slate-700">|</span>
          <button
            onClick={handleRawDownloadTest}
            className="rounded-md border border-red-300 px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-50 dark:border-red-900/60 dark:text-red-400 dark:hover:bg-red-950/40 whitespace-nowrap"
          >
            {t.tryRawDownload}
          </button>
          <button
            onClick={handleDeleteTest}
            className="rounded-md border border-amber-300 px-3 py-2 text-xs font-medium text-amber-800 hover:bg-amber-50 dark:border-amber-900/60 dark:text-amber-400 dark:hover:bg-amber-950/40 whitespace-nowrap"
          >
            {t.tryDelete}
          </button>
        </div>

        {/* Watermarked Preview Output */}
        {previewResult && (
          <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-900 dark:text-slate-100">{t.watermarkedPreviewTitle}</span>
              <span className="font-mono text-slate-500 dark:text-slate-400">
                watermark_digest: {shortHash(previewResult.watermarkDigest, 10, 6)}
              </span>
            </div>
            <pre className="max-h-96 overflow-auto rounded-md border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-900 whitespace-pre-wrap dark:border-slate-800 dark:bg-[#0B0F17] dark:text-slate-200">
              {previewResult.previewText}
            </pre>
            {previewResult.ocrText && (
              <div className="text-xs text-slate-600 dark:text-slate-400">
                <span className="font-medium text-slate-800 dark:text-slate-200">Confirmed OCR Summary: </span>
                <span>{previewResult.ocrText}</span>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Document Audit Slice */}
      <section className="space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Exhibit Audit History</h2>
        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="px-4 py-2.5">Seq</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Role</th>
                <th className="px-4 py-2.5">Outcome</th>
                <th className="px-4 py-2.5">Reason Code</th>
                <th className="px-4 py-2.5 text-right">UTC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {data.auditHistory.map((h) => (
                <tr key={h.seq_no}>
                  <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">#{h.seq_no}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">{h.action}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">{h.actor_role}</td>
                  <td
                    className={cn(
                      'px-4 py-2.5 font-mono font-semibold',
                      h.outcome === 'ALLOW'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : h.outcome === 'DENY'
                          ? 'text-red-700 dark:text-red-400'
                          : h.outcome === 'ALERT'
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-slate-500',
                    )}
                  >
                    {h.outcome}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">{h.reason_code}</td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-slate-500 tabular-nums">
                    {formatUtc(h.created_at_utc)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
