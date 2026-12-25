import React, { useEffect, useState } from 'react';
import { ArrowLeft, Plus } from 'lucide-react';
import { IngestModal } from '../components/IngestModal.tsx';
import { apiRequest, type SessionUser } from '../lib/api.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn, formatUtc, shortHash } from '../lib/utils.ts';

interface CaseDetailResponse {
  case: {
    case_id: string;
    case_number: string;
    title_en: string;
    title_hi: string;
    summary_en: string;
    summary_hi: string;
    court_station: string;
    statutes: string[];
    classification: string;
    legal_hold: number;
    retention_name_en: string;
    retention_name_hi: string;
    statute_ref: string;
    min_retention_days: number;
    status: string;
    actorAssignmentActive: boolean;
    actorAssignmentExpires: string | null;
  };
  assignments: Array<{
    assignment_id: string;
    assignment_role: string;
    granted_at_utc: string;
    expires_at_utc: string;
    revoked_at_utc: string | null;
    user_id: string;
    name_en: string;
    name_hi: string;
    badge_number: string;
  }>;
  documents: Array<{
    doc_id: string;
    title_en: string;
    title_hi: string;
    doc_type: string;
    mime_class: string;
    classification: string;
    legal_hold: number;
    evidence_tag: string;
    source_device: string;
    version_no: number;
    version_count: number;
    raw_sha256: string;
    sanitized_sha256: string;
    dek_kek_id: string;
    ocr_confidence: number | null;
    size_bytes: number;
  }>;
}

interface Props {
  caseId: string;
  user: SessionUser;
  lang: Lang;
  t: Dict;
  navigate: (path: string) => void;
  refreshKey: number;
}

export function CaseDetailPage({ caseId, user, lang, t, navigate, refreshKey }: Props) {
  const [data, setData] = useState<CaseDetailResponse | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const res = await apiRequest<CaseDetailResponse>(`/api/cases/${encodeURIComponent(caseId)}`);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void load();
  }, [caseId, refreshKey]);

  if (error) {
    return <div className="text-sm text-red-600 dark:text-red-400">{error}</div>;
  }
  if (!data) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  const c = data.case;
  const isUnassignedOperator =
    user.role !== 'ADMIN' && user.role !== 'AUDITOR' && !c.actorAssignmentActive;
  const canIngest = user.role !== 'ADMIN' && user.role !== 'AUDITOR' && c.actorAssignmentActive;
  const nowIso = new Date().toISOString();

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <button
            onClick={() => navigate('/cases')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>{t.navCases}</span>
          </button>
          <div className="flex flex-wrap items-baseline gap-2.5">
            <span className="font-mono text-sm font-semibold text-blue-700 dark:text-blue-400">
              {c.case_number}
            </span>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {lang === 'hi' ? c.title_hi : c.title_en}
            </h1>
          </div>
          <p className="max-w-3xl text-sm text-slate-600 dark:text-slate-400">
            {lang === 'hi' ? c.summary_hi : c.summary_en}
          </p>
          <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-slate-500 dark:text-slate-400">
            <span>{c.court_station}</span>
            <span>·</span>
            <span className="font-mono">{c.classification}</span>
            <span>·</span>
            <span className="font-mono">{c.statutes.join(', ')}</span>
            <span>·</span>
            <span>{lang === 'hi' ? c.retention_name_hi : c.retention_name_en} ({c.min_retention_days} days)</span>
            {c.legal_hold === 1 && (
              <>
                <span>·</span>
                <span className="font-medium text-amber-700 dark:text-amber-400">{t.legalHold}</span>
              </>
            )}
          </div>
        </div>

        <button
          disabled={!canIngest}
          onClick={() => setIngestOpen(true)}
          title={
            isUnassignedOperator
              ? `You are not assigned to ${c.case_number} (cross-case upload blocked)`
              : !canIngest
                ? `${user.role} cannot ingest evidence`
                : undefined
          }
          className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap shrink-0"
        >
          <Plus className="h-3.5 w-3.5" />
          <span>{t.ingestEvidence}</span>
        </button>
      </div>

      {isUnassignedOperator && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/35 dark:text-amber-200">
          <div>
            <span className="font-semibold">Not Assigned to {c.case_number}:</span>{' '}
            Cross-case evidence uploads are blocked by 4-gate ABAC policy. Create your own case (auto-assigned to you) or ask a Supervisor to assign you.
          </div>
          <button
            type="button"
            onClick={() => navigate('/cases')}
            className="rounded-md bg-amber-900 px-3 py-1.5 text-[11px] font-medium text-white hover:bg-amber-800 dark:bg-amber-600 dark:hover:bg-amber-500 whitespace-nowrap shrink-0"
          >
            Go to Cases → New Case
          </button>
        </div>
      )}

      {/* Exhibits Table */}
      <section className="space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          {t.sealedDocuments} ({data.documents.length})
        </h2>
        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 text-xs font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="px-4 py-2.5">Tag</th>
                <th className="px-4 py-2.5">Exhibit Title</th>
                <th className="px-4 py-2.5">Class</th>
                <th className="px-4 py-2.5">Dual SHA-256 (Raw / Sanitized)</th>
                <th className="px-4 py-2.5">KEK</th>
                <th className="px-4 py-2.5 text-right">OCR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {data.documents.map((d) => (
                <tr
                  key={d.doc_id}
                  onClick={() => navigate(`/documents/${d.doc_id}`)}
                  className="cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium text-blue-700 dark:text-blue-400">
                    {d.evidence_tag}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {lang === 'hi' ? d.title_hi : d.title_en}
                    </div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {d.mime_class} · v{d.version_no} ({d.version_count} total) · {d.source_device}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                    {d.classification}
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 tabular-nums">
                    <div>R: {shortHash(d.raw_sha256, 8, 6)}</div>
                    <div className="text-emerald-700 dark:text-emerald-400">S: {shortHash(d.sanitized_sha256, 8, 6)}</div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                    {d.dek_kek_id}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                    {d.ocr_confidence !== null ? `${Math.round(d.ocr_confidence * 100)}%` : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Case Assignments */}
      <section className="space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.caseAssignments}</h2>
        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="px-4 py-2.5">Officer</th>
                <th className="px-4 py-2.5">Role</th>
                <th className="px-4 py-2.5">Badge</th>
                <th className="px-4 py-2.5">Valid Until</th>
                <th className="px-4 py-2.5 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {data.assignments.map((a) => {
                const isExpired = a.expires_at_utc <= nowIso || a.revoked_at_utc !== null;
                return (
                  <tr key={a.assignment_id}>
                    <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                      {lang === 'hi' ? a.name_hi : a.name_en}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">{a.assignment_role}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">{a.badge_number}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                      {formatUtc(a.expires_at_utc)}
                    </td>
                    <td
                      className={cn(
                        'px-4 py-2.5 text-right font-medium',
                        isExpired
                          ? 'text-red-700 dark:text-red-400'
                          : 'text-emerald-700 dark:text-emerald-400',
                      )}
                    >
                      {isExpired ? t.expired : t.assigned}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <IngestModal
        open={ingestOpen}
        onClose={() => setIngestOpen(false)}
        caseId={c.case_id}
        caseNumber={c.case_number}
        t={t}
        onSuccess={() => void load()}
      />
    </div>
  );
}
