import React, { useEffect, useState } from 'react';
import { ApiError, apiRequest, type SessionUser } from '../lib/api.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn, formatUtc } from '../lib/utils.ts';

interface ApprovalRow {
  request_id: string;
  case_id: string;
  case_number: string;
  doc_id: string;
  doc_title_en: string;
  evidence_tag: string;
  requester_id: string;
  requester_name: string;
  requester_name_hi: string;
  requester_role: string;
  requester_badge: string;
  request_type: string;
  purpose: string;
  justification: string;
  status: string;
  approver_id: string | null;
  approver_name: string | null;
  approver_role: string | null;
  decision_reason: string | null;
  decided_at_utc: string | null;
  review_status: string;
  supervisor_reviewed_by: string | null;
  auditor_reviewed_by: string | null;
  lock_version: number;
  created_at_utc: string;
}

interface Props {
  user: SessionUser;
  lang: Lang;
  t: Dict;
  navigate: (path: string) => void;
  refreshKey: number;
}

export function ApprovalsPage({ user, lang, t, navigate, refreshKey }: Props) {
  const [rows, setRows] = useState<ApprovalRow[] | null>(null);
  const [reason, setReason] = useState('Verified court authorization & scope');
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; code?: string; message: string } | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await apiRequest<{ requests: ApprovalRow[] }>('/api/approvals');
      setRows(res.requests);
    } catch (err) {
      setBanner({ kind: 'err', message: err instanceof Error ? err.message : String(err) });
    }
  };

  useEffect(() => {
    void load();
  }, [refreshKey]);

  const decide = async (requestId: string, decision: 'APPROVED' | 'DENIED') => {
    setBusyId(requestId);
    setBanner(null);
    try {
      const res = await apiRequest<{ status: string; lockVersion: number }>(
        `/api/approvals/${encodeURIComponent(requestId)}/decide`,
        {
          method: 'POST',
          withReplayGuard: true,
          body: { decision, reason },
        },
      );
      setBanner({
        kind: 'ok',
        message: `Request transitioned to ${res.status} (lock_version=${res.lockVersion}).`,
      });
      await load();
    } catch (err) {
      setBanner({
        kind: 'err',
        code: err instanceof ApiError ? err.code : undefined,
        message: err instanceof Error ? err.message : String(err),
      });
      await load();
    } finally {
      setBusyId(null);
    }
  };

  const review = async (requestId: string) => {
    setBusyId(requestId);
    setBanner(null);
    try {
      const res = await apiRequest<{ reviewStatus: string }>(
        `/api/approvals/${encodeURIComponent(requestId)}/review`,
        {
          method: 'POST',
          withReplayGuard: true,
          body: { notes: `Post-incident review attested by ${user.role} (${user.badgeNumber}).` },
        },
      );
      setBanner({ kind: 'ok', message: `Break-glass review recorded: ${res.reviewStatus}.` });
      await load();
    } catch (err) {
      setBanner({
        kind: 'err',
        code: err instanceof ApiError ? err.code : undefined,
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusyId(null);
    }
  };

  if (!rows) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  return (
    <div className="space-y-6">
      <div className="max-w-2xl">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          {t.approvalsHeading}
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.approvalsSub}</p>
      </div>

      {/* Decision reason input */}
      <label className="block max-w-xl space-y-1">
        <span className="text-xs font-medium text-slate-600 dark:text-slate-400">{t.decisionReason}</span>
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
        />
      </label>

      {banner && (
        <div
          className={cn(
            'rounded-md border px-4 py-3 text-xs',
            banner.kind === 'ok'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-300 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200',
          )}
        >
          {banner.code && <span className="font-mono font-semibold">{banner.code}: </span>}
          <span>{banner.message}</span>
        </div>
      )}

      <div className="divide-y divide-slate-200/85 rounded-lg border nv-surface dark:divide-slate-800">
        {rows.length === 0 ? (
          <div className="px-6 py-8 text-sm text-slate-500">{t.noRecords}</div>
        ) : (
          rows.map((r) => (
            <div key={r.request_id} className="space-y-3 px-6 py-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                    <span
                      className={cn(
                        'font-semibold',
                        r.request_type === 'BREAK_GLASS'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-blue-700 dark:text-blue-400',
                      )}
                    >
                      {r.request_type}
                    </span>
                    <span className="text-slate-400">·</span>
                    <button
                      onClick={() => navigate(`/documents/${r.doc_id}`)}
                      className="text-slate-700 hover:underline dark:text-slate-300"
                    >
                      {r.case_number} / {r.evidence_tag}
                    </button>
                    <span className="text-slate-400">·</span>
                    <span className="text-slate-500">lock v{r.lock_version}</span>
                  </div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{r.purpose}</div>
                  <p className="max-w-3xl text-xs text-slate-600 dark:text-slate-400">{r.justification}</p>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Requester: {lang === 'hi' ? r.requester_name_hi : r.requester_name} ({r.requester_role},{' '}
                    {r.requester_badge}) · {formatUtc(r.created_at_utc)}
                  </div>
                  {r.approver_name && (
                    <div className="text-xs text-slate-600 dark:text-slate-300">
                      Decided by {r.approver_name} ({r.approver_role}) · “{r.decision_reason}” ·{' '}
                      {formatUtc(r.decided_at_utc)}
                    </div>
                  )}
                  {r.request_type === 'BREAK_GLASS' && (
                    <div className="flex flex-wrap items-center gap-3 pt-1 font-mono text-[11px]">
                      <span
                        className={cn(
                          r.review_status === 'REVIEWED'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-700 dark:text-amber-400',
                        )}
                      >
                        {r.review_status === 'REVIEWED' ? t.reviewed : t.reviewRequired}
                      </span>
                      <span className="text-slate-500">
                        Supervisor: {r.supervisor_reviewed_by ? 'Signed' : 'Pending'} · Auditor:{' '}
                        {r.auditor_reviewed_by ? 'Signed' : 'Pending'}
                      </span>
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <span
                    className={cn(
                      'mr-2 font-mono text-xs font-semibold',
                      r.status === 'PENDING'
                        ? 'text-amber-700 dark:text-amber-400'
                        : r.status === 'APPROVED'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-red-700 dark:text-red-400',
                    )}
                  >
                    {r.status}
                  </span>

                  {r.status === 'PENDING' && (
                    <>
                      <button
                        disabled={busyId === r.request_id}
                        onClick={() => decide(r.request_id, 'APPROVED')}
                        className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50 whitespace-nowrap"
                      >
                        {t.approve}
                      </button>
                      <button
                        disabled={busyId === r.request_id}
                        onClick={() => decide(r.request_id, 'DENIED')}
                        className="rounded-md border border-red-300 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 dark:border-red-900/60 dark:text-red-400 dark:hover:bg-red-950/40 whitespace-nowrap"
                      >
                        {t.deny}
                      </button>
                    </>
                  )}

                  {r.request_type === 'BREAK_GLASS' &&
                    r.review_status !== 'REVIEWED' &&
                    (user.role === 'SUPERVISOR' || user.role === 'AUDITOR') && (
                      <button
                        disabled={busyId === r.request_id}
                        onClick={() => review(r.request_id)}
                        className="rounded-md border border-amber-300 px-3 py-1.5 text-xs font-medium text-amber-800 hover:bg-amber-50 disabled:opacity-50 dark:border-amber-900/60 dark:text-amber-400 dark:hover:bg-amber-950/40 whitespace-nowrap"
                      >
                        {t.recordReview}
                      </button>
                    )}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
