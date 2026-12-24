import React, { useEffect, useState } from 'react';
import { ArrowRight, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiRequest, type SessionUser } from '../lib/api.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn, formatUtc, shortHash } from '../lib/utils.ts';

interface DashboardData {
  counts: {
    cases: number;
    documents: number;
    versions: number;
    pendingApprovals: number;
    breakGlassAlerts: number;
    auditEvents: number;
    checkpoints: number;
    noncesConsumed: number;
  };
  chainHealth: {
    valid: boolean;
    headSeqNo: number;
    headEventHash: string | null;
    checkedEvents: number;
    checkedCheckpoints: number;
    firstFailure: { type: string; seqNo?: number; reason: string } | null;
  };
  activeKek: string | null;
  cases: Array<{
    case_id: string;
    case_number: string;
    title_en: string;
    title_hi: string;
    court_station: string;
    classification: string;
    status: string;
    legal_hold: number;
    statute_ref: string;
    doc_count: number;
    version_count: number;
    actorAssignmentActive: boolean;
  }>;
  alerts: Array<{
    request_id: string;
    case_number: string;
    request_type: string;
    purpose: string;
    status: string;
    review_status: string;
    requester_name: string;
    requester_role: string;
    created_at_utc: string;
  }>;
  recentEvents: Array<{
    seq_no: number;
    action: string;
    actor_role: string;
    target_id: string;
    outcome: string;
    reason_code: string;
    event_hash: string;
    created_at_utc: string;
  }>;
  devTamperActive: boolean;
}

interface Props {
  user: SessionUser;
  lang: Lang;
  t: Dict;
  navigate: (path: string) => void;
  refreshKey: number;
}

export function DashboardPage({ lang, t, navigate, refreshKey }: Props) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const res = await apiRequest<DashboardData>('/api/dashboard');
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void load();
  }, [refreshKey]);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      await apiRequest('/api/audit/verify', { method: 'POST' });
      await load();
    } finally {
      setVerifying(false);
    }
  };

  if (error) {
    return (
      <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
        {error}
      </div>
    );
  }

  if (!data) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  const metrics = [
    { label: t.cases, value: data.counts.cases },
    { label: t.sealedVersions, value: data.counts.versions },
    { label: t.pendingApprovals, value: data.counts.pendingApprovals },
    {
      label: t.breakGlassAlerts,
      value: data.counts.breakGlassAlerts,
      alert: data.counts.breakGlassAlerts > 0,
    },
    { label: t.auditEvents, value: data.counts.auditEvents },
    { label: t.checkpoints, value: data.counts.checkpoints },
  ];

  return (
    <div className="space-y-8">
      {/* Heading */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {t.dashboardHeading}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.dashboardSub}</p>
        </div>
        <button
          onClick={handleVerify}
          disabled={verifying}
          className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={cn('h-3.5 w-3.5', verifying && 'animate-spin')} />
          <span>{t.verifyChain}</span>
        </button>
      </div>

      {/* Integrity strip */}
      <div
        className={cn(
          'flex flex-wrap items-center justify-between gap-4 rounded-lg border px-5 py-3.5',
          data.chainHealth.valid
            ? 'border-emerald-300/90 bg-emerald-50/90 dark:border-emerald-900/60 dark:bg-emerald-950/20'
            : 'border-red-300 bg-red-50 dark:border-red-900/70 dark:bg-red-950/30',
        )}
      >
        <div className="flex items-center gap-3">
          {data.chainHealth.valid ? (
            <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-700 dark:text-emerald-400" />
          ) : (
            <ShieldAlert className="h-5 w-5 shrink-0 text-red-700 dark:text-red-400" />
          )}
          <div className="text-sm">
            <span
              className={cn(
                'font-semibold',
                data.chainHealth.valid
                  ? 'text-emerald-900 dark:text-emerald-200'
                  : 'text-red-900 dark:text-red-200',
              )}
            >
              {data.chainHealth.valid ? t.chainValid : t.chainTampered}
            </span>
            <span className="mx-2 text-slate-400">·</span>
            <span className="font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
              {data.chainHealth.checkedEvents} events · {data.chainHealth.checkedCheckpoints} checkpoints
            </span>
            {!data.chainHealth.valid && data.chainHealth.firstFailure && (
              <div className="mt-0.5 font-mono text-xs text-red-700 dark:text-red-300">
                {data.chainHealth.firstFailure.type} @ seq_no={data.chainHealth.firstFailure.seqNo ?? '?'}:{' '}
                {data.chainHealth.firstFailure.reason}
              </div>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
          <span>{t.activeKek}: {data.activeKek ?? '—'}</span>
          <span>·</span>
          <span>head #{data.chainHealth.headSeqNo} ({shortHash(data.chainHealth.headEventHash, 8, 6)})</span>
        </div>
      </div>

      {/* KPI Row — clean single-elevation grid with hairline dividers */}
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-slate-300/80 bg-slate-200/90 shadow-[0_1px_2px_rgba(15,23,42,0.045)] sm:grid-cols-3 lg:grid-cols-6 dark:border-slate-800 dark:bg-slate-800 dark:shadow-none">
        {metrics.map((m) => (
          <div key={m.label} className="bg-white px-4 py-4 dark:bg-[#111722]">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">{m.label}</div>
            <div
              className={cn(
                'mt-1.5 font-mono text-2xl font-semibold tabular-nums',
                m.alert ? 'text-amber-700 dark:text-amber-400' : 'text-slate-900 dark:text-slate-100',
              )}
            >
              {m.value}
            </div>
          </div>
        ))}
      </div>

      {/* Active Cases Table */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.casesHeading}</h2>
          <button
            onClick={() => navigate('/cases')}
            className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:text-blue-500 dark:text-blue-400"
          >
            <span>View all</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 text-xs font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="px-4 py-2.5">Case Number</th>
                <th className="px-4 py-2.5">Title &amp; Court</th>
                <th className="px-4 py-2.5">Classification</th>
                <th className="px-4 py-2.5">Your Scope</th>
                <th className="px-4 py-2.5 text-right">Docs / Versions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {data.cases.map((c) => (
                <tr
                  key={c.case_id}
                  onClick={() => navigate(`/cases/${c.case_id}`)}
                  className="cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium text-blue-700 dark:text-blue-400">
                    {c.case_number}
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {lang === 'hi' ? c.title_hi : c.title_en}
                    </div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {c.court_station} · {c.statute_ref}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                    {c.classification}
                  </td>
                  <td
                    className={cn(
                      'whitespace-nowrap px-4 py-3 text-xs font-medium',
                      c.actorAssignmentActive
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-slate-500 dark:text-slate-400',
                    )}
                  >
                    {c.actorAssignmentActive ? t.assigned : t.unassigned}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                    {c.doc_count} / {c.version_count}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Two-column lower grid */}
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
        {/* Pending Governance */}
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.governanceAlerts}</h2>
            <button
              onClick={() => navigate('/approvals')}
              className="text-xs font-medium text-blue-600 hover:text-blue-500 dark:text-blue-400"
            >
              Open queue
            </button>
          </div>
          <div className="divide-y divide-slate-200/85 rounded-lg border nv-surface dark:divide-slate-800">
            {data.alerts.length === 0 ? (
              <div className="px-4 py-6 text-xs text-slate-500 dark:text-slate-400">{t.noRecords}</div>
            ) : (
              data.alerts.map((a) => (
                <div
                  key={a.request_id}
                  onClick={() => navigate('/approvals')}
                  className="cursor-pointer px-4 py-3 transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span
                      className={cn(
                        'font-mono font-semibold',
                        a.request_type === 'BREAK_GLASS'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-blue-700 dark:text-blue-400',
                      )}
                    >
                      {a.request_type} · {a.case_number}
                    </span>
                    <span className="font-mono text-slate-500 dark:text-slate-400">{a.status}</span>
                  </div>
                  <div className="mt-1 text-sm text-slate-800 dark:text-slate-200">{a.purpose}</div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {a.requester_name} ({a.requester_role}) · {formatUtc(a.created_at_utc)}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Recent Chained Events */}
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.recentEvents}</h2>
            <button
              onClick={() => navigate('/audit')}
              className="text-xs font-medium text-blue-600 hover:text-blue-500 dark:text-blue-400"
            >
              Inspect chain
            </button>
          </div>
          <div className="divide-y divide-slate-200/85 rounded-lg border nv-surface dark:divide-slate-800">
            {data.recentEvents.map((ev) => (
              <div
                key={ev.seq_no}
                onClick={() => navigate('/audit')}
                className="flex cursor-pointer items-center justify-between gap-3 px-4 py-2.5 text-xs transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-slate-800 dark:text-slate-200">
                    <span className="mr-2 text-slate-400 tabular-nums">#{ev.seq_no}</span>
                    {ev.action}
                  </div>
                  <div className="mt-0.5 truncate text-slate-500 dark:text-slate-400">
                    {ev.actor_role} · {ev.reason_code}
                  </div>
                </div>
                <div className="shrink-0 text-right font-mono tabular-nums">
                  <div
                    className={cn(
                      'font-semibold',
                      ev.outcome === 'ALLOW'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : ev.outcome === 'DENY'
                          ? 'text-red-700 dark:text-red-400'
                          : ev.outcome === 'ALERT'
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-slate-500 dark:text-slate-400',
                    )}
                  >
                    {ev.outcome}
                  </div>
                  <div className="text-[11px] text-slate-400">{shortHash(ev.event_hash, 6, 4)}</div>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
