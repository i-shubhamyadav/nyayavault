import React, { useEffect, useState } from 'react';
import {
  Camera,
  ChevronDown,
  ChevronRight,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { ApiError, apiRequest } from '../lib/api.ts';
import type { Dict } from '../lib/i18n.ts';
import { cn, formatUtc, shortHash } from '../lib/utils.ts';

interface AuditEvent {
  seq_no: number;
  event_id: string;
  case_id: string | null;
  actor_id: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: string;
  reason_code: string;
  payload_canonical_json: string;
  payload_sha256: string;
  prev_hash: string;
  event_hash: string;
  created_at_utc: string;
}

interface Checkpoint {
  checkpoint_id: string;
  from_seq: number;
  to_seq: number;
  event_count: number;
  root_event_hash: string;
  merkle_root_sha256: string;
  prev_checkpoint_hash: string;
  checkpoint_hash: string;
  kid: string;
  domain: string;
  algorithm: string;
  created_at_utc: string;
}

interface VerificationReport {
  valid: boolean;
  checkedEvents: number;
  checkedCheckpoints: number;
  headSeqNo: number;
  headEventHash: string | null;
  firstFailure: {
    type: string;
    seqNo?: number;
    checkpointId?: string;
    expected: string;
    actual: string;
    reason: string;
  } | null;
  verifiedAtUtc: string;
}

interface AuditResponse {
  events: AuditEvent[];
  checkpoints: Checkpoint[];
  verification: VerificationReport;
  devTamperAllowed: boolean;
  activeTamperSnapshot: { seqNo: number; target: string } | null;
}

interface LoginHistoryEntry {
  seqNo: number;
  action: string;
  outcome: string;
  reasonCode: string;
  actorId: string;
  actorRole: string;
  email: string;
  nameEn: string;
  nameHi: string;
  badgeNumber: string;
  hasCameraCapture: boolean;
  snapshotId: string | null;
  snapshotSha256: string | null;
  createdAtUtc: string;
}

interface SnapshotModalData {
  snapshotId: string;
  mimeType: string;
  sha256: string;
  capturedAtUtc: string;
  dataUrl: string;
}

interface Props {
  t: Dict;
  refreshKey: number;
}

export function AuditPage({ t, refreshKey }: Props) {
  const [tab, setTab] = useState<'ledger' | 'logins'>('ledger');
  const [data, setData] = useState<AuditResponse | null>(null);
  const [loginHistory, setLoginHistory] = useState<LoginHistoryEntry[] | null>(null);
  const [outcomeFilter, setOutcomeFilter] = useState<'ALL' | 'ALLOW' | 'DENY' | 'ALERT'>('ALL');
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [tamperSeqNo, setTamperSeqNo] = useState<number>(3);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [snapshotModal, setSnapshotModal] = useState<SnapshotModalData | null>(null);
  const [snapshotBusy, setSnapshotBusy] = useState(false);

  const load = async (filter = outcomeFilter) => {
    try {
      const q = filter !== 'ALL' ? `?outcome=${filter}` : '';
      const res = await apiRequest<AuditResponse>(`/api/audit${q}`);
      setData(res);
    } catch (err) {
      setBanner({ kind: 'err', message: err instanceof Error ? err.message : String(err) });
    }
  };

  const loadLoginHistory = async () => {
    try {
      const res = await apiRequest<{ entries: LoginHistoryEntry[] }>('/api/auth/login-history');
      setLoginHistory(res.entries);
    } catch (err) {
      setBanner({ kind: 'err', message: err instanceof Error ? err.message : String(err) });
    }
  };

  useEffect(() => {
    void load(outcomeFilter);
  }, [refreshKey, outcomeFilter]);

  useEffect(() => {
    if (tab === 'logins') {
      void loadLoginHistory();
    }
  }, [tab, refreshKey]);

  const handleVerify = async () => {
    setBusy(true);
    setBanner(null);
    try {
      const report = await apiRequest<VerificationReport>('/api/audit/verify', { method: 'POST' });
      setBanner({
        kind: report.valid ? 'ok' : 'err',
        message: report.valid
          ? `Live verification passed across ${report.checkedEvents} events and ${report.checkedCheckpoints} signed checkpoints.`
          : `Integrity failure detected: ${report.firstFailure?.reason}`,
      });
      await load();
    } finally {
      setBusy(false);
    }
  };

  const handleCheckpoint = async () => {
    setBusy(true);
    setBanner(null);
    try {
      const cp = await apiRequest<{ checkpoint_id: string; from_seq: number; to_seq: number }>('/api/audit/checkpoint', {
        method: 'POST',
        withReplayGuard: true,
        body: {},
      });
      setBanner({
        kind: 'ok',
        message: `Signed checkpoint ${cp.checkpoint_id} anchored covering seq_no ${cp.from_seq}..${cp.to_seq}.`,
      });
      await load();
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleTamperToggle = async (mode: 'TAMPER' | 'RESTORE') => {
    setBusy(true);
    setBanner(null);
    try {
      await apiRequest('/api/audit/dev-tamper', {
        method: 'POST',
        body: { mode, seqNo: tamperSeqNo, target: 'AUDIT_EVENT_PAYLOAD' },
      });
      setBanner({
        kind: mode === 'RESTORE' ? 'ok' : 'err',
        message:
          mode === 'RESTORE'
            ? 'Simulated mutation restored. Chain and checkpoint verification re-evaluated.'
            : `Simulated 1-byte payload mutation injected into seq_no=${tamperSeqNo} (dev-only).`,
      });
      await load();
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleViewSnapshot = async (snapshotId: string) => {
    setSnapshotBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<SnapshotModalData>(`/api/auth/login-snapshots/${encodeURIComponent(snapshotId)}`);
      setSnapshotModal(res);
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setSnapshotBusy(false);
    }
  };

  if (!data) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  const v = data.verification;

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {t.auditHeading}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.auditSub}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Segmented Tab Switch */}
          <div className="flex items-center rounded-md border border-slate-300/80 bg-slate-200/70 p-0.5 dark:border-slate-800 dark:bg-slate-900">
            <button
              onClick={() => setTab('ledger')}
              className={cn(
                'rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap',
                tab === 'ledger'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100',
              )}
            >
              {t.tabChainLedger}
            </button>
            <button
              onClick={() => setTab('logins')}
              className={cn(
                'rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap',
                tab === 'logins'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100',
              )}
            >
              {t.tabLoginLogs}
            </button>
          </div>

          {tab === 'ledger' ? (
            <>
              <button
                disabled={busy}
                onClick={handleVerify}
                className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500 whitespace-nowrap"
              >
                <RefreshCw className={cn('h-3.5 w-3.5', busy && 'animate-spin')} />
                <span>{t.verifyChain}</span>
              </button>
              <button
                disabled={busy}
                onClick={handleCheckpoint}
                className="rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                {t.anchorCheckpoint}
              </button>
            </>
          ) : (
            <button
              onClick={() => void loadLoginHistory()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Refresh</span>
            </button>
          )}
        </div>
      </div>

      {banner && (
        <div
          className={cn(
            'rounded-md border px-4 py-2.5 text-xs',
            banner.kind === 'ok'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-300 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200',
          )}
        >
          {banner.message}
        </div>
      )}

      {tab === 'logins' ? (
        <section className="space-y-3">
          <div className="flex items-baseline justify-between gap-4">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Authentication &amp; Camera Capture History
            </h2>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Snapshots viewable strictly by owner, SUPERVISOR, or AUDITOR
            </span>
          </div>

          <div className="overflow-x-auto rounded-lg border nv-surface">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                  <th className="px-4 py-2.5">Seq</th>
                  <th className="px-4 py-2.5">Officer &amp; Email</th>
                  <th className="px-4 py-2.5">Event &amp; Reason</th>
                  <th className="px-4 py-2.5">Outcome</th>
                  <th className="px-4 py-2.5">Camera Photo</th>
                  <th className="px-4 py-2.5 text-right">UTC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
                {!loginHistory ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      {t.loading}
                    </td>
                  </tr>
                ) : loginHistory.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      {t.noRecords}
                    </td>
                  </tr>
                ) : (
                  loginHistory.map((row) => (
                    <tr key={row.seqNo} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-500 tabular-nums">
                        #{row.seqNo}
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {row.nameEn}{' '}
                          <span className="font-mono text-[11px] font-normal text-slate-500">
                            ({row.actorRole})
                          </span>
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          {row.email}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono text-slate-900 dark:text-slate-100">{row.action}</div>
                        <div className="font-mono text-[11px] text-slate-500">{row.reasonCode}</div>
                      </td>
                      <td
                        className={cn(
                          'whitespace-nowrap px-4 py-3 font-mono font-semibold',
                          row.outcome === 'DENY'
                            ? 'text-red-700 dark:text-red-400'
                            : row.outcome === 'ALLOW'
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-blue-700 dark:text-blue-400',
                        )}
                      >
                        {row.outcome}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3">
                        {row.hasCameraCapture && row.snapshotId ? (
                          <div className="flex items-center gap-2">
                            <button
                              disabled={snapshotBusy}
                              onClick={() => void handleViewSnapshot(row.snapshotId!)}
                              className="inline-flex items-center gap-1 rounded-md border border-blue-300 bg-blue-50 px-2.5 py-1 text-[11px] font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300"
                            >
                              <Camera className="h-3 w-3" />
                              <span>{t.viewSnapshot}</span>
                            </button>
                            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                              {shortHash(row.snapshotSha256, 6, 4)}
                            </span>
                          </div>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right font-mono text-slate-500 tabular-nums">
                        {formatUtc(row.createdAtUtc)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <>
          {/* Live Chain & Checkpoint Verification Status */}
          <div
            className={cn(
              'rounded-lg border px-5 py-4',
              v.valid
                ? 'border-emerald-300/90 bg-emerald-50/90 dark:border-emerald-900/60 dark:bg-emerald-950/20'
                : 'border-red-300 bg-red-50 dark:border-red-900/70 dark:bg-red-950/30',
            )}
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="flex items-start gap-3">
                {v.valid ? (
                  <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-700 dark:text-emerald-400" />
                ) : (
                  <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-700 dark:text-red-400" />
                )}
                <div className="space-y-1 text-sm">
                  <div
                    className={cn(
                      'font-semibold',
                      v.valid ? 'text-emerald-900 dark:text-emerald-200' : 'text-red-900 dark:text-red-200',
                    )}
                  >
                    {v.valid ? t.chainValid : t.chainTampered}
                  </div>
                  <div className="font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                    {v.checkedEvents} events verified · {v.checkedCheckpoints} checkpoints verified · head #{v.headSeqNo}
                  </div>
                  {!v.valid && v.firstFailure && (
                    <div className="space-y-0.5 pt-1 font-mono text-[11px] text-red-800 dark:text-red-300">
                      <div>
                        {v.firstFailure.type} · {v.firstFailure.reason}
                      </div>
                      <div className="break-all">expected: {v.firstFailure.expected}</div>
                      <div className="break-all">actual:   {v.firstFailure.actual}</div>
                    </div>
                  )}
                </div>
              </div>

              {/* Dev-Only Tamper Simulator */}
              {data.devTamperAllowed && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-600 dark:text-slate-400">{t.devOnlyNotice}:</span>
                  {!data.activeTamperSnapshot ? (
                    <>
                      <input
                        type="number"
                        min={1}
                        max={Math.max(1, v.headSeqNo)}
                        value={tamperSeqNo}
                        onChange={(e) => setTamperSeqNo(Math.max(1, Number(e.target.value) || 1))}
                        className="w-16 rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 tabular-nums"
                        aria-label="Target sequence number"
                      />
                      <button
                        disabled={busy}
                        onClick={() => handleTamperToggle('TAMPER')}
                        className="rounded-md border border-red-300 bg-white px-3 py-1.5 font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 dark:border-red-900/60 dark:bg-slate-900 dark:text-red-400 dark:hover:bg-red-950/40 whitespace-nowrap"
                      >
                        {t.simulateTamper}
                      </button>
                    </>
                  ) : (
                    <button
                      disabled={busy}
                      onClick={() => handleTamperToggle('RESTORE')}
                      className="rounded-md bg-emerald-700 px-3 py-1.5 font-medium text-white hover:bg-emerald-600 disabled:opacity-50 whitespace-nowrap"
                    >
                      {t.restoreTamper} (#{data.activeTamperSnapshot.seqNo})
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Signed Checkpoints */}
          <section className="space-y-3">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.checkpoints}</h2>
            <div className="overflow-x-auto rounded-lg border nv-surface">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                    <th className="px-4 py-2.5">Range</th>
                    <th className="px-4 py-2.5">Merkle Root SHA-256</th>
                    <th className="px-4 py-2.5">Checkpoint Hash</th>
                    <th className="px-4 py-2.5">Signing Key</th>
                    <th className="px-4 py-2.5 text-right">Anchored UTC</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
                  {data.checkpoints.map((cp) => (
                    <tr key={cp.checkpoint_id}>
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono font-medium text-slate-900 dark:text-slate-100 tabular-nums">
                        #{cp.from_seq}–#{cp.to_seq} ({cp.event_count})
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 tabular-nums">
                        {shortHash(cp.merkle_root_sha256, 12, 8)}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 tabular-nums">
                        {shortHash(cp.checkpoint_hash, 12, 8)}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-blue-700 dark:text-blue-400">
                        {cp.kid} · {cp.algorithm}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-slate-500 tabular-nums">
                        {formatUtc(cp.created_at_utc)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Audit Events Ledger */}
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.auditEvents}</h2>
              <div className="flex items-center gap-1 rounded-md border border-slate-300/80 bg-slate-200/70 p-0.5 dark:border-slate-800 dark:bg-slate-900">
                {(['ALL', 'ALLOW', 'DENY', 'ALERT'] as const).map((f) => (
                  <button
                    key={f}
                    onClick={() => setOutcomeFilter(f)}
                    className={cn(
                      'rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap',
                      outcomeFilter === f
                        ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100',
                    )}
                  >
                    {f === 'ALL' ? t.filterAll : f === 'ALLOW' ? t.filterAllow : f === 'DENY' ? t.filterDeny : t.filterAlert}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto rounded-lg border nv-surface">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                    <th className="w-8 px-3 py-2.5"></th>
                    <th className="px-3 py-2.5">Seq</th>
                    <th className="px-3 py-2.5">Action &amp; Reason</th>
                    <th className="px-3 py-2.5">Role</th>
                    <th className="px-3 py-2.5">Outcome</th>
                    <th className="px-3 py-2.5">Event Hash</th>
                    <th className="px-4 py-2.5 text-right">UTC</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
                  {data.events.map((ev) => {
                    const isOpen = expandedSeq === ev.seq_no;
                    const isTamperedRow = !v.valid && v.firstFailure?.seqNo === ev.seq_no;
                    return (
                      <React.Fragment key={ev.seq_no}>
                        <tr
                          onClick={() => setExpandedSeq(isOpen ? null : ev.seq_no)}
                          className={cn(
                            'cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40',
                            isTamperedRow && 'bg-red-50/80 dark:bg-red-950/30',
                          )}
                        >
                          <td className="px-3 py-2.5 text-slate-400">
                            {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-slate-500 tabular-nums">
                            #{ev.seq_no}
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="font-mono text-slate-900 dark:text-slate-100">{ev.action}</div>
                            <div className="font-mono text-[11px] text-slate-500">{ev.reason_code}</div>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                            {ev.actor_role}
                          </td>
                          <td
                            className={cn(
                              'whitespace-nowrap px-3 py-2.5 font-mono font-semibold',
                              ev.outcome === 'ALLOW'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : ev.outcome === 'DENY'
                                  ? 'text-red-700 dark:text-red-400'
                                  : ev.outcome === 'ALERT'
                                    ? 'text-amber-700 dark:text-amber-400'
                                    : 'text-slate-500',
                            )}
                          >
                            {ev.outcome}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-500 tabular-nums">
                            {shortHash(ev.event_hash, 8, 6)}
                          </td>
                          <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-slate-500 tabular-nums">
                            {formatUtc(ev.created_at_utc)}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="bg-slate-50/90 dark:bg-[#0B0F17]">
                            <td colSpan={7} className="space-y-2 px-6 py-4 font-mono text-[11px]">
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                                <div className="break-all text-slate-700 dark:text-slate-400">
                                  <span className="font-semibold text-slate-900 dark:text-slate-200">prev_hash: </span>
                                  {ev.prev_hash}
                                </div>
                                <div className="break-all text-slate-700 dark:text-slate-400">
                                  <span className="font-semibold text-slate-900 dark:text-slate-200">event_hash: </span>
                                  {ev.event_hash}
                                </div>
                              </div>
                              <div className="break-all text-slate-700 dark:text-slate-400">
                                <span className="font-semibold text-slate-900 dark:text-slate-200">payload_sha256: </span>
                                {ev.payload_sha256}
                              </div>
                              <pre className="overflow-x-auto rounded border border-slate-300/80 bg-white p-3 text-slate-800 dark:border-slate-800 dark:bg-[#111722] dark:text-slate-200">
                                {ev.payload_canonical_json}
                              </pre>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {/* Encrypted Snapshot Modal */}
      {snapshotModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-[2px]">
          <div className="w-full max-w-lg overflow-hidden rounded-lg border nv-surface">
            <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {t.snapshotModalTitle}
                </h3>
                <p className="font-mono text-[11px] text-slate-500">
                  {formatUtc(snapshotModal.capturedAtUtc)}
                </p>
              </div>
              <button
                onClick={() => setSnapshotModal(null)}
                className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                aria-label={t.close}
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 p-5">
              <div className="overflow-hidden rounded-md border border-slate-300 bg-slate-950 dark:border-slate-700">
                <img
                  src={snapshotModal.dataUrl}
                  alt="Decrypted login snapshot"
                  className="max-h-80 w-full object-contain"
                />
              </div>
              <div className="space-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                <div className="break-all">
                  <span className="font-semibold text-slate-900 dark:text-slate-200">snapshot_id: </span>
                  {snapshotModal.snapshotId}
                </div>
                <div className="break-all">
                  <span className="font-semibold text-slate-900 dark:text-slate-200">sha256: </span>
                  {snapshotModal.sha256}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
