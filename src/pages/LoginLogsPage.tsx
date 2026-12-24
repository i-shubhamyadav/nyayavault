import React, { useEffect, useState } from 'react';
import {
  Activity,
  Camera,
  ChevronDown,
  ChevronRight,
  Clock,
  Eye,
  Lock,
  RefreshCw,
  X,
} from 'lucide-react';
import { ApiError, apiRequest } from '../lib/api.ts';
import type { Dict } from '../lib/i18n.ts';
import { cn, formatUtc, shortHash } from '../lib/utils.ts';

interface SessionActivityItem {
  activityId: number;
  activityType: 'PAGE_VIEW' | 'ACTION';
  routeOrAction: string;
  detail: string | null;
  occurredAtUtc: string;
}

interface SessionMetadataEntry {
  sessionIdRef: string;
  userId: string;
  nameEn: string;
  nameHi: string;
  email: string;
  role: string;
  badgeNumber: string;
  departmentEn: string;
  status: 'ACTIVE' | 'LOGGED_OUT' | 'ROLE_SWITCH' | 'PASSWORD_RESET' | 'EXPIRED' | 'REVOKED';
  endedReason: string | null;
  loginAtUtc: string;
  lastSeenAtUtc: string;
  logoutAtUtc: string | null;
  durationSeconds: number;
  isCurrentSession: boolean;
  hasCameraCapture: boolean;
  snapshotId: string | null;
  snapshotSha256: string | null;
  snapshotCapturedAtUtc: string | null;
  canViewSnapshot: boolean;
  pagesVisited: string[];
  actionsCount: number;
  activities: SessionActivityItem[];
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
  officerName?: string;
  loginAtUtc?: string;
}

interface Props {
  t: Dict;
  refreshKey: number;
}

function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function formatLocalDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
}

function formatLocalTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true });
}

export function LoginLogsPage({ t, refreshKey }: Props) {
  const [tab, setTab] = useState<'SESSIONS' | 'EVENTS'>('SESSIONS');
  const [sessions, setSessions] = useState<SessionMetadataEntry[] | null>(null);
  const [entries, setEntries] = useState<LoginHistoryEntry[] | null>(null);
  const [filter, setFilter] = useState<'ALL' | 'FAILED' | 'OTP' | 'CAMERA'>('ALL');
  const [expandedRef, setExpandedRef] = useState<string | null>(null);
  const [photoCache, setPhotoCache] = useState<Record<string, SnapshotModalData>>({});
  const [loadingPhotoId, setLoadingPhotoId] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [snapshotModal, setSnapshotModal] = useState<SnapshotModalData | null>(null);

  const load = async () => {
    setBusy(true);
    setBanner(null);
    try {
      const [sessRes, histRes] = await Promise.all([
        apiRequest<{ sessions: SessionMetadataEntry[] }>('/api/auth/sessions'),
        apiRequest<{ entries: LoginHistoryEntry[] }>('/api/auth/login-history'),
      ]);
      setSessions(sessRes.sessions);
      setEntries(histRes.entries);
    } catch (err) {
      setBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void load();
  }, [refreshKey]);

  const fetchSnapshot = async (
    snapshotId: string,
    opts?: { openModal?: boolean; officerName?: string; loginAtUtc?: string },
  ) => {
    const cached = photoCache[snapshotId];
    if (cached) {
      if (opts?.openModal) {
        setSnapshotModal({
          ...cached,
          officerName: opts.officerName ?? cached.officerName,
          loginAtUtc: opts.loginAtUtc ?? cached.loginAtUtc,
        });
      }
      return;
    }

    setLoadingPhotoId(snapshotId);
    setBanner(null);
    try {
      const res = await apiRequest<SnapshotModalData>(`/api/auth/login-snapshots/${encodeURIComponent(snapshotId)}`);
      const enriched: SnapshotModalData = {
        ...res,
        officerName: opts?.officerName,
        loginAtUtc: opts?.loginAtUtc,
      };
      setPhotoCache((prev) => ({ ...prev, [snapshotId]: enriched }));
      if (opts?.openModal) {
        setSnapshotModal(enriched);
      }
    } catch (err) {
      setBanner(err instanceof ApiError ? `${err.code}: ${err.message}` : String(err));
    } finally {
      setLoadingPhotoId(null);
    }
  };

  const filteredEvents = (entries ?? []).filter((row) => {
    if (filter === 'FAILED') return row.outcome === 'DENY';
    if (filter === 'OTP') return row.action.includes('OTP');
    if (filter === 'CAMERA') return row.hasCameraCapture;
    return true;
  });

  const activeCount = (sessions ?? []).filter((s) => s.status === 'ACTIVE').length;
  const photoSessionCount = (sessions ?? []).filter((s) => s.hasCameraCapture).length;
  const totalActions = (sessions ?? []).reduce((sum, s) => sum + s.actionsCount, 0);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {t.navLoginLogs}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Officer login photo metadata, sign-in date &amp; time, total session duration, pages visited, and actions performed.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Primary view switch */}
          <div className="flex items-center rounded-md border border-slate-300/80 bg-slate-200/70 p-0.5 dark:border-slate-800 dark:bg-slate-900">
            <button
              onClick={() => setTab('SESSIONS')}
              className={cn(
                'rounded px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap',
                tab === 'SESSIONS'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100',
              )}
            >
              Sessions &amp; Usage
            </button>
            <button
              onClick={() => setTab('EVENTS')}
              className={cn(
                'rounded px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap',
                tab === 'EVENTS'
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100',
              )}
            >
              Raw Auth Events
            </button>
          </div>

          <button
            disabled={busy}
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <RefreshCw className={cn('h-3.5 w-3.5', busy && 'animate-spin')} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Compact Summary Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border nv-surface px-4 py-3">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Recorded Sessions</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {sessions ? sessions.length : '—'}
          </div>
        </div>
        <div className="rounded-lg border nv-surface px-4 py-3">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Active Now</div>
          <div className="mt-1 font-mono text-xl font-semibold text-emerald-700 tabular-nums dark:text-emerald-400">
            {sessions ? activeCount : '—'}
          </div>
        </div>
        <div className="rounded-lg border nv-surface px-4 py-3">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Photo-Verified Logins</div>
          <div className="mt-1 font-mono text-xl font-semibold text-blue-700 tabular-nums dark:text-blue-400">
            {sessions ? photoSessionCount : '—'}
          </div>
        </div>
        <div className="rounded-lg border nv-surface px-4 py-3">
          <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">Logged App Actions</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-900 tabular-nums dark:text-slate-100">
            {sessions ? totalActions : '—'}
          </div>
        </div>
      </div>

      {banner && (
        <div className="rounded-md border border-red-300 bg-red-50 px-4 py-2.5 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
          {banner}
        </div>
      )}

      {/* TAB 1: SESSIONS & USAGE */}
      {tab === 'SESSIONS' && (
        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="w-8 px-3 py-2.5" />
                <th className="px-3 py-2.5">Login Photo</th>
                <th className="px-4 py-2.5">Officer (Who)</th>
                <th className="px-4 py-2.5">Date &amp; Time</th>
                <th className="px-4 py-2.5">Duration</th>
                <th className="px-4 py-2.5">App Usage</th>
                <th className="px-4 py-2.5 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {!sessions ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                    {t.loading}
                  </td>
                </tr>
              ) : sessions.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-500">
                    {t.noRecords}
                  </td>
                </tr>
              ) : (
                sessions.map((s) => {
                  const isExpanded = expandedRef === s.sessionIdRef;
                  const cachedPhoto = s.snapshotId ? photoCache[s.snapshotId] : undefined;
                  const isLoadingPhoto = s.snapshotId ? loadingPhotoId === s.snapshotId : false;

                  return (
                    <React.Fragment key={s.sessionIdRef}>
                      <tr
                        className={cn(
                          'transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40',
                          isExpanded && 'bg-slate-50/80 dark:bg-slate-800/25',
                        )}
                      >
                        <td className="px-3 py-3 align-middle">
                          <button
                            type="button"
                            onClick={() => setExpandedRef(isExpanded ? null : s.sessionIdRef)}
                            className="rounded p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                            aria-label="Toggle session activity timeline"
                          >
                            {isExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                          </button>
                        </td>

                        {/* Verification Photo Metadata Slot */}
                        <td className="whitespace-nowrap px-3 py-3 align-middle">
                          {s.hasCameraCapture && s.snapshotId ? (
                            s.canViewSnapshot ? (
                              cachedPhoto ? (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setSnapshotModal({
                                      ...cachedPhoto,
                                      officerName: s.nameEn,
                                      loginAtUtc: s.loginAtUtc,
                                    })
                                  }
                                  className="group relative block overflow-hidden rounded-md border border-slate-300 dark:border-slate-700"
                                  title="Click to enlarge verification photo"
                                >
                                  <img
                                    src={cachedPhoto.dataUrl}
                                    alt={`Login photo for ${s.nameEn}`}
                                    className="h-11 w-16 object-cover"
                                  />
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  disabled={isLoadingPhoto}
                                  onClick={() =>
                                    void fetchSnapshot(s.snapshotId!, {
                                      openModal: false,
                                      officerName: s.nameEn,
                                      loginAtUtc: s.loginAtUtc,
                                    })
                                  }
                                  className="inline-flex h-11 w-24 items-center justify-center gap-1.5 rounded-md border border-blue-300 bg-blue-50 text-[11px] font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300"
                                >
                                  {isLoadingPhoto ? (
                                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                                  ) : (
                                    <Camera className="h-3.5 w-3.5" />
                                  )}
                                  <span>{isLoadingPhoto ? 'Loading' : 'Load Photo'}</span>
                                </button>
                              )
                            ) : (
                              <div className="inline-flex h-11 w-24 items-center justify-center gap-1 rounded-md border border-slate-300/80 bg-slate-100 text-[11px] text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
                                <Lock className="h-3 w-3" />
                                <span>Restricted</span>
                              </div>
                            )
                          ) : (
                            <span className="font-mono text-[11px] text-slate-400">No photo</span>
                          )}
                        </td>

                        {/* Officer / Who */}
                        <td className="px-4 py-3 align-middle">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {s.nameEn}
                            {s.isCurrentSession && (
                              <span className="ml-2 font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-400">
                                (This session)
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                            {s.role} · {s.badgeNumber} · {s.email}
                          </div>
                        </td>

                        {/* Date & Time */}
                        <td className="whitespace-nowrap px-4 py-3 align-middle">
                          <div className="font-medium text-slate-900 tabular-nums dark:text-slate-100">
                            {formatLocalDate(s.loginAtUtc)}
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-slate-600 tabular-nums dark:text-slate-400">
                            In: {formatLocalTime(s.loginAtUtc)}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                            {s.logoutAtUtc
                              ? `Out: ${formatLocalTime(s.logoutAtUtc)}`
                              : `Last: ${formatLocalTime(s.lastSeenAtUtc)}`}
                          </div>
                        </td>

                        {/* Duration */}
                        <td className="whitespace-nowrap px-4 py-3 align-middle">
                          <div className="inline-flex items-center gap-1.5 font-mono font-semibold text-slate-900 tabular-nums dark:text-slate-100">
                            <Clock className="h-3.5 w-3.5 text-slate-400" />
                            <span>{formatDuration(s.durationSeconds)}</span>
                          </div>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                            {s.status === 'ACTIVE' ? 'Live elapsed' : 'Total time'}
                          </div>
                        </td>

                        {/* App Usage summary */}
                        <td className="px-4 py-3 align-middle">
                          <button
                            type="button"
                            onClick={() => setExpandedRef(isExpanded ? null : s.sessionIdRef)}
                            className="text-left group"
                          >
                            <div className="inline-flex items-center gap-1.5 font-mono text-slate-900 tabular-nums group-hover:text-blue-700 dark:text-slate-100 dark:group-hover:text-blue-400">
                              <Activity className="h-3.5 w-3.5 text-slate-400" />
                              <span>
                                {s.pagesVisited.length} pages · {s.actionsCount} actions
                              </span>
                            </div>
                            <div className="mt-0.5 max-w-[260px] truncate font-mono text-[11px] text-slate-500">
                              {s.pagesVisited.length > 0 ? s.pagesVisited.join(' → ') : 'No pages recorded yet'}
                            </div>
                          </button>
                        </td>

                        {/* Status */}
                        <td className="whitespace-nowrap px-4 py-3 text-right align-middle">
                          <span
                            className={cn(
                              'font-mono text-[11px] font-semibold',
                              s.status === 'ACTIVE'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : s.status === 'LOGGED_OUT'
                                  ? 'text-slate-600 dark:text-slate-300'
                                  : s.status === 'PASSWORD_RESET'
                                    ? 'text-amber-700 dark:text-amber-400'
                                    : 'text-slate-500 dark:text-slate-400',
                            )}
                          >
                            {s.status}
                          </span>
                          <div className="mt-0.5 font-mono text-[10px] text-slate-400 tabular-nums">
                            #{s.sessionIdRef}
                          </div>
                        </td>
                      </tr>

                      {/* Expanded Activity Timeline */}
                      {isExpanded && (
                        <tr className="bg-slate-50/90 dark:bg-[#0E131D]/75">
                          <td colSpan={7} className="px-6 py-4">
                            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                              {/* Snapshot & Metadata Card */}
                              <div className="space-y-2.5 rounded-md border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-[#111722]">
                                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                                  Session Identity Record
                                </div>
                                {s.hasCameraCapture && s.snapshotId && s.canViewSnapshot ? (
                                  cachedPhoto ? (
                                    <div className="space-y-2">
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setSnapshotModal({
                                            ...cachedPhoto,
                                            officerName: s.nameEn,
                                            loginAtUtc: s.loginAtUtc,
                                          })
                                        }
                                        className="block w-full overflow-hidden rounded-md border border-slate-300 dark:border-slate-700"
                                      >
                                        <img
                                          src={cachedPhoto.dataUrl}
                                          alt={`Verification photo for ${s.nameEn}`}
                                          className="max-h-44 w-full object-cover"
                                        />
                                      </button>
                                      <div className="font-mono text-[10px] text-slate-500 break-all">
                                        sha256: {shortHash(s.snapshotSha256, 12, 8)}
                                      </div>
                                    </div>
                                  ) : (
                                    <button
                                      type="button"
                                      disabled={isLoadingPhoto}
                                      onClick={() =>
                                        void fetchSnapshot(s.snapshotId!, {
                                          openModal: false,
                                          officerName: s.nameEn,
                                          loginAtUtc: s.loginAtUtc,
                                        })
                                      }
                                      className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-blue-300 bg-blue-50 px-3 py-2 text-xs font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300"
                                    >
                                      <Eye className="h-3.5 w-3.5" />
                                      <span>Decrypt &amp; Display Login Photo</span>
                                    </button>
                                  )
                                ) : (
                                  <div className="rounded-md border border-dashed border-slate-300 px-3 py-4 text-center text-xs text-slate-500 dark:border-slate-700">
                                    {s.hasCameraCapture
                                      ? 'Photo restricted to owner, SUPERVISOR, or AUDITOR.'
                                      : 'No camera photo attached (dev quick switch session).'}
                                  </div>
                                )}
                                <div className="space-y-1 border-t border-slate-200 pt-2.5 font-mono text-[11px] text-slate-600 dark:border-slate-800 dark:text-slate-400">
                                  <div>Dept: {s.departmentEn}</div>
                                  <div>Login (UTC): {formatUtc(s.loginAtUtc)}</div>
                                  <div>
                                    {s.logoutAtUtc
                                      ? `Logout (UTC): ${formatUtc(s.logoutAtUtc)}`
                                      : `Last Ping (UTC): ${formatUtc(s.lastSeenAtUtc)}`}
                                  </div>
                                </div>
                              </div>

                              {/* Timeline of Pages & Actions Used */}
                              <div className="lg:col-span-2 rounded-md border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-[#111722]">
                                <div className="mb-2.5 flex items-center justify-between">
                                  <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                                    Activity Timeline (Pages &amp; Actions Used)
                                  </span>
                                  <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                                    {s.activities.length} entries
                                  </span>
                                </div>
                                {s.activities.length === 0 ? (
                                  <p className="py-6 text-center text-xs text-slate-500">
                                    No pages or actions recorded for this session yet.
                                  </p>
                                ) : (
                                  <div className="max-h-64 overflow-y-auto divide-y divide-slate-200/75 dark:divide-slate-800">
                                    {s.activities.map((act) => (
                                      <div
                                        key={act.activityId}
                                        className="flex items-center justify-between gap-3 py-2 text-xs"
                                      >
                                        <div className="flex min-w-0 items-center gap-2.5">
                                          <span
                                            className={cn(
                                              'shrink-0 font-mono text-[10px] font-semibold',
                                              act.activityType === 'PAGE_VIEW'
                                                ? 'text-blue-700 dark:text-blue-400'
                                                : 'text-emerald-700 dark:text-emerald-400',
                                            )}
                                          >
                                            {act.activityType === 'PAGE_VIEW' ? 'PAGE' : 'ACT '}
                                          </span>
                                          <span className="truncate font-mono text-slate-900 dark:text-slate-100">
                                            {act.routeOrAction}
                                          </span>
                                          {act.detail && (
                                            <span className="shrink-0 font-mono text-[10px] text-slate-500">
                                              {act.detail}
                                            </span>
                                          )}
                                        </div>
                                        <span className="shrink-0 font-mono text-[11px] text-slate-500 tabular-nums">
                                          {formatLocalTime(act.occurredAtUtc)}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 2: RAW AUTH EVENTS */}
      {tab === 'EVENTS' && (
        <div className="space-y-4">
          <div className="flex items-center justify-end">
            <div className="flex items-center rounded-md border border-slate-300/80 bg-slate-200/70 p-0.5 dark:border-slate-800 dark:bg-slate-900">
              {(
                [
                  { id: 'ALL', label: 'All' },
                  { id: 'CAMERA', label: 'Camera' },
                  { id: 'OTP', label: 'OTP' },
                  { id: 'FAILED', label: 'Failed' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  onClick={() => setFilter(item.id)}
                  className={cn(
                    'rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap',
                    filter === item.id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100',
                  )}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border nv-surface">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                  <th className="px-4 py-2.5">Seq</th>
                  <th className="px-4 py-2.5">Officer &amp; Email</th>
                  <th className="px-4 py-2.5">Event &amp; Reason</th>
                  <th className="px-4 py-2.5">Outcome</th>
                  <th className="px-4 py-2.5">Verification Photo</th>
                  <th className="px-4 py-2.5 text-right">UTC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
                {!entries ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                      {t.loading}
                    </td>
                  </tr>
                ) : filteredEvents.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-500">
                      {t.noRecords}
                    </td>
                  </tr>
                ) : (
                  filteredEvents.map((row) => (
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
                              disabled={loadingPhotoId === row.snapshotId}
                              onClick={() =>
                                void fetchSnapshot(row.snapshotId!, {
                                  openModal: true,
                                  officerName: row.nameEn,
                                  loginAtUtc: row.createdAtUtc,
                                })
                              }
                              className="inline-flex items-center gap-1 rounded-md border border-blue-300 bg-blue-50 px-2.5 py-1 text-[11px] font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50 dark:border-blue-900/60 dark:bg-blue-950/40 dark:text-blue-300"
                            >
                              <Camera className="h-3 w-3" />
                              <span>{t.viewSnapshot}</span>
                            </button>
                            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                              {shortHash(row.snapshotSha256, 6, 4)}
                            </span>
                          </div>
                        ) : row.hasCameraCapture ? (
                          <span className="font-mono text-[11px] text-slate-500">Captured (pending OTP)</span>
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
        </div>
      )}

      <p className="text-xs text-slate-500 dark:text-slate-400">
        Access rule: encrypted login snapshots can only be decrypted by the account owner, SUPERVISOR, or AUDITOR. Clicking &ldquo;Load Photo&rdquo; intentionally logs a LOGIN_SNAPSHOT_VIEWED audit event.
      </p>

      {snapshotModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-[2px]">
          <div className="w-full max-w-lg overflow-hidden rounded-lg border nv-surface">
            <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {snapshotModal.officerName ? `${snapshotModal.officerName} — ${t.snapshotModalTitle}` : t.snapshotModalTitle}
                </h3>
                <p className="font-mono text-[11px] text-slate-500">
                  {formatUtc(snapshotModal.loginAtUtc ?? snapshotModal.capturedAtUtc)}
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
