import React, { useEffect, useState } from 'react';
import { RefreshCw, Shield } from 'lucide-react';
import { ApiError, apiRequest, type SessionUser } from '../lib/api.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn, formatUtc } from '../lib/utils.ts';

interface AdminOverview {
  keys: Array<{
    kid: string;
    purpose: string;
    algorithm: string;
    status: string;
    publicKeyPem: string | null;
    createdAtUtc: string;
    rotatedAtUtc: string | null;
  }>;
  retentionRules: Array<{
    rule_id: string;
    name_en: string;
    name_hi: string;
    statute_ref: string;
    min_retention_days: number;
    worm_lock_required: number;
    legal_hold_override: number;
  }>;
  triggers: Array<{ name: string; tbl_name: string }>;
  users: Array<{
    user_id: string;
    name_en: string;
    name_hi: string;
    role: string;
    badge_number: string;
    department_en: string;
    clearance_level: number;
    status: string;
  }>;
  nonceCount: number;
  versionKekStats: Array<{ dek_kek_id: string; count: number }>;
  separationOfDutiesNote: string;
}

interface Props {
  user: SessionUser;
  lang: Lang;
  t: Dict;
  refreshKey: number;
}

export function AdminPage({ user, lang, t, refreshKey }: Props) {
  const [data, setData] = useState<AdminOverview | null>(null);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; message: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      const res = await apiRequest<AdminOverview>('/api/admin/overview');
      setData(res);
    } catch (err) {
      setBanner({ kind: 'err', message: err instanceof Error ? err.message : String(err) });
    }
  };

  useEffect(() => {
    void load();
  }, [refreshKey]);

  const handleRotateKek = async () => {
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<{
        previousKekId: string;
        newKekId: string;
        rewrappedVersions: number;
        auditSeqNo: number;
      }>('/api/admin/rotate-kek', {
        method: 'POST',
        withReplayGuard: true,
        body: {},
      });
      setBanner({
        kind: 'ok',
        message: `Rotated ${res.previousKekId} → ${res.newKekId}. Re-wrapped ${res.rewrappedVersions} DEKs without re-encrypting payload ciphertexts (audit #${res.auditSeqNo}).`,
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

  if (!data) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  const canRotate = user.role === 'ADMIN' || user.role === 'SUPERVISOR';

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {t.adminHeading}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.adminSub}</p>
        </div>
        <button
          disabled={busy || !canRotate}
          onClick={handleRotateKek}
          className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-40 whitespace-nowrap"
        >
          <RefreshCw className={cn('h-3.5 w-3.5', busy && 'animate-spin')} />
          <span>{t.rotateKek}</span>
        </button>
      </div>

      {/* Separation of Duties Callout */}
      <div className="flex items-start gap-3 rounded-lg border nv-surface px-5 py-3.5 text-xs text-slate-700 dark:text-slate-300">
        <Shield className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
        <div>
          <span className="font-semibold text-slate-900 dark:text-slate-100">{t.separationOfDuties}: </span>
          <span>{data.separationOfDutiesNote}</span>
          <span className="mx-2 text-slate-400">·</span>
          <span className="font-mono tabular-nums">Consumed nonces: {data.nonceCount}</span>
          <span className="mx-2 text-slate-400">·</span>
          <span className="font-mono tabular-nums">
            DEK wraps: {data.versionKekStats.map((s) => `${s.dek_kek_id}=${s.count}`).join(', ')}
          </span>
        </div>
      </div>

      {banner && (
        <div
          className={cn(
            'rounded-md border px-4 py-3 text-xs',
            banner.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
              : 'border-red-200 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200',
          )}
        >
          {banner.message}
        </div>
      )}

      {/* KMS Public Key Registry */}
      <section className="space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.publicKeyRegistry}</h2>
        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="px-4 py-2.5">Key ID (kid)</th>
                <th className="px-4 py-2.5">Domain</th>
                <th className="px-4 py-2.5">Algorithm</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Key Material Exposure</th>
                <th className="px-4 py-2.5 text-right">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {data.keys.map((k) => (
                <tr key={k.kid}>
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono font-semibold text-blue-700 dark:text-blue-400">
                    {k.kid}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                    {k.purpose}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                    {k.algorithm}
                  </td>
                  <td
                    className={cn(
                      'whitespace-nowrap px-4 py-2.5 font-mono font-semibold',
                      k.status === 'ACTIVE'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-slate-500 dark:text-slate-400',
                    )}
                  >
                    {k.status}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500">
                    {k.publicKeyPem ? 'Public SPKI PEM only (private stays in KMS)' : 'HSM/Server HKDF only (zero export)'}
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-slate-500 tabular-nums">
                    {formatUtc(k.createdAtUtc)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
        {/* Active SQLite Triggers */}
        <section className="space-y-3">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.immutabilityTriggers}</h2>
          <div className="divide-y divide-slate-200/85 rounded-lg border nv-surface dark:divide-slate-800">
            {data.triggers.map((tr) => (
              <div key={tr.name} className="flex items-center justify-between px-4 py-2.5 font-mono text-xs">
                <span className="text-slate-900 dark:text-slate-100">{tr.name}</span>
                <span className="text-slate-500">{tr.tbl_name}</span>
              </div>
            ))}
          </div>
        </section>

        {/* Retention Rules */}
        <section className="space-y-3">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.retentionRules}</h2>
          <div className="divide-y divide-slate-200/85 rounded-lg border nv-surface dark:divide-slate-800">
            {data.retentionRules.map((r) => (
              <div key={r.rule_id} className="px-4 py-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-slate-900 dark:text-slate-100">
                    {lang === 'hi' ? r.name_hi : r.name_en}
                  </span>
                  <span className="font-mono text-slate-500 tabular-nums">{r.min_retention_days} days</span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-500">
                  {r.statute_ref} · WORM: {r.worm_lock_required ? 'Required' : 'Optional'} · Hold Override:{' '}
                  {r.legal_hold_override ? 'Enabled' : 'No'}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Officers Directory */}
      <section className="space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.usersDirectory}</h2>
        <div className="overflow-x-auto rounded-lg border nv-surface">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-100/80 font-medium text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                <th className="px-4 py-2.5">Officer</th>
                <th className="px-4 py-2.5">Role</th>
                <th className="px-4 py-2.5">Badge</th>
                <th className="px-4 py-2.5">Department</th>
                <th className="px-4 py-2.5 text-right">Clearance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/85 dark:divide-slate-800">
              {data.users.map((u) => (
                <tr key={u.user_id}>
                  <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                    {lang === 'hi' ? u.name_hi : u.name_en}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">{u.role}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-500">{u.badge_number}</td>
                  <td className="px-4 py-2.5 text-slate-600 dark:text-slate-400">{u.department_en}</td>
                  <td className="px-4 py-2.5 text-right font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                    L{u.clearance_level}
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
