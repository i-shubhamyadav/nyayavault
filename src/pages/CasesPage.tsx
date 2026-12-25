import React, { useEffect, useState } from 'react';
import { Plus, RefreshCw, X } from 'lucide-react';
import { ApiError, apiRequest, type SessionUser } from '../lib/api.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn } from '../lib/utils.ts';

interface CaseRow {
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
  status: string;
  doc_count: number;
  version_count: number;
  actorAssignmentActive: boolean;
}

interface Props {
  user: SessionUser;
  lang: Lang;
  t: Dict;
  navigate: (path: string) => void;
  refreshKey: number;
}

const CLASSIFICATION_OPTIONS: Array<{ value: 'STANDARD' | 'CONFIDENTIAL' | 'RESTRICTED' | 'SECRET'; level: number }> = [
  { value: 'STANDARD', level: 1 },
  { value: 'CONFIDENTIAL', level: 2 },
  { value: 'RESTRICTED', level: 3 },
  { value: 'SECRET', level: 4 },
];

export function CasesPage({ user, lang, t, navigate, refreshKey }: Props) {
  const [cases, setCases] = useState<CaseRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  // New Case form state
  const [caseNumber, setCaseNumber] = useState('');
  const [titleEn, setTitleEn] = useState('');
  const [summaryEn, setSummaryEn] = useState('');
  const [courtStation, setCourtStation] = useState('Cyber Crime Cell');
  const [statutesText, setStatutesText] = useState('BNSS 2023 s.105, BSA 2023 s.63(4)');
  const [classification, setClassification] = useState<'STANDARD' | 'CONFIDENTIAL' | 'RESTRICTED' | 'SECRET'>(
    user.clearanceLevel >= 2 ? 'CONFIDENTIAL' : 'STANDARD',
  );
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const canCreateCase = user.role !== 'ADMIN' && user.role !== 'AUDITOR';
  const allowedClasses = CLASSIFICATION_OPTIONS.filter((opt) => opt.level <= user.clearanceLevel);

  const loadCases = () => {
    apiRequest<{ cases: CaseRow[] }>('/api/cases')
      .then((res) => setCases(res.cases))
      .catch((err) => setError(err instanceof Error ? err.message : String(err)));
  };

  useEffect(() => {
    loadCases();
  }, [refreshKey]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      const statutes = statutesText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await apiRequest<{ case: { case_id: string } }>('/api/cases', {
        method: 'POST',
        withReplayGuard: true,
        body: {
          caseNumber: caseNumber.trim() || undefined,
          titleEn: titleEn.trim(),
          summaryEn: summaryEn.trim() || undefined,
          courtStation: courtStation.trim() || 'Cyber Crime Cell',
          statutes: statutes.length > 0 ? statutes : undefined,
          classification,
        },
      });
      setCreateOpen(false);
      setCaseNumber('');
      setTitleEn('');
      setSummaryEn('');
      navigate(`/cases/${encodeURIComponent(res.case.case_id)}`);
    } catch (err) {
      setFormError(err instanceof ApiError ? `${err.code}: ${err.message}` : String(err));
    } finally {
      setBusy(false);
    }
  };

  if (error) {
    return <div className="text-sm text-red-600 dark:text-red-400">{error}</div>;
  }
  if (!cases) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {t.casesHeading}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.casesSub}</p>
        </div>
        {canCreateCase && (
          <button
            type="button"
            onClick={() => {
              setFormError(null);
              setCreateOpen(true);
            }}
            className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>New Case</span>
          </button>
        )}
      </div>

      <div className="divide-y divide-slate-200/85 rounded-lg border nv-surface dark:divide-slate-800">
        {cases.map((c) => (
          <div
            key={c.case_id}
            onClick={() => navigate(`/cases/${c.case_id}`)}
            className="cursor-pointer px-6 py-5 transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50"
          >
            <div className="flex flex-wrap items-baseline justify-between gap-3">
              <div className="flex flex-wrap items-baseline gap-2.5">
                <span className="font-mono text-xs font-semibold text-blue-700 dark:text-blue-400">
                  {c.case_number}
                </span>
                <span className="text-slate-300 dark:text-slate-700">/</span>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'hi' ? c.title_hi : c.title_en}
                </h2>
              </div>
              <div className="flex items-center gap-3 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                <span>{c.classification}</span>
                <span>·</span>
                <span>{c.status}</span>
                <span>·</span>
                <span
                  className={cn(
                    c.actorAssignmentActive
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400',
                  )}
                >
                  {c.actorAssignmentActive ? t.assigned : t.unassigned}
                </span>
              </div>
            </div>
            <p className="mt-1.5 max-w-3xl text-sm text-slate-600 dark:text-slate-400">
              {lang === 'hi' ? c.summary_hi : c.summary_en}
            </p>
            <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{c.court_station}</span>
              <span>·</span>
              <span className="font-mono">{c.statutes.join(' · ')}</span>
              <span>·</span>
              <span className="font-mono tabular-nums">
                {c.doc_count} exhibits / {c.version_count} sealed versions
              </span>
              {c.legal_hold === 1 && (
                <>
                  <span>·</span>
                  <span className="font-medium text-amber-700 dark:text-amber-400">{t.legalHold}</span>
                </>
              )}
            </div>
          </div>
        ))}
      </div>

      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-xl border nv-surface p-6 shadow-xl">
            <div className="mb-4 flex items-center justify-between border-b border-slate-200 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">Create New Case</h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  You will be auto-assigned as {user.role} for 365 days so you can seal evidence immediately.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="rounded p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {formError && (
              <div className="mb-4 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/35 dark:text-red-200">
                {formError}
              </div>
            )}

            <form onSubmit={handleCreateCase} className="space-y-3.5">
              <div className="grid gap-3.5 sm:grid-cols-2">
                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Case / FIR Number <span className="font-normal text-slate-400">(optional)</span>
                  </span>
                  <input
                    type="text"
                    value={caseNumber}
                    onChange={(e) => setCaseNumber(e.target.value)}
                    placeholder="Auto-generated if blank"
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                  />
                </label>

                <label className="block space-y-1">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Classification</span>
                  <select
                    value={classification}
                    onChange={(e) =>
                      setClassification(e.target.value as 'STANDARD' | 'CONFIDENTIAL' | 'RESTRICTED' | 'SECRET')
                    }
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                  >
                    {allowedClasses.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.value} (L{opt.level})
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Case Title *</span>
                <input
                  type="text"
                  required
                  minLength={3}
                  maxLength={160}
                  value={titleEn}
                  onChange={(e) => setTitleEn(e.target.value)}
                  placeholder="Online Banking Phishing Investigation"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">Court / Police Station</span>
                <input
                  type="text"
                  required
                  minLength={2}
                  maxLength={160}
                  value={courtStation}
                  onChange={(e) => setCourtStation(e.target.value)}
                  placeholder="Cyber Crime Cell, New Delhi"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Applicable Statutes <span className="font-normal text-slate-400">(comma-separated)</span>
                </span>
                <input
                  type="text"
                  value={statutesText}
                  onChange={(e) => setStatutesText(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Summary <span className="font-normal text-slate-400">(optional)</span>
                </span>
                <textarea
                  rows={2}
                  maxLength={500}
                  value={summaryEn}
                  onChange={(e) => setSummaryEn(e.target.value)}
                  placeholder="Brief case scope and seized artifacts summary"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <div className="flex items-center justify-end gap-2 border-t border-slate-200 pt-4 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="rounded-md border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  {t.cancel}
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                >
                  {busy && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                  <span>Create &amp; Open Case</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
