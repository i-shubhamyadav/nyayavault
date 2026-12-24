import React, { useEffect, useState } from 'react';
import { apiRequest } from '../lib/api.ts';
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
  lang: Lang;
  t: Dict;
  navigate: (path: string) => void;
  refreshKey: number;
}

export function CasesPage({ lang, t, navigate, refreshKey }: Props) {
  const [cases, setCases] = useState<CaseRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<{ cases: CaseRow[] }>('/api/cases')
      .then((res) => setCases(res.cases))
      .catch((err) => setError(err instanceof Error ? err.message : String(err)));
  }, [refreshKey]);

  if (error) {
    return <div className="text-sm text-red-600 dark:text-red-400">{error}</div>;
  }
  if (!cases) {
    return <div className="py-12 text-sm text-slate-500 dark:text-slate-400">{t.loading}</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          {t.casesHeading}
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t.casesSub}</p>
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
    </div>
  );
}
