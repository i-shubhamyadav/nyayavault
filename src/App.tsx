/**
 * NyayaVault — Command-Center Shell & History Router.
 * Strictly zero localStorage/sessionStorage/IndexedDB usage:
 * session, CSRF token, theme, and language live solely in JS memory.
 */
import { useEffect, useState } from 'react';
import {
  CheckSquare,
  FileKey2,
  FolderOpen,
  History,
  LayoutDashboard,
  LogOut,
  Moon,
  ScrollText,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { apiRequest, setAuthTokens, type SessionUser } from './lib/api.ts';
import { googleSignOut } from './lib/googleAuth.ts';
import { I18N, type Lang } from './lib/i18n.ts';
import { cn } from './lib/utils.ts';
import { AdminPage } from './pages/AdminPage.tsx';
import { ApprovalsPage } from './pages/ApprovalsPage.tsx';
import { AuditPage } from './pages/AuditPage.tsx';
import { AuthPage } from './pages/AuthPage.tsx';
import { CaseDetailPage } from './pages/CaseDetailPage.tsx';
import { CasesPage } from './pages/CasesPage.tsx';
import { DashboardPage } from './pages/DashboardPage.tsx';
import { DocumentDetailPage } from './pages/DocumentDetailPage.tsx';
import { LoginLogsPage } from './pages/LoginLogsPage.tsx';

interface AuthResponse {
  user: SessionUser;
  csrfToken: string;
  sessionToken?: string;
  devMode?: boolean;
}

function getInitialPath(): string {
  const p = window.location.pathname;
  if (!p || p === '/') return '/dashboard';
  return p;
}

export default function App() {
  const [pathname, setPathname] = useState<string>(getInitialPath);
  const [user, setUser] = useState<SessionUser | null>(null);
  const [authChecked, setAuthChecked] = useState<boolean>(false);
  const [lang, setLang] = useState<Lang>('en');
  const [dark, setDark] = useState<boolean>(true);
  const [switching, setSwitching] = useState<boolean>(false);
  const [bootError, setBootError] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState<number>(0);

  const t = I18N[lang];

  // Sync Tailwind v4 class-based dark mode on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (dark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [dark]);

  // Listen to browser back/forward
  useEffect(() => {
    const onPop = () => setPathname(getInitialPath());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = (nextPath: string) => {
    if (nextPath !== window.location.pathname) {
      window.history.pushState({}, '', nextPath);
    }
    setPathname(nextPath);
  };

  // Restore session seamlessly on browser refresh via HttpOnly cookie
  useEffect(() => {
    let active = true;
    apiRequest<AuthResponse>('/api/auth/me')
      .then((res) => {
        if (!active) return;
        // Session cookie stays HttpOnly; rotate fresh CSRF token into JS memory
        setAuthTokens(null, res.csrfToken);
        setUser(res.user);
        setRefreshKey((k) => k + 1);
      })
      .catch(() => {
        if (!active) return;
        setAuthTokens(null, null);
        setUser(null);
        const cur = window.location.pathname;
        const onAuthRoute =
          cur === '/login' ||
          cur === '/register' ||
          cur === '/register/verify-otp' ||
          cur === '/forgot-password' ||
          cur === '/reset-password';
        if (!onAuthRoute) {
          window.history.replaceState({}, '', '/login');
          setPathname('/login');
        }
      })
      .finally(() => {
        if (active) setAuthChecked(true);
      });
    return () => {
      active = false;
    };
  }, []);

  // Track active session duration & pages visited (heartbeat every 30s while tab is visible)
  useEffect(() => {
    if (!user) return;
    const ping = () => {
      void apiRequest('/api/auth/session-ping', {
        method: 'POST',
        body: { page: pathname },
      }).catch(() => undefined);
    };
    ping();
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        ping();
      }
    }, 30_000);
    return () => window.clearInterval(id);
  }, [user?.userId, pathname]);

  const handleSignOut = async () => {
    setSwitching(true);
    setBootError(null);
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local memory state even if session was already revoked server-side
    } finally {
      await googleSignOut();
      setAuthTokens(null, null);
      setUser(null);
      setSwitching(false);
      navigate('/login');
    }
  };

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#EEF2F6] text-sm text-slate-600 dark:bg-[#0B0F17] dark:text-slate-400">
        {t.loading}
      </div>
    );
  }

  const isAuthPath =
    pathname === '/login' ||
    pathname === '/login/verify-otp' ||
    pathname === '/register' ||
    pathname === '/register/verify-otp' ||
    pathname === '/forgot-password' ||
    pathname === '/reset-password';

  if (!user) {
    return (
      <AuthPage
        pathname={isAuthPath ? pathname : '/login'}
        navigate={navigate}
        lang={lang}
        setLang={setLang}
        dark={dark}
        setDark={setDark}
        t={t}
        onAuthenticated={(u) => {
          setUser(u);
          setRefreshKey((k) => k + 1);
          navigate('/dashboard');
        }}
      />
    );
  }

  // Match route
  const caseMatch = pathname.match(/^\/cases\/([^/]+)$/);
  const docMatch = pathname.match(/^\/documents\/([^/]+)$/);

  const navItems = [
    { path: '/dashboard', label: t.navDashboard, icon: LayoutDashboard, active: pathname === '/dashboard' },
    { path: '/cases', label: t.navCases, icon: FolderOpen, active: pathname.startsWith('/cases') || Boolean(docMatch) },
    { path: '/approvals', label: t.navApprovals, icon: CheckSquare, active: pathname === '/approvals' },
    { path: '/audit', label: t.navAudit, icon: ScrollText, active: pathname === '/audit' },
    { path: '/login-logs', label: t.navLoginLogs, icon: History, active: pathname === '/login-logs' },
    { path: '/admin', label: t.navAdmin, icon: FileKey2, active: pathname === '/admin' },
  ];

  const breadcrumb = (() => {
    if (pathname === '/dashboard') return t.navDashboard;
    if (pathname === '/cases') return t.navCases;
    if (caseMatch) return `${t.navCases} / ${decodeURIComponent(caseMatch[1])}`;
    if (docMatch) return `Exhibit / ${decodeURIComponent(docMatch[1])}`;
    if (pathname === '/approvals') return t.navApprovals;
    if (pathname === '/audit') return t.navAudit;
    if (pathname === '/login-logs') return t.navLoginLogs;
    if (pathname === '/admin') return t.navAdmin;
    return t.navDashboard;
  })();

  return (
    <div className="flex min-h-screen bg-[#EEF2F6] text-slate-900 dark:bg-[#0B0F17] dark:text-slate-100">
      {/* Left Navigation Sidebar */}
      <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-slate-300/75 bg-[#F8FAFC] dark:border-slate-800 dark:bg-[#0E131D]">
        {/* Brand */}
        <div className="flex h-14 items-center gap-2.5 border-b border-slate-300/70 px-4 dark:border-slate-800">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-slate-900 text-white dark:bg-blue-600">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <button
            onClick={() => navigate('/dashboard')}
            className="text-base font-semibold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap"
          >
            {t.brand}
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 space-y-1 px-3 py-4">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.path}
                onClick={() => navigate(item.path)}
                className={cn(
                  'flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm font-medium transition-colors whitespace-nowrap',
                  item.active
                    ? 'bg-slate-900 text-white shadow-xs dark:bg-slate-800/90 dark:text-slate-100'
                    : 'text-slate-700 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/40 dark:hover:text-slate-100',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Bottom Controls: Language, Theme & Sign Out */}
        <div className="space-y-3.5 border-t border-slate-300/70 p-4 dark:border-slate-800">
          <div className="flex items-center justify-between gap-2">
            {/* Language segmented toggle */}
            <div className="flex items-center rounded-md border border-slate-300/80 bg-slate-200/70 p-0.5 dark:border-slate-800 dark:bg-slate-900">
              <button
                onClick={() => setLang('en')}
                className={cn(
                  'rounded px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap',
                  lang === 'en'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400',
                )}
              >
                EN
              </button>
              <button
                onClick={() => setLang('hi')}
                className={cn(
                  'rounded px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap',
                  lang === 'hi'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400',
                )}
              >
                हिन्दी
              </button>
            </div>

            {/* Theme toggle */}
            <button
              onClick={() => setDark((d) => !d)}
              className="inline-flex items-center gap-1 rounded-md border border-slate-300/80 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
              aria-label="Toggle theme"
            >
              {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              <span>{dark ? t.light : t.dark}</span>
            </button>
          </div>

          <button
            onClick={() => void handleSignOut()}
            disabled={switching}
            className="flex w-full items-center justify-center gap-1.5 rounded-md border border-slate-300/85 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-red-300 hover:bg-red-50 hover:text-red-700 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-red-900/60 dark:hover:bg-red-950/30 dark:hover:text-red-400"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>{t.signOut}</span>
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Compact Top Bar */}
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-6 border-b border-slate-300/70 bg-[#F8FAFC]/90 px-6 backdrop-blur-md dark:border-slate-800 dark:bg-[#0B0F17]/95">
          <div className="truncate font-mono text-xs text-slate-600 dark:text-slate-400">{breadcrumb}</div>
          <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap shrink-0">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'hi' ? user.nameHi : user.nameEn}
            </span>
            <span className="text-slate-400">·</span>
            <span className="font-mono text-slate-600 dark:text-slate-400">
              {user.role} / L{user.clearanceLevel} / {user.badgeNumber}
            </span>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="mx-auto w-full max-w-[1280px] flex-1 px-6 py-8">
          {bootError && (
            <div className="mb-6 rounded-md border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
              {bootError}
            </div>
          )}

          {pathname === '/dashboard' ? (
            <DashboardPage user={user} lang={lang} t={t} navigate={navigate} refreshKey={refreshKey} />
          ) : pathname === '/cases' ? (
            <CasesPage user={user} lang={lang} t={t} navigate={navigate} refreshKey={refreshKey} />
          ) : caseMatch ? (
            <CaseDetailPage
              caseId={decodeURIComponent(caseMatch[1])}
              user={user}
              lang={lang}
              t={t}
              navigate={navigate}
              refreshKey={refreshKey}
            />
          ) : docMatch ? (
            <DocumentDetailPage
              docId={decodeURIComponent(docMatch[1])}
              user={user}
              lang={lang}
              t={t}
              navigate={navigate}
              refreshKey={refreshKey}
            />
          ) : pathname === '/approvals' ? (
            <ApprovalsPage user={user} lang={lang} t={t} navigate={navigate} refreshKey={refreshKey} />
          ) : pathname === '/audit' ? (
            <AuditPage t={t} refreshKey={refreshKey} />
          ) : pathname === '/login-logs' ? (
            <LoginLogsPage t={t} refreshKey={refreshKey} />
          ) : pathname === '/admin' ? (
            <AdminPage user={user} lang={lang} t={t} refreshKey={refreshKey} />
          ) : (
            <DashboardPage user={user} lang={lang} t={t} navigate={navigate} refreshKey={refreshKey} />
          )}
        </main>
      </div>
    </div>
  );
}
