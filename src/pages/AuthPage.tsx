import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  Camera,
  CameraOff,
  Check,
  KeyRound,
  MailWarning,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  Trash2,
  Upload,
} from 'lucide-react';
import { ApiError, apiRequest, setAuthTokens, type SessionUser } from '../lib/api.ts';
import { googleSignIn, googleSignOut } from '../lib/googleAuth.ts';
import type { Dict, Lang } from '../lib/i18n.ts';
import { cn } from '../lib/utils.ts';

interface AuthSuccessResponse {
  user: SessionUser;
  csrfToken: string;
  sessionToken: string;
  snapshotId?: string | null;
}

interface OtpChallengeResponse {
  otpRequired: true;
  challengeId: string;
  maskedEmail: string;
  expiresAtUtc: string;
  smtpConfigured: boolean;
  delivery: 'SMTP';
}

interface ForgotResponse {
  ok: boolean;
  message: string;
  smtpConfigured: boolean;
}

interface Props {
  pathname: string;
  navigate: (path: string) => void;
  lang: Lang;
  setLang: (l: Lang) => void;
  dark: boolean;
  setDark: (fn: (d: boolean) => boolean) => void;
  t: Dict;
  onAuthenticated: (user: SessionUser) => void;
}

export function AuthPage({ pathname, navigate, lang, setLang, dark, setDark, t, onAuthenticated }: Props) {
  const view: 'login' | 'otp' | 'register' | 'register-otp' | 'forgot' | 'reset' = (() => {
    if (pathname === '/login/verify-otp') return 'otp';
    if (pathname === '/register/verify-otp') return 'register-otp';
    if (pathname === '/register') return 'register';
    if (pathname === '/forgot-password') return 'forgot';
    if (pathname === '/reset-password') return 'reset';
    return 'login';
  })();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [department, setDepartment] = useState('');

  // SMTP & Google Sign-In configuration status (safe booleans & field names only, zero secrets)
  const [smtpConfigured, setSmtpConfigured] = useState<boolean | null>(null);
  const [googleAuthEnabled, setGoogleAuthEnabled] = useState<boolean>(true);
  const [smtpMissingFields, setSmtpMissingFields] = useState<string[]>([]);
  const [smtpInvalidFields, setSmtpInvalidFields] = useState<string[]>([]);
  const [googleBusy, setGoogleBusy] = useState<boolean>(false);
  const [showEmailAuth, setShowEmailAuth] = useState<boolean>(false);

  // OTP Challenge State (memory-only, NEVER auto-filled)
  const [loginChallenge, setLoginChallenge] = useState<OtpChallengeResponse | null>(null);
  const [registerChallenge, setRegisterChallenge] = useState<OtpChallengeResponse | null>(null);
  const [otpInput, setOtpInput] = useState('');
  const [resendCooldown, setResendCooldown] = useState(0);

  // Forgot / Reset State
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');

  // Mandatory Camera Verification State
  const [cameraStreaming, setCameraStreaming] = useState(false);
  const [cameraStarting, setCameraStarting] = useState(false);
  const [videoReady, setVideoReady] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [snapshotDataUrl, setSnapshotDataUrl] = useState<string | null>(null);
  const [snapshotBase64, setSnapshotBase64] = useState<string | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err' | 'info'; message: string } | null>(null);

  useEffect(() => {
    let active = true;
    apiRequest<{
      smtpConfigured: boolean;
      googleAuthEnabled?: boolean;
      missingFields?: string[];
      invalidFields?: string[];
    }>('/api/auth/email-status')
      .then((res) => {
        if (!active) return;
        setSmtpConfigured(Boolean(res.smtpConfigured));
        setGoogleAuthEnabled(res.googleAuthEnabled !== false);
        setSmtpMissingFields(Array.isArray(res.missingFields) ? res.missingFields : []);
        setSmtpInvalidFields(Array.isArray(res.invalidFields) ? res.invalidFields : []);
      })
      .catch(() => {
        if (active) setSmtpConfigured(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const stopCamera = () => {
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraStreaming(false);
    setCameraStarting(false);
    setVideoReady(false);
  };

  useEffect(() => {
    return () => stopCamera();
  }, []);

  // Attach active MediaStream reliably AFTER <video> element mounts
  useEffect(() => {
    if (!cameraStreaming) return;
    const video = videoRef.current;
    const stream = streamRef.current;
    if (!video || !stream) return;

    let cancelled = false;
    setVideoReady(false);
    video.srcObject = stream;
    const markReady = () => {
      if (!cancelled && video.videoWidth > 0 && video.videoHeight > 0) {
        setVideoReady(true);
      }
    };
    video.addEventListener('loadedmetadata', markReady);
    video.addEventListener('canplay', markReady);

    video
      .play()
      .then(() => {
        markReady();
      })
      .catch((err) => {
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : String(err);
          setCameraError(`Live video playback blocked (${msg}). Use "Take / Upload Photo" below.`);
        }
      });

    if (video.readyState >= 1) {
      markReady();
    }

    return () => {
      cancelled = true;
      video.removeEventListener('loadedmetadata', markReady);
      video.removeEventListener('canplay', markReady);
    };
  }, [cameraStreaming]);

  useEffect(() => {
    if (view !== 'login' && view !== 'register') {
      stopCamera();
    }
    if (view === 'otp' && !loginChallenge) {
      navigate('/login');
    }
    if (view === 'register-otp' && !registerChallenge) {
      navigate('/register');
    }
    setBanner(null);
    setShowEmailAuth(false);
  }, [view]);

  useEffect(() => {
    if (resendCooldown <= 0) return;
    const id = window.setInterval(() => {
      setResendCooldown((c) => Math.max(0, c - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [resendCooldown]);

  const formatCameraError = (err: unknown): string => {
    const name = err && typeof err === 'object' && 'name' in err ? String((err as { name: string }).name) : '';
    const message = err instanceof Error ? err.message : String(err);
    switch (name) {
      case 'NotAllowedError':
      case 'PermissionDeniedError':
        return 'Camera permission denied (NotAllowedError). Allow camera access in browser settings, or use "Take / Upload Photo" below.';
      case 'NotFoundError':
      case 'DevicesNotFoundError':
        return 'No webcam detected (NotFoundError). Connect a camera or use "Take / Upload Photo" below.';
      case 'NotReadableError':
      case 'TrackStartError':
        return 'Camera is already in use by another app or tab (NotReadableError). Close other apps or use "Take / Upload Photo" below.';
      case 'SecurityError':
        return 'Live camera is blocked by browser security policy in this frame (SecurityError). Use "Take / Upload Photo" below.';
      default:
        return `Camera unavailable (${name || 'Error'}: ${message || t.cameraDenied}). Use "Take / Upload Photo" below.`;
    }
  };

  const startCamera = async () => {
    setCameraError(null);
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setCameraError(
        'Live webcam API is unavailable in this browser context. Use "Take / Upload Photo" below to capture via device camera or select a photo.',
      );
      return;
    }
    setCameraStarting(true);
    try {
      stopCamera();
      setCameraStarting(true);
      let stream: MediaStream;
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'user' },
          audio: false,
        });
      } catch (firstErr) {
        const errName =
          firstErr && typeof firstErr === 'object' && 'name' in firstErr
            ? String((firstErr as { name: string }).name)
            : '';
        if (errName === 'OverconstrainedError' || errName === 'NotFoundError' || errName === 'DevicesNotFoundError') {
          stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
        } else {
          throw firstErr;
        }
      }
      streamRef.current = stream;
      setCameraStreaming(true);
    } catch (err) {
      setCameraError(formatCameraError(err));
      setCameraStreaming(false);
    } finally {
      setCameraStarting(false);
    }
  };

  const capturePhoto = () => {
    const video = videoRef.current;
    const canvas = canvasRef.current;
    if (!video || !canvas || video.videoWidth <= 0 || video.videoHeight <= 0) {
      setCameraError('Camera preview is still warming up. Wait a moment and tap Capture again, or use "Take / Upload Photo".');
      return;
    }
    const maxDim = 800;
    const scale = Math.min(1, maxDim / Math.max(video.videoWidth, video.videoHeight));
    const w = Math.max(1, Math.round(video.videoWidth * scale));
    const h = Math.max(1, Math.round(video.videoHeight * scale));
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.drawImage(video, 0, 0, w, h);
    const dataUrl = canvas.toDataURL('image/jpeg', 0.82);
    const base64 = dataUrl.split(',')[1] ?? '';
    setSnapshotDataUrl(dataUrl);
    setSnapshotBase64(base64);
    stopCamera();
  };

  const handlePhotoFile = (file: File | null) => {
    if (!file) return;
    setCameraError(null);
    if (!/^image\/(jpeg|jpg|png)$/i.test(file.type)) {
      setCameraError('Only JPEG or PNG photos are accepted for verification.');
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => setCameraError('Failed to read selected photo. Please try again.');
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      if (!result) return;
      const img = new Image();
      img.onerror = () => setCameraError('Selected file is not a valid image.');
      img.onload = () => {
        const canvas = canvasRef.current ?? document.createElement('canvas');
        const maxDim = 800;
        const scale = Math.min(1, maxDim / Math.max(img.width || 1, img.height || 1));
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          setCameraError('Could not process photo in browser canvas.');
          return;
        }
        ctx.drawImage(img, 0, 0, w, h);
        const dataUrl = canvas.toDataURL('image/jpeg', 0.82);
        const base64 = dataUrl.split(',')[1] ?? '';
        setSnapshotDataUrl(dataUrl);
        setSnapshotBase64(base64);
        stopCamera();
      };
      img.src = result;
    };
    reader.readAsDataURL(file);
  };

  const clearPhoto = () => {
    setSnapshotDataUrl(null);
    setSnapshotBase64(null);
    setCameraError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const go = (path: string) => {
    setBanner(null);
    navigate(path);
  };

  // GOOGLE SIGN-IN — verifies real Google email server-side + enforces mandatory camera photo (no SMTP needed)
  const handleGoogleAuth = async () => {
    if (!snapshotBase64) {
      setBanner({ kind: 'err', message: t.cameraRequiredNotice });
      return;
    }
    setGoogleBusy(true);
    setBanner(null);
    try {
      const g = await googleSignIn();
      const res = await fetch('/api/auth/google', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${g.accessToken}`,
        },
        body: JSON.stringify({
          idToken: g.idToken,
          department: view === 'register' ? department.trim() || undefined : undefined,
          snapshotBase64,
          snapshotMimeType: 'image/jpeg',
        }),
      });
      const data = (await res.json().catch(() => ({}))) as Partial<AuthSuccessResponse> & {
        error?: string;
        code?: string;
      };
      if (!res.ok || !data.user || !data.csrfToken || !data.sessionToken) {
        await googleSignOut();
        throw new ApiError(
          String(data.error ?? `Google sign-in failed (${res.status})`),
          res.status,
          String(data.code ?? 'GOOGLE_AUTH_FAILED'),
        );
      }
      stopCamera();
      setAuthTokens(data.sessionToken, data.csrfToken);
      setPassword('');
      clearPhoto();
      onAuthenticated(data.user);
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'code' in err ? String((err as { code?: string }).code ?? '') : '';
      let msg: string;
      if (code === 'auth/popup-closed-by-user') {
        msg = 'Google sign-in window was closed before completing.';
      } else if (code === 'auth/popup-blocked') {
        msg = 'Popup was blocked by your browser. Allow pop-ups for this site and try again.';
      } else if (code === 'auth/cancelled-popup-request') {
        msg = 'Another Google sign-in window is already open. Please finish or close it.';
      } else if (code === 'auth/unauthorized-domain') {
        msg = 'This domain is not yet authorized in Firebase Auth settings.';
      } else if (err instanceof ApiError) {
        msg = `${err.code}: ${err.message}`;
      } else {
        msg = err instanceof Error ? err.message : String(err);
      }
      setBanner({ kind: 'err', message: msg });
    } finally {
      setGoogleBusy(false);
    }
  };

  // LOGIN STEP 1 — sends real 6-digit OTP to registered email (fails closed if SMTP missing)
  const handleLoginStep1 = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!snapshotBase64) {
      setBanner({ kind: 'err', message: t.cameraRequiredNotice });
      return;
    }
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<OtpChallengeResponse>('/api/auth/login', {
        method: 'POST',
        body: {
          email: email.trim(),
          password,
          snapshotBase64,
          snapshotMimeType: 'image/jpeg',
        },
      });
      stopCamera();
      setLoginChallenge(res);
      setOtpInput('');
      setResendCooldown(30);
      navigate('/login/verify-otp');
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  // LOGIN STEP 2 — strictly verifies real OTP from email inbox
  const handleVerifyLoginOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!loginChallenge) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<AuthSuccessResponse>('/api/auth/login/verify-otp', {
        method: 'POST',
        body: {
          challengeId: loginChallenge.challengeId,
          otp: otpInput.trim(),
        },
      });
      setAuthTokens(res.sessionToken, res.csrfToken);
      setLoginChallenge(null);
      setOtpInput('');
      setPassword('');
      clearPhoto();
      onAuthenticated(res.user);
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleResendLoginOtp = async () => {
    if (!loginChallenge || resendCooldown > 0) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<OtpChallengeResponse>('/api/auth/login/resend-otp', {
        method: 'POST',
        body: { challengeId: loginChallenge.challengeId },
      });
      setLoginChallenge(res);
      setOtpInput('');
      setResendCooldown(30);
      setBanner({
        kind: 'ok',
        message: `A new 6-digit OTP was emailed to ${res.maskedEmail}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  // REGISTER STEP 1 — sends real OTP to email; account is NOT created yet!
  const handleRegisterStep1 = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!snapshotBase64) {
      setBanner({ kind: 'err', message: t.cameraRequiredNotice });
      return;
    }
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<OtpChallengeResponse>('/api/auth/register', {
        method: 'POST',
        body: {
          name: fullName.trim(),
          email: email.trim(),
          password,
          department: department.trim() || undefined,
          snapshotBase64,
          snapshotMimeType: 'image/jpeg',
        },
      });
      stopCamera();
      setRegisterChallenge(res);
      setOtpInput('');
      setResendCooldown(30);
      navigate('/register/verify-otp');
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  // REGISTER STEP 2 — ONLY creates account after real email OTP is verified
  const handleVerifyRegisterOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!registerChallenge) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<AuthSuccessResponse>('/api/auth/register/verify-otp', {
        method: 'POST',
        body: {
          challengeId: registerChallenge.challengeId,
          otp: otpInput.trim(),
        },
      });
      setAuthTokens(res.sessionToken, res.csrfToken);
      setRegisterChallenge(null);
      setOtpInput('');
      setPassword('');
      clearPhoto();
      onAuthenticated(res.user);
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleResendRegisterOtp = async () => {
    if (!registerChallenge || resendCooldown > 0) return;
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<OtpChallengeResponse>('/api/auth/register/resend-otp', {
        method: 'POST',
        body: { challengeId: registerChallenge.challengeId },
      });
      setRegisterChallenge(res);
      setOtpInput('');
      setResendCooldown(30);
      setBanner({
        kind: 'ok',
        message: `A new verification OTP was emailed to ${res.maskedEmail}.`,
      });
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleForgot = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setBanner(null);
    try {
      const res = await apiRequest<ForgotResponse>('/api/auth/forgot-password', {
        method: 'POST',
        body: { email: email.trim() },
      });
      setBanner({ kind: 'ok', message: res.message });
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setBanner(null);
    try {
      await apiRequest<{ ok: boolean; message: string }>('/api/auth/reset-password', {
        method: 'POST',
        body: { token: resetToken.trim(), newPassword },
      });
      setPassword('');
      setNewPassword('');
      setResetToken('');
      navigate('/login');
      setBanner({ kind: 'ok', message: 'Password updated and previous sessions revoked. Please sign in.' });
    } catch (err) {
      setBanner({
        kind: 'err',
        message: err instanceof ApiError ? `${err.code}: ${err.message}` : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col bg-[#EEF2F6] text-slate-900 dark:bg-[#0B0F17] dark:text-slate-100">
      {/* Compact Header */}
      <header className="flex h-14 items-center justify-between border-b border-slate-300/70 bg-[#F8FAFC]/90 px-6 backdrop-blur-sm dark:border-slate-800 dark:bg-[#0E131D]/95">
        <button
          type="button"
          onClick={() => go('/login')}
          className="flex items-center gap-2.5 text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100"
        >
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-slate-900 text-white dark:bg-blue-600">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <span>{t.brand}</span>
        </button>

        <div className="flex items-center gap-2">
          <div className="flex items-center rounded-md border border-slate-300/80 bg-slate-200/70 p-0.5 dark:border-slate-800 dark:bg-slate-900">
            <button
              type="button"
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
              type="button"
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

          <button
            type="button"
            onClick={() => setDark((d) => !d)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300/80 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            <span>{dark ? t.light : t.dark}</span>
          </button>
        </div>
      </header>

      {/* Focused Single-Purpose Page */}
      <main className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center px-4 py-10">
        {smtpConfigured === false && (!googleAuthEnabled || showEmailAuth) && (
          <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs leading-relaxed text-amber-950 dark:border-amber-900/60 dark:bg-amber-950/35 dark:text-amber-200">
            <MailWarning className="mt-0.5 h-4 w-4 shrink-0 text-amber-700 dark:text-amber-400" />
            <div>
              <div className="font-semibold">Email OTP Server Not Configured</div>
              <p className="mt-0.5 text-[11px]">
                Password/OTP email flows stay locked fail-closed until{' '}
                <span className="font-mono">SMTP_HOST</span>, <span className="font-mono">SMTP_PORT</span>,{' '}
                <span className="font-mono">SMTP_USER</span>, <span className="font-mono">SMTP_PASSWORD</span>,{' '}
                <span className="font-mono">SMTP_FROM_EMAIL</span>, and <span className="font-mono">SMTP_FROM_NAME</span>{' '}
                are set in Settings → Secrets.
              </p>
              {smtpMissingFields.length > 0 && (
                <p className="mt-1 font-mono text-[10px] text-amber-900 dark:text-amber-300">
                  Missing: {smtpMissingFields.join(', ')}
                </p>
              )}
              {smtpInvalidFields.length > 0 && (
                <p className="mt-0.5 font-mono text-[10px] text-red-800 dark:text-red-300">
                  Invalid: {smtpInvalidFields.join(', ')}
                </p>
              )}
            </div>
          </div>
        )}

        <div className="rounded-xl border nv-surface p-6 sm:p-7">
          {/* Page Heading */}
          <div className="mb-5">
            {view === 'login' && (
              <>
                <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                  {t.signIn}
                </h1>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  {googleAuthEnabled && !showEmailAuth
                    ? 'Verified Google account & mandatory live camera photo'
                    : 'Step 1 of 2 · Verified email, password & mandatory camera photo'}
                </p>
              </>
            )}
            {view === 'otp' && (
              <>
                <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                  {t.otpHeading}
                </h1>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  Step 2 of 2 · Enter the 6-digit OTP sent to{' '}
                  <span className="font-mono font-medium text-slate-900 dark:text-slate-200">
                    {loginChallenge?.maskedEmail}
                  </span>
                </p>
              </>
            )}
            {view === 'register' && (
              <>
                <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                  {t.registerAccount}
                </h1>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  {googleAuthEnabled && !showEmailAuth
                    ? 'Your verified email comes directly from Google — no SMTP needed'
                    : 'Step 1 of 2 · Account is created ONLY after verifying your real email OTP'}
                </p>
              </>
            )}
            {view === 'register-otp' && (
              <>
                <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                  Verify Your Email
                </h1>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  Step 2 of 2 · Enter the 6-digit OTP emailed to{' '}
                  <span className="font-mono font-medium text-slate-900 dark:text-slate-200">
                    {registerChallenge?.maskedEmail}
                  </span>
                </p>
              </>
            )}
            {view === 'forgot' && (
              <>
                <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                  {t.forgotPassword}
                </h1>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  {smtpConfigured === false && googleAuthEnabled && !showEmailAuth
                    ? 'Google accounts sign in without a separate password'
                    : 'Receive a single-use 15-minute reset token in your real email inbox'}
                </p>
              </>
            )}
            {view === 'reset' && (
              <>
                <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
                  {t.resetPassword}
                </h1>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  Updating your password revokes all existing sessions immediately
                </p>
              </>
            )}
          </div>

          {banner && (
            <div
              className={cn(
                'mb-4 rounded-md border px-3.5 py-2.5 text-xs leading-relaxed',
                banner.kind === 'ok'
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200'
                  : banner.kind === 'info'
                    ? 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200'
                    : 'border-red-300 bg-red-50 text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200',
              )}
            >
              {banner.message}
            </div>
          )}

          {/* VIEW: /login (Google Sign-In primary; Email & OTP optional) */}
          {view === 'login' && googleAuthEnabled && !showEmailAuth && (
            <div className="space-y-4">
              <MandatoryCameraPanel
                streaming={cameraStreaming}
                starting={cameraStarting}
                videoReady={videoReady}
                error={cameraError}
                snapshotDataUrl={snapshotDataUrl}
                videoRef={videoRef}
                canvasRef={canvasRef}
                fileInputRef={fileInputRef}
                t={t}
                onStart={() => void startCamera()}
                onStop={stopCamera}
                onCapture={capturePhoto}
                onClear={clearPhoto}
                onSelectFile={handlePhotoFile}
              />

              <GoogleSignInButton
                label="Sign in with Google"
                busy={googleBusy}
                disabled={busy || googleBusy || !snapshotBase64}
                onClick={() => void handleGoogleAuth()}
              />

              {!snapshotBase64 && (
                <p className="text-center text-[11px] text-amber-800 dark:text-amber-300">
                  {t.cameraRequiredNotice}
                </p>
              )}

              <div className="flex flex-col gap-2.5 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 dark:text-slate-400">New officer?</span>
                  <button
                    type="button"
                    onClick={() => go('/register')}
                    className="font-medium text-blue-700 hover:underline dark:text-blue-400"
                  >
                    {t.registerAccount} →
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setBanner(null);
                    setShowEmailAuth(true);
                  }}
                  className="text-center text-[11px] text-slate-500 hover:text-slate-800 hover:underline dark:text-slate-400 dark:hover:text-slate-200"
                >
                  {smtpConfigured === false
                    ? 'Use email & OTP instead (requires SMTP setup)'
                    : 'Use email & OTP instead'}
                </button>
              </div>
            </div>
          )}

          {view === 'login' && (!googleAuthEnabled || showEmailAuth) && (
            <form onSubmit={handleLoginStep1} className="space-y-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.emailLabel}</span>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="your-real-email@gmail.com"
                  autoComplete="email"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.passwordLabel}</span>
                  <button
                    type="button"
                    onClick={() => go('/forgot-password')}
                    className="text-xs font-medium text-blue-700 hover:underline dark:text-blue-400"
                  >
                    {t.forgotPassword}?
                  </button>
                </div>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  autoComplete="current-password"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <MandatoryCameraPanel
                streaming={cameraStreaming}
                starting={cameraStarting}
                videoReady={videoReady}
                error={cameraError}
                snapshotDataUrl={snapshotDataUrl}
                videoRef={videoRef}
                canvasRef={canvasRef}
                fileInputRef={fileInputRef}
                t={t}
                onStart={() => void startCamera()}
                onStop={stopCamera}
                onCapture={capturePhoto}
                onClear={clearPhoto}
                onSelectFile={handlePhotoFile}
              />

              <button
                type="submit"
                disabled={busy || googleBusy || !snapshotBase64 || smtpConfigured === false}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {busy && <RefreshCw className="h-4 w-4 animate-spin" />}
                <span>{smtpConfigured === false ? 'Configure SMTP Secrets to Enable OTP' : 'Send Email OTP'}</span>
              </button>

              {!snapshotBase64 && (
                <p className="text-center text-[11px] text-amber-800 dark:text-amber-300">
                  {t.cameraRequiredNotice}
                </p>
              )}

              <div className="flex items-center justify-between border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                {googleAuthEnabled ? (
                  <button
                    type="button"
                    onClick={() => {
                      setBanner(null);
                      setShowEmailAuth(false);
                    }}
                    className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    <span>Use Google Sign-In</span>
                  </button>
                ) : (
                  <span className="text-slate-500 dark:text-slate-400">New officer?</span>
                )}
                <button
                  type="button"
                  onClick={() => go('/register')}
                  className="font-medium text-blue-700 hover:underline dark:text-blue-400"
                >
                  {t.registerAccount} →
                </button>
              </div>
            </form>
          )}

          {/* VIEW: /login/verify-otp (Step 2) */}
          {view === 'otp' && loginChallenge && (
            <form onSubmit={handleVerifyLoginOtp} className="space-y-4">
              <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                Check your real inbox (and spam folder) for the 6-digit verification code. Valid for 5 minutes.
              </div>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.otpLabel}</span>
                <input
                  type="text"
                  inputMode="numeric"
                  pattern="\d{6}"
                  maxLength={6}
                  required
                  value={otpInput}
                  onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2.5 text-center font-mono text-xl font-semibold tracking-[0.35em] text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <button
                type="submit"
                disabled={busy || otpInput.length !== 6}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-45 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {busy && <RefreshCw className="h-4 w-4 animate-spin" />}
                <span>{t.otpVerify}</span>
              </button>

              <div className="flex items-center justify-between pt-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setLoginChallenge(null);
                    setOtpInput('');
                    go('/login');
                  }}
                  className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to login</span>
                </button>
                <button
                  type="button"
                  disabled={busy || resendCooldown > 0}
                  onClick={() => void handleResendLoginOtp()}
                  className="font-medium text-blue-700 hover:underline disabled:text-slate-400 disabled:no-underline dark:text-blue-400"
                >
                  {resendCooldown > 0 ? `${t.otpResend} (${resendCooldown}s)` : t.otpResend}
                </button>
              </div>
            </form>
          )}

          {/* VIEW: /register (Google Sign-Up primary; Email & OTP optional) */}
          {view === 'register' && googleAuthEnabled && !showEmailAuth && (
            <div className="space-y-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  {t.departmentLabel} <span className="font-normal text-slate-400">(optional)</span>
                </span>
                <input
                  type="text"
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                  placeholder="Cyber Crime Cell"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <MandatoryCameraPanel
                streaming={cameraStreaming}
                starting={cameraStarting}
                videoReady={videoReady}
                error={cameraError}
                snapshotDataUrl={snapshotDataUrl}
                videoRef={videoRef}
                canvasRef={canvasRef}
                fileInputRef={fileInputRef}
                t={t}
                onStart={() => void startCamera()}
                onStop={stopCamera}
                onCapture={capturePhoto}
                onClear={clearPhoto}
                onSelectFile={handlePhotoFile}
              />

              <GoogleSignInButton
                label="Sign up with Google"
                busy={googleBusy}
                disabled={busy || googleBusy || !snapshotBase64}
                onClick={() => void handleGoogleAuth()}
              />

              {!snapshotBase64 && (
                <p className="text-center text-[11px] text-amber-800 dark:text-amber-300">
                  {t.cameraRequiredNotice}
                </p>
              )}

              <div className="flex flex-col gap-2.5 border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                <div className="flex items-center justify-between">
                  <button
                    type="button"
                    onClick={() => go('/login')}
                    className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    <span>Back to {t.signIn}</span>
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setBanner(null);
                    setShowEmailAuth(true);
                  }}
                  className="text-center text-[11px] text-slate-500 hover:text-slate-800 hover:underline dark:text-slate-400 dark:hover:text-slate-200"
                >
                  {smtpConfigured === false
                    ? 'Create account with email & OTP instead (requires SMTP setup)'
                    : 'Create account with email & OTP instead'}
                </button>
              </div>
            </div>
          )}

          {view === 'register' && (!googleAuthEnabled || showEmailAuth) && (
            <form onSubmit={handleRegisterStep1} className="space-y-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.fullNameLabel}</span>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Inspector Priya Sharma"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.departmentLabel}</span>
                <input
                  type="text"
                  value={department}
                  onChange={(e) => setDepartment(e.target.value)}
                  placeholder="Cyber Crime Cell"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.emailLabel}</span>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="your-real-email@gmail.com"
                  autoComplete="email"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  {t.passwordLabel} (min 8 chars)
                </span>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Choose a strong password"
                  autoComplete="new-password"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <MandatoryCameraPanel
                streaming={cameraStreaming}
                starting={cameraStarting}
                videoReady={videoReady}
                error={cameraError}
                snapshotDataUrl={snapshotDataUrl}
                videoRef={videoRef}
                canvasRef={canvasRef}
                fileInputRef={fileInputRef}
                t={t}
                onStart={() => void startCamera()}
                onStop={stopCamera}
                onCapture={capturePhoto}
                onClear={clearPhoto}
                onSelectFile={handlePhotoFile}
              />

              <button
                type="submit"
                disabled={busy || googleBusy || !snapshotBase64 || smtpConfigured === false}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {busy && <RefreshCw className="h-4 w-4 animate-spin" />}
                <span>{smtpConfigured === false ? 'Configure SMTP Secrets to Enable Sign-Up' : 'Send Verification OTP'}</span>
              </button>

              {!snapshotBase64 && (
                <p className="text-center text-[11px] text-amber-800 dark:text-amber-300">
                  {t.cameraRequiredNotice}
                </p>
              )}

              <div className="flex items-center justify-between border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                {googleAuthEnabled ? (
                  <button
                    type="button"
                    onClick={() => {
                      setBanner(null);
                      setShowEmailAuth(false);
                    }}
                    className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    <span>Use Google Sign-Up</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => go('/login')}
                    className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    <span>Back to {t.signIn}</span>
                  </button>
                )}
              </div>
            </form>
          )}

          {/* VIEW: /register/verify-otp (Step 2) */}
          {view === 'register-otp' && registerChallenge && (
            <form onSubmit={handleVerifyRegisterOtp} className="space-y-4">
              <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-400">
                Your account has NOT been created yet. Enter the 6-digit OTP from your email inbox to confirm ownership and finish sign-up.
              </div>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.otpLabel}</span>
                <input
                  type="text"
                  inputMode="numeric"
                  pattern="\d{6}"
                  maxLength={6}
                  required
                  value={otpInput}
                  onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2.5 text-center font-mono text-xl font-semibold tracking-[0.35em] text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <button
                type="submit"
                disabled={busy || otpInput.length !== 6}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-45 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {busy && <RefreshCw className="h-4 w-4 animate-spin" />}
                <span>Verify Email &amp; Create Account</span>
              </button>

              <div className="flex items-center justify-between pt-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setRegisterChallenge(null);
                    setOtpInput('');
                    go('/register');
                  }}
                  className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to sign-up</span>
                </button>
                <button
                  type="button"
                  disabled={busy || resendCooldown > 0}
                  onClick={() => void handleResendRegisterOtp()}
                  className="font-medium text-blue-700 hover:underline disabled:text-slate-400 disabled:no-underline dark:text-blue-400"
                >
                  {resendCooldown > 0 ? `${t.otpResend} (${resendCooldown}s)` : t.otpResend}
                </button>
              </div>
            </form>
          )}

          {/* VIEW: /forgot-password */}
          {view === 'forgot' && smtpConfigured === false && googleAuthEnabled && !showEmailAuth && (
            <div className="space-y-4">
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs leading-relaxed text-slate-700 dark:border-slate-800 dark:bg-[#0E131D] dark:text-slate-300">
                If you sign in with <span className="font-semibold">Google</span>, you don&apos;t need a separate password or email reset here. Return to Sign In, capture your live camera photo, and continue with Google.
              </div>

              <button
                type="button"
                onClick={() => go('/login')}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                <ArrowLeft className="h-4 w-4" />
                <span>Go to Sign in with Google</span>
              </button>

              <div className="border-t border-slate-200 pt-3 text-center dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => {
                    setBanner(null);
                    setShowEmailAuth(true);
                  }}
                  className="text-[11px] text-slate-500 hover:text-slate-800 hover:underline dark:text-slate-400 dark:hover:text-slate-200"
                >
                  Reset password via email OTP instead (requires SMTP)
                </button>
              </div>
            </div>
          )}

          {view === 'forgot' && (smtpConfigured !== false || !googleAuthEnabled || showEmailAuth) && (
            <form onSubmit={handleForgot} className="space-y-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.emailLabel}</span>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="your-real-email@gmail.com"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <button
                type="submit"
                disabled={busy || smtpConfigured === false}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {busy ? <RefreshCw className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
                <span>{smtpConfigured === false ? 'Configure SMTP Secrets First' : 'Email 15-Min Reset Token'}</span>
              </button>

              <div className="flex items-center justify-between border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => go('/login')}
                  className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to {t.signIn}</span>
                </button>
                <button
                  type="button"
                  onClick={() => go('/reset-password')}
                  className="font-medium text-blue-700 hover:underline dark:text-blue-400"
                >
                  Have a token?
                </button>
              </div>
            </form>
          )}

          {/* VIEW: /reset-password */}
          {view === 'reset' && (
            <form onSubmit={handleReset} className="space-y-4">
              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.resetTokenLabel}</span>
                <input
                  type="text"
                  required
                  minLength={16}
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="Paste single-use reset token from email"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{t.newPasswordLabel}</span>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New strong password"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <button
                type="submit"
                disabled={busy}
                className="flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                {busy && <RefreshCw className="h-4 w-4 animate-spin" />}
                <span>{t.resetPassword}</span>
              </button>

              <div className="border-t border-slate-200 pt-4 text-xs dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => go('/login')}
                  className="inline-flex items-center gap-1 font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  <span>Back to {t.signIn}</span>
                </button>
              </div>
            </form>
          )}
        </div>
      </main>
    </div>
  );
}

function GoogleSignInButton({
  label,
  busy,
  disabled,
  onClick,
}: {
  label: string;
  busy: boolean;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className="flex w-full items-center justify-center gap-2.5 rounded-md border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 shadow-xs transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-600 dark:bg-[#131314] dark:text-[#E3E3E3] dark:hover:bg-[#1E2023]"
    >
      {busy ? (
        <RefreshCw className="h-4 w-4 animate-spin" />
      ) : (
        <svg
          version="1.1"
          xmlns="http://www.w3.org/2000/svg"
          viewBox="0 0 48 48"
          className="h-4 w-4 shrink-0"
          aria-hidden="true"
        >
          <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
          <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
          <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
          <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
          <path fill="none" d="M0 0h48v48H0z" />
        </svg>
      )}
      <span>{label}</span>
    </button>
  );
}

interface CameraPanelProps {
  streaming: boolean;
  starting: boolean;
  videoReady: boolean;
  error: string | null;
  snapshotDataUrl: string | null;
  videoRef: React.RefObject<HTMLVideoElement | null>;
  canvasRef: React.RefObject<HTMLCanvasElement | null>;
  fileInputRef: React.RefObject<HTMLInputElement | null>;
  t: Dict;
  onStart: () => void;
  onStop: () => void;
  onCapture: () => void;
  onClear: () => void;
  onSelectFile: (file: File | null) => void;
}

function MandatoryCameraPanel({
  streaming,
  starting,
  videoReady,
  error,
  snapshotDataUrl,
  videoRef,
  canvasRef,
  fileInputRef,
  t,
  onStart,
  onStop,
  onCapture,
  onClear,
  onSelectFile,
}: CameraPanelProps) {
  return (
    <div className="space-y-2.5 rounded-lg border border-slate-300/80 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#0E131D]">
      <div className="flex items-center justify-between text-xs font-medium text-slate-800 dark:text-slate-200">
        <span className="inline-flex items-center gap-1.5">
          <Camera className="h-3.5 w-3.5 text-blue-700 dark:text-blue-400" />
          <span>{t.cameraToggle}</span>
        </span>
        <span
          className={cn(
            'font-mono text-[11px]',
            snapshotDataUrl ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400',
          )}
        >
          {snapshotDataUrl ? 'Captured' : 'Required'}
        </span>
      </div>

      <canvas ref={canvasRef} className="hidden" />
      <input
        ref={fileInputRef}
        type="file"
        accept="image/jpeg,image/png"
        capture="user"
        className="hidden"
        onChange={(e) => onSelectFile(e.target.files?.[0] ?? null)}
      />

      {error && (
        <div className="flex items-start gap-2 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-[11px] leading-relaxed text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
          <CameraOff className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {streaming && (
        <div className="space-y-2">
          <div className="relative overflow-hidden rounded-md border border-slate-300 bg-slate-950 dark:border-slate-700">
            <video ref={videoRef} autoPlay muted playsInline className="aspect-video w-full object-cover" />
            {!videoReady && (
              <div className="absolute inset-0 flex items-center justify-center bg-slate-950/75 text-xs text-slate-200">
                Initializing camera stream...
              </div>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!videoReady}
              onClick={onCapture}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-600 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Camera className="h-3.5 w-3.5" />
              <span>{t.cameraCapture}</span>
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Take / Upload Photo</span>
            </button>
            <button
              type="button"
              onClick={onStop}
              className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            >
              {t.cameraStop}
            </button>
          </div>
        </div>
      )}

      {!streaming && snapshotDataUrl && (
        <div className="flex items-center gap-3">
          <img
            src={snapshotDataUrl}
            alt="Mandatory verification snapshot"
            className="h-16 w-24 rounded-md border border-slate-300 object-cover dark:border-slate-700"
          />
          <div className="space-y-1.5 text-xs">
            <div className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
              <Check className="h-3.5 w-3.5" />
              <span>Photo sealed for verification</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  onClear();
                  onStart();
                }}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
              >
                {t.cameraRetake}
              </button>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
              >
                Replace Photo
              </button>
              <button
                type="button"
                onClick={onClear}
                className="inline-flex items-center gap-1 rounded-md border border-red-200 bg-white px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-50 dark:border-red-900/60 dark:bg-slate-900 dark:text-red-400"
              >
                <Trash2 className="h-3 w-3" />
                <span>{t.cameraRemove}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {!streaming && !snapshotDataUrl && (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <button
            type="button"
            disabled={starting}
            onClick={onStart}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Camera className="h-3.5 w-3.5" />
            <span>{starting ? 'Starting...' : t.cameraStart}</span>
          </button>
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Take / Upload Photo</span>
          </button>
        </div>
      )}
    </div>
  );
}
