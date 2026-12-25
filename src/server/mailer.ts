/**
 * Real SMTP email delivery & safe connection verification for NyayaVault.
 * Reads credentials strictly from server-side environment variables:
 *   SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASSWORD (alias SMTP_PASS),
 *   SMTP_FROM_EMAIL (alias SMTP_FROM), SMTP_FROM_NAME (default "NyayaVault").
 * Never hardcodes credentials, never logs secrets, and prevents header injection.
 */
import nodemailer from 'nodemailer';

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user: string;
  password: string;
  fromEmail: string;
  fromName: string;
  fromHeader: string;
}

export interface SmtpValidationResult {
  configured: boolean;
  missingFields: string[];
  invalidFields: string[];
  config: SmtpConfig | null;
}

export interface SmtpVerifyResult {
  ok: boolean;
  code: string;
  message: string;
  latencyMs: number;
  missingFields?: string[];
  invalidFields?: string[];
}

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
  html: string;
}

type TestMailSender = (mail: OutgoingEmail) => Promise<void> | void;
let testMailSender: TestMailSender | null = null;

const EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
const HOST_RE = /^[A-Za-z0-9.-]+$/;

/**
 * Strictly for automated unit tests (never callable in production).
 */
export function __setTestMailSenderForTesting(sender: TestMailSender | null): void {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('Test mail sender is forbidden in production.');
  }
  testMailSender = sender;
}

function sanitizeHeaderValue(value: string, fallback = ''): string {
  const cleaned = value.replace(/[\r\n"<>\\]/g, '').trim();
  return cleaned.length > 0 ? cleaned.slice(0, 80) : fallback;
}

/**
 * Strictly validates SMTP environment variables without ever returning secret values.
 */
export function validateSmtpEnv(): SmtpValidationResult {
  const host = process.env.SMTP_HOST?.trim() ?? '';
  const portRaw = process.env.SMTP_PORT?.trim() || '587';
  const user = process.env.SMTP_USER?.trim() ?? '';
  const password = process.env.SMTP_PASSWORD ?? process.env.SMTP_PASS ?? '';
  const fromEmail = (process.env.SMTP_FROM_EMAIL ?? process.env.SMTP_FROM ?? '').trim();
  const fromName = sanitizeHeaderValue(process.env.SMTP_FROM_NAME ?? '', 'NyayaVault');

  const missingFields: string[] = [];
  const invalidFields: string[] = [];

  if (!host) {
    missingFields.push('SMTP_HOST');
  } else if (!HOST_RE.test(host) || host.includes('..')) {
    invalidFields.push('SMTP_HOST');
  }

  const port = Number(portRaw);
  if (!/^\d+$/.test(portRaw) || !Number.isInteger(port) || port < 1 || port > 65535) {
    invalidFields.push('SMTP_PORT');
  }

  if (!user) {
    missingFields.push('SMTP_USER');
  } else if (/[\r\n]/.test(user)) {
    invalidFields.push('SMTP_USER');
  }

  if (!password) {
    missingFields.push('SMTP_PASSWORD');
  }

  if (!fromEmail) {
    missingFields.push('SMTP_FROM_EMAIL');
  } else if (!EMAIL_RE.test(fromEmail)) {
    invalidFields.push('SMTP_FROM_EMAIL');
  }

  if (missingFields.length > 0 || invalidFields.length > 0) {
    return {
      configured: false,
      missingFields,
      invalidFields,
      config: null,
    };
  }

  const secureEnv = process.env.SMTP_SECURE?.trim().toLowerCase();
  const secure = secureEnv === 'true' ? true : secureEnv === 'false' ? false : port === 465;

  return {
    configured: true,
    missingFields: [],
    invalidFields: [],
    config: {
      host,
      port,
      secure,
      user,
      password,
      fromEmail,
      fromName,
      fromHeader: `"${fromName}" <${fromEmail}>`,
    },
  };
}

export function getSmtpConfig(): SmtpConfig | null {
  return validateSmtpEnv().config;
}

export function isSmtpConfigured(): boolean {
  return Boolean(testMailSender && process.env.NODE_ENV !== 'production') || validateSmtpEnv().configured;
}

export function maskEmail(email: string): string {
  const at = email.indexOf('@');
  if (at <= 1) return email;
  const local = email.slice(0, at);
  const domain = email.slice(at);
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${'*'.repeat(Math.max(2, local.length - visible.length))}${domain}`;
}

export function classifySmtpError(err: unknown): { code: string; message: string } {
  const e = (err && typeof err === 'object' ? err : {}) as {
    code?: string;
    responseCode?: number;
    message?: string;
  };
  const code = String(e.code ?? '').toUpperCase();
  const responseCode = Number(e.responseCode ?? 0);
  const msg = String(e.message ?? '').toLowerCase();

  if (code === 'EAUTH' || responseCode === 535 || responseCode === 534 || msg.includes('auth') || msg.includes('invalid login')) {
    return {
      code: 'SMTP_AUTH_FAILED',
      message: 'SMTP authentication failed. Verify SMTP_USER and SMTP_PASSWORD (use a Gmail App Password for Gmail).',
    };
  }
  if (
    code === 'ECONNREFUSED' ||
    msg.includes('econnrefused') ||
    msg.includes('connection refused')
  ) {
    return {
      code: 'SMTP_CONNECTION_REFUSED',
      message: 'Could not connect to the SMTP server (connection refused). Check SMTP_HOST and SMTP_PORT.',
    };
  }
  if (
    code === 'ENOTFOUND' ||
    code === 'EAI_AGAIN' ||
    msg.includes('enotfound') ||
    msg.includes('eai_again')
  ) {
    return {
      code: 'SMTP_DNS_LOOKUP_FAILED',
      message: 'SMTP host could not be resolved. Verify SMTP_HOST.',
    };
  }
  if (code.includes('TLS') || code.includes('CERT') || msg.includes('certificate') || msg.includes('ssl') || msg.includes('tls')) {
    return {
      code: 'SMTP_TLS_ERROR',
      message: 'TLS/SSL handshake failed with SMTP server. Check SMTP_PORT and SMTP_SECURE settings.',
    };
  }
  if (code === 'ETIMEDOUT' || code === 'ESOCKET' || msg.includes('timeout')) {
    return {
      code: 'SMTP_CONNECTION_TIMEOUT',
      message: 'SMTP server connection timed out. Verify network access, SMTP_PORT, and SMTP_SECURE.',
    };
  }
  return {
    code: 'SMTP_DELIVERY_FAILED',
    message: 'Could not send email via configured SMTP server. Verify SMTP settings and try again.',
  };
}

function createTransporter(cfg: SmtpConfig) {
  return nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    auth: {
      user: cfg.user,
      pass: cfg.password,
    },
    tls: {
      rejectUnauthorized: process.env.SMTP_ALLOW_SELF_SIGNED !== 'true',
      minVersion: 'TLSv1.2',
    },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
  });
}

/**
 * Safe SMTP connection test using nodemailer verify().
 * Never exposes credentials or sensitive server banners.
 */
export async function verifySmtpConnection(): Promise<SmtpVerifyResult> {
  const start = Date.now();
  const validation = validateSmtpEnv();
  if (!validation.configured || !validation.config) {
    return {
      ok: false,
      code: 'SMTP_NOT_CONFIGURED',
      message: 'SMTP configuration is incomplete or invalid.',
      latencyMs: Date.now() - start,
      missingFields: validation.missingFields,
      invalidFields: validation.invalidFields,
    };
  }

  const transporter = createTransporter(validation.config);
  try {
    await transporter.verify();
    return {
      ok: true,
      code: 'SMTP_CONNECTED',
      message: 'SMTP connection and authentication succeeded.',
      latencyMs: Date.now() - start,
    };
  } catch (err) {
    const classified = classifySmtpError(err);
    return {
      ok: false,
      code: classified.code,
      message: classified.message,
      latencyMs: Date.now() - start,
    };
  } finally {
    transporter.close();
  }
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => {
    const map: Record<string, string> = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    };
    return map[ch] ?? ch;
  });
}

async function deliverEmail(mail: OutgoingEmail): Promise<void> {
  if (testMailSender && process.env.NODE_ENV !== 'production') {
    await testMailSender(mail);
    return;
  }
  const validation = validateSmtpEnv();
  if (!validation.configured || !validation.config) {
    const err = new Error('SMTP is not configured') as Error & { code?: string };
    err.code = 'SMTP_NOT_CONFIGURED';
    throw err;
  }
  const transporter = createTransporter(validation.config);
  try {
    await transporter.sendMail({
      from: validation.config.fromHeader,
      to: mail.to,
      subject: sanitizeHeaderValue(mail.subject, 'NyayaVault Notification'),
      text: mail.text,
      html: mail.html,
    });
  } finally {
    transporter.close();
  }
}

export async function sendLoginOtpEmail(params: {
  to: string;
  code: string;
  officerName: string;
  expiresMinutes: number;
  challengeId: string;
}): Promise<void> {
  const safeName = escapeHtml(params.officerName);
  const text = [
    `NyayaVault Login Verification Code`,
    ``,
    `Officer: ${params.officerName}`,
    `Your one-time verification code (OTP) is: ${params.code}`,
    `Valid for: ${params.expiresMinutes} minutes (single use only)`,
    `Challenge ID: ${params.challengeId}`,
    ``,
    `If you did not initiate this sign-in with your camera snapshot, do not share this code.`,
    ``,
    `न्यायवॉल्ट लॉगिन सत्यापन कोड: ${params.code} (${params.expiresMinutes} मिनट के लिए मान्य)`,
  ].join('\n');

  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 520px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 8px; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 8px 0; font-size: 18px;">NyayaVault Login OTP</h2>
      <p style="margin: 0 0 16px 0; font-size: 14px; color: #334155;">Hello ${safeName}, use this one-time verification code to complete your camera-verified sign-in:</p>
      <div style="font-family: 'IBM Plex Mono', monospace; font-size: 32px; font-weight: 700; letter-spacing: 6px; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px 18px; text-align: center; color: #0f172a;">
        ${params.code}
      </div>
      <p style="margin: 16px 0 4px 0; font-size: 12px; color: #475569;">Valid for ${params.expiresMinutes} minutes · Single use only · Challenge: <code>${escapeHtml(params.challengeId)}</code></p>
      <p style="margin: 8px 0 0 0; font-size: 12px; color: #64748b;">न्यायवॉल्ट लॉगिन सत्यापन कोड (${params.expiresMinutes} मिनट के लिए मान्य)। किसी के साथ साझा न करें।</p>
    </div>
  `;

  await deliverEmail({
    to: params.to,
    subject: `NyayaVault Login OTP: ${params.code}`,
    text,
    html,
  });
}

export async function sendRegistrationOtpEmail(params: {
  to: string;
  code: string;
  officerName: string;
  expiresMinutes: number;
  challengeId: string;
}): Promise<void> {
  const safeName = escapeHtml(params.officerName);
  const text = [
    `NyayaVault Account Verification Code`,
    ``,
    `Hello ${params.officerName},`,
    `Verify your email address to create your NyayaVault account.`,
    `Your one-time verification code (OTP) is: ${params.code}`,
    `Valid for: ${params.expiresMinutes} minutes (single use only)`,
    `Challenge ID: ${params.challengeId}`,
    ``,
    `Your account will NOT be created until you enter this code.`,
    ``,
    `न्यायवॉल्ट खाता सत्यापन कोड: ${params.code} (${params.expiresMinutes} मिनट के लिए मान्य)`,
  ].join('\n');

  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 520px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 8px; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 8px 0; font-size: 18px;">Verify Your Email — NyayaVault</h2>
      <p style="margin: 0 0 16px 0; font-size: 14px; color: #334155;">Hello ${safeName}, enter this one-time code to verify your email address and create your account:</p>
      <div style="font-family: 'IBM Plex Mono', monospace; font-size: 32px; font-weight: 700; letter-spacing: 6px; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px 18px; text-align: center; color: #0f172a;">
        ${params.code}
      </div>
      <p style="margin: 16px 0 4px 0; font-size: 12px; color: #475569;">Valid for ${params.expiresMinutes} minutes · Your account will not be created without this OTP.</p>
      <p style="margin: 8px 0 0 0; font-size: 12px; color: #64748b;">न्यायवॉल्ट खाता सत्यापन कोड (${params.expiresMinutes} मिनट के लिए मान्य)।</p>
    </div>
  `;

  await deliverEmail({
    to: params.to,
    subject: `NyayaVault Verify Your Email: ${params.code}`,
    text,
    html,
  });
}

export async function sendPasswordResetEmail(params: {
  to: string;
  token: string;
  officerName: string;
  expiresMinutes: number;
}): Promise<void> {
  const safeName = escapeHtml(params.officerName);
  const safeToken = escapeHtml(params.token);
  const text = [
    `NyayaVault Password Reset`,
    ``,
    `Hello ${params.officerName},`,
    `Use this single-use token to reset your NyayaVault password:`,
    `${params.token}`,
    ``,
    `Valid for: ${params.expiresMinutes} minutes.`,
    `If you did not request a password reset, ignore this email.`,
  ].join('\n');

  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 520px; margin: 0 auto; border: 1px solid #cbd5e1; border-radius: 8px; padding: 24px; color: #0f172a;">
      <h2 style="margin: 0 0 8px 0; font-size: 18px;">NyayaVault Password Reset</h2>
      <p style="margin: 0 0 16px 0; font-size: 14px; color: #334155;">Hello ${safeName}, use this single-use recovery token to set a new password:</p>
      <div style="font-family: 'IBM Plex Mono', monospace; font-size: 14px; word-break: break-all; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px 14px; color: #0f172a;">
        ${safeToken}
      </div>
      <p style="margin: 16px 0 0 0; font-size: 12px; color: #475569;">Valid for ${params.expiresMinutes} minutes · Single use only. Completing reset revokes all active sessions.</p>
    </div>
  `;

  await deliverEmail({
    to: params.to,
    subject: 'NyayaVault Password Reset Token',
    text,
    html,
  });
}
