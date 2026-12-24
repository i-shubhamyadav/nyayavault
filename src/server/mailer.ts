/**
 * Real SMTP email delivery helper for NyayaVault 2FA OTP & verification emails.
 * Reads credentials strictly from server-side environment variables.
 * Never logs or exposes SMTP secrets.
 */
import nodemailer from 'nodemailer';

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
}

export interface OutgoingEmail {
  to: string;
  subject: string;
  text: string;
  html: string;
}

type TestMailSender = (mail: OutgoingEmail) => Promise<void> | void;
let testMailSender: TestMailSender | null = null;

/**
 * Strictly for automated unit tests (never callable in production).
 */
export function __setTestMailSenderForTesting(sender: TestMailSender | null): void {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('Test mail sender is forbidden in production.');
  }
  testMailSender = sender;
}

export function getSmtpConfig(): SmtpConfig | null {
  const host = process.env.SMTP_HOST?.trim() ?? '';
  const user = process.env.SMTP_USER?.trim() ?? '';
  const pass = process.env.SMTP_PASS ?? '';
  const from = process.env.SMTP_FROM?.trim() || user;
  if (!host || !user || !pass || !from) {
    return null;
  }
  const port = Number(process.env.SMTP_PORT || '587');
  const secure = process.env.SMTP_SECURE === 'true' || port === 465;
  return {
    host,
    port: Number.isFinite(port) && port > 0 ? port : 587,
    secure,
    user,
    pass,
    from,
  };
}

export function isSmtpConfigured(): boolean {
  return Boolean(testMailSender && process.env.NODE_ENV !== 'production') || getSmtpConfig() !== null;
}

export function maskEmail(email: string): string {
  const at = email.indexOf('@');
  if (at <= 1) return email;
  const local = email.slice(0, at);
  const domain = email.slice(at);
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}${'*'.repeat(Math.max(2, local.length - visible.length))}${domain}`;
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
  const cfg = getSmtpConfig();
  if (!cfg) {
    throw new Error('SMTP is not configured');
  }
  const transporter = nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    auth: {
      user: cfg.user,
      pass: cfg.pass,
    },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
  });
  await transporter.sendMail({
    from: cfg.from,
    to: mail.to,
    subject: mail.subject,
    text: mail.text,
    html: mail.html,
  });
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
