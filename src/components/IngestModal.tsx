import React, { useState } from 'react';
import { Check, ShieldAlert, Upload, X } from 'lucide-react';
import { ApiError, apiRequest } from '../lib/api.ts';
import type { Dict } from '../lib/i18n.ts';
import { bytesToBase64, cn } from '../lib/utils.ts';

interface IngestPreviewResponse {
  originalFilename: string;
  mimeClass: string;
  mimeType: string;
  rawSizeBytes: number;
  sanitizedSizeBytes: number;
  rawSha256: string;
  sanitizedSha256: string;
  strippedMetadata: {
    parser: string;
    removedItems: string[];
    magicBytesHex: string;
    warnings: string[];
  };
  ocrPreviewText: string;
  ocrConfidence: number;
  requiresHumanConfirmation: boolean;
}

interface IngestCommitResponse {
  docId: string;
  versionId: string;
  versionNo: number;
  rawSha256: string;
  sanitizedSha256: string;
  kekId: string;
  aadString: string;
  sealSigId: string;
  sealKid: string;
  auditSeqNo: number;
}

interface Props {
  open: boolean;
  onClose: () => void;
  caseId: string;
  caseNumber: string;
  t: Dict;
  onSuccess: () => void;
}

export function IngestModal({ open, onClose, caseId, caseNumber, t, onSuccess }: Props) {
  const [filename, setFilename] = useState('seizure_addendum.txt');
  const [mimeType, setMimeType] = useState('text/plain');
  const [contentBase64, setContentBase64] = useState('');
  const [titleEn, setTitleEn] = useState('Field Seizure Addendum');
  const [evidenceTag, setEvidenceTag] = useState(`EVD-${caseNumber.split('-').pop() ?? '01'}-M1`);
  const [classification, setClassification] = useState<'STANDARD' | 'CONFIDENTIAL' | 'RESTRICTED' | 'SECRET'>('CONFIDENTIAL');
  const [purpose, setPurpose] = useState('Intake sealing under BSA 2023 Section 63(4)');
  const [preview, setPreview] = useState<IngestPreviewResponse | null>(null);
  const [ocrText, setOcrText] = useState('');
  const [ocrConfirmed, setOcrConfirmed] = useState(false);
  const [committed, setCommitted] = useState<IngestCommitResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ code?: string; message: string } | null>(null);

  if (!open) return null;

  const reset = () => {
    setPreview(null);
    setOcrConfirmed(false);
    setCommitted(null);
    setError(null);
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    reset();
    const buf = new Uint8Array(await file.arrayBuffer());
    setFilename(file.name);
    setMimeType(file.type || 'application/octet-stream');
    setContentBase64(bytesToBase64(buf));
  };

  const loadSample = (kind: 'txt' | 'json' | 'malicious-pdf') => {
    reset();
    if (kind === 'txt') {
      const sample = `EXIF-GPS: 28.6139N,77.2090E\nAuthor: FieldTerminal-09\nEXHIBIT NOTE (${caseNumber})\nVerified write-blocked hash capture completed in presence of two independent witnesses under BNSS Section 105.`;
      setFilename('seizure_addendum.txt');
      setMimeType('text/plain');
      setContentBase64(bytesToBase64(new TextEncoder().encode(sample)));
    } else if (kind === 'json') {
      const sample = JSON.stringify(
        {
          __meta: { internalIp: '10.10.2.8', exportedBy: 'debug-tool' },
          caseNumber,
          entries: 4,
          hashStandard: 'SHA-256 / RFC-8785',
        },
        null,
        2,
      );
      setFilename('forensic_export.json');
      setMimeType('application/json');
      setContentBase64(bytesToBase64(new TextEncoder().encode(sample)));
    } else {
      const sample = '%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n';
      setFilename('malicious.pdf');
      setMimeType('application/pdf');
      setContentBase64(bytesToBase64(new TextEncoder().encode(sample)));
    }
  };

  const runPreview = async () => {
    if (!contentBase64) {
      setError({ message: 'Select a file or load a sample payload first.' });
      return;
    }
    setBusy(true);
    setError(null);
    setCommitted(null);
    setOcrConfirmed(false);
    try {
      const res = await apiRequest<IngestPreviewResponse>('/api/ingest/preview', {
        method: 'POST',
        body: { filename, mimeType, contentBase64 },
      });
      setPreview(res);
      setOcrText(res.ocrPreviewText);
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ code: err.code, message: err.message });
      } else {
        setError({ message: String(err) });
      }
    } finally {
      setBusy(false);
    }
  };

  const runCommit = async () => {
    if (!preview || !ocrConfirmed) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<IngestCommitResponse>('/api/ingest/commit', {
        method: 'POST',
        withReplayGuard: true,
        body: {
          caseId,
          titleEn,
          evidenceTag,
          classification,
          purpose,
          filename,
          mimeType,
          contentBase64,
          ocrConfirmed: true,
          ocrTextEdited: ocrText,
        },
      });
      setCommitted(res);
      onSuccess();
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ code: err.code, message: err.message });
      } else {
        setError({ message: String(err) });
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 backdrop-blur-[2px]">
      <div className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-lg border nv-surface">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-200 bg-slate-100/70 px-6 py-4 dark:border-slate-800 dark:bg-[#0E131D]">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{t.ingestEvidence}</h2>
            <p className="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">
              {caseNumber} · Dual-Hash Intake · AES-256-GCM + Ed25519 Seal
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
            aria-label={t.close}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5">
          {/* Metadata fields */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Exhibit Title</span>
              <input
                value={titleEn}
                onChange={(e) => setTitleEn(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              />
            </label>
            <div className="grid grid-cols-2 gap-3">
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Evidence Tag</span>
                <input
                  value={evidenceTag}
                  onChange={(e) => setEvidenceTag(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-slate-600 dark:text-slate-400">Classification</span>
                <select
                  value={classification}
                  onChange={(e) => setClassification(e.target.value as typeof classification)}
                  className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                >
                  <option value="STANDARD">STANDARD (L1)</option>
                  <option value="CONFIDENTIAL">CONFIDENTIAL (L2)</option>
                  <option value="RESTRICTED">RESTRICTED (L3)</option>
                  <option value="SECRET">SECRET (L4)</option>
                </select>
              </label>
            </div>
          </div>

          <label className="block space-y-1">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">{t.purpose}</span>
            <input
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
          </label>

          {/* File upload / sample selectors */}
          <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                Artifact Payload ({filename || 'none'})
              </span>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => loadSample('txt')}
                  className="rounded-md border border-slate-300 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  Sample Text + EXIF
                </button>
                <button
                  type="button"
                  onClick={() => loadSample('json')}
                  className="rounded-md border border-slate-300 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  Sample JSON + __meta
                </button>
                <button
                  type="button"
                  onClick={() => loadSample('malicious-pdf')}
                  className="rounded-md border border-red-300 px-2.5 py-1 font-medium text-red-700 hover:bg-red-50 dark:border-red-900/60 dark:text-red-400 dark:hover:bg-red-950/40 whitespace-nowrap"
                >
                  Test Malicious PDF
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-dashed border-slate-300 px-4 py-2 text-xs font-medium text-slate-700 hover:border-blue-500 hover:text-blue-600 dark:border-slate-700 dark:text-slate-300 dark:hover:border-blue-500">
                <Upload className="h-3.5 w-3.5" />
                <span>Choose File (PDF / PNG / JPEG / JSON / TXT)</span>
                <input type="file" className="hidden" onChange={handleFileChange} />
              </label>

              <button
                type="button"
                disabled={busy || !contentBase64}
                onClick={runPreview}
                className="rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500 whitespace-nowrap"
              >
                {busy && !preview ? 'Sanitizing…' : t.runSanitizer}
              </button>
            </div>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
              <div className="flex items-start gap-2">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <div>
                  {error.code && <span className="font-mono font-semibold">{error.code}: </span>}
                  <span>{error.message}</span>
                </div>
              </div>
            </div>
          )}

          {/* Sanitizer + Human OCR Confirmation */}
          {preview && !committed && (
            <div className="space-y-4 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{t.rawHash}</div>
                  <div className="mt-0.5 break-all font-mono text-[11px] text-slate-800 dark:text-slate-200 tabular-nums">
                    {preview.rawSha256}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{t.sanitizedHash}</div>
                  <div className="mt-0.5 break-all font-mono text-[11px] text-emerald-700 dark:text-emerald-400 tabular-nums">
                    {preview.sanitizedSha256}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
                <span className="font-mono">{preview.mimeClass} ({preview.mimeType})</span>
                <span>·</span>
                <span className="font-mono tabular-nums">
                  {preview.rawSizeBytes}B → {preview.sanitizedSizeBytes}B
                </span>
                <span>·</span>
                <span>
                  {t.ocrConfidence}:{' '}
                  <strong
                    className={cn(
                      'font-mono tabular-nums',
                      preview.ocrConfidence >= 0.85
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'text-amber-700 dark:text-amber-400',
                    )}
                  >
                    {Math.round(preview.ocrConfidence * 100)}%
                  </strong>
                </span>
                <span>·</span>
                <span>Parser: {preview.strippedMetadata.parser}</span>
              </div>

              {preview.strippedMetadata.removedItems.length > 0 && (
                <div className="text-xs text-slate-600 dark:text-slate-400">
                  <span className="font-medium text-slate-800 dark:text-slate-200">Stripped metadata: </span>
                  <span className="font-mono text-[11px]">
                    {preview.strippedMetadata.removedItems.join(' · ')}
                  </span>
                </div>
              )}

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  OCR / Extracted Content Review (editable prior to cryptographic seal)
                </span>
                <textarea
                  rows={5}
                  value={ocrText}
                  onChange={(e) => setOcrText(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </label>

              <label className="flex cursor-pointer items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={ocrConfirmed}
                  onChange={(e) => setOcrConfirmed(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600"
                />
                <span>
                  I confirm the extracted OCR summary and sanitized artifact metadata are accurate and authorize sealing with a fresh 256-bit DEK, AAD binding, and Ed25519 INGEST_SEAL signature.
                </span>
              </label>
            </div>
          )}

          {/* Committed Seal Receipt */}
          {committed && (
            <div className="space-y-2 rounded-md border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
              <div className="flex items-center gap-2 font-semibold">
                <Check className="h-4 w-4" />
                <span>Sealed &amp; Appended to Audit Ledger (seq_no #{committed.auditSeqNo})</span>
              </div>
              <div className="grid grid-cols-1 gap-1.5 pt-1 font-mono text-[11px] sm:grid-cols-2">
                <div>doc_id: {committed.docId}</div>
                <div>version_id: {committed.versionId} (v{committed.versionNo})</div>
                <div>kek_id: {committed.kekId}</div>
                <div>seal_kid: {committed.sealKid}</div>
              </div>
              <div className="font-mono text-[11px] break-all">aad: {committed.aadString}</div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-3 border-t border-slate-200 bg-slate-100/60 px-6 py-3.5 dark:border-slate-800 dark:bg-[#0E131D]">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-300 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {committed ? t.close : t.cancel}
          </button>
          {!committed && (
            <button
              type="button"
              disabled={busy || !preview || !ocrConfirmed}
              onClick={runCommit}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-40 whitespace-nowrap"
            >
              {busy && preview ? 'Sealing…' : t.confirmOcrAndSeal}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
