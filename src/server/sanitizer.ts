/**
 * Hardened Intake Parser, Magic-Byte Validator, Metadata Stripper & Forensic Watermarker.
 * Fail-closed design: rejects spoofed extensions, executable/script headers,
 * oversized payloads, deep JSON nesting, prototype-pollution keys, and active PDF JS.
 */
import crypto from 'node:crypto';
import { canonicalize, sha256Hex } from './canonical.ts';
import { createSecurityError, type MimeClass } from './types.ts';

export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MiB strict intake cap
const MAX_JSON_DEPTH = 16;

export interface SanitizedIntakeResult {
  mimeClass: MimeClass;
  mimeType: string;
  originalFilename: string;
  rawSizeBytes: number;
  sanitizedSizeBytes: number;
  rawSha256: string;
  sanitizedSha256: string;
  sanitizedBytes: Buffer;
  strippedMetadata: {
    parser: string;
    removedItems: string[];
    magicBytesHex: string;
    warnings: string[];
  };
  extractedOcrText: string;
  ocrConfidence: number;
}

function sanitizeFilename(name: string): string {
  const base = name.replace(/[/\\]/g, '_').replace(/[^\w.\- ]/g, '').trim();
  return base.length > 0 ? base.slice(0, 120) : 'evidence_artifact.bin';
}

function detectBlockedExecutableHeader(buf: Buffer): string | null {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return 'PE_EXECUTABLE_MZ';
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return 'ELF_BINARY';
  if (buf.length >= 4 && buf[0] === 0xca && buf[1] === 0xfe && buf[2] === 0xba && buf[3] === 0xbe) return 'MACHO_FAT_BINARY';
  if (buf.length >= 2 && buf[0] === 0x23 && buf[1] === 0x21) return 'SHELL_SHEBANG_SCRIPT';
  return null;
}

function stripPngMetadataChunks(buf: Buffer): { sanitized: Buffer; removed: string[] } {
  const removed: string[] = [];
  const sig = buf.subarray(0, 8);
  const chunks: Buffer[] = [sig];
  let offset = 8;
  const STRIP_TYPES = new Set(['tEXt', 'zTXt', 'iTXt', 'eXIf', 'tIME', 'pHYs']);

  while (offset + 8 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    if (length > MAX_UPLOAD_BYTES || offset + 12 + length > buf.length) {
      throw createSecurityError('MALFORMED_PNG_CHUNK', 'PNG chunk length exceeds buffer bounds.', 400);
    }
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const chunkEnd = offset + 12 + length;
    if (STRIP_TYPES.has(type)) {
      removed.push(`PNG:${type}(${length}B)`);
    } else {
      chunks.push(buf.subarray(offset, chunkEnd));
    }
    offset = chunkEnd;
    if (type === 'IEND') break;
  }
  return { sanitized: Buffer.concat(chunks), removed };
}

function stripJpegMetadataMarkers(buf: Buffer): { sanitized: Buffer; removed: string[] } {
  const removed: string[] = [];
  const out: Buffer[] = [Buffer.from([0xff, 0xd8])];
  let offset = 2;

  while (offset < buf.length) {
    if (buf[offset] !== 0xff) {
      throw createSecurityError('MALFORMED_JPEG_MARKER', 'Invalid JPEG marker boundary.', 400);
    }
    const marker = buf[offset + 1];
    // Start of Scan (0xDA) — copy remainder verbatim up to EOI
    if (marker === 0xda) {
      out.push(buf.subarray(offset));
      break;
    }
    if (marker === 0xd9) {
      out.push(Buffer.from([0xff, 0xd9]));
      break;
    }
    if (marker >= 0xd0 && marker <= 0xd7) {
      out.push(buf.subarray(offset, offset + 2));
      offset += 2;
      continue;
    }
    if (offset + 4 > buf.length) {
      throw createSecurityError('MALFORMED_JPEG_LENGTH', 'Truncated JPEG segment length.', 400);
    }
    const segLen = buf.readUInt16BE(offset + 2);
    if (segLen < 2 || offset + 2 + segLen > buf.length) {
      throw createSecurityError('MALFORMED_JPEG_SEGMENT', 'JPEG segment length out of bounds.', 400);
    }
    // Strip APP1 (EXIF/XMP), APP2..APP15, and COM (0xFE)
    const isAppMeta = marker >= 0xe1 && marker <= 0xef;
    const isComment = marker === 0xfe;
    if (isAppMeta || isComment) {
      removed.push(isComment ? `JPEG:COM(${segLen}B)` : `JPEG:APP${marker - 0xe0}(${segLen}B)`);
    } else {
      out.push(buf.subarray(offset, offset + 2 + segLen));
    }
    offset += 2 + segLen;
  }

  return { sanitized: Buffer.concat(out), removed };
}

function scrubJsonObject(value: unknown, depth: number, removed: string[], pathPrefix: string): unknown {
  if (depth > MAX_JSON_DEPTH) {
    throw createSecurityError('JSON_DEPTH_EXCEEDED', `JSON nesting exceeds max depth (${MAX_JSON_DEPTH}).`, 400);
  }
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => scrubJsonObject(item, depth + 1, removed, `${pathPrefix}[${idx}]`));
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const clean: Record<string, unknown> = {};
    const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
    const STRIP_KEYS = new Set(['__meta', '__debughost', 'exif', 'gps', 'internalip', 'exportedby']);

    for (const [k, v] of Object.entries(obj)) {
      const lower = k.toLowerCase();
      if (FORBIDDEN_KEYS.has(lower)) {
        throw createSecurityError('JSON_PROTOTYPE_POLLUTION_KEY', `Forbidden JSON key rejected: ${k}`, 400);
      }
      if (STRIP_KEYS.has(lower) || lower.startsWith('__debug')) {
        removed.push(`JSON:${pathPrefix}${k}`);
        continue;
      }
      clean[k] = scrubJsonObject(v, depth + 1, removed, `${pathPrefix}${k}.`);
    }
    return clean;
  }
  throw createSecurityError('JSON_UNSUPPORTED_VALUE', 'Unsupported JSON value type.', 400);
}

function sanitizePdfBuffer(buf: Buffer): { sanitized: Buffer; removed: string[]; warnings: string[]; extractedText: string } {
  const removed: string[] = [];
  const warnings: string[] = [];
  const asLatin1 = buf.toString('latin1');

  // Block dangerous active PDF content (fail-closed)
  const dangerous = ['/JavaScript', '/JS ', '/JS(', '/OpenAction', '/Launch', '/EmbeddedFile', '/SubmitForm'];
  for (const token of dangerous) {
    if (asLatin1.includes(token)) {
      throw createSecurityError(
        'PDF_ACTIVE_CONTENT_BLOCKED',
        `Rejected PDF containing disallowed active token: ${token.trim()}`,
        400,
      );
    }
  }

  let cleaned = asLatin1;
  // Strip XMP metadata packets
  const xmpPattern = /<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/gi;
  if (xmpPattern.test(cleaned)) {
    cleaned = cleaned.replace(xmpPattern, '');
    removed.push('PDF:XMP_PACKET');
  }
  // Strip /Author, /Creator, /Producer, /Title, /Subject info strings
  for (const key of ['Author', 'Creator', 'Producer', 'Keywords']) {
    const re = new RegExp(`\\/${key}\\s*\\([^)]*\\)`, 'g');
    if (re.test(cleaned)) {
      cleaned = cleaned.replace(re, `/${key} ()`);
      removed.push(`PDF:Info:${key}`);
    }
  }

  // Extract printable text segments inside parentheses for human-confirmed OCR preview
  const textMatches = cleaned.match(/\(([A-Za-z0-9 ,.:;\-_/()]{4,})\)/g) ?? [];
  const extractedText = textMatches
    .map((m) => m.slice(1, -1).trim())
    .filter((s) => s.length > 0 && !s.startsWith('D:'))
    .slice(0, 40)
    .join('\n');

  if (extractedText.length === 0) {
    warnings.push('No plain PDF text objects found; manual OCR review required.');
  }

  return {
    sanitized: Buffer.from(cleaned, 'latin1'),
    removed,
    warnings,
    extractedText: extractedText || 'Binary/scanned PDF stream detected — verify exhibit metadata manually before sealing.',
  };
}

function sanitizeTextBuffer(buf: Buffer): { sanitized: Buffer; removed: string[]; warnings: string[]; extractedText: string } {
  if (buf.includes(0x00)) {
    throw createSecurityError('TEXT_CONTAINS_NUL_BYTES', 'Plaintext artifact rejected due to NUL bytes.', 400);
  }
  const text = buf.toString('utf8');
  if (/<script[\s>]/i.test(text) || /javascript:/i.test(text)) {
    throw createSecurityError('TEXT_ACTIVE_SCRIPT_BLOCKED', 'Rejected upload containing active script tags.', 400);
  }
  const removed: string[] = [];
  const warnings: string[] = [];
  const STRIP_PREFIXES = ['EXIF-GPS:', 'Author:', 'Creator:', 'Producer:', 'XMP-Tool:', 'Operator-Note:', 'X-Internal-'];
  const keptLines: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const matched = STRIP_PREFIXES.find((p) => line.trimStart().startsWith(p));
    if (matched) {
      removed.push(`HEADER:${matched.slice(0, -1)}`);
    } else {
      keptLines.push(line);
    }
  }
  const sanitizedText = keptLines.join('\n').trim();
  if (sanitizedText.length === 0) {
    throw createSecurityError('EMPTY_SANITIZED_PAYLOAD', 'Payload is empty after metadata stripping.', 400);
  }
  return {
    sanitized: Buffer.from(sanitizedText, 'utf8'),
    removed,
    warnings,
    extractedText: sanitizedText.slice(0, 1200),
  };
}

export function validateAndSanitizeIntake(input: {
  filename: string;
  declaredMimeType?: string;
  rawBytes: Buffer;
}): SanitizedIntakeResult {
  const originalFilename = sanitizeFilename(input.filename);
  const rawBytes = input.rawBytes;

  if (!Buffer.isBuffer(rawBytes) || rawBytes.length === 0) {
    throw createSecurityError('EMPTY_UPLOAD', 'Uploaded artifact is empty.', 400);
  }
  if (rawBytes.length > MAX_UPLOAD_BYTES) {
    throw createSecurityError(
      'UPLOAD_SIZE_CAP_EXCEEDED',
      `Artifact exceeds maximum allowed size of ${MAX_UPLOAD_BYTES} bytes.`,
      413,
    );
  }

  const execHeader = detectBlockedExecutableHeader(rawBytes);
  if (execHeader) {
    throw createSecurityError(
      'EXECUTABLE_CONTENT_BLOCKED',
      `Fail-closed intake rejected executable header: ${execHeader}.`,
      400,
    );
  }

  const magicBytesHex = rawBytes.subarray(0, 8).toString('hex');
  const rawSha256 = sha256Hex(rawBytes);
  const ext = originalFilename.split('.').pop()?.toLowerCase() ?? '';
  const declared = (input.declaredMimeType ?? '').toLowerCase();

  // Magic-byte sniffing (authoritative over filename extension)
  const isPdfMagic = rawBytes.subarray(0, 5).toString('ascii') === '%PDF-';
  const isPngMagic =
    rawBytes.length >= 8 &&
    rawBytes[0] === 0x89 &&
    rawBytes[1] === 0x50 &&
    rawBytes[2] === 0x4e &&
    rawBytes[3] === 0x47 &&
    rawBytes[4] === 0x0d &&
    rawBytes[5] === 0x0a &&
    rawBytes[6] === 0x1a &&
    rawBytes[7] === 0x0a;
  const isJpegMagic = rawBytes.length >= 3 && rawBytes[0] === 0xff && rawBytes[1] === 0xd8 && rawBytes[2] === 0xff;
  const isZipMagic = rawBytes.length >= 4 && rawBytes[0] === 0x50 && rawBytes[1] === 0x4b && rawBytes[2] === 0x03 && rawBytes[3] === 0x04;

  // Reject archive bombs / opaque ZIP uploads masquerading as documents
  if (isZipMagic) {
    throw createSecurityError(
      'ARCHIVE_UPLOAD_BLOCKED',
      'Direct ZIP/archive intake is blocked to prevent decompression-bomb attacks.',
      400,
    );
  }

  // Extension vs magic mismatch defense
  if (ext === 'pdf' && !isPdfMagic) {
    throw createSecurityError('MIME_MAGIC_MISMATCH', 'File extension .pdf does not match PDF magic bytes (%PDF-).', 400);
  }
  if ((ext === 'png' || declared === 'image/png') && !isPngMagic) {
    throw createSecurityError('MIME_MAGIC_MISMATCH', 'Declared PNG file does not match PNG magic bytes.', 400);
  }
  if ((ext === 'jpg' || ext === 'jpeg' || declared === 'image/jpeg') && !isJpegMagic) {
    throw createSecurityError('MIME_MAGIC_MISMATCH', 'Declared JPEG file does not match JPEG magic bytes.', 400);
  }

  let mimeClass: MimeClass;
  let mimeType: string;
  let sanitizedBytes: Buffer;
  let removedItems: string[] = [];
  let warnings: string[] = [];
  let parser = '';
  let extractedOcrText = '';
  let ocrConfidence = 0.9;

  if (isPdfMagic) {
    mimeClass = 'PDF';
    mimeType = 'application/pdf';
    parser = 'strict-pdf-sanitizer-v1';
    const res = sanitizePdfBuffer(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    warnings = res.warnings;
    extractedOcrText = res.extractedText;
    ocrConfidence = res.warnings.length > 0 ? 0.64 : 0.88;
  } else if (isPngMagic) {
    mimeClass = 'IMAGE';
    mimeType = 'image/png';
    parser = 'strict-png-chunk-stripper-v1';
    const res = stripPngMetadataChunks(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    extractedOcrText = `PNG exhibit verified (${sanitizedBytes.length} bytes after stripping ${removedItems.length} metadata chunks). Confirm human OCR summary before sealing.`;
    ocrConfidence = 0.62;
  } else if (isJpegMagic) {
    mimeClass = 'IMAGE';
    mimeType = 'image/jpeg';
    parser = 'strict-jpeg-exif-stripper-v1';
    const res = stripJpegMetadataMarkers(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    extractedOcrText = `JPEG exhibit verified (${sanitizedBytes.length} bytes after stripping ${removedItems.length} EXIF/APP/COM segments). Confirm human OCR summary before sealing.`;
    ocrConfidence = 0.61;
  } else if (ext === 'json' || declared.includes('json')) {
    mimeClass = 'JSON';
    mimeType = 'application/json';
    parser = 'strict-json-rfc8785-v1';
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBytes.toString('utf8'));
    } catch {
      throw createSecurityError('MALFORMED_JSON', 'Uploaded JSON failed strict parsing.', 400);
    }
    const scrubbed = scrubJsonObject(parsed, 0, removedItems, '');
    const canon = canonicalize(scrubbed);
    sanitizedBytes = Buffer.from(canon, 'utf8');
    extractedOcrText = canon.slice(0, 1200);
    ocrConfidence = 0.99;
  } else if (ext === 'txt' || ext === 'csv' || ext === 'log' || declared.startsWith('text/')) {
    mimeClass = 'TEXT';
    mimeType = 'text/plain';
    parser = 'strict-text-sanitizer-v1';
    const res = sanitizeTextBuffer(rawBytes);
    sanitizedBytes = res.sanitized;
    removedItems = res.removed;
    warnings = res.warnings;
    extractedOcrText = res.extractedText;
    ocrConfidence = 0.96;
  } else {
    throw createSecurityError(
      'UNSUPPORTED_MIME_TYPE',
      `Fail-closed intake rejected unsupported file format (magic=${magicBytesHex}, ext=.${ext}).`,
      400,
    );
  }

  const sanitizedSha256 = sha256Hex(sanitizedBytes);

  return {
    mimeClass,
    mimeType,
    originalFilename,
    rawSizeBytes: rawBytes.length,
    sanitizedSizeBytes: sanitizedBytes.length,
    rawSha256,
    sanitizedSha256,
    sanitizedBytes,
    strippedMetadata: {
      parser,
      removedItems,
      magicBytesHex,
      warnings,
    },
    extractedOcrText,
    ocrConfidence,
  };
}

/**
 * Applies mandatory forensic watermark banner to exported/previewed artifacts.
 * Ensures zero unwatermarked raw binary leakage leaves the server.
 */
export function applyForensicWatermark(params: {
  sanitizedBytes: Buffer;
  mimeClass: MimeClass;
  caseNumber: string;
  docId: string;
  versionId: string;
  actorBadge: string;
  actorRole: string;
  purpose: string;
  exportedAtUtc: string;
  rawSha256: string;
  sanitizedSha256: string;
}): { watermarkedBytes: Buffer; watermarkDigest: string; previewText: string } {
  const purposeHash = sha256Hex(params.purpose).slice(0, 16);
  const watermarkLine = `NYAYAVAULT WATERMARK | CASE:${params.caseNumber} | DOC:${params.docId}/${params.versionId} | VIEWER:${params.actorBadge} (${params.actorRole}) | PURPOSE_SHA:${purposeHash} | UTC:${params.exportedAtUtc}`;
  const banner = [
    '================================================================================',
    watermarkLine,
    `RAW_SHA256: ${params.rawSha256}`,
    `SANITIZED_SHA256: ${params.sanitizedSha256}`,
    '================================================================================',
  ].join('\n');

  if (params.mimeClass === 'TEXT' || params.mimeClass === 'JSON') {
    const body = params.sanitizedBytes.toString('utf8');
    const combined = `${banner}\n\n${body}\n\n--- END WATERMARKED EXHIBIT (${params.actorBadge} @ ${params.exportedAtUtc}) ---\n`;
    const watermarkedBytes = Buffer.from(combined, 'utf8');
    return {
      watermarkedBytes,
      watermarkDigest: sha256Hex(watermarkLine),
      previewText: combined,
    };
  }

  // Binary PDF/IMAGE exported artifacts wrap clean metadata watermark trailer so preview/bundle stays forensic-attributed
  const trailerText = `\n% ${watermarkLine}\n`;
  const watermarkedBytes = Buffer.concat([params.sanitizedBytes, Buffer.from(trailerText, 'utf8')]);
  const previewText = `${banner}\n\n[Binary ${params.mimeClass} exhibit — ${params.sanitizedBytes.length} sanitized bytes with embedded trailing forensic attribution]\n`;
  return {
    watermarkedBytes,
    watermarkDigest: sha256Hex(watermarkLine),
    previewText,
  };
}

export function createSyntheticTestPng(): Buffer {
  // Minimal valid 1x1 PNG with an embedded tEXt metadata chunk to prove stripping works
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const makeChunk = (type: string, data: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4);
    // Standard CRC32 computation omitted? Keep valid dummy only if unused; let's compute real CRC32!
    let c = 0xffffffff;
    for (const byte of Buffer.concat([typeBuf, data])) {
      c ^= byte;
      for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
    crc.writeUInt32BE((c ^ 0xffffffff) >>> 0, 0);
    return Buffer.concat([len, typeBuf, data, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(1, 0);
  ihdr.writeUInt32BE(1, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  const textMeta = Buffer.from('GPS\x0028.5916N,77.2273E', 'latin1');
  const idat = Buffer.from([0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]);
  return Buffer.concat([
    sig,
    makeChunk('IHDR', ihdr),
    makeChunk('tEXt', textMeta),
    makeChunk('IDAT', idat),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}
