/**
 * Zero-dependency deterministic PKZIP builder & extractor for court-ready
 * offline evidence bundles. Uses fixed DOS timestamps and sorted entry names
 * so archive hashes are reproducible and immune to host clock skew.
 */
import zlib from 'node:zlib';
import { createSecurityError } from './types.ts';

export interface ZipEntryInput {
  path: string;
  data: Buffer;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function validateEntryPath(rawPath: string): string {
  if (!rawPath || rawPath.startsWith('/') || rawPath.startsWith('\\') || rawPath.includes('\0')) {
    throw createSecurityError('ZIP_UNSAFE_PATH', `Unsafe ZIP entry path rejected: ${rawPath}`, 400);
  }
  const normalized = rawPath.replace(/\\/g, '/');
  const parts = normalized.split('/');
  if (parts.some((p) => p === '..' || p === '.' || p.length === 0)) {
    throw createSecurityError('ZIP_TRAVERSAL_PATH', `Path traversal rejected in ZIP entry: ${rawPath}`, 400);
  }
  return normalized;
}

/**
 * Builds a valid PKZIP 2.0 archive using DEFLATE (method 8) with sorted entries.
 */
export function buildDeterministicZip(entries: ZipEntryInput[]): Buffer {
  const sorted = [...entries]
    .map((e) => ({ path: validateEntryPath(e.path), data: e.data }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  // Fixed DOS timestamp: 2026-01-01 00:00:00
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.path, 'utf8');
    const uncompressed = entry.data;
    const crc = crc32(uncompressed);
    const compressed = zlib.deflateRawSync(uncompressed, { level: 6 });

    // Local file header (30 bytes + name)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); // signature
    lfh.writeUInt16LE(20, 4); // version needed
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 flag
    lfh.writeUInt16LE(8, 8); // compression method: DEFLATE
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len

    localParts.push(lfh, nameBuf, compressed);

    // Central directory header (46 bytes + name)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4); // version made by
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdh.writeUInt16LE(8, 10); // DEFLATE
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE(0, 38); // external attrs
    cdh.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressed.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

/**
 * Bounded ZIP reader for verification tests (enforces max entry size and total decompressed bytes).
 */
export function readZipEntries(zipBuf: Buffer, maxTotalBytes = 20 * 1024 * 1024): Map<string, Buffer> {
  const entries = new Map<string, Buffer>();
  let totalBytes = 0;
  let offset = 0;

  while (offset + 30 <= zipBuf.length) {
    const sig = zipBuf.readUInt32LE(offset);
    if (sig !== 0x04034b50) break; // reached central directory
    const method = zipBuf.readUInt16LE(offset + 8);
    const expectedCrc = zipBuf.readUInt32LE(offset + 14);
    const compSize = zipBuf.readUInt32LE(offset + 18);
    const uncompSize = zipBuf.readUInt32LE(offset + 22);
    const nameLen = zipBuf.readUInt16LE(offset + 26);
    const extraLen = zipBuf.readUInt16LE(offset + 28);

    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > zipBuf.length) {
      throw createSecurityError('ZIP_CORRUPT_ENTRY', 'Truncated ZIP entry data.', 400);
    }

    const name = validateEntryPath(zipBuf.subarray(nameStart, nameStart + nameLen).toString('utf8'));
    const compBuf = zipBuf.subarray(dataStart, dataEnd);
    const raw =
      method === 0
        ? Buffer.from(compBuf)
        : method === 8
          ? zlib.inflateRawSync(compBuf, { maxOutputLength: maxTotalBytes })
          : (() => {
              throw createSecurityError('ZIP_UNSUPPORTED_METHOD', `Unsupported ZIP method: ${method}`, 400);
            })();

    if (raw.length !== uncompSize) {
      throw createSecurityError('ZIP_SIZE_MISMATCH', `ZIP entry ${name} size mismatch.`, 400);
    }
    if (crc32(raw) !== expectedCrc) {
      throw createSecurityError('ZIP_CRC_MISMATCH', `ZIP entry ${name} CRC-32 mismatch.`, 400);
    }

    totalBytes += raw.length;
    if (totalBytes > maxTotalBytes) {
      throw createSecurityError('ZIP_BOMB_DETECTED', 'Decompressed ZIP size exceeds bound.', 400);
    }
    entries.set(name, raw);
    offset = dataEnd;
  }

  return entries;
}
