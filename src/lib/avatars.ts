import { randomBytes } from 'node:crypto';
import { mkdir, readFile, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { env } from '../config/env.js';

/**
 * Avatar storage (Phase 4): local disk under <UPLOADS_DIR>/avatars/,
 * random unguessable filenames, served by GET /uploads/avatars/:file.
 *
 * Type is decided by MAGIC BYTES, never by the client-supplied
 * filename or Content-Type: a renamed executable/script must not be
 * stored or served as an image. Only JPEG, PNG and WebP are accepted.
 *
 * Production note: local disk is a single-instance v1 store. Before
 * scaling out (or on an ephemeral filesystem) move avatars to object
 * storage (Supabase Storage / S3); the DB only stores the URL path.
 */

export const AVATAR_MAX_BYTES = 2 * 1024 * 1024; // 2 MB

export type AvatarKind = 'jpeg' | 'png' | 'webp';

const KIND_INFO: Record<AvatarKind, { ext: string; contentType: string }> = {
  jpeg: { ext: 'jpg', contentType: 'image/jpeg' },
  png: { ext: 'png', contentType: 'image/png' },
  webp: { ext: 'webp', contentType: 'image/webp' },
};

/** Sniff the image type from magic bytes; null = not an accepted image. */
export function sniffAvatarKind(buffer: Buffer): AvatarKind | null {
  if (
    buffer.length >= 3 &&
    buffer[0] === 0xff &&
    buffer[1] === 0xd8 &&
    buffer[2] === 0xff
  ) {
    return 'jpeg';
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 && // P
    buffer[2] === 0x4e && // N
    buffer[3] === 0x47 && // G
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'png';
  }
  if (
    buffer.length >= 12 &&
    buffer.toString('ascii', 0, 4) === 'RIFF' &&
    buffer.toString('ascii', 8, 12) === 'WEBP'
  ) {
    return 'webp';
  }
  return null;
}

/**
 * Strip metadata (EXIF incl. GPS, XMP, text chunks, comments) before
 * storage: avatars are served publicly, so a phone photo must not
 * carry its location/camera metadata onto a public leaderboard.
 * Structural parse per format; returns null when the container does
 * not parse cleanly (caller rejects the upload rather than storing
 * bytes it could not sanitize). Image data itself is untouched.
 */
export function stripAvatarMetadata(
  buffer: Buffer,
  kind: AvatarKind,
): Buffer | null {
  if (kind === 'jpeg') return stripJpeg(buffer);
  if (kind === 'png') return stripPng(buffer);
  return stripWebp(buffer);
}

function stripJpeg(buffer: Buffer): Buffer | null {
  // Walk marker segments until SOS (start of scan); entropy-coded
  // data after SOS is copied verbatim (it may contain FF bytes).
  const parts: Buffer[] = [buffer.subarray(0, 2)]; // SOI
  let offset = 2;
  while (offset + 4 <= buffer.length) {
    if (buffer[offset] !== 0xff) return null;
    const marker = buffer[offset + 1]!;
    if (marker === 0xda) {
      // SOS: rest of file is scan data + EOI.
      parts.push(buffer.subarray(offset));
      return Buffer.concat(parts);
    }
    if (marker === 0xd9) return null; // EOI before any scan: no image
    const length = buffer.readUInt16BE(offset + 2);
    if (length < 2 || offset + 2 + length > buffer.length) return null;
    // Drop APP1 (EXIF/XMP), APP13 (Photoshop IRB) and COM (comment).
    const drop = marker === 0xe1 || marker === 0xed || marker === 0xfe;
    if (!drop) parts.push(buffer.subarray(offset, offset + 2 + length));
    offset += 2 + length;
  }
  return null;
}

const PNG_KEEP = new Set(['IHDR', 'PLTE', 'tRNS', 'IDAT', 'IEND', 'gAMA', 'cHRM', 'sRGB', 'iCCP', 'sBIT', 'bKGD', 'pHYs']);

function stripPng(buffer: Buffer): Buffer | null {
  const parts: Buffer[] = [buffer.subarray(0, 8)]; // signature
  let offset = 8;
  let sawIdat = false;
  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString('ascii', offset + 4, offset + 8);
    const end = offset + 12 + length;
    if (end > buffer.length) return null;
    if (type === 'IDAT') sawIdat = true;
    // Everything not on the keep list goes: tEXt/iTXt/zTXt, eXIf,
    // tIME and any private chunk.
    if (PNG_KEEP.has(type)) parts.push(buffer.subarray(offset, end));
    offset = end;
    if (type === 'IEND') {
      return sawIdat ? Buffer.concat(parts) : null;
    }
  }
  return null;
}

function stripWebp(buffer: Buffer): Buffer | null {
  // RIFF container: 'RIFF' + size + 'WEBP' + chunks (id, size, data,
  // padded to even). Drop EXIF and XMP chunks, clear their VP8X
  // feature flags, and rewrite the RIFF size.
  const chunks: Buffer[] = [];
  let offset = 12;
  let sawImage = false;
  while (offset + 8 <= buffer.length) {
    const id = buffer.toString('ascii', offset, offset + 4);
    const size = buffer.readUInt32LE(offset + 4);
    const end = offset + 8 + size + (size % 2);
    if (end > buffer.length) return null;
    if (id === 'VP8 ' || id === 'VP8L' || id === 'VP8X') sawImage = true;
    if (id !== 'EXIF' && id !== 'XMP ') {
      const chunk = Buffer.from(buffer.subarray(offset, end));
      if (id === 'VP8X' && size >= 1) {
        // Flags byte: clear EXIF (0x08) and XMP (0x04) presence bits.
        chunk[8] = chunk[8]! & ~0x08 & ~0x04;
      }
      chunks.push(chunk);
    }
    offset = end;
  }
  if (!sawImage || offset !== buffer.length) return null;
  const body = Buffer.concat([Buffer.from('WEBP', 'ascii'), ...chunks]);
  const header = Buffer.alloc(8);
  header.write('RIFF', 0, 'ascii');
  header.writeUInt32LE(body.length, 4);
  return Buffer.concat([header, body]);
}

export type UploadKind = 'avatars' | 'campaigns';

export function avatarsDir(kind: UploadKind = 'avatars'): string {
  return path.resolve(env.UPLOADS_DIR, kind);
}

/** Store the buffer under a fresh random name; returns the public path. */
export async function storeAvatar(
  buffer: Buffer,
  kind: AvatarKind,
  uploadKind: UploadKind = 'avatars',
): Promise<string> {
  const filename = `${randomBytes(16).toString('hex')}.${KIND_INFO[kind].ext}`;
  await mkdir(avatarsDir(uploadKind), { recursive: true });
  // 'wx': never overwrite an existing file, however unlikely a
  // 128-bit random collision is.
  await writeFile(path.join(avatarsDir(uploadKind), filename), buffer, {
    flag: 'wx',
  });
  return `/uploads/${uploadKind}/${filename}`;
}

/**
 * Delete the file behind a stored avatarUrl. Only ever unlinks a
 * basename inside the avatars dir; anything else (external URL, path
 * traversal attempt, null) is a no-op. Best-effort: a missing file is
 * fine, the DB row is the source of truth.
 */
export async function deleteAvatarFile(
  avatarUrl: string | null,
  uploadKind: UploadKind = 'avatars',
): Promise<void> {
  const filename = avatarFilenameFromUrl(avatarUrl, uploadKind);
  if (!filename) return;
  try {
    await unlink(path.join(avatarsDir(uploadKind), filename));
  } catch {
    // Already gone / never written: nothing to clean up.
  }
}

const AVATAR_FILENAME_RE = /^[0-9a-f]{32}\.(jpg|png|webp)$/;

export function avatarFilenameFromUrl(
  avatarUrl: string | null,
  uploadKind: UploadKind = 'avatars',
): string | null {
  if (!avatarUrl) return null;
  const prefix = `/uploads/${uploadKind}/`;
  if (!avatarUrl.startsWith(prefix)) return null;
  const filename = avatarUrl.slice(prefix.length);
  return AVATAR_FILENAME_RE.test(filename) ? filename : null;
}

/**
 * Read an avatar for serving. The filename is validated against the
 * exact shape storeAvatar generates (32 hex chars + known extension),
 * so no path traversal or arbitrary-file read is possible through
 * this route. Returns null for invalid names and missing files alike.
 */
export async function readAvatar(
  filename: string,
  uploadKind: UploadKind = 'avatars',
): Promise<{
  buffer: Buffer;
  contentType: string;
} | null> {
  if (!AVATAR_FILENAME_RE.test(filename)) return null;
  const ext = filename.slice(filename.lastIndexOf('.') + 1);
  const kind = (Object.keys(KIND_INFO) as AvatarKind[]).find(
    (key) => KIND_INFO[key].ext === ext,
  );
  if (!kind) return null;
  try {
    const buffer = await readFile(path.join(avatarsDir(uploadKind), filename));
    return { buffer, contentType: KIND_INFO[kind].contentType };
  } catch {
    return null;
  }
}
