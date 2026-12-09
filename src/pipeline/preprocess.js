import fs from 'node:fs';
import path from 'node:path';
import { PDFDocument } from 'pdf-lib';
import sharp from 'sharp';
import { getObjectPath, getThumbnailPath } from '../storage/localObjectStorage.js';

/**
 * Validates magic bytes for PDF/JPEG/PNG/WEBP to prevent MIME spoofing.
 */
export async function detectMagicMime(filePath, declaredMime) {
  const fd = await fs.promises.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(16);
    await fd.read(buf, 0, 16, 0);
    if (buf.subarray(0, 4).toString('ascii') === '%PDF') return 'application/pdf';
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
    if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') {
      return 'image/webp';
    }
    return declaredMime || 'application/octet-stream';
  } finally {
    await fd.close();
  }
}

export async function preprocessDocument(doc) {
  const start = performance.now();
  const fullPath = getObjectPath(doc.storage_key);
  const actualMime = await detectMagicMime(fullPath, doc.mime_type);

  let pageCount = 1;
  let thumbnailKey = null;

  if (actualMime === 'application/pdf') {
    try {
      const pdfBytes = await fs.promises.readFile(fullPath);
      const pdfDoc = await PDFDocument.load(pdfBytes, { ignoreEncryption: true });
      pageCount = pdfDoc.getPageCount() || 1;
    } catch {
      pageCount = 1;
    }
  } else if (actualMime.startsWith('image/')) {
    try {
      const thumbName = `${doc.sha256_hash}.webp`;
      const thumbPath = getThumbnailPath(thumbName);
      if (!fs.existsSync(thumbPath)) {
        await sharp(fullPath)
          .rotate() // auto-orient based on EXIF
          .resize(320, 420, { fit: 'inside', withoutEnlargement: true })
          .webp({ quality: 72 })
          .toFile(thumbPath);
      }
      thumbnailKey = thumbName;
    } catch {
      thumbnailKey = null;
    }
  }

  return {
    actualMime,
    pageCount,
    thumbnailKey,
    preprocessDurationMs: Math.round(performance.now() - start),
  };
}
