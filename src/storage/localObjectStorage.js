import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { config } from '../config.js';

const OBJECTS_DIR = path.join(config.storageDir, 'objects');
const THUMBS_DIR = path.join(config.storageDir, 'thumbnails');
const TEMP_DIR = path.join(config.storageDir, 'tmp');

export function ensureStorageDirs() {
  fs.mkdirSync(OBJECTS_DIR, { recursive: true });
  fs.mkdirSync(THUMBS_DIR, { recursive: true });
  fs.mkdirSync(TEMP_DIR, { recursive: true });
}

export function getObjectPath(storageKey) {
  const safeKey = path.basename(storageKey);
  const prefix = safeKey.slice(0, 2);
  const dir = path.join(OBJECTS_DIR, prefix);
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, safeKey);
}

export function getThumbnailPath(thumbnailKey) {
  const safeKey = path.basename(thumbnailKey);
  return path.join(THUMBS_DIR, safeKey);
}

/**
 * Streams an incoming file to a temp path while computing SHA-256 and byte count,
 * then atomically moves it to content-addressed object storage.
 */
export async function storeStreamWithChecksum(readableStream, maxBytes = config.maxFileSizeBytes) {
  ensureStorageDirs();
  const tempPath = path.join(TEMP_DIR, `upload-${crypto.randomUUID()}`);
  const hash = crypto.createHash('sha256');
  let byteCount = 0;

  const writeStream = fs.createWriteStream(tempPath);

  readableStream.on('data', (chunk) => {
    byteCount += chunk.length;
    if (byteCount > maxBytes) {
      readableStream.destroy(new Error(`File exceeds maximum allowed size of ${maxBytes} bytes`));
      return;
    }
    hash.update(chunk);
  });

  try {
    await pipeline(readableStream, writeStream);
  } catch (err) {
    fs.rmSync(tempPath, { force: true });
    throw err;
  }

  const sha256 = hash.digest('hex');
  const finalPath = getObjectPath(sha256);

  if (!fs.existsSync(finalPath)) {
    fs.renameSync(tempPath, finalPath);
  } else {
    fs.rmSync(tempPath, { force: true });
  }

  return {
    storageKey: sha256,
    sha256,
    byteCount,
    fullPath: finalPath,
  };
}

export async function storeBuffer(buffer) {
  ensureStorageDirs();
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const finalPath = getObjectPath(sha256);
  if (!fs.existsSync(finalPath)) {
    await fs.promises.writeFile(finalPath, buffer);
  }
  return {
    storageKey: sha256,
    sha256,
    byteCount: buffer.length,
    fullPath: finalPath,
  };
}

export function createReadStream(storageKey) {
  const fullPath = getObjectPath(storageKey);
  if (!fs.existsSync(fullPath)) return null;
  return fs.createReadStream(fullPath);
}

export function generatePresignedToken(payload, ttlSeconds = 300) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const body = Buffer.from(JSON.stringify({ ...payload, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', config.jwtSecret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export function verifyPresignedToken(token) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', config.jwtSecret).update(body).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (!parsed.exp || parsed.exp < Math.floor(Date.now() / 1000)) return null;
  return parsed;
}
