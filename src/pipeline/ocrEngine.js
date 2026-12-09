import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import * as pdfjsLib from 'pdfjs-dist/legacy/build/pdf.mjs';
import sharp from 'sharp';
import { createWorker } from 'tesseract.js';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { getObjectPath } from '../storage/localObjectStorage.js';

const execFileAsync = promisify(execFile);

let hasNativeTesseract = null;
async function checkNativeTesseract() {
  if (hasNativeTesseract !== null) return hasNativeTesseract;
  try {
    await execFileAsync('tesseract', ['--version']);
    hasNativeTesseract = true;
  } catch {
    hasNativeTesseract = false;
  }
  return hasNativeTesseract;
}

async function runTesseractOnImageBuffer(imgBuffer) {
  const preprocessed = await sharp(imgBuffer)
    .rotate()
    .resize({ width: 2000, withoutEnlargement: true })
    .grayscale()
    .normalize()
    .png()
    .toBuffer();

  if (await checkNativeTesseract()) {
    const tmpImg = path.join(config.storageDir, 'tmp', `ocr-${Date.now()}-${Math.random().toString(36).slice(2)}.png`);
    await fs.promises.writeFile(tmpImg, preprocessed);
    try {
      const { stdout } = await execFileAsync('tesseract', [tmpImg, 'stdout', '--oem', '1', '--psm', '3'], {
        timeout: 30000,
      });
      return stdout.trim();
    } finally {
      fs.rmSync(tmpImg, { force: true });
    }
  }

  const worker = await createWorker('eng');
  try {
    const { data } = await worker.recognize(preprocessed);
    return (data?.text || '').trim();
  } finally {
    await worker.terminate();
  }
}

async function extractPdfTextWithConcurrency(buffer, concurrency) {
  const loadingTask = pdfjsLib.getDocument({
    data: new Uint8Array(buffer),
    verbosity: 0,
  });
  const pdf = await loadingTask.promise;
  const numPages = pdf.numPages || 1;
  const pages = new Array(numPages);
  let nextPage = 1;

  const worker = async () => {
    while (nextPage <= numPages) {
      const pageNum = nextPage++;
      const page = await pdf.getPage(pageNum);
      const tc = await page.getTextContent();
      const text = tc.items.map((item) => item.str).join(' ').trim();
      pages[pageNum - 1] = {
        page: pageNum,
        text,
        source: text.length >= 20 ? 'embedded' : 'needs_raster_ocr',
      };
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, numPages) }, worker));
  const fullText = pages.map((p) => p.text).filter(Boolean).join('\n');
  return { numPages, pages, fullText };
}

/**
 * Intelligent Fast OCR:
 * 1. Check (sha256, ocrVersion) cache first.
 * 2. For PDFs, extract embedded text concurrently per page via pdfjs-dist.
 * 3. Only run Tesseract OCR on images or PDFs lacking embedded text.
 */
export async function runIntelligentOcr(doc, pageCount = 1) {
  const start = performance.now();
  const cacheKey = `${doc.sha256_hash}:${config.ocrVersion}`;
  const cached = await db.getOcrCache(cacheKey);
  if (cached) {
    return {
      text: cached.extracted_text,
      pages: cached.pages_json,
      pageCount: cached.page_count,
      method: 'cache',
      ocrDurationMs: Math.round(performance.now() - start),
    };
  }

  const fullPath = getObjectPath(doc.storage_key);
  let extractedText = '';
  let pages = [];
  let method = 'none';
  let actualPageCount = pageCount;

  if (doc.mime_type === 'application/pdf') {
    const buffer = await fs.promises.readFile(fullPath);
    try {
      const pdfRes = await extractPdfTextWithConcurrency(buffer, config.ocrConcurrency);
      actualPageCount = pdfRes.numPages;
      pages = pdfRes.pages;
      if (pdfRes.fullText.length >= 25) {
        extractedText = pdfRes.fullText;
        method = 'embedded_pdf_text';
      } else {
        extractedText = '';
        method = 'scanned_pdf_no_embedded_text';
      }
    } catch {
      extractedText = '';
      method = 'pdf_parse_failed';
    }
  } else if (doc.mime_type.startsWith('image/')) {
    const imgBuffer = await fs.promises.readFile(fullPath);
    const text = await runTesseractOnImageBuffer(imgBuffer);
    extractedText = text;
    method = (await checkNativeTesseract()) ? 'tesseract_native' : 'tesseract_js';
    pages = [{ page: 1, text, source: method }];
  } else if (doc.mime_type === 'text/plain' || doc.mime_type === 'text/csv') {
    extractedText = (await fs.promises.readFile(fullPath, 'utf8')).trim();
    method = 'plain_text';
    pages = [{ page: 1, text: extractedText, source: 'plain_text' }];
  }

  const ocrDurationMs = Math.round(performance.now() - start);
  await db.setOcrCache({
    cacheKey,
    sha256Hash: doc.sha256_hash,
    ocrVersion: config.ocrVersion,
    pageCount: actualPageCount,
    extractedText,
    pages,
    ocrDurationMs,
  });

  return {
    text: extractedText,
    pages,
    pageCount: actualPageCount,
    method,
    ocrDurationMs,
  };
}
