import { PDFDocument, StandardFonts } from 'pdf-lib';
import sharp from 'sharp';
import { buildApp } from '../index.js';

async function makeEmbeddedPdf(pageCount, textPerPage) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  for (let i = 0; i < pageCount; i++) {
    const page = doc.addPage([600, 800]);
    page.drawText(`Page ${i + 1}: ${textPerPage}`, { x: 50, y: 740, size: 12, font });
  }
  return Buffer.from(await doc.save());
}

async function makeImageOnlyPdf(pageCount) {
  const svg = `<svg width="600" height="800" xmlns="http://www.w3.org/2000/svg">
    <rect width="100%" height="100%" fill="white"/>
    <rect x="40" y="40" width="520" height="720" fill="none" stroke="black" stroke-width="2"/>
  </svg>`;
  const jpg = await sharp(Buffer.from(svg)).jpeg({ quality: 75 }).toBuffer();
  const doc = await PDFDocument.create();
  const img = await doc.embedJpg(jpg);
  for (let i = 0; i < pageCount; i++) {
    const page = doc.addPage([600, 800]);
    page.drawImage(img, { x: 0, y: 0, width: 600, height: 800 });
  }
  return Buffer.from(await doc.save());
}

async function makeScannedPng(label, quality = 90, blur = false) {
  const svg = `<svg width="1000" height="600" xmlns="http://www.w3.org/2000/svg">
    <rect width="100%" height="100%" fill="white"/>
    <text x="50" y="120" font-size="34" font-family="Arial" fill="black">${label}</text>
    <text x="50" y="200" font-size="24" font-family="Arial" fill="black">Department of CSE - Academic Year 2026-27</text>
  </svg>`;
  let img = sharp(Buffer.from(svg));
  if (blur) img = img.blur(2.5);
  return img.jpeg({ quality }).toBuffer();
}

async function uploadAndMeasure(baseUrl, filename, mimeType, buffer) {
  const boundary = '----BenchBoundary' + Math.random().toString(36).slice(2);
  const head = Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${mimeType}\r\n\r\n`
  );
  const tail = Buffer.from(`\r\n--${boundary}--\r\n`);
  const body = Buffer.concat([head, buffer, tail]);

  const t0 = performance.now();
  const res = await fetch(`${baseUrl}/documents/upload`, {
    method: 'POST',
    headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}` },
    body,
  });
  const uploadClientMs = Math.round(performance.now() - t0);
  const data = await res.json();
  const docId = data.document.id;

  let finalDoc = data.document;
  for (let i = 0; i < 120; i++) {
    const r = await fetch(`${baseUrl}/documents/${docId}`);
    finalDoc = await r.json();
    if (['automatically_filed', 'awaiting_confirmation', 'failed'].includes(finalDoc.status)) {
      break;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  const endToEndMs = Math.round(performance.now() - t0);

  return {
    filename,
    sizeKB: Math.round(buffer.length / 1024),
    duplicate: data.duplicate,
    uploadAckServerMs: data.ackMs,
    uploadClientMs,
    status: finalDoc.status,
    category: finalDoc.category,
    timings: finalDoc.timings,
    endToEndMs,
  };
}

async function main() {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const uniqueTag = Date.now();
  const onePageScan = await makeScannedPng(`STUDENT FEEDBACK FORM ${uniqueTag}`, 90, false);
  const lowQualityScan = await makeScannedPng(`COURSE FILE SYLLABUS ${uniqueTag}`, 35, true);
  const tenPagePdf = await makeEmbeddedPdf(10, `B.Tech Course File Syllabus Lesson Plan ${uniqueTag}`);
  const fiftyPagePdf = await makeEmbeddedPdf(50, `NAAC Criterion 1 Curricular Aspects Evidence ${uniqueTag}`);
  const imageOnlyPdf = await makeImageOnlyPdf(3);

  const results = [];
  results.push(await uploadAndMeasure(baseUrl, `one-page-scan-${uniqueTag}.jpg`, 'image/jpeg', onePageScan));
  results.push(await uploadAndMeasure(baseUrl, `low-quality-scan-${uniqueTag}.jpg`, 'image/jpeg', lowQualityScan));
  results.push(await uploadAndMeasure(baseUrl, `ten-page-${uniqueTag}.pdf`, 'application/pdf', tenPagePdf));
  results.push(await uploadAndMeasure(baseUrl, `fifty-page-${uniqueTag}.pdf`, 'application/pdf', fiftyPagePdf));
  results.push(await uploadAndMeasure(baseUrl, `image-only-${uniqueTag}.pdf`, 'application/pdf', imageOnlyPdf));

  // Repeated identical file upload (deduplication check)
  results.push(await uploadAndMeasure(baseUrl, `ten-page-repeat-${uniqueTag}.pdf`, 'application/pdf', tenPagePdf));

  // Multiple simultaneous uploads (5 concurrent)
  const concStart = performance.now();
  const concurrentPdfs = await Promise.all(
    Array.from({ length: 5 }, (_, i) => makeEmbeddedPdf(2, `Minutes of Meeting Report ${uniqueTag}-${i}`))
  );
  const concResults = await Promise.all(
    concurrentPdfs.map((buf, i) => uploadAndMeasure(baseUrl, `concurrent-${i}-${uniqueTag}.pdf`, 'application/pdf', buf))
  );
  const concTotalMs = Math.round(performance.now() - concStart);

  const mem = process.memoryUsage();
  console.log(JSON.stringify({
    benchmarks: results,
    concurrent5: { totalWallMs: concTotalMs, items: concResults },
    memoryMB: {
      rss: Math.round(mem.rss / (1024 * 1024)),
      heapUsed: Math.round(mem.heapUsed / (1024 * 1024)),
    },
  }, null, 2));

  await app.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
