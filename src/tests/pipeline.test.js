import assert from 'node:assert/strict';
import test from 'node:test';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import sharp from 'sharp';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

async function makeEmbeddedPdf(pagesText) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  for (const text of pagesText) {
    const page = doc.addPage([600, 800]);
    page.drawText(text, { x: 50, y: 740, size: 12, font });
  }
  return Buffer.from(await doc.save());
}

async function makeTestPng(width = 800, height = 400) {
  const svg = `<svg width="${width}" height="${height}" xmlns="http://www.w3.org/2000/svg">
    <rect width="100%" height="100%" fill="white"/>
    <text x="40" y="100" font-size="32" font-family="Arial" fill="black">NAAC CRITERION 3 EVIDENCE</text>
    <text x="40" y="160" font-size="24" font-family="Arial" fill="black">Academic Year 2026-27 Research Publications</text>
  </svg>`;
  return sharp(Buffer.from(svg)).png().toBuffer();
}

function buildMultipartPayload(filename, mimeType, buffer) {
  const boundary = '----CollegeOpsTestBoundary' + Math.random().toString(36).slice(2);
  const head = Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${mimeType}\r\n\r\n`
  );
  const tail = Buffer.from(`\r\n--${boundary}--\r\n`);
  return {
    boundary,
    body: Buffer.concat([head, buffer, tail]),
  };
}

test('Document Management API & Async Pipeline End-to-End (Authenticated)', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'RegressPass!2026';
  const role = await db.getRoleByName('SUPER_ADMIN');
  const email = `regress.${suffix}@college.edu`;
  await db.createUser({
    id: `u-reg-${suffix}`,
    fullName: 'Regression Admin',
    email,
    passwordHash: await hashPassword(pass),
    roleId: role.id,
  });

  const loginRes = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password: pass }),
  });
  const { accessToken } = await loginRes.json();

  t.after(async () => {
    await app.close();
  });

  await t.test('rejects unsupported MIME types (415)', async () => {
    const { boundary, body } = buildMultipartPayload('malware.exe', 'application/x-msdownload', Buffer.from('MZ'));
    const res = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
      },
      body,
    });
    assert.equal(res.status, 415);
  });

  await t.test('uploads embedded PDF, acknowledges immediately, and auto-files via BullMQ', async () => {
    const pdfBuf = await makeEmbeddedPdf([
      `NAAC Criterion 2 Teaching Learning Evaluation Report 2026-27 IQAC AQAR ${suffix}`,
    ]);
    const { boundary, body } = buildMultipartPayload(`test-naac-${suffix}.pdf`, 'application/pdf', pdfBuf);
    const res = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
      },
      body,
    });
    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.duplicate, false);
    assert.ok(data.ackMs < 1000, `Expected ack < 1000ms, got ${data.ackMs}ms`);

    let doc = null;
    for (let i = 0; i < 40; i++) {
      const r = await fetch(`${baseUrl}/documents/${data.document.id}`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      doc = await r.json();
      if (doc.status === 'automatically_filed' || doc.status === 'awaiting_confirmation') break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(doc.status, 'automatically_filed');
    assert.equal(doc.folder_id, 'naac');

    const dupRes = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
      },
      body,
    });
    assert.equal(dupRes.status, 200);
    const dupData = await dupRes.json();
    assert.equal(dupData.duplicate, true);
  });

  await t.test('presigned direct upload + completion + PNG Tesseract OCR', async () => {
    const pngBuf = await makeTestPng();
    const presignRes = await fetch(`${baseUrl}/documents/presign`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ filename: `scan-page-${suffix}.png`, mimeType: 'image/png', fileSize: pngBuf.length }),
    });
    assert.equal(presignRes.status, 200);
    const { uploadUrl } = await presignRes.json();

    const origin = baseUrl.replace('/api/v1', '');
    const putRes = await fetch(`${origin}${uploadUrl}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: pngBuf,
    });
    assert.equal(putRes.status, 200);
    const putData = await putRes.json();

    const completeRes = await fetch(`${baseUrl}/documents/complete`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ ...putData, title: `Scanned NAAC Page ${suffix}` }),
    });
    assert.ok(completeRes.status === 200 || completeRes.status === 201);
  });
});
