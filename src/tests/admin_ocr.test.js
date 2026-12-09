import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';
import { storeBuffer } from '../storage/localObjectStorage.js';

async function makePdf(text) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  doc.addPage([600, 800]).drawText(text, { x: 50, y: 740, size: 12, font });
  return Buffer.from(await doc.save());
}

test('Phase 7 OCR Queue Administration & Monitoring Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'OcrAdmin!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `ocr-col-a-${suffix}`, code: `OCR_A_${suffix}`, name: 'OCR Col A' });
  const colB = await db.createCollege({ id: `ocr-col-b-${suffix}`, code: `OCR_B_${suffix}`, name: 'OCR Col B' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const studentRole = await db.getRoleByName('STUDENT');

  const superEmail = `ocr.super.${suffix}@college.edu`;
  const adminAEmail = `ocr.admin.a.${suffix}@college.edu`;
  const adminBEmail = `ocr.admin.b.${suffix}@college.edu`;
  const stuEmail = `ocr.stu.${suffix}@college.edu`;

  await db.createUser({ id: `u-ocr-sup-${suffix}`, fullName: 'OCR Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-ocr-ada-${suffix}`, collegeId: colA.id, fullName: 'OCR Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-ocr-adb-${suffix}`, collegeId: colB.id, fullName: 'OCR Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-ocr-stu-${suffix}`, collegeId: colA.id, fullName: 'OCR Student', email: stuEmail, passwordHash: passHash, roleId: studentRole.id });

  // Seed a failed doc in College A and a filed doc in College A
  const pdfBuf = await makePdf(`NAAC Criterion 1 Curricular Aspects ${suffix}`);
  const stored = await storeBuffer(pdfBuf);

  const failedDocId = crypto.randomUUID();
  await db.createDocument({
    id: failedDocId,
    title: `Failed Scan ${suffix}.pdf`,
    originalFilename: `failed-${suffix}.pdf`,
    mimeType: 'application/pdf',
    fileSizeBytes: stored.byteCount,
    sha256Hash: stored.sha256,
    storageKey: stored.storageKey,
    collegeId: colA.id,
    uploadedBy: 'OCR Admin A',
    status: 'failed',
  });

  const filedDocId = crypto.randomUUID();
  await db.createDocument({
    id: filedDocId,
    title: `Filed Doc ${suffix}.pdf`,
    originalFilename: `filed-${suffix}.pdf`,
    mimeType: 'application/pdf',
    fileSizeBytes: stored.byteCount,
    sha256Hash: stored.sha256,
    storageKey: stored.storageKey,
    collegeId: colA.id,
    uploadedBy: 'OCR Admin A',
    status: 'automatically_filed',
  });

  t.after(async () => { await app.close(); });

  async function login(email) {
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(res.status, 200);
    return (await res.json()).accessToken;
  }

  const superToken = await login(superEmail);
  const adminAToken = await login(adminAEmail);
  const adminBToken = await login(adminBEmail);
  const stuToken = await login(stuEmail);

  await t.test('1-3. Overview, workers, analytics, job list pagination & authorization', async () => {
    const unauth = await fetch(`${baseUrl}/admin/ocr/overview`);
    assert.equal(unauth.status, 401);

    const stuForbidden = await fetch(`${baseUrl}/admin/ocr/overview`, {
      headers: { Authorization: `Bearer ${stuToken}` },
    });
    assert.equal(stuForbidden.status, 403);

    const ov = await (await fetch(`${baseUrl}/admin/ocr/overview`, { headers: { Authorization: `Bearer ${superToken}` } })).json();
    assert.equal(ov.queueName, 'document-processing');
    assert.equal(ov.redisAvailable, true);
    assert.equal(ov.worker.running, true);

    const wk = await (await fetch(`${baseUrl}/admin/ocr/workers`, { headers: { Authorization: `Bearer ${superToken}` } })).json();
    assert.equal(wk.workers[0].running, true);

    const an = await (await fetch(`${baseUrl}/admin/ocr/analytics`, { headers: { Authorization: `Bearer ${superToken}` } })).json();
    assert.ok(an.totalAnalyzed >= 2);

    const jobsA = await (await fetch(`${baseUrl}/admin/ocr/jobs?limit=5`, { headers: { Authorization: `Bearer ${adminAToken}` } })).json();
    assert.ok(jobsA.items.every((j) => j.college_id === colA.id));
  });

  await t.test('4. Cross-college job detail & retry isolation', async () => {
    const crossDetail = await fetch(`${baseUrl}/admin/ocr/jobs/${failedDocId}`, {
      headers: { Authorization: `Bearer ${adminBToken}` },
    });
    assert.equal(crossDetail.status, 403);

    const crossRetry = await fetch(`${baseUrl}/admin/ocr/jobs/${failedDocId}/retry`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminBToken}` },
    });
    assert.equal(crossRetry.status, 403);
  });

  await t.test('5-7. Failed-job retry, duplicate retry protection, and active/filed removal protection', async () => {
    // Removal of non-failed doc rejected (409)
    const badRemove = await fetch(`${baseUrl}/admin/ocr/jobs/${filedDocId}/remove`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(badRemove.status, 409);

    // Duplicate retry of already filed doc rejected (409)
    const dupRetry = await fetch(`${baseUrl}/admin/ocr/jobs/${filedDocId}/retry`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(dupRetry.status, 409);

    // Retry eligible failed job succeeds and processes via BullMQ
    const retryRes = await fetch(`${baseUrl}/admin/ocr/jobs/${failedDocId}/retry`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(retryRes.status, 200);

    let updated = null;
    for (let i = 0; i < 40; i++) {
      updated = await (await fetch(`${baseUrl}/admin/ocr/jobs/${failedDocId}`, {
        headers: { Authorization: `Bearer ${adminAToken}` },
      })).json();
      if (updated.status === 'automatically_filed') break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(updated.status, 'automatically_filed');
  });

  await t.test('8-9. Queue pause/resume, invalid queue 404, non-Super-Admin 403 & audit logs', async () => {
    const colAdminPause = await fetch(`${baseUrl}/admin/ocr/queues/document-processing/pause`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(colAdminPause.status, 403);

    const invalidQueue = await fetch(`${baseUrl}/admin/ocr/queues/nonexistent-queue/pause`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(invalidQueue.status, 404);

    const pauseRes = await fetch(`${baseUrl}/admin/ocr/queues/document-processing/pause`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(pauseRes.status, 200);
    assert.equal((await pauseRes.json()).paused, true);

    const resumeRes = await fetch(`${baseUrl}/admin/ocr/queues/document-processing/resume`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(resumeRes.status, 200);
    assert.equal((await resumeRes.json()).paused, false);

    const logs = await db.listAuditLogs(30);
    assert.ok(logs.some((l) => l.action === 'OCR_JOB_RETRIED'));
    assert.ok(logs.some((l) => l.action === 'OCR_QUEUE_PAUSED'));
    assert.ok(logs.some((l) => l.action === 'OCR_QUEUE_RESUMED'));
  });
});
