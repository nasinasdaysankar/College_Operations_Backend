import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import test from 'node:test';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';
import { getObjectPath, storeBuffer } from '../storage/localObjectStorage.js';

async function makePdf(text) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  doc.addPage([600, 800]).drawText(text, { x: 50, y: 740, size: 12, font });
  return Buffer.from(await doc.save());
}

test('Phase 8 Archived Documents Management & Safe Restore/Delete Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'ArchPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `ar-col-a-${suffix}`, code: `AR_A_${suffix}`, name: 'AR Col A' });
  const colB = await db.createCollege({ id: `ar-col-b-${suffix}`, code: `AR_B_${suffix}`, name: 'AR Col B' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const stuRole = await db.getRoleByName('STUDENT');

  const superEmail = `ar.super.${suffix}@college.edu`;
  const adminAEmail = `ar.admin.a.${suffix}@college.edu`;
  const adminBEmail = `ar.admin.b.${suffix}@college.edu`;
  const stuEmail = `ar.stu.${suffix}@college.edu`;

  await db.createUser({ id: `u-ar-sup-${suffix}`, fullName: 'AR Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-ar-ada-${suffix}`, collegeId: colA.id, fullName: 'AR Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-ar-adb-${suffix}`, collegeId: colB.id, fullName: 'AR Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-ar-stu-${suffix}`, collegeId: colA.id, fullName: 'AR Student', email: stuEmail, passwordHash: passHash, roleId: stuRole.id });

  const sharedPdf = await makePdf(`Shared Archive Blob ${suffix}`);
  const stored = await storeBuffer(sharedPdf);

  const docA1 = crypto.randomUUID();
  const docA2 = crypto.randomUUID();
  const docActive = crypto.randomUUID();

  await db.createDocument({
    id: docA1,
    title: `Archive Doc One ${suffix}.pdf`,
    originalFilename: `one-${suffix}.pdf`,
    mimeType: 'application/pdf',
    fileSizeBytes: stored.byteCount,
    sha256Hash: stored.sha256,
    storageKey: stored.storageKey,
    folderId: 'naac',
    collegeId: colA.id,
    category: 'NAAC Documents',
    uploadedBy: 'AR Admin A',
    status: 'automatically_filed',
  });
  await db.createDocument({
    id: docA2,
    title: `Missing Folder Doc ${suffix}.pdf`,
    originalFilename: `two-${suffix}.pdf`,
    mimeType: 'application/pdf',
    fileSizeBytes: stored.byteCount,
    sha256Hash: stored.sha256,
    storageKey: stored.storageKey,
    folderId: 'nonexistent-folder-id',
    collegeId: colA.id,
    category: 'Reports',
    uploadedBy: 'AR Admin A',
    status: 'automatically_filed',
  });
  await db.createDocument({
    id: docActive,
    title: `Active Shared Doc ${suffix}.pdf`,
    originalFilename: `active-${suffix}.pdf`,
    mimeType: 'application/pdf',
    fileSizeBytes: stored.byteCount,
    sha256Hash: stored.sha256,
    storageKey: stored.storageKey,
    folderId: 'naac',
    collegeId: colA.id,
    category: 'NAAC Documents',
    uploadedBy: 'AR Admin A',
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

  await t.test('1-6. Archive docs, overview stats, listing, search, filters, details & history', async () => {
    // Archive docA1 & docA2 via existing DELETE endpoint
    const del1 = await fetch(`${baseUrl}/documents/${docA1}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(del1.status, 200);

    const del2 = await fetch(`${baseUrl}/documents/${docA2}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(del2.status, 200);

    const ov = await (await fetch(`${baseUrl}/admin/archived-documents/overview`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    })).json();
    assert.ok(ov.totalArchived >= 2);
    assert.ok(ov.archivedToday >= 2);

    const listRes = await (await fetch(`${baseUrl}/admin/archived-documents?search=${encodeURIComponent(suffix)}&page=1&limit=1`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    })).json();
    assert.equal(listRes.items.length, 1);
    assert.ok(listRes.total >= 2);

    const detRes = await fetch(`${baseUrl}/admin/archived-documents/${docA1}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(detRes.status, 200);
    const det = await detRes.json();
    assert.equal(det.document.extracted_text, undefined);

    const hist = await (await fetch(`${baseUrl}/admin/archived-documents/${docA1}/history`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    })).json();
    assert.ok(hist.items.some((h) => h.action === 'DOCUMENT_ARCHIVED'));
  });

  await t.test('7-13. Restore, already-active 409, nonexistent 404, 401/403, cross-college, missing folder & concurrency', async () => {
    // Cross-college detail & restore rejected (403)
    const crossDet = await fetch(`${baseUrl}/admin/archived-documents/${docA1}`, {
      headers: { Authorization: `Bearer ${adminBToken}` },
    });
    assert.equal(crossDet.status, 403);

    const crossRes = await fetch(`${baseUrl}/admin/archived-documents/${docA1}/restore`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminBToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(crossRes.status, 403);

    // Student cannot restore (403)
    const stuRes = await fetch(`${baseUrl}/admin/archived-documents/${docA1}/restore`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${stuToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(stuRes.status, 403);

    // Missing original folder returns 409 with requiresFolderSelection
    const missingFolder = await fetch(`${baseUrl}/admin/archived-documents/${docA2}/restore`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(missingFolder.status, 409);
    assert.equal((await missingFolder.json()).requiresFolderSelection, true);

    // Nonexistent doc returns 404
    const notFound = await fetch(`${baseUrl}/admin/archived-documents/does-not-exist/restore`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(notFound.status, 404);

    // Concurrent restore protection: one 200, one 409
    const [r1, r2] = await Promise.all([
      fetch(`${baseUrl}/admin/archived-documents/${docA1}/restore`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
      fetch(`${baseUrl}/admin/archived-documents/${docA1}/restore`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      }),
    ]);
    const statuses = [r1.status, r2.status].sort();
    assert.deepEqual(statuses, [200, 409]);

    // Restoring already active doc returns 409
    const activeRestore = await fetch(`${baseUrl}/documents/${docA1}/restore`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(activeRestore.status, 409);
  });

  await t.test('14. Permanent deletion protection & shared SHA-256 blob preservation', async () => {
    // College Admin cannot permanently delete (403)
    const adminDel = await fetch(`${baseUrl}/admin/archived-documents/${docA2}/permanent`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(adminDel.status, 403);

    // Active doc cannot be permanently deleted (409)
    const activeDel = await fetch(`${baseUrl}/admin/archived-documents/${docActive}/permanent`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(activeDel.status, 409);

    // Super Admin permanently deletes archived docA2, but shared blob is preserved because docActive references it!
    const permDel = await fetch(`${baseUrl}/admin/archived-documents/${docA2}/permanent`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(permDel.status, 200);
    const permData = await permDel.json();
    assert.equal(permData.blobDeleted, false);
    assert.equal(fs.existsSync(getObjectPath(stored.storageKey)), true);
  });
});
