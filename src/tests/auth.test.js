import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { SignJWT } from 'jose';
import { PDFDocument, StandardFonts } from 'pdf-lib';
import { hashPassword } from '../auth/password.js';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

async function makePdf(text) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  doc.addPage([600, 800]).drawText(text, { x: 50, y: 740, size: 12, font });
  return Buffer.from(await doc.save());
}

function buildMultipart(filename, mimeType, buffer) {
  const boundary = '----AuthTestBoundary' + Math.random().toString(36).slice(2);
  const head = Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${mimeType}\r\n\r\n`
  );
  const tail = Buffer.from(`\r\n--${boundary}--\r\n`);
  return { boundary, body: Buffer.concat([head, buffer, tail]) };
}

function extractRefreshCookie(res) {
  const setCookie = res.headers.get('set-cookie') || '';
  const match = setCookie.match(/college_ops_refresh=([^;]+)/);
  return match ? match[1] : null;
}

test('Phase 1 Authentication, RBAC, Tenant Isolation & Regression Suite', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: true });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'StrongPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `col-a-${suffix}`, code: `COLA_${suffix}`, name: 'College A' });
  const colB = await db.createCollege({ id: `col-b-${suffix}`, code: `COLB_${suffix}`, name: 'College B' });
  const deptCseA = await db.createDepartment({ id: `dept-cse-a-${suffix}`, collegeId: colA.id, code: 'CSE', name: 'CSE' });
  const deptEceA = await db.createDepartment({ id: `dept-ece-a-${suffix}`, collegeId: colA.id, code: 'ECE', name: 'ECE' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const hodRole = await db.getRoleByName('HOD');
  const studentRole = await db.getRoleByName('STUDENT');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');

  const superEmail = `super.${suffix}@college.edu`;
  const hodCseAEmail = `hod.cse.a.${suffix}@college.edu`;
  const hodEceAEmail = `hod.ece.a.${suffix}@college.edu`;
  const colAdminBEmail = `admin.b.${suffix}@college.edu`;
  const studentAEmail = `student.a.${suffix}@college.edu`;

  await db.createUser({ id: `u-super-${suffix}`, fullName: 'Super Admin', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-hod-cse-${suffix}`, collegeId: colA.id, departmentId: deptCseA.id, fullName: 'HOD CSE A', email: hodCseAEmail, passwordHash: passHash, roleId: hodRole.id });
  await db.createUser({ id: `u-hod-ece-${suffix}`, collegeId: colA.id, departmentId: deptEceA.id, fullName: 'HOD ECE A', email: hodEceAEmail, passwordHash: passHash, roleId: hodRole.id });
  await db.createUser({ id: `u-admin-b-${suffix}`, collegeId: colB.id, fullName: 'Admin Col B', email: colAdminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-stu-a-${suffix}`, collegeId: colA.id, departmentId: deptCseA.id, fullName: 'Student A', email: studentAEmail, passwordHash: passHash, roleId: studentRole.id });

  t.after(async () => {
    await app.close();
  });

  async function loginAs(email) {
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    const cookie = extractRefreshCookie(res);
    return { ...data, cookie };
  }

  await t.test('1-2. Successful login & invalid credentials', async () => {
    const bad = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: hodCseAEmail, password: 'WrongPassword' }),
    });
    assert.equal(bad.status, 401);

    const good = await loginAs(hodCseAEmail);
    assert.ok(good.accessToken);
    assert.equal(good.user.role, 'HOD');
    assert.ok(good.cookie);
  });

  await t.test('3. Expired access token returns 401', async () => {
    const expiredToken = await new SignJWT({ sid: 'fake', role: 'SUPER_ADMIN' })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setSubject(`u-super-${suffix}`)
      .setIssuedAt(Math.floor(Date.now() / 1000) - 3600)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
      .sign(new TextEncoder().encode(config.jwtSecret));

    const res = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${expiredToken}` },
    });
    assert.equal(res.status, 401);
  });

  await t.test('4-6. Refresh-token rotation, reuse detection & revoked session rejection', async () => {
    const session = await loginAs(hodEceAEmail);
    const oldCookie = session.cookie;

    const refreshRes = await fetch(`${baseUrl}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `college_ops_refresh=${oldCookie}` },
    });
    assert.equal(refreshRes.status, 200);
    const rotated = await refreshRes.json();
    const newCookie = extractRefreshCookie(refreshRes);
    assert.ok(rotated.accessToken);
    assert.notEqual(newCookie, oldCookie);

    // Reuse of oldCookie must be rejected AND revoke the new session too!
    const reuseRes = await fetch(`${baseUrl}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `college_ops_refresh=${oldCookie}` },
    });
    assert.equal(reuseRes.status, 401);

    // New token from the compromised family must now also be rejected
    const compromisedRes = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${rotated.accessToken}` },
    });
    assert.equal(compromisedRes.status, 401);
  });

  await t.test('7 & 15. Unauthorized requests & SSE authorization return 401', async () => {
    const docRes = await fetch(`${baseUrl}/documents`);
    assert.equal(docRes.status, 401);

    const sseUnauth = await fetch(`${baseUrl}/documents/events`);
    assert.equal(sseUnauth.status, 401);
  });

  await t.test('8-14. RBAC permissions, Student upload 403, Tenant & Dept isolation, Super Admin & BullMQ', async () => {
    const superAuth = await loginAs(superEmail);
    const hodCseA = await loginAs(hodCseAEmail);
    const hodEceA = await loginAs(hodEceAEmail);
    const colAdminB = await loginAs(colAdminBEmail);
    const studentA = await loginAs(studentAEmail);

    // 12. Student cannot upload (403)
    const pdfBuf = await makePdf(`NAAC Criterion 1 Curricular Aspects ${suffix}`);
    const mp = buildMultipart(`naac-${suffix}.pdf`, 'application/pdf', pdfBuf);
    const stuUpload = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${studentA.accessToken}`, 'Content-Type': `multipart/form-data; boundary=${mp.boundary}` },
      body: mp.body,
    });
    assert.equal(stuUpload.status, 403);

    // HOD CSE A uploads document
    const hodUpload = await fetch(`${baseUrl}/documents/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${hodCseA.accessToken}`, 'Content-Type': `multipart/form-data; boundary=${mp.boundary}` },
      body: mp.body,
    });
    assert.equal(hodUpload.status, 201);
    const uploaded = await hodUpload.json();
    const docId = uploaded.document.id;

    // 14. Wait for BullMQ OCR + classification
    let doc = null;
    for (let i = 0; i < 40; i++) {
      const r = await fetch(`${baseUrl}/documents/${docId}`, {
        headers: { Authorization: `Bearer ${hodCseA.accessToken}` },
      });
      doc = await r.json();
      if (doc.status === 'automatically_filed') break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(doc.status, 'automatically_filed');

    // 10. College B Admin cannot access or download College A document (403)
    const crossColRead = await fetch(`${baseUrl}/documents/${docId}`, {
      headers: { Authorization: `Bearer ${colAdminB.accessToken}` },
    });
    assert.equal(crossColRead.status, 403);

    const crossColDownload = await fetch(`${baseUrl}/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${colAdminB.accessToken}` },
    });
    assert.equal(crossColDownload.status, 403);

    // 11. HOD ECE A cannot access HOD CSE A document (403)
    const crossDeptRead = await fetch(`${baseUrl}/documents/${docId}`, {
      headers: { Authorization: `Bearer ${hodEceA.accessToken}` },
    });
    assert.equal(crossDeptRead.status, 403);

    // 9. Super Admin CAN access platform-wide
    const superRead = await fetch(`${baseUrl}/documents/${docId}`, {
      headers: { Authorization: `Bearer ${superAuth.accessToken}` },
    });
    assert.equal(superRead.status, 200);
  });
});
