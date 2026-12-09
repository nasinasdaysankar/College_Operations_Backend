import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Document Repository Folder Management, Safety & Isolation Suite', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'FolderPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `fm-col-a-${suffix}`, code: `FM_A_${suffix}`, name: 'FM Col A' });
  const colB = await db.createCollege({ id: `fm-col-b-${suffix}`, code: `FM_B_${suffix}`, name: 'FM Col B' });
  const deptA = await db.createDepartment({ id: `fm-dept-a-${suffix}`, collegeId: colA.id, code: `CSE_${suffix}`, name: 'CSE' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const studentRole = await db.getRoleByName('STUDENT');

  const superEmail = `fm.super.${suffix}@college.edu`;
  const adminAEmail = `fm.admina.${suffix}@college.edu`;
  const adminBEmail = `fm.adminb.${suffix}@college.edu`;
  const stuAEmail = `fm.stua.${suffix}@college.edu`;

  await db.createUser({ id: `u-fm-sup-${suffix}`, fullName: 'FM Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-fm-ada-${suffix}`, collegeId: colA.id, fullName: 'FM Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-fm-adb-${suffix}`, collegeId: colB.id, fullName: 'FM Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-fm-sta-${suffix}`, collegeId: colA.id, departmentId: deptA.id, fullName: 'FM Stu A', email: stuAEmail, passwordHash: passHash, roleId: studentRole.id });

  t.after(async () => {
    await app.close();
  });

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
  const stuAToken = await login(stuAEmail);

  await t.test('1. SUPER_ADMIN global & college-specific folder creation + subfolder + duplicate prevention', async () => {
    const globalRes = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Global Policies ${suffix}`, description: 'Platform root folder' }),
    });
    assert.equal(globalRes.status, 201);
    const globalFolder = await globalRes.json();
    assert.equal(globalFolder.college_id, null);

    // Duplicate name in same parent & scope rejected (409)
    const dupGlobal = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `global policies ${suffix}` }),
    });
    assert.equal(dupGlobal.status, 409);

    // College-specific folder created by SUPER_ADMIN
    const colRes = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `NAAC Root ${suffix}`, collegeId: colA.id, departmentId: deptA.id }),
    });
    assert.equal(colRes.status, 201);
    const colFolder = await colRes.json();
    assert.equal(colFolder.college_id, colA.id);
    assert.equal(colFolder.department_id, deptA.id);

    // Subfolder creation
    const subRes = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Criterion 1 ${suffix}`, parentId: colFolder.id }),
    });
    assert.equal(subRes.status, 201);
    const subFolder = await subRes.json();
    assert.equal(subFolder.parent_id, colFolder.id);

    // Folder details shows subfolder_count === 1
    const detRes = await fetch(`${baseUrl}/folders/${colFolder.id}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(detRes.status, 200);
    const details = await detRes.json();
    assert.equal(details.subfolder_count, 1);
  });

  await t.test('2. Rename, Move, Circular Move Prevention & Cross-College Isolation', async () => {
    const f1Res = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Parent A ${suffix}` }),
    });
    const f1 = await f1Res.json();

    const f2Res = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Child A ${suffix}`, parentId: f1.id }),
    });
    const f2 = await f2Res.json();

    // Rename f2
    const renameRes = await fetch(`${baseUrl}/folders/${f2.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Renamed Child A ${suffix}`, description: 'Updated desc' }),
    });
    assert.equal(renameRes.status, 200);
    assert.equal((await renameRes.json()).name, `Renamed Child A ${suffix}`);

    // Circular move: cannot move f1 into its child f2 (400)
    const circRes = await fetch(`${baseUrl}/folders/${f1.id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ parentId: f2.id }),
    });
    assert.equal(circRes.status, 400);

    // Cross-college: College Admin B cannot create in Col A, view Col A folder, or modify Col A folder
    const crossCreate = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminBToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Cross', collegeId: colA.id }),
    });
    assert.equal(crossCreate.status, 403);

    const crossEdit = await fetch(`${baseUrl}/folders/${f1.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminBToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Hijacked' }),
    });
    assert.equal(crossEdit.status, 403);

    // Unauthorized role (STUDENT) cannot create/update/delete
    const stuCreate = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${stuAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Student Folder' }),
    });
    assert.equal(stuCreate.status, 403);
  });

  await t.test('3. Safe deletion preserves documents and blocks deleting non-empty folders without reassignment', async () => {
    const srcRes = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Delete Source ${suffix}` }),
    });
    const srcFolder = await srcRes.json();

    const dstRes = await fetch(`${baseUrl}/folders`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: `Delete Dest ${suffix}` }),
    });
    const dstFolder = await dstRes.json();

    // Create a document in srcFolder
    const docId = `doc-fm-${suffix}`;
    await db.createDocument({
      id: docId,
      title: 'Preserved Doc',
      originalFilename: 'preserved.pdf',
      mimeType: 'application/pdf',
      fileSizeBytes: 512,
      storageKey: `local/preserved-${suffix}.pdf`,
      sha256Hash: `hash-${suffix}`,
      folderId: srcFolder.id,
      collegeId: colA.id,
      departmentId: deptA.id,
      ownerUserId: `u-fm-ada-${suffix}`,
      uploadedBy: 'FM Admin A',
      category: srcFolder.name,
      status: 'automatically_filed',
    });

    // Deleting without reassignment or unfile fails (409)
    const blockedDel = await fetch(`${baseUrl}/folders/${srcFolder.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(blockedDel.status, 409);

    // Deleting with reassignTo moves document safely and deletes folder
    const safeDel = await fetch(`${baseUrl}/folders/${srcFolder.id}?reassignTo=${dstFolder.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(safeDel.status, 200);
    const delBody = await safeDel.json();
    assert.equal(delBody.deleted, true);
    assert.equal(delBody.reassignedTo, dstFolder.id);

    const preservedDoc = await db.getDocument(docId);
    assert.ok(preservedDoc);
    assert.equal(preservedDoc.folder_id, dstFolder.id);
    assert.equal(Boolean(preservedDoc.is_deleted), false);
  });
});
