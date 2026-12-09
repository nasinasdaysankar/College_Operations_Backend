import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 4 College & Department Management Security & Regression Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'ColDept!2026';
  const passHash = await hashPassword(pass);

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const hodRole = await db.getRoleByName('HOD');
  const facultyRole = await db.getRoleByName('FACULTY');

  const superEmail = `cd.super.${suffix}@college.edu`;
  await db.createUser({ id: `u-cd-super-${suffix}`, fullName: 'CD Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });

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
  let colAId = null;
  let colBId = null;
  let deptCseAId = null;

  await t.test('1-3. Super Admin creates/edits colleges & duplicate code rejected (409)', async () => {
    const createA = await fetch(`${baseUrl}/admin/colleges`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Alpha Institute', code: `ALPHA_${suffix}`, city: 'Bengaluru' }),
    });
    assert.equal(createA.status, 201);
    colAId = (await createA.json()).id;

    const createB = await fetch(`${baseUrl}/admin/colleges`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Beta Institute', code: `BETA_${suffix}`, city: 'Mysuru' }),
    });
    assert.equal(createB.status, 201);
    colBId = (await createB.json()).id;

    const dup = await fetch(`${baseUrl}/admin/colleges`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Duplicate Alpha', code: `ALPHA_${suffix}` }),
    });
    assert.equal(dup.status, 409);

    const editA = await fetch(`${baseUrl}/admin/colleges/${colAId}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ universityAffiliation: 'VTU' }),
    });
    assert.equal(editA.status, 200);
    assert.equal((await editA.json()).university_affiliation, 'VTU');
  });

  await t.test('4-9. Tenant isolation, dept code uniqueness, HOD assignment & unauthorized 401/403', async () => {
    const unauth = await fetch(`${baseUrl}/admin/colleges`);
    assert.equal(unauth.status, 401);

    // Create College A Admin, College B User, and HODs
    const adminAEmail = `cd.admin.a.${suffix}@college.edu`;
    await db.createUser({ id: `u-cd-ada-${suffix}`, collegeId: colAId, fullName: 'Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
    const adminAToken = await login(adminAEmail);

    // College A Admin cannot view College B details (403)
    const crossCol = await fetch(`${baseUrl}/admin/colleges/${colBId}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(crossCol.status, 403);

    // Create CSE department in College A
    const createDept = await fetch(`${baseUrl}/admin/departments`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Computer Science', code: 'CSE', collegeId: colAId }),
    });
    assert.equal(createDept.status, 201);
    deptCseAId = (await createDept.json()).id;

    // Duplicate dept code in same college rejected (409)
    const dupDept = await fetch(`${baseUrl}/admin/departments`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'CSE 2', code: 'CSE', collegeId: colAId }),
    });
    assert.equal(dupDept.status, 409);

    // Create eligible HOD in College A and unrelated user in College B
    const hodCandId = `u-cd-hod-${suffix}`;
    const colBUserId = `u-cd-colb-${suffix}`;
    await db.createUser({ id: hodCandId, collegeId: colAId, departmentId: deptCseAId, fullName: 'Prof. Turing', email: `turing.${suffix}@college.edu`, passwordHash: passHash, roleId: hodRole.id });
    await db.createUser({ id: colBUserId, collegeId: colBId, fullName: 'Col B Fac', email: `colb.${suffix}@college.edu`, passwordHash: passHash, roleId: facultyRole.id });

    // Cross-college HOD assignment rejected (400)
    const crossHod = await fetch(`${baseUrl}/admin/departments/${deptCseAId}/assign-hod`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ hodUserId: colBUserId }),
    });
    assert.equal(crossHod.status, 400);

    // Valid HOD assignment succeeds
    const validHod = await fetch(`${baseUrl}/admin/departments/${deptCseAId}/assign-hod`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ hodUserId: hodCandId }),
    });
    assert.equal(validHod.status, 200);
    assert.equal((await validHod.json()).hod_user_id, hodCandId);

    // Deactivate College B preserves records and generates audit logs
    const deactB = await fetch(`${baseUrl}/admin/colleges/${colBId}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'INACTIVE' }),
    });
    assert.equal(deactB.status, 200);
    assert.equal((await deactB.json()).status, 'INACTIVE');

    const detailsB = await db.getCollegeDetails(colBId);
    assert.ok(detailsB.users.length >= 1, 'Users must be preserved on college deactivation');
    assert.ok(detailsB.activity.some((a) => a.action === 'COLLEGE_DEACTIVATED'));
  });
});
