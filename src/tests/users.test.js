import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 3 User Management Security & RBAC Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'UserMgmt!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `um-col-a-${suffix}`, code: `UM_A_${suffix}`, name: 'UM College A' });
  const colB = await db.createCollege({ id: `um-col-b-${suffix}`, code: `UM_B_${suffix}`, name: 'UM College B' });
  const deptCseA = await db.createDepartment({ id: `um-cse-a-${suffix}`, collegeId: colA.id, code: 'CSE', name: 'CSE' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const hodRole = await db.getRoleByName('HOD');
  const facultyRole = await db.getRoleByName('FACULTY');

  const superEmail = `um.super.${suffix}@college.edu`;
  const adminAEmail = `um.admin.a.${suffix}@college.edu`;
  const adminBEmail = `um.admin.b.${suffix}@college.edu`;
  const hodAEmail = `um.hod.a.${suffix}@college.edu`;
  const facAEmail = `um.fac.a.${suffix}@college.edu`;

  const superUserId = `u-um-super-${suffix}`;
  await db.createUser({ id: superUserId, fullName: 'UM Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-um-ada-${suffix}`, collegeId: colA.id, fullName: 'Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  const adminBUserId = `u-um-adb-${suffix}`;
  await db.createUser({ id: adminBUserId, collegeId: colB.id, fullName: 'Admin B', email: adminBEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-um-hoda-${suffix}`, collegeId: colA.id, departmentId: deptCseA.id, fullName: 'HOD A', email: hodAEmail, passwordHash: passHash, roleId: hodRole.id });
  await db.createUser({ id: `u-um-faca-${suffix}`, collegeId: colA.id, departmentId: deptCseA.id, fullName: 'Fac A', email: facAEmail, passwordHash: passHash, roleId: facultyRole.id });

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
  const hodAToken = await login(hodAEmail);

  await t.test('1-3. Super Admin lists users; unauthenticated 401; missing permission 403', async () => {
    const unauth = await fetch(`${baseUrl}/admin/users`);
    assert.equal(unauth.status, 401);

    const noPerm = await fetch(`${baseUrl}/admin/users`, {
      headers: { Authorization: `Bearer ${hodAToken}` },
    });
    assert.equal(noPerm.status, 403);

    const ok = await fetch(`${baseUrl}/admin/users?limit=10`, {
      headers: { Authorization: `Bearer ${superToken}` },
    });
    assert.equal(ok.status, 200);
    const data = await ok.json();
    assert.ok(Array.isArray(data.items));
    assert.ok(data.total >= 5);
  });

  await t.test('4-5. College Admin cannot access another college user & scoped list', async () => {
    const crossRead = await fetch(`${baseUrl}/admin/users/${adminBUserId}`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(crossRead.status, 403);

    const listA = await fetch(`${baseUrl}/admin/users`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    const dataA = await listA.json();
    assert.ok(dataA.items.every((u) => u.collegeId === colA.id));
  });

  await t.test('6-8. Duplicate email 409; College Admin cannot assign SUPER_ADMIN', async () => {
    const dupRes = await fetch(`${baseUrl}/admin/users`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Dup User',
        email: facAEmail,
        collegeId: colA.id,
        role: 'FACULTY',
      }),
    });
    assert.equal(dupRes.status, 409);

    const escRes = await fetch(`${baseUrl}/admin/users`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Escalate',
        email: `esc.${suffix}@college.edu`,
        collegeId: colA.id,
        role: 'SUPER_ADMIN',
      }),
    });
    assert.equal(escRes.status, 403);
  });

  await t.test('9-12. Deactivation revokes sessions, blocks login, and logs audit', async () => {
    const newEmail = `target.${suffix}@college.edu`;
    const createRes = await fetch(`${baseUrl}/admin/users`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Target Faculty',
        email: newEmail,
        collegeId: colA.id,
        departmentId: deptCseA.id,
        role: 'FACULTY',
        password: pass,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();

    // Target logs in
    const targetToken = await login(newEmail);
    const meBefore = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${targetToken}` },
    });
    assert.equal(meBefore.status, 200);

    // Admin deactivates target
    const deactRes = await fetch(`${baseUrl}/admin/users/${created.id}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'DEACTIVATED' }),
    });
    assert.equal(deactRes.status, 200);

    // 10. Existing session immediately revoked -> 401
    const meAfter = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${targetToken}` },
    });
    assert.equal(meAfter.status, 401);

    // 9. Deactivated user cannot log in -> 403
    const loginAfter = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: newEmail, password: pass }),
    });
    assert.equal(loginAfter.status, 403);

    // 12. Audit logs recorded for target user
    const actRes = await fetch(`${baseUrl}/admin/users/${created.id}/activity`, {
      headers: { Authorization: `Bearer ${adminAToken}` },
    });
    assert.equal(actRes.status, 200);
    const actData = await actRes.json();
    assert.ok(actData.items.some((a) => a.action === 'USER_CREATED'));
    assert.ok(actData.items.some((a) => a.action === 'USER_DEACTIVATED'));
  });

  await t.test('11. Self-deactivation is blocked (400)', async () => {
    const selfDeact = await fetch(`${baseUrl}/admin/users/${superUserId}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'DEACTIVATED' }),
    });
    assert.equal(selfDeact.status, 400);
  });
});
