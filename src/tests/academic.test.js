import assert from 'node:assert/strict';
import test from 'node:test';
import { hashPassword } from '../auth/password.js';
import { db } from '../db/index.js';
import { buildApp } from '../index.js';

test('Phase 5 Academic Configuration & Multi-College Isolation Tests', async (t) => {
  const app = await buildApp({ startEmbeddedWorker: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server.address().port}/api/v1`;

  const suffix = Date.now().toString(36);
  const pass = 'AcadPass!2026';
  const passHash = await hashPassword(pass);

  const colA = await db.createCollege({ id: `ac-col-a-${suffix}`, code: `AC_A_${suffix}`, name: 'AC College A' });
  const colB = await db.createCollege({ id: `ac-col-b-${suffix}`, code: `AC_B_${suffix}`, name: 'AC College B' });

  const superRole = await db.getRoleByName('SUPER_ADMIN');
  const colAdminRole = await db.getRoleByName('COLLEGE_ADMIN');
  const studentRole = await db.getRoleByName('STUDENT');

  const superEmail = `ac.super.${suffix}@college.edu`;
  const adminAEmail = `ac.admin.a.${suffix}@college.edu`;
  const studentEmail = `ac.stu.${suffix}@college.edu`;

  await db.createUser({ id: `u-ac-sup-${suffix}`, fullName: 'AC Super', email: superEmail, passwordHash: passHash, roleId: superRole.id });
  await db.createUser({ id: `u-ac-ada-${suffix}`, collegeId: colA.id, fullName: 'AC Admin A', email: adminAEmail, passwordHash: passHash, roleId: colAdminRole.id });
  await db.createUser({ id: `u-ac-stu-${suffix}`, collegeId: colA.id, fullName: 'AC Student', email: studentEmail, passwordHash: passHash, roleId: studentRole.id });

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
  const studentToken = await login(studentEmail);

  await t.test('1-4. Academic year creation, duplicate/overlap rejection, current uniqueness & semester link', async () => {
    const y1Res = await fetch(`${baseUrl}/admin/academic/years`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: '2026-27', startDate: '2026-08-01', endDate: '2027-05-31', isCurrent: true }),
    });
    assert.equal(y1Res.status, 201);
    const y1 = await y1Res.json();
    assert.equal(y1.is_current, true);

    // Duplicate academic year rejected (409)
    const dupRes = await fetch(`${baseUrl}/admin/academic/years`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: '2026-27', startDate: '2028-01-01', endDate: '2028-12-31' }),
    });
    assert.equal(dupRes.status, 409);

    // Second non-overlapping year marked current clears is_current on y1
    const y2Res = await fetch(`${baseUrl}/admin/academic/years`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: '2027-28', startDate: '2027-08-01', endDate: '2028-05-31', isCurrent: true }),
    });
    assert.equal(y2Res.status, 201);
    const y2 = await y2Res.json();

    const years = await (await fetch(`${baseUrl}/admin/academic/years`, { headers: { Authorization: `Bearer ${adminAToken}` } })).json();
    assert.equal(years.filter((y) => y.is_current).length, 1);
    assert.equal(years.find((y) => y.id === y2.id).is_current, true);

    // Semester linked to y1
    const semRes = await fetch(`${baseUrl}/admin/academic/semesters`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ academicYearId: y1.id, name: 'Semester 1', semesterNumber: 1, startDate: '2026-08-01', endDate: '2026-12-15' }),
    });
    assert.equal(semRes.status, 201);

    // Calendar event linked to y1
    const calRes = await fetch(`${baseUrl}/admin/academic/calendar`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ academicYearId: y1.id, title: 'Midterm Exams', eventType: 'EXAM', startDate: '2026-10-10', endDate: '2026-10-20' }),
    });
    assert.equal(calRes.status, 201);
  });

  await t.test('5-11. Programmes, Specializations, Regulations, Subjects, Isolation & 401/403', async () => {
    const unauth = await fetch(`${baseUrl}/admin/academic/years`);
    assert.equal(unauth.status, 401);

    const stuForbidden = await fetch(`${baseUrl}/admin/academic/years`, {
      headers: { Authorization: `Bearer ${studentToken}` },
    });
    assert.equal(stuForbidden.status, 403);

    const progRes = await fetch(`${baseUrl}/admin/academic/programmes`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'B.Tech', code: 'BTECH', durationYears: 4, totalSemesters: 8 }),
    });
    assert.equal(progRes.status, 201);
    const prog = await progRes.json();

    const specRes = await fetch(`${baseUrl}/admin/academic/specializations`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ programmeId: prog.id, name: 'Computer Science & Engineering', code: 'CSE' }),
    });
    assert.equal(specRes.status, 201);

    const regRes = await fetch(`${baseUrl}/admin/academic/regulations`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Regulation 2024', code: 'R24' }),
    });
    assert.equal(regRes.status, 201);
    const reg = await regRes.json();

    const subRes = await fetch(`${baseUrl}/admin/academic/subjects`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: 'CS101', name: 'Data Structures', credits: 4 }),
    });
    assert.equal(subRes.status, 201);
    const sub = await subRes.json();

    const mapRes = await fetch(`${baseUrl}/admin/academic/curriculum-map`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ subjectId: sub.id, programmeId: prog.id, regulationId: reg.id, semesterNumber: 3 }),
    });
    assert.equal(mapRes.status, 201);

    // Super Admin creates year in College B; College A Admin cannot edit it (403)
    const colBYearRes = await fetch(`${baseUrl}/admin/academic/years`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${superToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ collegeId: colB.id, name: '2026-27', startDate: '2026-08-01', endDate: '2027-05-31' }),
    });
    assert.equal(colBYearRes.status, 201);
    const colBYear = await colBYearRes.json();

    const crossEdit = await fetch(`${baseUrl}/admin/academic/years/${colBYear.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Tampered' }),
    });
    assert.equal(crossEdit.status, 403);
  });
});
